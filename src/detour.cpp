#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mhw_hook/detour.h"
#include "mhw_hook/memory.h"

#include <windows.h>
#include <intrin.h>

#include <algorithm>
#include <cstring>

namespace mhw_hook {
namespace {

constexpr std::size_t kSlotAlign       = 64U;  // L1i cache-line aligned relay slots
constexpr std::size_t kMaxSlotHeadroom = 128U; // Plenty for 16B relay + expanded relocated prologue + 14B jmp
constexpr std::size_t kGrowArenaPages  = 32U;  // 128 KB per auto-grown W^X reservation

// ============================================================================
//  Minimal, Strict x64 Instruction Length Decoder & RIP-Relative Relocator
// ============================================================================
bool IsLegacyPrefix(std::uint8_t b) noexcept {
    switch (b) {
        case 0x26: case 0x2E: case 0x36: case 0x3E:
        case 0x64: case 0x65: case 0x66: case 0x67:
        case 0xF0: case 0xF2: case 0xF3:
            return true;
        default:
            return false;
    }
}

struct DecodedInsn {
    std::size_t  length   = 0U;
    bool         isRipRel = false;
    std::uint8_t relKind  = 0U; // 0=none, 1=ModRM rip+disp32, 2=E8/E9 rel32, 3=0F 8x rel32, 4=EB rel8, 5=7x rel8
    std::uint8_t branchOp = 0U;
    std::size_t  dispOff  = 0U;
};

bool ParseModRm(const std::uint8_t* code,
                std::size_t         maxLen,
                std::size_t&        pos,
                bool                has67,
                bool&               outIsRipRel,
                std::size_t&        outDispOff,
                std::uint8_t&       outReg) noexcept {
    if (pos >= maxLen) return false;
    const std::uint8_t modrm = code[pos++];
    const std::uint8_t mod   = (modrm >> 6U) & 3U;
    outReg                   = (modrm >> 3U) & 7U;
    const std::uint8_t rm    = modrm & 7U;
    outIsRipRel              = false;
    outDispOff               = 0U;

    if (mod == 3U) return true;
    if (has67) return false; // 32-bit addressing prefix not supported in x64 prologues

    bool hasDisp32 = false;
    bool hasDisp8  = false;
    if (rm == 4U) {
        if (pos >= maxLen) return false;
        const std::uint8_t sib = code[pos++];
        if (mod == 0U && (sib & 7U) == 5U) {
            hasDisp32 = true;
        }
    } else if (mod == 0U && rm == 5U) {
        outIsRipRel = true;
        outDispOff  = pos;
        hasDisp32   = true;
    }

    if (mod == 1U) {
        hasDisp8 = true;
    } else if (mod == 2U) {
        hasDisp32 = true;
    }

    if (hasDisp8) {
        if (pos + 1U > maxLen) return false;
        pos += 1U;
    } else if (hasDisp32) {
        if (pos + 4U > maxLen) return false;
        pos += 4U;
    }
    return true;
}

bool DecodeOneX64(const std::uint8_t* code, std::size_t maxLen, DecodedInsn& out) noexcept {
    out = DecodedInsn{};
    if (!code || maxLen == 0U) return false;

    std::size_t pos   = 0U;
    bool        has66 = false;
    bool        has67 = false;
    bool        rexW  = false;

    while (pos < maxLen && IsLegacyPrefix(code[pos])) {
        if (code[pos] == 0x66U) has66 = true;
        if (code[pos] == 0x67U) has67 = true;
        ++pos;
    }
    if (pos < maxLen && (code[pos] & 0xF0U) == 0x40U) {
        rexW = (code[pos] & 0x08U) != 0U;
        ++pos;
    }
    if (pos >= maxLen) return false;

    const std::uint8_t op = code[pos++];
    std::size_t immBytes  = 0U;
    bool        hasModRm  = false;

    if (op == 0x0FU) {
        if (pos >= maxLen) return false;
        const std::uint8_t op2 = code[pos++];
        if (op2 >= 0x80U && op2 <= 0x8FU) {
            if (pos + 4U > maxLen) return false;
            out.relKind  = 3U;
            out.branchOp = op2;
            out.dispOff  = pos;
            pos += 4U;
            out.length = pos;
            return true;
        }
        if (op2 == 0x38U) {
            if (pos >= maxLen) return false;
            ++pos; // op3
            hasModRm = true;
        } else if (op2 == 0x3AU) {
            if (pos >= maxLen) return false;
            ++pos; // op3
            hasModRm = true;
            immBytes = 1U;
        } else if (op2 == 0xA2U || op2 == 0x31U || op2 == 0x05U || op2 == 0x0BU ||
                   op2 == 0xA0U || op2 == 0xA1U || op2 == 0xA8U || op2 == 0xA9U ||
                   (op2 >= 0xC8U && op2 <= 0xCFU)) {
            hasModRm = false;
        } else {
            hasModRm = true;
            if (op2 == 0x70U || op2 == 0x71U || op2 == 0x72U || op2 == 0x73U ||
                op2 == 0xA4U || op2 == 0xACU || op2 == 0xBAU || op2 == 0xC2U ||
                op2 == 0xC4U || op2 == 0xC5U || op2 == 0xC6U) {
                immBytes = 1U;
            }
        }
    } else if (op == 0xE8U || op == 0xE9U) {
        if (pos + 4U > maxLen) return false;
        out.relKind  = 2U;
        out.branchOp = op;
        out.dispOff  = pos;
        pos += 4U;
        out.length = pos;
        return true;
    } else if (op == 0xEBU) {
        if (pos + 1U > maxLen) return false;
        out.relKind  = 4U;
        out.branchOp = op;
        out.dispOff  = pos;
        pos += 1U;
        out.length = pos;
        return true;
    } else if (op >= 0x70U && op <= 0x7FU) {
        if (pos + 1U > maxLen) return false;
        out.relKind  = 5U;
        out.branchOp = op;
        out.dispOff  = pos;
        pos += 1U;
        out.length = pos;
        return true;
    } else if ((op >= 0x50U && op <= 0x5FU) ||
               (op >= 0x90U && op <= 0x9FU) ||
               op == 0xC3U || op == 0xC9U || op == 0xCCU ||
               op == 0xF4U || op == 0xF5U || op == 0xF8U || op == 0xF9U ||
               op == 0xFCU || op == 0xFDU) {
        hasModRm = false;
    } else if ((op >= 0xB0U && op <= 0xB7U) ||
               op == 0x6AU || op == 0x04U || op == 0x0CU || op == 0x14U || op == 0x1CU ||
               op == 0x24U || op == 0x2CU || op == 0x34U || op == 0x3CU || op == 0xA8U ||
               op == 0xCDU) {
        immBytes = 1U;
    } else if (op >= 0xB8U && op <= 0xBFU) {
        immBytes = rexW ? 8U : (has66 ? 2U : 4U);
    } else if (op == 0x68U || op == 0x05U || op == 0x0DU || op == 0x15U || op == 0x1DU ||
               op == 0x25U || op == 0x2DU || op == 0x35U || op == 0x3DU || op == 0xA9U) {
        immBytes = (!rexW && has66) ? 2U : 4U;
    } else if (op == 0xC2U) {
        immBytes = 2U;
    } else if (op == 0xC8U) {
        immBytes = 3U;
    } else if (op >= 0xA0U && op <= 0xA3U) {
        immBytes = has67 ? 4U : 8U;
    } else if (op == 0xC4U || op == 0xC5U) {
        // VEX 2-byte (C5) / 3-byte (C4) encoding (no REX prefix allowed before VEX).
        if (pos != 1U) return false;
        std::uint8_t map = 1U;
        if (op == 0xC5U) {
            if (pos + 2U > maxLen) return false;
            ++pos; // VEX byte 2
        } else {
            if (pos + 3U > maxLen) return false;
            map = code[pos] & 0x1FU;
            pos += 2U; // VEX bytes 2 & 3
            if (map < 1U || map > 3U) return false;
        }
        const std::uint8_t vexOp = code[pos++];
        if (vexOp == 0x77U && map == 1U) {
            // vzeroupper / vzeroall: no ModRM
            out.length = pos;
            return true;
        }
        hasModRm = true;
        if (map == 3U) {
            immBytes = 1U;
        } else if (map == 1U &&
                   (vexOp == 0x70U || vexOp == 0x71U || vexOp == 0x72U || vexOp == 0x73U ||
                    vexOp == 0xC2U || vexOp == 0xC4U || vexOp == 0xC5U || vexOp == 0xC6U)) {
            immBytes = 1U;
        }
    } else {
        switch (op) {
            case 0x00: case 0x01: case 0x02: case 0x03:
            case 0x08: case 0x09: case 0x0A: case 0x0B:
            case 0x10: case 0x11: case 0x12: case 0x13:
            case 0x18: case 0x19: case 0x1A: case 0x1B:
            case 0x20: case 0x21: case 0x22: case 0x23:
            case 0x28: case 0x29: case 0x2A: case 0x2B:
            case 0x30: case 0x31: case 0x32: case 0x33:
            case 0x38: case 0x39: case 0x3A: case 0x3B:
            case 0x63:
            case 0x84: case 0x85: case 0x86: case 0x87:
            case 0x88: case 0x89: case 0x8A: case 0x8B:
            case 0x8D: case 0x8F:
            case 0xD0: case 0xD1: case 0xD2: case 0xD3:
            case 0xFE: case 0xFF:
                hasModRm = true;
                break;
            case 0x6B: case 0x80: case 0x82: case 0x83:
            case 0xC0: case 0xC1: case 0xC6:
                hasModRm = true;
                immBytes = 1U;
                break;
            case 0x69: case 0x81: case 0xC7:
                hasModRm = true;
                immBytes = (!rexW && has66) ? 2U : 4U;
                break;
            case 0xF6:
            case 0xF7:
                hasModRm = true;
                break;
            default:
                return false;
        }
    }

    if (hasModRm) {
        bool         isRip   = false;
        std::size_t  dispOff = 0U;
        std::uint8_t reg     = 0U;
        if (!ParseModRm(code, maxLen, pos, has67, isRip, dispOff, reg)) return false;
        if (op == 0xF6U && (reg == 0U || reg == 1U)) immBytes = 1U;
        if (op == 0xF7U && (reg == 0U || reg == 1U)) immBytes = (!rexW && has66) ? 2U : 4U;
        if (isRip) {
            out.isRipRel = true;
            out.relKind  = 1U;
            out.dispOff  = dispOff;
        }
    }

    if (pos + immBytes > maxLen) return false;
    pos += immBytes;
    out.length = pos;
    return true;
}

bool EmitCanonicalDetourSlot(std::uintptr_t      site,
                             std::size_t         prologueLen,
                             void*               detourFn,
                             const std::uint8_t* expectedPrologue,
                             std::uintptr_t      slotBase,
                             std::size_t         slotCap,
                             std::size_t&        outBytesUsed,
                             std::uint8_t        outOrigBytes[16],
                             std::uint8_t        outPatchBytes[16],
                             std::size_t&        outPatchLen,
                             void**              outOrigTrampoline,
                             bool&               outWasChained,
                             std::uintptr_t&     outChainedTarget) noexcept {
    if (slotCap < 48U) return false;

    std::uint8_t cur[16]{};
    if (!CopyBytesSEH(site, cur, prologueLen)) {
        return false;
    }

    const bool matchesExpected = (std::memcmp(cur, expectedPrologue, prologueLen) == 0);
    std::uintptr_t prevTarget = 0U;
    const bool hasExistingDetour = (!matchesExpected) && ResolveExistingDetourTarget(site, prevTarget);
    if (!matchesExpected && !hasExistingDetour) {
        return false;
    }
    if (!InRel32(site + 5U, slotBase)) {
        return false;
    }

    auto* out = reinterpret_cast<std::uint8_t*>(slotBase);
    // [0..13] Relay: FF 25 00 00 00 00 <u64 detourFn>
    EmitAbsJmp14(out, reinterpret_cast<std::uintptr_t>(detourFn));

    // [16..] Trampoline (canonical relay+16 convention)
    const std::uintptr_t trampAddr = slotBase + 16U;
    auto* tramp = out + 16U;
    const std::size_t trampCap = slotCap - 16U;

    outWasChained    = false;
    outChainedTarget = 0U;

    if (hasExistingDetour) {
        outWasChained    = true;
        outChainedTarget = prevTarget;
        EmitAbsJmp14(tramp, prevTarget);
        outBytesUsed = 32U;
        outPatchLen  = 5U; // Preserve bytes [5..] when chaining over an existing detour.
    } else {
        if (trampCap <= 14U) return false;
        const std::size_t relocLen = RelocatePrologueX64(
            site, expectedPrologue, prologueLen, trampAddr, tramp, trampCap - 14U);
        if (relocLen == 0U || 16U + relocLen + 14U > slotCap) {
            return false;
        }
        EmitAbsJmp14(tramp + relocLen, site + prologueLen);
        outBytesUsed = 16U + relocLen + 14U;
        outPatchLen  = prologueLen;
    }

    std::memset(outOrigBytes, 0, 16U);
    std::memset(outPatchBytes, 0, 16U);
    std::memcpy(outOrigBytes, cur, outPatchLen);

    outPatchBytes[0] = 0xE9U;
    const auto rel = static_cast<std::int32_t>(
        static_cast<std::int64_t>(slotBase) - static_cast<std::int64_t>(site + 5U));
    std::memcpy(outPatchBytes + 1U, &rel, 4U);
    for (std::size_t i = 5U; i < outPatchLen; ++i) {
        outPatchBytes[i] = 0x90U;
    }

    if (outOrigTrampoline) {
        *outOrigTrampoline = reinterpret_cast<void*>(trampAddr);
    }
    return true;
}

} // namespace

void EmitAbsJmp14(std::uint8_t* dst, std::uintptr_t target) noexcept {
    dst[0] = 0xFFU;
    dst[1] = 0x25U;
    dst[2] = 0x00U;
    dst[3] = 0x00U;
    dst[4] = 0x00U;
    dst[5] = 0x00U;
    const auto t64 = static_cast<std::uint64_t>(target);
    std::memcpy(dst + 6U, &t64, 8U);
}

std::size_t RelocatePrologueX64(std::uintptr_t      srcAddr,
                                const std::uint8_t* srcBytes,
                                std::size_t         srcLen,
                                std::uintptr_t      dstAddr,
                                std::uint8_t*       dstBuf,
                                std::size_t         dstCap) noexcept {
    if (!srcBytes || !dstBuf || srcLen == 0U || dstCap == 0U) return 0U;

    std::size_t srcPos = 0U;
    std::size_t dstPos = 0U;

    while (srcPos < srcLen) {
        DecodedInsn insn{};
        if (!DecodeOneX64(srcBytes + srcPos, srcLen - srcPos, insn) || insn.length == 0U) {
            return 0U;
        }

        const std::uintptr_t origNextRip = srcAddr + srcPos + insn.length;

        if (insn.relKind == 0U) {
            if (dstPos + insn.length > dstCap) return 0U;
            std::memcpy(dstBuf + dstPos, srcBytes + srcPos, insn.length);
            dstPos += insn.length;
        } else if (insn.relKind == 1U || insn.relKind == 2U || insn.relKind == 3U) {
            std::int32_t origDisp = 0;
            std::memcpy(&origDisp, srcBytes + srcPos + insn.dispOff, sizeof(origDisp));
            const auto target = static_cast<std::uintptr_t>(
                static_cast<std::int64_t>(origNextRip) + static_cast<std::int64_t>(origDisp));

            if (dstPos + insn.length <= dstCap && InRel32(dstAddr + dstPos + insn.length, target)) {
                std::memcpy(dstBuf + dstPos, srcBytes + srcPos, insn.length);
                const auto newDisp = static_cast<std::int32_t>(
                    static_cast<std::int64_t>(target) -
                    static_cast<std::int64_t>(dstAddr + dstPos + insn.length));
                std::memcpy(dstBuf + dstPos + insn.dispOff, &newDisp, sizeof(newDisp));
                dstPos += insn.length;
            } else if (insn.relKind == 2U && insn.branchOp == 0xE9U) {
                if (dstPos + 14U > dstCap) return 0U;
                EmitAbsJmp14(dstBuf + dstPos, target);
                dstPos += 14U;
            } else {
                return 0U;
            }
        } else if (insn.relKind == 4U) {
            const auto rel8 = static_cast<std::int8_t>(srcBytes[srcPos + insn.dispOff]);
            const auto target = static_cast<std::uintptr_t>(
                static_cast<std::int64_t>(origNextRip) + static_cast<std::int64_t>(rel8));
            if (target >= srcAddr && target < srcAddr + srcLen) return 0U;
            if (dstPos + 5U <= dstCap && InRel32(dstAddr + dstPos + 5U, target)) {
                dstBuf[dstPos] = 0xE9U;
                const auto newDisp = static_cast<std::int32_t>(
                    static_cast<std::int64_t>(target) - static_cast<std::int64_t>(dstAddr + dstPos + 5U));
                std::memcpy(dstBuf + dstPos + 1U, &newDisp, sizeof(newDisp));
                dstPos += 5U;
            } else if (dstPos + 14U <= dstCap) {
                EmitAbsJmp14(dstBuf + dstPos, target);
                dstPos += 14U;
            } else {
                return 0U;
            }
        } else if (insn.relKind == 5U) {
            const auto rel8 = static_cast<std::int8_t>(srcBytes[srcPos + insn.dispOff]);
            const auto target = static_cast<std::uintptr_t>(
                static_cast<std::int64_t>(origNextRip) + static_cast<std::int64_t>(rel8));
            if (target >= srcAddr && target < srcAddr + srcLen) return 0U;
            if (dstPos + 6U > dstCap || !InRel32(dstAddr + dstPos + 6U, target)) return 0U;
            dstBuf[dstPos]     = 0x0FU;
            dstBuf[dstPos + 1] = static_cast<std::uint8_t>(0x80U | (insn.branchOp & 0x0FU));
            const auto newDisp = static_cast<std::int32_t>(
                static_cast<std::int64_t>(target) - static_cast<std::int64_t>(dstAddr + dstPos + 6U));
            std::memcpy(dstBuf + dstPos + 2U, &newDisp, sizeof(newDisp));
            dstPos += 6U;
        } else {
            return 0U;
        }

        srcPos += insn.length;
    }

    return dstPos;
}

bool ResolveExistingDetourTarget(std::uintptr_t  site,
                                 std::uintptr_t& outTarget) noexcept {
    outTarget = 0U;
    std::uint8_t head[6]{};
    if (!CopyBytesSEH(site, head, sizeof(head))) {
        return false;
    }

    if (head[0] == 0xE9U) {
        std::int32_t rel = 0;
        std::memcpy(&rel, head + 1U, 4U);
        const auto target = static_cast<std::uintptr_t>(
            static_cast<std::int64_t>(site + 5U) + rel);
        if (!IsCanonicalUserPtr(target)) return false;
        outTarget = target;
        return true;
    }

    if (head[0] == 0xFFU && head[1] == 0x25U) {
        std::int32_t disp = 0;
        std::memcpy(&disp, head + 2U, 4U);
        const auto ptrAddr = static_cast<std::uintptr_t>(
            static_cast<std::int64_t>(site + 6U) + disp);
        std::uintptr_t target = 0U;
        if (!TryReadPtrSEH(ptrAddr, target) || !IsCanonicalUserPtr(target)) {
            return false;
        }
        outTarget = target;
        return true;
    }

    return false;
}

bool WasUnchainedOverwrite5(std::uintptr_t     site,
                            std::uintptr_t     ourRelay,
                            const std::uint8_t expected5[5]) noexcept {
    if (!site || !ourRelay || !expected5) return false;
    std::uint8_t cur[5]{};
    if (!CopyBytesSEH(site, cur, 5U)) return false;

    if (std::memcmp(cur, expected5, 5U) == 0) {
        return true; // Restored to vanilla prologue.
    }
    if (cur[0] != 0xE9U) {
        return false; // Unknown non-E9 patch; leave alone.
    }

    std::int32_t rel = 0;
    std::memcpy(&rel, cur + 1U, 4U);
    const auto target = static_cast<std::uintptr_t>(
        static_cast<std::int64_t>(site + 5U) + rel);
    if (target == ourRelay) {
        return false; // Still directly pointing to us.
    }

    std::uintptr_t walk = target;
    for (int hop = 0; hop < 8; ++hop) {
        if (!IsCanonicalUserPtr(walk)) return false;
        std::uint8_t tramp[14]{};
        if (!CopyBytesSEH(walk + 16U, tramp, sizeof(tramp))) return false;
        if (std::memcmp(tramp, expected5, 5U) == 0) {
            return true;
        }
        if (tramp[0] == 0xFFU && tramp[1] == 0x25U &&
            tramp[2] == 0x00U && tramp[3] == 0x00U &&
            tramp[4] == 0x00U && tramp[5] == 0x00U) {
            std::uint64_t next = 0ULL;
            std::memcpy(&next, tramp + 6U, 8U);
            if (static_cast<std::uintptr_t>(next) == ourRelay) return false;
            walk = static_cast<std::uintptr_t>(next);
            continue;
        }
        if (tramp[0] == 0xE9U) {
            std::int32_t r2 = 0;
            std::memcpy(&r2, tramp + 1U, 4U);
            const auto next = static_cast<std::uintptr_t>(
                static_cast<std::int64_t>(walk + 16U + 5U) + r2);
            if (next == ourRelay) return false;
            walk = next;
            continue;
        }
        return false;
    }
    return false;
}

bool DetourEngine::EnsureModuleBoundsLocked() noexcept {
    if (moduleLo_ && moduleHi_ > moduleLo_) return true;
    return GetModuleBounds(nullptr, moduleLo_, moduleHi_);
}

bool DetourEngine::ReserveArenaChunkLocked(std::uintptr_t siteHint, std::size_t pages) noexcept {
    const std::size_t clampedPages = (std::max<std::size_t>)(1U, (std::min<std::size_t>)(pages, 32U));
    const std::size_t bytes = clampedPages * kPageSize;

    std::uintptr_t base = 0U;
    if (siteHint != 0U) {
        base = ReserveNearSite(siteHint, moduleLo_, moduleHi_, bytes, /*commit=*/false, /*executable=*/false);
    } else if (moduleLo_ && moduleHi_ > moduleLo_) {
        base = ReserveNearModule(moduleLo_, moduleHi_, bytes, /*commit=*/false, /*executable=*/false);
    }
    if (!base) return false;

    ArenaChunk chunk{};
    chunk.base      = base;
    chunk.pageCount = clampedPages;
    chunk.usedMask  = 0U;
    arenas_.push_back(chunk);
    return true;
}

std::uintptr_t DetourEngine::AllocPageForSiteLocked(std::uintptr_t site, bool& outFromPool) noexcept {
    outFromPool = false;

    // 1. Try existing reserved arena chunks within +-2GB of `site`.
    for (ArenaChunk& chunk : arenas_) {
        if (!chunk.base || chunk.pageCount == 0U) continue;
        const std::uint32_t fullMask = (chunk.pageCount >= 32U)
            ? 0xFFFFFFFFU
            : ((1U << chunk.pageCount) - 1U);
        if ((chunk.usedMask & fullMask) == fullMask) continue;

        for (std::size_t idx = 0U; idx < chunk.pageCount; ++idx) {
            const std::uint32_t bit = (1U << idx);
            if ((chunk.usedMask & bit) != 0U) continue;
            const std::uintptr_t page = chunk.base + idx * kPageSize;
            if (site && !InRel32(site + 5U, page)) continue;
            if (!CommitPages(page, kPageSize, /*executable=*/false)) continue;
            chunk.usedMask |= bit;
            outFromPool = true;
            return page;
        }
    }

    // 2. Dynamically reserve a fresh 128 KB chunk near `site` (or module) and commit page 0.
    if (ReserveArenaChunkLocked(site, kGrowArenaPages)) {
        ArenaChunk& chunk = arenas_.back();
        const std::uintptr_t page = chunk.base;
        if ((!site || InRel32(site + 5U, page)) && CommitPages(page, kPageSize, /*executable=*/false)) {
            chunk.usedMask |= 1U;
            outFromPool = true;
            return page;
        }
    }

    // 3. Single-page fallback if 128 KB contiguous reservation wasn't available.
    if (site) {
        const std::uintptr_t page = ReserveNearSite(
            site, moduleLo_, moduleHi_, kPageSize, /*commit=*/true, /*executable=*/false);
        if (page) {
            outFromPool = false;
            return page;
        }
    }
    return 0U;
}

void DetourEngine::ReleaseStandalonePageLocked(std::uintptr_t page, bool fromPool) noexcept {
    if (!page) return;
    if (fromPool) {
        for (ArenaChunk& chunk : arenas_) {
            if (chunk.base && page >= chunk.base && page < chunk.base + chunk.pageCount * kPageSize) {
                const std::size_t idx = (page - chunk.base) / kPageSize;
                DecommitPages(page, kPageSize);
                chunk.usedMask &= ~(1U << idx);
                return;
            }
        }
        return;
    }
    ReleaseRegion(page);
}

DetourEngine::BatchPage* DetourEngine::AcquireBatchPageLocked(std::uintptr_t site,
                                                              std::size_t    neededBytes) noexcept {
    for (BatchPage& bp : pendingBatchPages_) {
        if (bp.sealed || !bp.addr) continue;
        const std::size_t alignedOff = (bp.used + (kSlotAlign - 1U)) & ~(kSlotAlign - 1U);
        if (alignedOff + neededBytes > kPageSize) continue;
        if (site && !InRel32(site + 5U, bp.addr + alignedOff)) continue;
        return &bp;
    }

    bool fromPool = false;
    const std::uintptr_t page = AllocPageForSiteLocked(site, fromPool);
    if (!page) return nullptr;
    std::memset(reinterpret_cast<void*>(page), 0xCC, kPageSize);

    BatchPage bp{};
    bp.addr   = page;
    bp.used   = 0U;
    bp.sealed = false;
    pendingBatchPages_.push_back(bp);
    return &pendingBatchPages_.back();
}

bool DetourEngine::Init(std::uintptr_t moduleLo,
                        std::uintptr_t moduleHi,
                        std::size_t    initialPoolPages) noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    moduleLo_ = moduleLo;
    moduleHi_ = moduleHi;
    if (!moduleLo || moduleHi <= moduleLo) return false;

    if (arenas_.empty()) {
        if (!ReserveArenaChunkLocked(/*siteHint=*/0U, initialPoolPages)) {
            return false;
        }
    }
    if (pendingBatchPages_.empty() && sealedBatchPages_.empty()) {
        if (!AcquireBatchPageLocked(/*site=*/0U, kMaxSlotHeadroom)) {
            return false;
        }
    }
    return true;
}

bool DetourEngine::InitPoolOnly(std::uintptr_t moduleLo,
                                std::uintptr_t moduleHi,
                                std::size_t    initialPoolPages) noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    moduleLo_ = moduleLo;
    moduleHi_ = moduleHi;
    if (!moduleLo || moduleHi <= moduleLo) return false;
    if (!arenas_.empty()) return true;
    return ReserveArenaChunkLocked(/*siteHint=*/0U, initialPoolPages);
}

std::uintptr_t DetourEngine::PoolBase() const noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    return arenas_.empty() ? 0U : arenas_[0].base;
}

std::uintptr_t DetourEngine::ArenaBase() const noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    if (!sealedBatchPages_.empty()) return sealedBatchPages_[0].addr;
    if (!pendingBatchPages_.empty()) return pendingBatchPages_[0].addr;
    return 0U;
}

void DetourEngine::ResetUnsealedBatch() noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    pendingBatch_.clear();
    for (BatchPage& bp : pendingBatchPages_) {
        if (bp.addr && !bp.sealed) {
            bp.used = 0U;
            std::memset(reinterpret_cast<void*>(bp.addr), 0xCC, kPageSize);
        }
    }
}

bool DetourEngine::PrepareBatch(std::uintptr_t      site,
                                std::size_t         prologueLen,
                                void*               detourFn,
                                void**              outOrigTrampoline,
                                const std::uint8_t* expectedPrologue,
                                bool                require8ByteAligned,
                                DetourInfo*         outInfo) noexcept {
    if (outInfo) *outInfo = DetourInfo{};

    std::lock_guard<std::mutex> lk(mx_);
    if (!site || !detourFn || !outOrigTrampoline || !expectedPrologue ||
        prologueLen < 5U || prologueLen > 16U) {
        if (outInfo) FormatSiteErrorSEH(site, "invalid-args", outInfo->error, sizeof(outInfo->error));
        return false;
    }
    if (require8ByteAligned && (((site & 0x7ULL) != 0ULL) || prologueLen > 8U)) {
        if (outInfo) FormatSiteErrorSEH(site, "unaligned-or-too-long", outInfo->error, sizeof(outInfo->error));
        return false;
    }

    (void)EnsureModuleBoundsLocked();

    BatchPage* bp = AcquireBatchPageLocked(site, kMaxSlotHeadroom);
    if (!bp) {
        if (outInfo) FormatSiteErrorSEH(site, "alloc-near-failed", outInfo->error, sizeof(outInfo->error));
        return false;
    }

    const std::size_t alignedOff = (bp->used + (kSlotAlign - 1U)) & ~(kSlotAlign - 1U);
    const std::size_t slotCap    = kPageSize - alignedOff;

    Entry entry{};
    entry.valid = true;
    entry.site  = site;
    entry.relay = bp->addr + alignedOff;

    std::size_t used = 0U;
    bool wasChained = false;
    std::uintptr_t chainedTarget = 0U;
    if (!EmitCanonicalDetourSlot(site, prologueLen, detourFn, expectedPrologue,
                                 entry.relay, slotCap, used,
                                 entry.origBytes, entry.patchBytes, entry.patchLen,
                                 outOrigTrampoline, wasChained, chainedTarget)) {
        if (outInfo) FormatSiteErrorSEH(site, "emit-mismatch", outInfo->error, sizeof(outInfo->error));
        return false;
    }

    bp->used = alignedOff + used;
    pendingBatch_.push_back(entry);

    if (outInfo) {
        outInfo->ok            = true;
        outInfo->wasChained    = wasChained;
        outInfo->relay         = entry.relay;
        outInfo->chainedTarget = chainedTarget;
    }
    return true;
}

bool DetourEngine::SealAndActivateBatch() noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    if (pendingBatch_.empty() || pendingBatchPages_.empty()) return false;

    // 1. Seal every unsealed batch page in this wave to PAGE_EXECUTE_READ.
    for (std::size_t p = 0U; p < pendingBatchPages_.size(); ++p) {
        BatchPage& bp = pendingBatchPages_[p];
        if (!bp.addr || bp.sealed) continue;
        if (!ProtectExecuteRead(bp.addr, kPageSize)) {
            for (std::size_t r = p; r > 0U; --r) {
                BatchPage& prev = pendingBatchPages_[r - 1U];
                if (prev.addr && prev.sealed) {
                    (void)ProtectReadWrite(prev.addr, kPageSize);
                    prev.sealed = false;
                }
            }
            return false;
        }
        bp.sealed = true;
    }

    // 2. Atomically patch every prepared site in this wave.
    for (std::size_t i = 0U; i < pendingBatch_.size(); ++i) {
        Entry& d = pendingBatch_[i];
        if (!d.valid || !d.site) continue;
        if (!CompareAndPatchBytes(d.site, d.origBytes, d.patchBytes, d.patchLen)) {
            bool anyActivated = false;
            for (std::size_t r = i; r > 0U; --r) {
                Entry& prev = pendingBatch_[r - 1U];
                if (prev.active && prev.site) {
                    anyActivated = true;
                    (void)CompareAndPatchBytes(prev.site, prev.patchBytes, prev.origBytes, prev.patchLen);
                    prev.active = false;
                }
            }

            if (anyActivated) {
                // DEP/UAF-safe rollback: at least one hook was briefly visible to live threads.
                // Retire the sealed RX pages permanently (never strip X or fill 0xCC) so any
                // stray in-flight caller completes cleanly; the next PrepareBatch starts on a fresh page.
                for (BatchPage& bp : pendingBatchPages_) {
                    sealedBatchPages_.push_back(bp);
                }
                pendingBatchPages_.clear();
                pendingBatch_.clear();
            } else {
                // Zero hooks were ever exposed to CPU: safe to unseal and reuse pages cleanly.
                for (BatchPage& bp : pendingBatchPages_) {
                    if (bp.addr && ProtectReadWrite(bp.addr, kPageSize)) {
                        bp.sealed = false;
                        bp.used   = 0U;
                        std::memset(reinterpret_cast<void*>(bp.addr), 0xCC, kPageSize);
                    }
                }
                pendingBatch_.clear();
            }
            return false;
        }
        d.active = true;
    }

    // 3. Commit wave to active history so future PrepareBatch calls can start a new wave.
    for (BatchPage& bp : pendingBatchPages_) {
        sealedBatchPages_.push_back(bp);
    }
    pendingBatchPages_.clear();
    for (const Entry& e : pendingBatch_) {
        activeBatch_.push_back(e);
    }
    pendingBatch_.clear();
    return true;
}

bool DetourEngine::InstallStandalone5(std::uintptr_t     site,
                                      void*              detourFn,
                                      void**             origSlotToPublish,
                                      const std::uint8_t expected5[5],
                                      DetourInfo*        outInfo) noexcept {
    if (outInfo) *outInfo = DetourInfo{};

    std::lock_guard<std::mutex> lk(mx_);
    if (!site || !detourFn || !origSlotToPublish || !expected5) {
        if (outInfo) FormatSiteErrorSEH(site, "invalid-args", outInfo->error, sizeof(outInfo->error));
        return false;
    }

    (void)EnsureModuleBoundsLocked();

    bool fromPool = false;
    const std::uintptr_t page = AllocPageForSiteLocked(site, fromPool);
    if (!page) {
        if (outInfo) FormatSiteErrorSEH(site, "alloc-near-failed", outInfo->error, sizeof(outInfo->error));
        return false;
    }
    std::memset(reinterpret_cast<void*>(page), 0xCC, kPageSize);

    Entry entry{};
    entry.valid    = true;
    entry.fromPool = fromPool;
    entry.site     = site;
    entry.relay    = page;

    std::size_t used = 0U;
    void* trampPtr = nullptr;
    bool wasChained = false;
    std::uintptr_t chainedTarget = 0U;
    if (!EmitCanonicalDetourSlot(site, 5U, detourFn, expected5,
                                 page, kPageSize, used,
                                 entry.origBytes, entry.patchBytes, entry.patchLen,
                                 &trampPtr, wasChained, chainedTarget)) {
        if (outInfo) FormatSiteErrorSEH(site, "emit-mismatch", outInfo->error, sizeof(outInfo->error));
        ReleaseStandalonePageLocked(page, fromPool);
        return false;
    }

    if (!ProtectExecuteRead(page, kPageSize)) {
        if (outInfo) FormatSiteErrorSEH(site, "protect-wx-failed", outInfo->error, sizeof(outInfo->error));
        ReleaseStandalonePageLocked(page, fromPool);
        return false;
    }

    // Publish trampoline pointer atomically BEFORE patching `site`.
    void* const prevPublished = *origSlotToPublish;
    _InterlockedExchangePointer(reinterpret_cast<void* volatile*>(origSlotToPublish), trampPtr);

    if (!CompareAndPatchBytes(site, entry.origBytes, entry.patchBytes, entry.patchLen)) {
        if (outInfo) FormatSiteErrorSEH(site, "cas-patch-failed", outInfo->error, sizeof(outInfo->error));
        _InterlockedExchangePointer(reinterpret_cast<void* volatile*>(origSlotToPublish), prevPublished);
        if (prevPublished == nullptr) {
            ReleaseStandalonePageLocked(page, fromPool);
        }
        return false;
    }

    entry.active = true;
    standalone_.push_back(entry);

    if (outInfo) {
        outInfo->ok            = true;
        outInfo->wasChained    = wasChained;
        outInfo->relay         = entry.relay;
        outInfo->chainedTarget = chainedTarget;
    }
    return true;
}

void DetourEngine::RemoveAll() noexcept {
    std::lock_guard<std::mutex> lk(mx_);

    for (std::size_t i = standalone_.size(); i > 0U; --i) {
        Entry& d = standalone_[i - 1U];
        if (!d.valid || !d.active || !d.site) continue;
        if (!CompareAndPatchBytes(d.site, d.patchBytes, d.origBytes, d.patchLen)) {
            d.externallyChained = true;
        }
        d.active = false;
    }

    for (std::size_t i = activeBatch_.size(); i > 0U; --i) {
        Entry& d = activeBatch_[i - 1U];
        if (!d.valid || !d.active || !d.site) continue;
        if (!CompareAndPatchBytes(d.site, d.patchBytes, d.origBytes, d.patchLen)) {
            d.externallyChained = true;
        }
        d.active = false;
    }
}

} // namespace mhw_hook
