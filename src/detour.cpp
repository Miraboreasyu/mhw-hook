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

constexpr std::size_t kSlotStride = 64U;

// Relocates any displaced E8 rel32 CALL at the tail of `srcBytes[0..len)` (e.g. CRT_rand +4).
bool CopyAndRelocatePrologue(std::uintptr_t      site,
                             const std::uint8_t* srcBytes,
                             std::size_t         len,
                             std::uintptr_t      trampAddr,
                             std::uint8_t*       dstTramp) noexcept {
    std::memcpy(dstTramp, srcBytes, len);
    if (len >= 5U && srcBytes[len - 5U] == 0xE8U) {
        const std::size_t callOff = len - 5U;
        std::int32_t origRel = 0;
        std::memcpy(&origRel, srcBytes + callOff + 1U, 4U);
        const std::uintptr_t callTarget = static_cast<std::uintptr_t>(
            static_cast<std::int64_t>(site + callOff + 5U) + origRel);
        const std::uintptr_t trampCallEnd = trampAddr + callOff + 5U;
        if (!InRel32(trampCallEnd, callTarget)) {
            return false;
        }
        const auto newRel = static_cast<std::int32_t>(
            static_cast<std::int64_t>(callTarget) - static_cast<std::int64_t>(trampCallEnd));
        std::memcpy(dstTramp + callOff + 1U, &newRel, 4U);
    }
    return true;
}

bool EmitCanonicalDetourSlot(std::uintptr_t      site,
                             std::size_t         prologueLen,
                             void*               detourFn,
                             const std::uint8_t* expectedPrologue,
                             std::uintptr_t      slotBase,
                             std::size_t&        outBytesUsed,
                             std::uint8_t        outOrigBytes[16],
                             std::uint8_t        outPatchBytes[16],
                             std::size_t&        outPatchLen,
                             void**              outOrigTrampoline,
                             bool&               outWasChained,
                             std::uintptr_t&     outChainedTarget) noexcept {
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

    outWasChained    = false;
    outChainedTarget = 0U;

    if (hasExistingDetour) {
        outWasChained    = true;
        outChainedTarget = prevTarget;
        // Always emit 14B abs jump so chaining works regardless of prevTarget distance.
        EmitAbsJmp14(tramp, prevTarget);
        outBytesUsed = 32U;
        outPatchLen  = 5U; // Preserve bytes [5..] when chaining over an existing detour.
    } else {
        if (!CopyAndRelocatePrologue(site, expectedPrologue, prologueLen, trampAddr, tramp)) {
            return false;
        }
        // 16 + <=16 + 14 <= 46 bytes < 64B slot stride.
        EmitAbsJmp14(tramp + prologueLen, site + prologueLen);
        outBytesUsed = 16U + prologueLen + 14U;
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

    // Walk up to 8 hops of canonical relay+16 trampolines.
    // If a trampoline contains `expected5`, that plugin overwrote `site` without chaining us.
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

bool DetourEngine::Init(std::uintptr_t moduleLo,
                        std::uintptr_t moduleHi,
                        std::size_t    poolPages) noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    moduleLo_ = moduleLo;
    moduleHi_ = moduleHi;
    if (batchArena_) return true;
    if (!moduleLo || moduleHi <= moduleLo) return false;

    const std::size_t pages = (std::max<std::size_t>)(1U, (std::min<std::size_t>)(poolPages, 16U));
    if (!poolBase_) {
        const std::uintptr_t reserve = ReserveNearModule(
            moduleLo, moduleHi, pages * kPageSize, /*commit=*/false, /*executable=*/false);
        if (!reserve) return false;
        poolBase_  = reserve;
        poolPages_ = pages;
        poolMask_  = 0U;
    }

    if (!CommitPages(poolBase_, kPageSize, /*executable=*/false)) {
        if (poolMask_ == 0U) {
            ReleaseRegion(poolBase_);
            poolBase_  = 0U;
            poolPages_ = 0U;
        }
        return false;
    }

    poolMask_   |= 1U;
    batchArena_  = poolBase_;
    batchUsed_   = 0U;
    batchSealed_ = false;
    batchCount_  = 0U;
    std::memset(batch_, 0, sizeof(batch_));
    std::memset(reinterpret_cast<void*>(batchArena_), 0xCC, kPageSize);
    return true;
}

bool DetourEngine::InitPoolOnly(std::uintptr_t moduleLo,
                                std::uintptr_t moduleHi,
                                std::size_t    poolPages) noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    moduleLo_ = moduleLo;
    moduleHi_ = moduleHi;
    if (poolBase_) return true;
    if (!moduleLo || moduleHi <= moduleLo) return false;

    const std::size_t pages = (std::max<std::size_t>)(1U, (std::min<std::size_t>)(poolPages, 16U));
    const std::uintptr_t reserve = ReserveNearModule(
        moduleLo, moduleHi, pages * kPageSize, /*commit=*/false, /*executable=*/false);
    if (!reserve) return false;

    poolBase_  = reserve;
    poolPages_ = pages;
    poolMask_  = 0U;
    return true;
}

std::uintptr_t DetourEngine::PoolBase() const noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    return poolBase_;
}

std::uintptr_t DetourEngine::ArenaBase() const noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    return batchArena_;
}

void DetourEngine::ResetUnsealedBatch() noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    if (!batchArena_ || batchSealed_) return;
    batchUsed_  = 0U;
    batchCount_ = 0U;
    std::memset(batch_, 0, sizeof(batch_));
    std::memset(reinterpret_cast<void*>(batchArena_), 0xCC, kPageSize);
}

std::uintptr_t DetourEngine::AllocPoolPageLocked(std::uintptr_t site) noexcept {
    if (!poolBase_ || poolPages_ == 0U) return 0U;
    for (std::size_t idx = 0U; idx < poolPages_; ++idx) {
        if ((poolMask_ & (1U << idx)) != 0U) continue;
        const std::uintptr_t page = poolBase_ + idx * kPageSize;
        if (!InRel32(site + 5U, page)) continue;
        if (!CommitPages(page, kPageSize, /*executable=*/false)) continue;
        poolMask_ |= (1U << idx);
        return page;
    }
    return 0U;
}

void DetourEngine::ReleaseStandalonePageLocked(std::uintptr_t page, bool fromPool) noexcept {
    if (!page) return;
    if (fromPool) {
        if (poolBase_ && page >= poolBase_ && page < poolBase_ + poolPages_ * kPageSize) {
            const std::size_t idx = (page - poolBase_) / kPageSize;
            DecommitPages(page, kPageSize);
            poolMask_ &= ~(1U << idx);
        }
        return;
    }
    ReleaseRegion(page);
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
    if (!batchArena_ || batchSealed_ || batchCount_ >= kMaxBatchDetours ||
        !site || !detourFn || !outOrigTrampoline || !expectedPrologue ||
        prologueLen < 5U || prologueLen > 16U) {
        if (outInfo) FormatSiteErrorSEH(site, "invalid-args", outInfo->error, sizeof(outInfo->error));
        return false;
    }
    if (require8ByteAligned && (((site & 0x7ULL) != 0ULL) || prologueLen > 8U)) {
        if (outInfo) FormatSiteErrorSEH(site, "unaligned-or-too-long", outInfo->error, sizeof(outInfo->error));
        return false;
    }

    const std::size_t alignedOff = (batchUsed_ + (kSlotStride - 1U)) & ~(kSlotStride - 1U);
    if (alignedOff + kSlotStride > kPageSize) {
        if (outInfo) FormatSiteErrorSEH(site, "arena-full", outInfo->error, sizeof(outInfo->error));
        return false;
    }

    Entry entry{};
    entry.valid = true;
    entry.site  = site;
    entry.relay = batchArena_ + alignedOff;

    std::size_t used = 0U;
    bool wasChained = false;
    std::uintptr_t chainedTarget = 0U;
    if (!EmitCanonicalDetourSlot(site, prologueLen, detourFn, expectedPrologue,
                                 entry.relay, used,
                                 entry.origBytes, entry.patchBytes, entry.patchLen,
                                 outOrigTrampoline, wasChained, chainedTarget)) {
        if (outInfo) FormatSiteErrorSEH(site, "emit-mismatch", outInfo->error, sizeof(outInfo->error));
        return false;
    }

    batchUsed_            = alignedOff + used;
    batch_[batchCount_++] = entry;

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
    if (!batchArena_ || batchSealed_ || batchCount_ == 0U) return false;

    if (!ProtectExecuteRead(batchArena_, kPageSize)) {
        return false;
    }
    batchSealed_ = true;

    for (std::size_t i = 0U; i < batchCount_; ++i) {
        Entry& d = batch_[i];
        if (!d.valid || !d.site) continue;
        if (!CompareAndPatchBytes(d.site, d.origBytes, d.patchBytes, d.patchLen)) {
            // Roll back any already-patched batch entries cleanly.
            for (std::size_t r = i; r > 0U; --r) {
                Entry& prev = batch_[r - 1U];
                if (prev.active && prev.site) {
                    CompareAndPatchBytes(prev.site, prev.patchBytes, prev.origBytes, prev.patchLen);
                    prev.active = false;
                }
            }
            // Unseal & reset batch arena so caller can retry and chain cleanly.
            if (ProtectReadWrite(batchArena_, kPageSize)) {
                batchSealed_ = false;
                batchUsed_   = 0U;
                batchCount_  = 0U;
                std::memset(batch_, 0, sizeof(batch_));
                std::memset(reinterpret_cast<void*>(batchArena_), 0xCC, kPageSize);
            }
            return false;
        }
        d.active = true;
    }
    return true;
}

bool DetourEngine::InstallStandalone5(std::uintptr_t     site,
                                      void*              detourFn,
                                      void**             origSlotToPublish,
                                      const std::uint8_t expected5[5],
                                      DetourInfo*        outInfo) noexcept {
    if (outInfo) *outInfo = DetourInfo{};

    std::lock_guard<std::mutex> lk(mx_);
    if (!site || !detourFn || !origSlotToPublish || !expected5 ||
        standaloneCount_ >= kMaxStandaloneDetours) {
        if (outInfo) FormatSiteErrorSEH(site, "invalid-args", outInfo->error, sizeof(outInfo->error));
        return false;
    }

    bool fromPool = false;
    std::uintptr_t page = AllocPoolPageLocked(site);
    if (page != 0U) {
        fromPool = true;
    } else {
        page = ReserveNearSite(site, moduleLo_, moduleHi_, kPageSize, /*commit=*/true, /*executable=*/false);
    }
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
                                 page, used,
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
    standalone_[standaloneCount_++] = entry;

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

    for (std::size_t i = standaloneCount_; i > 0U; --i) {
        Entry& d = standalone_[i - 1U];
        if (!d.valid || !d.active || !d.site) continue;
        if (!CompareAndPatchBytes(d.site, d.patchBytes, d.origBytes, d.patchLen)) {
            d.externallyChained = true;
        }
        d.active = false;
    }

    for (std::size_t i = batchCount_; i > 0U; --i) {
        Entry& d = batch_[i - 1U];
        if (!d.valid || !d.active || !d.site) continue;
        if (!CompareAndPatchBytes(d.site, d.patchBytes, d.origBytes, d.patchLen)) {
            d.externallyChained = true;
        }
        d.active = false;
    }
}

} // namespace mhw_hook
