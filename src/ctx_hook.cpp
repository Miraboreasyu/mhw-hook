#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mhw_hook/ctx_hook.h"
#include "mhw_hook/memory.h"

#include <windows.h>

#include <algorithm>
#include <cstring>

namespace mhw_hook {
namespace {

int HexNibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::size_t AlignUpPage(std::size_t n) noexcept {
    return (n + (kPageSize - 1U)) & ~(kPageSize - 1U);
}

} // namespace

bool CtxArena::AllocateChunkLocked(std::size_t minSize) noexcept {
    if (!moduleLo_ || moduleHi_ <= moduleLo_) {
        if (!GetModuleBounds(nullptr, moduleLo_, moduleHi_)) return false;
    }
    const std::size_t sz = AlignUpPage((std::max)(defaultChunkSize_, minSize));
    const std::uintptr_t mem = ReserveNearModule(
        moduleLo_, moduleHi_, sz, /*commit=*/true, /*executable=*/true);
    if (!mem) return false;
    std::memset(reinterpret_cast<void*>(mem), 0xCC, sz);

    Chunk ch{};
    ch.base   = mem;
    ch.cap    = sz;
    ch.used   = 0U;
    ch.sealed = false;
    chunks_.push_back(ch);
    return true;
}

bool CtxArena::Init(std::uintptr_t moduleLo,
                    std::uintptr_t moduleHi,
                    std::size_t    size) noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    if (!chunks_.empty()) return true;
    if (!moduleLo || moduleHi <= moduleLo || size == 0U) return false;

    moduleLo_         = moduleLo;
    moduleHi_         = moduleHi;
    defaultChunkSize_ = AlignUpPage(size);
    sealed_           = false;
    return AllocateChunkLocked(defaultChunkSize_);
}

bool CtxArena::SealExecuteRead() noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    if (chunks_.empty()) return false;
    if (sealed_) return true;
    for (Chunk& ch : chunks_) {
        if (ch.base && !ch.sealed) {
            if (!ProtectExecuteRead(ch.base, ch.cap)) return false;
            ch.sealed = true;
        }
    }
    sealed_ = true;
    return true;
}

std::uintptr_t CtxArena::Base() const noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    return chunks_.empty() ? 0U : chunks_[0].base;
}

std::size_t CtxArena::Used() const noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    std::size_t total = 0U;
    for (const Chunk& ch : chunks_) total += ch.used;
    return total;
}

std::size_t CtxArena::Capacity() const noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    std::size_t total = 0U;
    for (const Chunk& ch : chunks_) total += ch.cap;
    return total;
}

std::uintptr_t CtxArena::Commit(const Emitter& e) noexcept {
    std::lock_guard<std::mutex> lk(mx_);
    if (sealed_ || e.size() == 0U) return 0U;

    Chunk* target = nullptr;
    for (Chunk& ch : chunks_) {
        if (ch.sealed || !ch.base) continue;
        const std::size_t at = (ch.used + 15U) & ~std::size_t(15U);
        if (at <= ch.cap && e.size() <= ch.cap - at) {
            target = &ch;
            break;
        }
    }
    if (!target) {
        if (!AllocateChunkLocked(e.size())) return 0U;
        target = &chunks_.back();
    }

    const std::size_t at = (target->used + 15U) & ~std::size_t(15U);
    if (at > target->cap || e.size() > target->cap - at) return 0U;
    std::memcpy(reinterpret_cast<void*>(target->base + at), e.bytes().data(), e.size());
    target->used = at + e.size();
    ::FlushInstructionCache(::GetCurrentProcess(), reinterpret_cast<void*>(target->base + at), e.size());
    return target->base + at;
}

bool CtxArena::PatchJump(std::uintptr_t site, std::size_t len, std::uintptr_t stub) noexcept {
    if (len < 5U || len > 16U || !site || !stub || !InRel32(site + 5U, stub)) {
        return false;
    }
    std::uint8_t patch[16]{};
    patch[0] = 0xE9U;
    const auto rel = static_cast<std::int32_t>(
        static_cast<std::int64_t>(stub) - static_cast<std::int64_t>(site + 5U));
    std::memcpy(patch + 1U, &rel, 4U);
    for (std::size_t i = 5U; i < len; ++i) {
        patch[i] = 0x90U;
    }
    return WriteCodeBytes(site, patch, len);
}

bool CtxArena::RestorePatchedJump(std::uintptr_t      site,
                                  std::size_t         len,
                                  const std::uint8_t* orig) noexcept {
    if (!site || !orig || len < 5U || len > 16U) return false;
    std::uint8_t live[16]{};
    if (!CopyBytesSEH(site, live, len)) return false;
    if (live[0] != 0xE9U) return false;
    for (std::size_t i = 5U; i < len; ++i) {
        if (live[i] != 0x90U) return false;
    }
    return CompareAndPatchBytes(site, live, orig, len);
}

bool CtxArena::InstallCtxHook(std::uintptr_t      site,
                              std::size_t         len,
                              CtxHandler          handler,
                              const std::uint8_t* displaced,
                              std::size_t         displacedLen) noexcept {
    if (!site || !handler || len < 5U || len > 16U) return false;

    Emitter e(256U);
    // Save RFLAGS and all GPRs in Ctx layout order.
    e.b({0x9CU});                                                // pushfq
    e.b({0x50U, 0x51U, 0x52U, 0x53U, 0x55U, 0x56U, 0x57U});      // push rax rcx rdx rbx rbp rsi rdi
    for (std::uint8_t r = 0U; r < 8U; ++r) {
        e.b({0x41U, static_cast<std::uint8_t>(0x50U + r)});      // push r8..r15
    }
    e.b({0x48U, 0x89U, 0xE5U});                                  // mov rbp, rsp (&Ctx)
    e.b({0x48U, 0x83U, 0xECU, 0x60U});                           // sub rsp, 0x60
    e.b({0x48U, 0x83U, 0xE4U, 0xF0U});                           // and rsp, -16
    for (std::uint8_t n = 0U; n < 6U; ++n) {                     // movdqa [rsp+n*16], xmmN
        e.b({0x66U, 0x0FU, 0x7FU, static_cast<std::uint8_t>(0x44U | (n << 3)), 0x24U,
             static_cast<std::uint8_t>(n * 16U)});
    }
    e.b({0x48U, 0x83U, 0xECU, 0x20U});                           // sub rsp, 0x20 (shadow space)
    e.b({0x48U, 0x89U, 0xE9U});                                  // mov rcx, rbp
    e.b({0x48U, 0xB8U}).u64(reinterpret_cast<std::uint64_t>(handler)); // mov rax, handler
    e.b({0xFFU, 0xD0U});                                         // call rax
    e.b({0x48U, 0x83U, 0xC4U, 0x20U});                           // add rsp, 0x20
    for (std::uint8_t n = 0U; n < 6U; ++n) {                     // movdqa xmmN, [rsp+n*16]
        e.b({0x66U, 0x0FU, 0x6FU, static_cast<std::uint8_t>(0x44U | (n << 3)), 0x24U,
             static_cast<std::uint8_t>(n * 16U)});
    }
    e.b({0x48U, 0x89U, 0xECU});                                  // mov rsp, rbp
    for (int r = 7; r >= 0; --r) {
        e.b({0x41U, static_cast<std::uint8_t>(0x58U + r)});      // pop r15..r8
    }
    e.b({0x5FU, 0x5EU, 0x5DU, 0x5BU, 0x5AU, 0x59U, 0x58U});      // pop rdi rsi rbp rbx rdx rcx rax
    e.b({0x9DU});                                                // popfq

    if (displaced && displacedLen > 0U) {
        e.raw(displaced, displacedLen);
    }
    e.jmpAbs(static_cast<std::uint64_t>(site + len));

    const std::uintptr_t stub = Commit(e);
    return stub != 0U && PatchJump(site, len, stub);
}

bool CtxArena::InstallCallGate(std::uintptr_t         site,
                               volatile std::int32_t* flag,
                               std::int32_t           skipWhen,
                               std::int32_t           setOnSkip,
                               volatile std::int32_t* enabled,
                               volatile std::int32_t* inflight) noexcept {
    if (!site || !flag) return false;
    if ((enabled == nullptr) != (inflight == nullptr)) return false;
    if (skipWhen < -128 || skipWhen > 127) return false;

    std::uint8_t callBytes[5]{};
    if (!CopyBytesSEH(site, callBytes, sizeof(callBytes)) || callBytes[0] != 0xE8U) {
        return false;
    }
    std::int32_t rel = 0;
    std::memcpy(&rel, callBytes + 1U, 4U);
    const std::uintptr_t target = static_cast<std::uintptr_t>(
        static_cast<std::int64_t>(site + 5U) + rel);

    Emitter e(160U);
    std::size_t jeDisp = 0U;
    e.b({0x50U}); // push rax
    if (enabled) {
        e.b({0x48U, 0xB8U}).u64(reinterpret_cast<std::uint64_t>(inflight)); // mov rax, inflight
        e.b({0xF0U, 0xFFU, 0x00U});                                         // lock inc dword [rax]
        e.b({0x48U, 0xB8U}).u64(reinterpret_cast<std::uint64_t>(enabled));  // mov rax, enabled
        e.b({0x83U, 0x38U, 0x00U});                                         // cmp dword [rax], 0
        e.b({0x74U, 0x00U});                                                // je inactive (patched below)
        jeDisp = e.size() - 1U;
    }
    e.b({0x48U, 0xB8U}).u64(reinterpret_cast<std::uint64_t>(flag));         // mov rax, flag
    e.b({0x83U, 0x38U, static_cast<std::uint8_t>(skipWhen)});               // cmp dword [rax], skipWhen
    if (setOnSkip >= 0) {
        e.b({0x75U, 0x06U});                                                // jne +6
        e.b({0xC7U, 0x00U}).u32(static_cast<std::uint32_t>(setOnSkip));     // mov dword [flag], setOnSkip
    }
    e.b({0x0FU, 0x94U, 0xC0U});                                             // sete al
    if (inflight) {
        e.b({0x50U});                                                       // push rax
        e.b({0x48U, 0xB8U}).u64(reinterpret_cast<std::uint64_t>(inflight)); // mov rax, inflight
        e.b({0xF0U, 0xFFU, 0x08U});                                         // lock dec dword [rax]
        e.b({0x58U});                                                       // pop rax
    }
    e.b({0x84U, 0xC0U});                                                    // test al, al
    e.b({0x58U});                                                           // pop rax
    e.b({0x75U, 0x10U});                                                    // jne skip (+16 bytes over callAbs)
    e.callAbs(static_cast<std::uint64_t>(target));
    e.jmpAbs(static_cast<std::uint64_t>(site + 5U));

    if (enabled) {
        Emitter tail(48U);
        tail.b({0x48U, 0xB8U}).u64(reinterpret_cast<std::uint64_t>(inflight));
        tail.b({0xF0U, 0xFFU, 0x08U}); // lock dec dword [rax]
        tail.b({0x58U});               // pop rax
        tail.callAbs(static_cast<std::uint64_t>(target));
        tail.jmpAbs(static_cast<std::uint64_t>(site + 5U));

        std::vector<std::uint8_t> bytes = e.bytes();
        const std::size_t inactiveOff = bytes.size();
        const std::size_t afterJe = jeDisp + 1U;
        if (jeDisp == 0U || inactiveOff <= afterJe || (inactiveOff - afterJe) > 127U) return false;
        bytes[jeDisp] = static_cast<std::uint8_t>(inactiveOff - afterJe);
        bytes.insert(bytes.end(), tail.bytes().begin(), tail.bytes().end());

        Emitter joined(bytes.size());
        joined.raw(bytes.data(), bytes.size());
        const std::uintptr_t stub = Commit(joined);
        return stub != 0U && PatchJump(site, 5U, stub);
    }

    const std::uintptr_t stub = Commit(e);
    return stub != 0U && PatchJump(site, 5U, stub);
}

std::vector<std::uintptr_t> FindPatternAll(std::uintptr_t begin,
                                           std::size_t    len,
                                           const char*    pattern) {
    std::vector<std::uintptr_t> hits;
    if (!begin || len == 0U || !pattern) return hits;

    std::vector<int> pat;
    for (const char* p = pattern; *p;) {
        if (*p == ' ') { ++p; continue; }
        if (p[0] == '?') {
            pat.push_back(-1);
            p += (p[1] == '?') ? 2 : 1;
            continue;
        }
        if (p[1] == '\0') return hits;
        const int hi = HexNibble(p[0]);
        const int lo = HexNibble(p[1]);
        if (hi < 0 || lo < 0) return hits;
        pat.push_back(hi * 16 + lo);
        p += 2;
    }

    if (pat.empty() || pat[0] < 0 || len < pat.size()) return hits;

    const auto* base = reinterpret_cast<const std::uint8_t*>(begin);
    const auto* end  = base + len - pat.size() + 1U;
    for (const auto* q = base; q < end;) {
        q = static_cast<const std::uint8_t*>(std::memchr(q, pat[0], static_cast<std::size_t>(end - q)));
        if (!q) break;
        bool ok = true;
        for (std::size_t i = 1U; i < pat.size(); ++i) {
            if (pat[i] >= 0 && q[i] != static_cast<std::uint8_t>(pat[i])) {
                ok = false;
                break;
            }
        }
        if (ok) hits.push_back(reinterpret_cast<std::uintptr_t>(q));
        ++q;
    }
    return hits;
}

} // namespace mhw_hook
