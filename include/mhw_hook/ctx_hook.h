#pragma once
// ============================================================================
//  mhw_hook::ctx_hook -- Mid-Function Context Hooks, Machine-Code Emitter,
//                        Call-Site Gates & Pattern Scanning
//
//  Auto-growing +-2GB near-region arena backed by mhw_hook::memory.
// ============================================================================

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <mutex>
#include <vector>

namespace mhw_hook {

// Register snapshot pushed by CtxArena::InstallCtxHook stub (low address first).
// Mutations made by Handler are written back to CPU registers on return.
struct Ctx {
    std::uint64_t r15, r14, r13, r12, r11, r10, r9, r8;
    std::uint64_t rdi, rsi, rbp, rbx, rdx, rcx, rax;
    std::uint64_t rflags;
};

using CtxHandler = void (*)(Ctx*);

// Minimal x64 machine-code byte builder.
class Emitter {
public:
    explicit Emitter(std::size_t reserveBytes = 256U) { buf_.reserve(reserveBytes); }

    Emitter& b(std::initializer_list<std::uint8_t> bytes) {
        buf_.insert(buf_.end(), bytes);
        return *this;
    }
    Emitter& raw(const std::uint8_t* p, std::size_t n) {
        if (p && n) buf_.insert(buf_.end(), p, p + n);
        return *this;
    }
    Emitter& u32(std::uint32_t v) {
        for (int i = 0; i < 4; ++i) buf_.push_back(static_cast<std::uint8_t>((v >> (8 * i)) & 0xFFU));
        return *this;
    }
    Emitter& u64(std::uint64_t v) {
        for (int i = 0; i < 8; ++i) buf_.push_back(static_cast<std::uint8_t>((v >> (8 * i)) & 0xFFU));
        return *this;
    }
    // FF 25 00 00 00 00 <u64 to> -- position-independent 64-bit absolute jmp.
    Emitter& jmpAbs(std::uint64_t to) {
        return b({0xFF, 0x25, 0x00, 0x00, 0x00, 0x00}).u64(to);
    }
    // FF 15 02 00 00 00 EB 08 <u64 to> -- position-independent 64-bit absolute call.
    Emitter& callAbs(std::uint64_t to) {
        return b({0xFF, 0x15, 0x02, 0x00, 0x00, 0x00, 0xEB, 0x08}).u64(to);
    }

    const std::vector<std::uint8_t>& bytes() const noexcept { return buf_; }
    std::size_t                      size()  const noexcept { return buf_.size(); }

private:
    std::vector<std::uint8_t> buf_;
};

// Auto-growing near-2GB arena for custom stubs, mid-function context hooks, and call gates.
class CtxArena {
public:
    CtxArena() noexcept = default;
    ~CtxArena() noexcept = default;

    CtxArena(const CtxArena&)            = delete;
    CtxArena& operator=(const CtxArena&) = delete;

    // Allocates an initial chunk of `size` bytes within +-2GB of [moduleLo, moduleHi)
    // using upward-first scan. Additional chunks are allocated automatically if Commit()
    // exceeds capacity while unsealed.
    bool Init(std::uintptr_t moduleLo,
              std::uintptr_t moduleHi,
              std::size_t    size = 0x4000U) noexcept;

    // Optionally seals all allocated chunks as PAGE_EXECUTE_READ (strict W^X).
    bool SealExecuteRead() noexcept;

    std::uintptr_t Base()     const noexcept;
    std::size_t    Used()     const noexcept;
    std::size_t    Capacity() const noexcept;

    // Copies `e.bytes()` into the arena (16-byte aligned, auto-growing on demand),
    // flushes I-cache, and returns stub VA (0 on failure).
    std::uintptr_t Commit(const Emitter& e) noexcept;

    // Patches `len` (>= 5) bytes at `site` with `E9 rel32` to `stub` + `0x90` NOP padding.
    bool PatchJump(std::uintptr_t site, std::size_t len, std::uintptr_t stub) noexcept;

    // Restores `orig[0..len)` at `site` ONLY if live bytes still start with `E9` followed by NOPs.
    bool RestorePatchedJump(std::uintptr_t      site,
                            std::size_t         len,
                            const std::uint8_t* orig) noexcept;

    // Mid-function context hook: saves all GPRs, RFLAGS, and XMM0..XMM5, invokes `handler(Ctx*)`,
    // restores registers, executes `displaced[0..displacedLen)` (must not contain RIP-relative ops),
    // and jumps back to `site + len`.
    bool InstallCtxHook(std::uintptr_t      site,
                        std::size_t         len,
                        CtxHandler          handler,
                        const std::uint8_t* displaced,
                        std::size_t         displacedLen) noexcept;

    // Call-site gate on a 5-byte `E8 rel32` CALL instruction:
    // Skips the call when `(!enabled || *enabled != 0) && (*flag == skipWhen)`
    // (optionally writing `setOnSkip` to `*flag` when `setOnSkip >= 0`).
    bool InstallCallGate(std::uintptr_t         site,
                         volatile std::int32_t* flag,
                         std::int32_t           skipWhen,
                         std::int32_t           setOnSkip,
                         volatile std::int32_t* enabled = nullptr,
                         volatile std::int32_t* inflight = nullptr) noexcept;

private:
    struct Chunk {
        std::uintptr_t base   = 0U;
        std::size_t    cap    = 0U;
        std::size_t    used   = 0U;
        bool           sealed = false;
    };

    bool AllocateChunkLocked(std::size_t minSize) noexcept;

    mutable std::mutex mx_;
    std::uintptr_t     moduleLo_         = 0U;
    std::uintptr_t     moduleHi_         = 0U;
    std::size_t        defaultChunkSize_ = 0x4000U;
    bool               sealed_           = false;
    std::vector<Chunk> chunks_;
};

// Scans `[begin, begin + len)` for an IDA-style hex byte pattern such as "48 8B CB ?? 50".
std::vector<std::uintptr_t> FindPatternAll(std::uintptr_t begin,
                                           std::size_t    len,
                                           const char*    pattern);

} // namespace mhw_hook
