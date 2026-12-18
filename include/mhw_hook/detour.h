#pragma once
// ============================================================================
//  mhw_hook::detour -- Strict W^X Chained Inline Detour Engine
//
//  Canonical relay/trampoline layout (interoperable across MHW:I plugins):
//    [slot +  0..13] : FF 25 00 00 00 00 <u64 detourFn>  (14B abs relay)
//    [slot + 16..  ] : Callable original/chained trampoline
//
//  Features:
//    - Real x64 instruction-boundary decoder & RIP-relative prologue relocator
//      (`[rip+disp32]`, `E8`/`E9` rel32, `0F 8x` Jcc rel32, `EB`/`7x` rel8)
//    - Dynamic, auto-growing +-2GB W^X arena pools (zero fixed hook count cap;
//      scales transparently from 1 hook to 500+ hooks across multiple waves)
//    - DEP-safe CAS rollback (never unseals or wipes pages exposed to CPU)
//    - Transparent `E9` / `FF 25` multi-plugin chaining & overwrite detection
// ============================================================================

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <vector>

namespace mhw_hook {

// Canonical 14-byte x64 absolute jump: FF 25 00 00 00 00 <u64 target>.
void EmitAbsJmp14(std::uint8_t* dst, std::uintptr_t target) noexcept;

// Resolves an existing detour at `site` (`E9 rel32` or `FF 25 [rip+disp32]` under SEH).
bool ResolveExistingDetourTarget(std::uintptr_t  site,
                                 std::uintptr_t& outTarget) noexcept;

// Relocates `srcLen` bytes of x64 instructions starting at `srcAddr` into `dstBuf`
// (executing at `dstAddr`). Validates exact instruction boundaries and rewrites
// RIP-relative ModRM `[rip+disp32]`, `E8`/`E9` rel32, `0F 8x` Jcc rel32, and
// `EB`/`7x` rel8 branches. Returns total bytes written into `dstBuf`, or 0 on error.
std::size_t RelocatePrologueX64(std::uintptr_t      srcAddr,
                                const std::uint8_t* srcBytes,
                                std::size_t         srcLen,
                                std::uintptr_t      dstAddr,
                                std::uint8_t*       dstBuf,
                                std::size_t         dstCap) noexcept;

// Detects whether `site` was overwritten by vanilla bytes or an unchained E9 hook
// (whose trampoline at target+16 holds `expected5` instead of chaining to `ourRelay`).
bool WasUnchainedOverwrite5(std::uintptr_t     site,
                            std::uintptr_t     ourRelay,
                            const std::uint8_t expected5[5]) noexcept;

struct DetourInfo {
    bool           ok            = false;
    bool           wasChained    = false;
    std::uintptr_t relay         = 0U;
    std::uintptr_t chainedTarget = 0U;
    char           error[160]{};
};

class DetourEngine {
public:
    // Default initial pool hint (16 pages = 64 KB). Additional 128 KB chunks are
    // reserved automatically on demand -- there is no hard upper limit on hook count.
    static constexpr std::size_t kDefaultPoolPages = 16U;

    DetourEngine() noexcept = default;
    ~DetourEngine() noexcept = default;

    DetourEngine(const DetourEngine&)            = delete;
    DetourEngine& operator=(const DetourEngine&) = delete;

    // Pre-reserves an initial W^X page pool within +-2GB of [moduleLo, moduleHi)
    // and commits an initial 4 KB RW page for batch detours.
    // Calling Init() is optional; PrepareBatch / InstallStandalone5 auto-grow arenas as needed.
    bool Init(std::uintptr_t moduleLo,
              std::uintptr_t moduleHi,
              std::size_t    initialPoolPages = kDefaultPoolPages) noexcept;

    // Pre-reserves an initial pool without committing a batch page up front
    // (for standalone-only mods such as mhw_overlay).
    bool InitPoolOnly(std::uintptr_t moduleLo,
                      std::uintptr_t moduleHi,
                      std::size_t    initialPoolPages = 4U) noexcept;

    std::uintptr_t PoolBase()  const noexcept;
    std::uintptr_t ArenaBase() const noexcept; // First batch page base (0 if none committed)

    // Resets all prepared (unsealed) batch detours in the current pending wave.
    void ResetUnsealedBatch() noexcept;

    // Prepares a 5..16-byte detour in the current unsealed batch wave.
    // - Auto-commits additional 4 KB batch pages and 128 KB arenas as needed (no hook count cap).
    // - Relocates RIP-relative / branch instructions via RelocatePrologueX64.
    // - Automatically chains if another plugin already installed `E9` or `FF 25` at `site`.
    // - When `require8ByteAligned == true`, enforces `(site & 7) == 0` and `prologueLen <= 8`.
    bool PrepareBatch(std::uintptr_t      site,
                      std::size_t         prologueLen,
                      void*               detourFn,
                      void**              outOrigTrampoline,
                      const std::uint8_t* expectedPrologue,
                      bool                require8ByteAligned = false,
                      DetourInfo*         outInfo = nullptr) noexcept;

    // Seals all unsealed batch pages as PAGE_EXECUTE_READ and atomically activates all
    // prepared detours in the current wave. Supports multiple sequential waves.
    // On CAS race: rolls back any already-patched entries; if any hook was briefly live,
    // retires those sealed pages permanently (zero DEP / UAF window) and clears the pending
    // wave so the caller can immediately retry on fresh RW pages.
    bool SealAndActivateBatch() noexcept;

    // Installs a single 5-byte chained detour in its own isolated 4 KB PAGE_EXECUTE_READ page.
    // Auto-grows arenas as needed (no hook count cap). Atomically publishes trampoline into
    // `*origSlotToPublish` BEFORE patching `site` (restoring prior value if CAS fails).
    bool InstallStandalone5(std::uintptr_t     site,
                            void*              detourFn,
                            void**             origSlotToPublish,
                            const std::uint8_t expected5[5],
                            DetourInfo*        outInfo = nullptr) noexcept;

    // Restores all active hooks (batch + standalone) whose live site bytes still match
    // our installed patch. Hooks wrapped by a later-loaded plugin are left chained safely.
    void RemoveAll() noexcept;

private:
    struct ArenaChunk {
        std::uintptr_t base      = 0U;
        std::size_t    pageCount = 0U; // up to 32 (128 KB)
        std::uint32_t  usedMask  = 0U;
    };

    struct BatchPage {
        std::uintptr_t addr   = 0U;
        std::size_t    used   = 0U;
        bool           sealed = false;
    };

    struct Entry {
        bool           valid             = false;
        bool           active            = false;
        bool           externallyChained = false;
        bool           fromPool          = false;
        std::uintptr_t site              = 0U;
        std::size_t    patchLen          = 0U;
        std::uintptr_t relay             = 0U;
        std::uint8_t   origBytes[16]{};
        std::uint8_t   patchBytes[16]{};
    };

    bool           EnsureModuleBoundsLocked() noexcept;
    bool           ReserveArenaChunkLocked(std::uintptr_t siteHint, std::size_t pages) noexcept;
    std::uintptr_t AllocPageForSiteLocked(std::uintptr_t site, bool& outFromPool) noexcept;
    void           ReleaseStandalonePageLocked(std::uintptr_t page, bool fromPool) noexcept;
    BatchPage*     AcquireBatchPageLocked(std::uintptr_t site, std::size_t neededBytes) noexcept;

    mutable std::mutex      mx_;
    std::uintptr_t          moduleLo_ = 0U;
    std::uintptr_t          moduleHi_ = 0U;
    std::vector<ArenaChunk> arenas_;
    std::vector<BatchPage>  pendingBatchPages_;
    std::vector<BatchPage>  sealedBatchPages_;
    std::vector<Entry>      pendingBatch_;
    std::vector<Entry>      activeBatch_;
    std::vector<Entry>      standalone_;
};

} // namespace mhw_hook
