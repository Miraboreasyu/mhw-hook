#pragma once
// ============================================================================
//  mhw_hook::detour -- Strict W^X Chained Inline Detour Engine
//
//  Canonical relay/trampoline layout (interoperable across MHW:I plugins):
//    [slot +  0..13] : FF 25 00 00 00 00 <u64 detourFn>  (14B abs relay)
//    [slot + 16..  ] : Callable original/chained trampoline
//
//  Supports two complementary usage patterns on the same engine instance:
//    1. Batch arena mode (`PrepareBatch` + `SealAndActivateBatch`):
//       All hooks share page 0 (4 KB) sealed once as PAGE_EXECUTE_READ,
//       with expected-bytes atomic CAS + full rollback/unseal on race.
//       Supports 5..16B instruction-boundary prologues with E8 rel32 relocation.
//    2. Standalone W^X page mode (`InstallStandalone5`):
//       Installs a single 5-byte chained detour in its own isolated 4 KB
//       PAGE_EXECUTE_READ page from the pre-reserved pool (or near fallback),
//       publishing `*origSlotToPublish` atomically BEFORE patching `site`.
// ============================================================================

#include <cstddef>
#include <cstdint>
#include <mutex>

namespace mhw_hook {

// Canonical 14-byte x64 absolute jump: FF 25 00 00 00 00 <u64 target>.
void EmitAbsJmp14(std::uint8_t* dst, std::uintptr_t target) noexcept;

// Resolves an existing detour at `site` (`E9 rel32` or `FF 25 [rip+disp32]` under SEH).
bool ResolveExistingDetourTarget(std::uintptr_t  site,
                                 std::uintptr_t& outTarget) noexcept;

// Detects whether `site` was overwritten by vanilla bytes or an unchained E9 hook
// (whose trampoline at target+16 holds `expected5` instead of chaining to `ourRelay`).
bool WasUnchainedOverwrite5(std::uintptr_t      site,
                            std::uintptr_t      ourRelay,
                            const std::uint8_t  expected5[5]) noexcept;

struct DetourInfo {
    bool           ok            = false;
    bool           wasChained    = false;
    std::uintptr_t relay         = 0U;
    std::uintptr_t chainedTarget = 0U;
    char           error[160]{};
};

class DetourEngine {
public:
    static constexpr std::size_t kMaxBatchDetours      = 32U;
    static constexpr std::size_t kMaxStandaloneDetours = 15U;
    static constexpr std::size_t kDefaultPoolPages     = 16U; // 64 KB total (1 batch page + 15 standalone pages)

    DetourEngine() noexcept = default;
    ~DetourEngine() noexcept = default;

    DetourEngine(const DetourEngine&)            = delete;
    DetourEngine& operator=(const DetourEngine&) = delete;

    // Pre-reserves a W^X page pool within +-2GB of [moduleLo, moduleHi)
    // and commits page 0 (RW) for batch detours.
    // `poolPages` is clamped to [1, 16].
    bool Init(std::uintptr_t moduleLo,
              std::uintptr_t moduleHi,
              std::size_t    poolPages = kDefaultPoolPages) noexcept;

    // Same as Init(), except page 0 is NOT committed up front (for standalone-only mods
    // such as mhw_overlay that want every detour on its own isolated 4KB page).
    bool InitPoolOnly(std::uintptr_t moduleLo,
                      std::uintptr_t moduleHi,
                      std::size_t    poolPages = 4U) noexcept;

    std::uintptr_t PoolBase()  const noexcept;
    std::uintptr_t ArenaBase() const noexcept; // Page 0 base (0 if InitPoolOnly)

    // Resets all prepared (unsealed) batch detours so startup can retry cleanly.
    void ResetUnsealedBatch() noexcept;

    // Prepares a 5..16-byte detour in batch page 0 (unsealed).
    // - Automatically relocates displaced `E8 rel32` CALL instructions in prologue.
    // - Automatically chains if another plugin already installed `E9` or `FF 25` at `site`.
    // - When `require8ByteAligned == true`, enforces `(site & 7) == 0` and `prologueLen <= 8`.
    bool PrepareBatch(std::uintptr_t      site,
                      std::size_t         prologueLen,
                      void*               detourFn,
                      void**              outOrigTrampoline,
                      const std::uint8_t* expectedPrologue,
                      bool                require8ByteAligned = false,
                      DetourInfo*         outInfo = nullptr) noexcept;

    // Seals batch page 0 as PAGE_EXECUTE_READ and atomically activates all prepared detours.
    // If any site fails expected-bytes CAS (e.g. concurrent plugin hook), rolls back already-
    // activated batch entries AND unseals/resets page 0 cleanly so caller can retry & chain.
    bool SealAndActivateBatch() noexcept;

    // Installs a single 5-byte chained detour in its own isolated 4 KB PAGE_EXECUTE_READ page.
    // Atomically publishes trampoline into `*origSlotToPublish` BEFORE patching `site`
    // (restoring previous value and releasing page if CAS fails).
    bool InstallStandalone5(std::uintptr_t     site,
                            void*              detourFn,
                            void**             origSlotToPublish,
                            const std::uint8_t expected5[5],
                            DetourInfo*        outInfo = nullptr) noexcept;

    // Restores all active hooks (batch + standalone) whose live site bytes still match
    // our installed patch. Hooks wrapped by a later-loaded plugin are left chained safely.
    void RemoveAll() noexcept;

private:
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

    std::uintptr_t AllocPoolPageLocked(std::uintptr_t site) noexcept;
    void           ReleaseStandalonePageLocked(std::uintptr_t page, bool fromPool) noexcept;

    mutable std::mutex mx_;
    std::uintptr_t     moduleLo_      = 0U;
    std::uintptr_t     moduleHi_      = 0U;
    std::uintptr_t     poolBase_      = 0U;
    std::size_t        poolPages_     = 0U;
    std::uint32_t      poolMask_      = 0U;
    std::uintptr_t     batchArena_    = 0U;
    std::size_t        batchUsed_     = 0U;
    bool               batchSealed_   = false;
    Entry              batch_[kMaxBatchDetours]{};
    std::size_t        batchCount_    = 0U;
    Entry              standalone_[kMaxStandaloneDetours]{};
    std::size_t        standaloneCount_ = 0U;
};

} // namespace mhw_hook
