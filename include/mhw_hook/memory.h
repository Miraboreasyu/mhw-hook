#pragma once
// ============================================================================
//  mhw_hook::memory -- Low-level x64 Virtual Memory, PE Bounds & Atomic Patching
//
//  Design goals:
//   - Zero <windows.h> leakage in public headers
//   - Upward-first +-2GB near-region VA scanner (avoids sub-4GB/anti-tamper stalls)
//   - 64KB granularity alignment + AllocationBase leapfrogging + strict bounds
//   - Strict W^X page helpers & SEH-guarded memory probes
//   - Expected-bytes atomic CAS code patching (8B / 16B aligned) + I-cache flush
// ============================================================================

#include <cstddef>
#include <cstdint>

namespace mhw_hook {

// Default safe +-2GB distance margin (~1.97 GB, safely inside signed rel32).
inline constexpr std::uintptr_t kSafeRel32Span = 0x7E000000ULL;
inline constexpr std::size_t    kPageSize      = 0x1000U;

struct NearAllocOptions {
    std::uintptr_t minAddr    = 0U;
    std::uintptr_t maxAddr    = 0U;
    std::uintptr_t anchorUp   = 0U;
    std::uintptr_t anchorDown = 0U;
    std::size_t    size       = 0x10000U;
    bool           commit     = false; // false: MEM_RESERVE (PAGE_NOACCESS); true: MEM_RESERVE|MEM_COMMIT
    bool           executable = false; // only used when commit == true (false: RW, true: RWX)
};

// Returns true iff `(to - from)` fits in a signed 32-bit relative offset.
bool InRel32(std::uintptr_t from, std::uintptr_t to) noexcept;

// Returns true iff `addr` is in canonical user-mode x64 VA space [0x10000, 0x00007FFFFFFF0000].
bool IsCanonicalUserPtr(std::uintptr_t addr) noexcept;

// Resolves [outBase, outEnd) for a loaded module handle (pass nullptr for main .exe).
// Optionally outputs SizeOfImage and PE TimeDateStamp.
bool GetModuleBounds(void*          moduleHandle,
                     std::uintptr_t& outBase,
                     std::uintptr_t& outEnd,
                     std::uint32_t* outSizeOfImage = nullptr,
                     std::uint32_t* outTimeDateStamp = nullptr) noexcept;

// Resolves the `.text` section [outBegin, outBegin + outLen) of `moduleBase`.
bool GetTextSectionRange(std::uintptr_t  moduleBase,
                         std::uintptr_t& outBegin,
                         std::size_t&    outLen) noexcept;

// Upward-first +-2GB near-region virtual address allocator:
//   Pass 1: Scan upward from anchorUp on allocation-granularity boundaries (bounded)
//   Pass 2: Scan downward from anchorDown with AllocationBase leapfrogging (bounded)
//   Pass 3: 32-probe OS-chosen fallback validated against [minAddr, maxAddr)
std::uintptr_t ReserveNearRegion(const NearAllocOptions& opts) noexcept;

// Convenience wrapper: reserves/allocates `size` bytes within +-2GB of [moduleLo, moduleHi),
// scanning upward from `moduleHi` first and downward from `moduleLo` second.
std::uintptr_t ReserveNearModule(std::uintptr_t moduleLo,
                                 std::uintptr_t moduleHi,
                                 std::size_t    size,
                                 bool           commit = false,
                                 bool           executable = false) noexcept;

// Convenience wrapper: reserves/allocates `size` bytes within +-2GB of `site`,
// preferring anchors outside [moduleLo, moduleHi) when known.
std::uintptr_t ReserveNearSite(std::uintptr_t site,
                               std::uintptr_t moduleLo,
                               std::uintptr_t moduleHi,
                               std::size_t    size,
                               bool           commit = true,
                               bool           executable = false) noexcept;

// Commits a 4KB (or `size`) slice inside a previously MEM_RESERVE'd region as RW (or RWX).
bool CommitPages(std::uintptr_t addr, std::size_t size, bool executable = false) noexcept;

// Changes page protection to PAGE_EXECUTE_READ (strict W^X) and flushes the instruction cache.
bool ProtectExecuteRead(std::uintptr_t addr, std::size_t size) noexcept;

// Changes page protection to PAGE_READWRITE (e.g. to reset an unsealed arena).
bool ProtectReadWrite(std::uintptr_t addr, std::size_t size) noexcept;

// Decommits pages inside a reserved pool (MEM_DECOMMIT).
void DecommitPages(std::uintptr_t addr, std::size_t size) noexcept;

// Releases an entire VirtualAlloc region (MEM_RELEASE).
void ReleaseRegion(std::uintptr_t base) noexcept;

// SEH-guarded memory probes (safe to call on potentially unmapped / SteamStub-packed addresses).
bool TryReadPtrSEH(std::uintptr_t addr, std::uintptr_t& outVal) noexcept;
bool CopyBytesSEH(std::uintptr_t src, void* dst, std::size_t len) noexcept;
bool CheckBytesSEH(std::uintptr_t addr, const std::uint8_t* expected, std::size_t len) noexcept;

// Writes `len` bytes to `addr` under temporary PAGE_EXECUTE_READWRITE + FlushInstructionCache.
bool WriteCodeBytes(std::uintptr_t addr, const void* bytes, std::size_t len) noexcept;

// Expected-bytes atomic code patch (1..16 bytes):
//  - Uses 8B LOCK CMPXCHG when [addr, addr+len) fits inside an 8-byte aligned qword
//  - Uses 16B LOCK CMPXCHG16B when [addr, addr+len) fits inside a 16-byte aligned oword
//  - Falls back to memcmp + memcpy under VirtualProtect when crossing 16-byte boundary
// Returns true iff live bytes matched `expected` and were replaced with `desired`.
bool CompareAndPatchBytes(std::uintptr_t      addr,
                          const std::uint8_t* expected,
                          const std::uint8_t* desired,
                          std::size_t         len) noexcept;

// Formats a diagnostic string with GetLastError() and SEH-read first 6 live bytes at `site`.
void FormatSiteErrorSEH(std::uintptr_t site,
                        const char*    stage,
                        char*          outBuf,
                        std::size_t    outCap) noexcept;

} // namespace mhw_hook
