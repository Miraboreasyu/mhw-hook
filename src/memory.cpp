#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mhw_hook/memory.h"

#include <windows.h>
#include <intrin.h>

#include <algorithm>
#include <climits>
#include <cstdio>
#include <cstring>
#include <cwchar>

namespace mhw_hook {
namespace {

constexpr int kMaxScanIters   = 65536;
constexpr int kMaxRegionTries = 64;
constexpr int kMaxOsProbes    = 32;
constexpr int kMaxPatchTries  = 3;

// Process-scoped Win32 named mutex shared across all DLLs in the same process that link mhw_hook.
// Serializes VirtualProtect(RWX) -> patch -> VirtualProtect(oldProt) on shared 4KB .text pages so
// two plugins booting concurrently cannot clobber each other's oldProt or leave a page RWX.
HANDLE GetProcessPatchMutex() noexcept {
    static HANDLE s_mtx = []() noexcept -> HANDLE {
        wchar_t name[64]{};
        std::swprintf(name, sizeof(name) / sizeof(name[0]),
                      L"Local\\mhw_hook_vp_%lu", static_cast<unsigned long>(::GetCurrentProcessId()));
        return ::CreateMutexW(nullptr, FALSE, name);
    }();
    return s_mtx;
}

class ScopedProcessPatchLock {
public:
    ScopedProcessPatchLock() noexcept : h_(GetProcessPatchMutex()) {
        if (h_) {
            const DWORD w = ::WaitForSingleObject(h_, 2000U);
            acquired_ = (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED);
        }
    }
    ~ScopedProcessPatchLock() noexcept {
        if (acquired_ && h_) {
            ::ReleaseMutex(h_);
        }
    }
    ScopedProcessPatchLock(const ScopedProcessPatchLock&)            = delete;
    ScopedProcessPatchLock& operator=(const ScopedProcessPatchLock&) = delete;

private:
    HANDLE h_        = nullptr;
    bool   acquired_ = false;
};

std::uintptr_t TryAllocRegionAt(std::uintptr_t addr,
                                std::size_t    size,
                                DWORD          allocType,
                                DWORD          prot) noexcept {
    void* p = ::VirtualAlloc(reinterpret_cast<void*>(addr), size, allocType, prot);
    return reinterpret_cast<std::uintptr_t>(p);
}

#if defined(_MSC_VER)
#define MHW_HOOK_SEH_TRY __try
#define MHW_HOOK_SEH_EXCEPT __except (EXCEPTION_EXECUTE_HANDLER)
#else
bool IsRangeReadableQuery(std::uintptr_t addr, std::size_t len) noexcept {
    if (!addr || len == 0U) return false;
    std::uintptr_t cur = addr;
    const std::uintptr_t end = addr + len;
    if (end < addr) return false;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (::VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0U ||
            mbi.RegionSize == 0U || mbi.State != MEM_COMMIT ||
            (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0U) {
            return false;
        }
        const auto regEnd = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (regEnd <= cur) return false;
        cur = regEnd;
    }
    return true;
}
#endif

bool TryGetPeHeadersSEH(std::uintptr_t  base,
                        std::uintptr_t& outEnd,
                        std::uint32_t&  outSizeOfImage,
                        std::uint32_t&  outTimeDateStamp) noexcept {
#if defined(_MSC_VER)
    MHW_HOOK_SEH_TRY {
#else
    if (!IsRangeReadableQuery(base, sizeof(IMAGE_DOS_HEADER))) return false;
#endif
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        if (dos->e_lfanew <= 0 || dos->e_lfanew > 0x100000) return false;
        const std::uintptr_t ntAddr = base + static_cast<std::uintptr_t>(dos->e_lfanew);
#if !defined(_MSC_VER)
        if (!IsRangeReadableQuery(ntAddr, sizeof(IMAGE_NT_HEADERS64))) return false;
#endif
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(ntAddr);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        outSizeOfImage   = nt->OptionalHeader.SizeOfImage;
        outTimeDateStamp = nt->FileHeader.TimeDateStamp;
        outEnd           = base + static_cast<std::uintptr_t>(outSizeOfImage);
        return outSizeOfImage > 0U;
#if defined(_MSC_VER)
    } MHW_HOOK_SEH_EXCEPT {
        return false;
    }
#endif
}

bool TryGetTextSectionSEH(std::uintptr_t  moduleBase,
                          std::uintptr_t& outBegin,
                          std::size_t&    outLen) noexcept {
#if defined(_MSC_VER)
    MHW_HOOK_SEH_TRY {
#else
    if (!IsRangeReadableQuery(moduleBase, sizeof(IMAGE_DOS_HEADER))) return false;
#endif
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(moduleBase);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        if (dos->e_lfanew <= 0 || dos->e_lfanew > 0x100000) return false;
        const std::uintptr_t ntAddr = moduleBase + static_cast<std::uintptr_t>(dos->e_lfanew);
#if !defined(_MSC_VER)
        if (!IsRangeReadableQuery(ntAddr, sizeof(IMAGE_NT_HEADERS64))) return false;
#endif
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(ntAddr);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
#if !defined(_MSC_VER)
        if (!IsRangeReadableQuery(reinterpret_cast<std::uintptr_t>(sec),
                                  static_cast<std::size_t>(nt->FileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER))) {
            return false;
        }
#endif
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if (std::memcmp(sec[i].Name, ".text", 5U) == 0) {
                outBegin = moduleBase + static_cast<std::uintptr_t>(sec[i].VirtualAddress);
                outLen   = static_cast<std::size_t>(sec[i].Misc.VirtualSize);
                return outLen > 0U;
            }
        }
        return false;
#if defined(_MSC_VER)
    } MHW_HOOK_SEH_EXCEPT {
        return false;
    }
#endif
}

bool CompareAndPatch8SEH(std::uintptr_t      alignedBase,
                         std::size_t         off,
                         const std::uint8_t* expected,
                         const std::uint8_t* desired,
                         std::size_t         len) noexcept {
#if defined(_MSC_VER)
    MHW_HOOK_SEH_TRY {
#endif
        auto* qwordPtr = reinterpret_cast<volatile LONG64*>(alignedBase);
        LONG64 cur = *qwordPtr;
        for (;;) {
            auto* curBytes = reinterpret_cast<const std::uint8_t*>(&cur);
            if (std::memcmp(curBytes + off, expected, len) != 0) {
                return false;
            }
            LONG64 next = cur;
            std::memcpy(reinterpret_cast<std::uint8_t*>(&next) + off, desired, len);
            const LONG64 prev = ::InterlockedCompareExchange64(qwordPtr, next, cur);
            if (prev == cur) {
                return true;
            }
            cur = prev;
        }
#if defined(_MSC_VER)
    } MHW_HOOK_SEH_EXCEPT {
        return false;
    }
#endif
}

bool CompareAndPatch16SEH(std::uintptr_t      alignedBase,
                          std::size_t         off,
                          const std::uint8_t* expected,
                          const std::uint8_t* desired,
                          std::size_t         len) noexcept {
#if defined(_MSC_VER)
    MHW_HOOK_SEH_TRY {
        auto* owordPtr = reinterpret_cast<volatile LONG64*>(alignedBase);
        alignas(16) LONG64 cur[2]{ owordPtr[0], owordPtr[1] };
        for (;;) {
            auto* curBytes = reinterpret_cast<const std::uint8_t*>(cur);
            if (std::memcmp(curBytes + off, expected, len) != 0) {
                return false;
            }
            alignas(16) LONG64 next[2]{ cur[0], cur[1] };
            std::memcpy(reinterpret_cast<std::uint8_t*>(next) + off, desired, len);
            if (_InterlockedCompareExchange128(owordPtr, next[1], next[0], cur) != 0) {
                return true;
            }
            // On failure, _InterlockedCompareExchange128 already updated `cur` with live memory.
        }
    } MHW_HOOK_SEH_EXCEPT {
        return false;
    }
#else
    if (std::memcmp(reinterpret_cast<const void*>(alignedBase + off), expected, len) != 0) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(alignedBase + off), desired, len);
    return true;
#endif
}

bool CompareAndPatchFallbackSEH(std::uintptr_t      addr,
                                const std::uint8_t* expected,
                                const std::uint8_t* desired,
                                std::size_t         len) noexcept {
#if defined(_MSC_VER)
    MHW_HOOK_SEH_TRY {
#endif
        if (std::memcmp(reinterpret_cast<const void*>(addr), expected, len) != 0) {
            return false;
        }
        std::memcpy(reinterpret_cast<void*>(addr), desired, len);
        return true;
#if defined(_MSC_VER)
    } MHW_HOOK_SEH_EXCEPT {
        return false;
    }
#endif
}

bool WriteBytesRawSEH(std::uintptr_t addr, const void* bytes, std::size_t len) noexcept {
#if defined(_MSC_VER)
    MHW_HOOK_SEH_TRY {
#endif
        std::memcpy(reinterpret_cast<void*>(addr), bytes, len);
        return true;
#if defined(_MSC_VER)
    } MHW_HOOK_SEH_EXCEPT {
        return false;
    }
#endif
}

} // namespace

bool InRel32(std::uintptr_t from, std::uintptr_t to) noexcept {
    const std::int64_t delta = static_cast<std::int64_t>(to) - static_cast<std::int64_t>(from);
    return delta >= INT32_MIN && delta <= INT32_MAX;
}

bool IsCanonicalUserPtr(std::uintptr_t addr) noexcept {
    return addr >= 0x10000ULL && addr <= 0x00007FFFFFFF0000ULL;
}

bool GetModuleBounds(void*           moduleHandle,
                     std::uintptr_t& outBase,
                     std::uintptr_t& outEnd,
                     std::uint32_t*  outSizeOfImage,
                     std::uint32_t*  outTimeDateStamp) noexcept {
    outBase = 0U;
    outEnd  = 0U;
    HMODULE hm = moduleHandle ? static_cast<HMODULE>(moduleHandle) : ::GetModuleHandleW(nullptr);
    if (!hm) return false;
    const auto base = reinterpret_cast<std::uintptr_t>(hm);
    std::uintptr_t end = 0U;
    std::uint32_t imgSz = 0U;
    std::uint32_t ts = 0U;
    if (!TryGetPeHeadersSEH(base, end, imgSz, ts)) return false;
    outBase = base;
    outEnd  = end;
    if (outSizeOfImage)   *outSizeOfImage   = imgSz;
    if (outTimeDateStamp) *outTimeDateStamp = ts;
    return true;
}

bool GetTextSectionRange(std::uintptr_t  moduleBase,
                         std::uintptr_t& outBegin,
                         std::size_t&    outLen) noexcept {
    outBegin = 0U;
    outLen   = 0U;
    if (!IsCanonicalUserPtr(moduleBase)) return false;
    return TryGetTextSectionSEH(moduleBase, outBegin, outLen);
}

std::uintptr_t ReserveNearRegion(const NearAllocOptions& opts) noexcept {
    const std::size_t allocSize = opts.size;
    if (allocSize == 0U || opts.maxAddr <= opts.minAddr || (opts.maxAddr - opts.minAddr) < allocSize) {
        return 0U;
    }

    SYSTEM_INFO si{};
    ::GetSystemInfo(&si);
    const std::uintptr_t gran  = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000ULL;
    const std::uintptr_t sysLo = reinterpret_cast<std::uintptr_t>(si.lpMinimumApplicationAddress);
    const std::uintptr_t sysHi = reinterpret_cast<std::uintptr_t>(si.lpMaximumApplicationAddress);

    const std::uintptr_t minAddr = (std::max<std::uintptr_t>)(opts.minAddr, (std::max<std::uintptr_t>)(gran, sysLo));
    const std::uintptr_t maxAddr = (std::min<std::uintptr_t>)(opts.maxAddr, sysHi);
    if (maxAddr <= minAddr || (maxAddr - minAddr) < allocSize) {
        return 0U;
    }

    std::uintptr_t anchorUp = opts.anchorUp ? opts.anchorUp : minAddr;
    if (anchorUp < minAddr) anchorUp = minAddr;
    if (anchorUp > maxAddr) anchorUp = maxAddr;

    std::uintptr_t anchorDown = opts.anchorDown ? opts.anchorDown : maxAddr;
    if (anchorDown < minAddr) anchorDown = minAddr;
    if (anchorDown > maxAddr) anchorDown = maxAddr;

    const DWORD allocType = opts.commit ? (MEM_RESERVE | MEM_COMMIT) : MEM_RESERVE;
    const DWORD prot      = opts.commit
        ? (opts.executable ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE)
        : PAGE_NOACCESS;

    // Pass 1: Scan UPWARD from anchorUp (typically exeEnd) on allocation-granularity boundaries.
    // Hits free VA immediately above MonsterHunterWorld.exe (~0-1 ms) without walking fragmented
    // sub-4GB / anti-tamper VADs below exeBase.
    if (anchorUp <= UINTPTR_MAX - (gran - 1ULL)) {
        std::uintptr_t cur = (anchorUp + gran - 1ULL) & ~(gran - 1ULL);
        if (cur < minAddr) {
            cur = (minAddr <= UINTPTR_MAX - (gran - 1ULL))
                ? ((minAddr + gran - 1ULL) & ~(gran - 1ULL))
                : maxAddr;
        }
        for (int iter = 0; iter < kMaxScanIters && cur <= maxAddr - allocSize; ++iter) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (::VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0U ||
                mbi.RegionSize == 0U) {
                break;
            }
            const auto regBase = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
            if (regBase > UINTPTR_MAX - mbi.RegionSize) break;
            const std::uintptr_t regEnd = regBase + mbi.RegionSize;

            if (mbi.State == MEM_FREE && mbi.RegionSize >= allocSize) {
                const std::uintptr_t lo = (std::max)(minAddr, regBase);
                const std::uintptr_t hi = (std::min)(maxAddr, regEnd);
                if (hi >= lo && (hi - lo) >= allocSize && lo <= UINTPTR_MAX - (gran - 1ULL)) {
                    std::uintptr_t cand = (lo + gran - 1ULL) & ~(gran - 1ULL);
                    for (int tries = 0; tries < kMaxRegionTries && cand <= hi - allocSize; ++tries) {
                        if (std::uintptr_t p = TryAllocRegionAt(cand, allocSize, allocType, prot)) {
                            return p;
                        }
                        if (cand > UINTPTR_MAX - gran) break;
                        cand += gran;
                    }
                }
            }

            if (regEnd <= cur || regEnd >= maxAddr || regEnd > UINTPTR_MAX - (gran - 1ULL)) break;
            const std::uintptr_t next = (regEnd + gran - 1ULL) & ~(gran - 1ULL);
            if (next <= cur || next >= maxAddr) break;
            cur = next;
        }
    }

    // Pass 2: Scan DOWNWARD from anchorDown (typically exeBase) with AllocationBase leapfrogging.
    // On Windows, VirtualQuery(addr) inside a MEM_FREE region always reports
    // BaseAddress = page_floor(addr) and RegionSize = freeEnd - BaseAddress (NOT from freeStart).
    // Querying at the 64KB-aligned candidate start `cand` (rather than `cur - 1`) gives the exact
    // contiguous free span starting at `cand` in one syscall, while occupied regions still report
    // AllocationBase so multi-section modules/heaps are leapfrogged in one step.
    {
        std::uintptr_t cur = anchorDown;
        for (int iter = 0; iter < kMaxScanIters && cur > minAddr && (cur - minAddr) >= allocSize; ++iter) {
            const std::uintptr_t cand = (cur - allocSize) & ~(gran - 1ULL);
            if (cand < minAddr || cand >= cur) {
                break;
            }

            MEMORY_BASIC_INFORMATION mbi{};
            if (::VirtualQuery(reinterpret_cast<LPCVOID>(cand), &mbi, sizeof(mbi)) == 0U ||
                mbi.RegionSize == 0U) {
                break;
            }
            const auto regBase   = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
            const auto allocBase = reinterpret_cast<std::uintptr_t>(mbi.AllocationBase);
            if (regBase > UINTPTR_MAX - mbi.RegionSize) break;
            const std::uintptr_t regEnd = regBase + mbi.RegionSize;

            if (mbi.State == MEM_FREE) {
                const std::size_t freeFromCand = (regEnd > cand) ? (regEnd - cand) : 0U;
                if (freeFromCand >= allocSize && cand <= maxAddr - allocSize) {
                    if (std::uintptr_t p = TryAllocRegionAt(cand, allocSize, allocType, prot)) {
                        return p;
                    }
                    // Concurrent race at `cand`: step strictly below `cand`.
                    cur = cand;
                    continue;
                }
                // Free gap at `cand` is shorter than `allocSize` (an obstacle sits at `regEnd < cand + allocSize <= cur`).
                // Snap `cur` to `regEnd` so the next `cand` sits flush against the obstacle without skipping holes.
                cur = (regEnd < cur && regEnd > cand) ? regEnd : cand;
                continue;
            }

            // Occupied region: leapfrog entire multi-section allocations in one step.
            std::uintptr_t stepBase = regBase;
            if (allocBase != 0U && allocBase < stepBase) {
                stepBase = allocBase;
            }
            const std::uintptr_t next = stepBase & ~(gran - 1ULL);
            if (next >= cur) {
                cur = cand;
                continue;
            }
            cur = next;
        }
    }

    // Pass 3: Bounded OS-chosen fallback validated within [minAddr, maxAddr).
    void* rejected[kMaxOsProbes]{};
    int rejectedCount = 0;
    std::uintptr_t chosen = 0U;
    for (int probe = 0; probe < kMaxOsProbes; ++probe) {
        void* p = ::VirtualAlloc(nullptr, allocSize, allocType, prot);
        if (!p) break;
        const auto addr = reinterpret_cast<std::uintptr_t>(p);
        if (addr >= minAddr && addr <= maxAddr - allocSize) {
            chosen = addr;
            break;
        }
        rejected[rejectedCount++] = p;
    }
    for (int i = 0; i < rejectedCount; ++i) {
        ::VirtualFree(rejected[i], 0U, MEM_RELEASE);
    }
    return chosen;
}

std::uintptr_t ReserveNearModule(std::uintptr_t moduleLo,
                                 std::uintptr_t moduleHi,
                                 std::size_t    size,
                                 bool           commit,
                                 bool           executable) noexcept {
    if (!moduleLo || moduleHi <= moduleLo || size == 0U) return 0U;
    NearAllocOptions opts{};
    opts.minAddr    = (moduleHi > kSafeRel32Span) ? (moduleHi - kSafeRel32Span) : 0x10000ULL;
    opts.maxAddr    = (moduleLo <= UINTPTR_MAX - kSafeRel32Span) ? (moduleLo + kSafeRel32Span) : UINTPTR_MAX;
    opts.anchorUp   = moduleHi;
    opts.anchorDown = moduleLo;
    opts.size       = size;
    opts.commit     = commit;
    opts.executable = executable;
    return ReserveNearRegion(opts);
}

std::uintptr_t ReserveNearSite(std::uintptr_t site,
                               std::uintptr_t moduleLo,
                               std::uintptr_t moduleHi,
                               std::size_t    size,
                               bool           commit,
                               bool           executable) noexcept {
    if (!site || size == 0U) return 0U;
    const std::uintptr_t minAddr = (site > kSafeRel32Span) ? (site - kSafeRel32Span) : 0x10000ULL;
    const std::uintptr_t maxAddr = (site <= UINTPTR_MAX - kSafeRel32Span) ? (site + kSafeRel32Span) : UINTPTR_MAX;

    NearAllocOptions opts{};
    opts.minAddr    = minAddr;
    opts.maxAddr    = maxAddr;
    opts.anchorUp   = (moduleHi > site && moduleHi < maxAddr) ? moduleHi : site;
    opts.anchorDown = (moduleLo != 0U && moduleLo < site && moduleLo > minAddr) ? moduleLo : site;
    opts.size       = size;
    opts.commit     = commit;
    opts.executable = executable;
    return ReserveNearRegion(opts);
}

bool CommitPages(std::uintptr_t addr, std::size_t size, bool executable) noexcept {
    if (!addr || size == 0U) return false;
    const DWORD prot = executable ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
    return ::VirtualAlloc(reinterpret_cast<void*>(addr), size, MEM_COMMIT, prot) != nullptr;
}

bool ProtectExecuteRead(std::uintptr_t addr, std::size_t size) noexcept {
    if (!addr || size == 0U) return false;
    DWORD oldProt = 0;
    if (!::VirtualProtect(reinterpret_cast<void*>(addr), size, PAGE_EXECUTE_READ, &oldProt)) {
        return false;
    }
    ::FlushInstructionCache(::GetCurrentProcess(), reinterpret_cast<void*>(addr), size);
    return true;
}

bool ProtectReadWrite(std::uintptr_t addr, std::size_t size) noexcept {
    if (!addr || size == 0U) return false;
    DWORD oldProt = 0;
    return ::VirtualProtect(reinterpret_cast<void*>(addr), size, PAGE_READWRITE, &oldProt) != FALSE;
}

void DecommitPages(std::uintptr_t addr, std::size_t size) noexcept {
    if (!addr || size == 0U) return;
    ::VirtualFree(reinterpret_cast<void*>(addr), size, MEM_DECOMMIT);
}

void ReleaseRegion(std::uintptr_t base) noexcept {
    if (!base) return;
    ::VirtualFree(reinterpret_cast<void*>(base), 0U, MEM_RELEASE);
}

bool TryReadPtrSEH(std::uintptr_t addr, std::uintptr_t& outVal) noexcept {
    outVal = 0U;
    if (!IsCanonicalUserPtr(addr)) return false;
#if defined(_MSC_VER)
    MHW_HOOK_SEH_TRY {
        outVal = *reinterpret_cast<const std::uintptr_t*>(addr);
        return true;
    } MHW_HOOK_SEH_EXCEPT {
        outVal = 0U;
        return false;
    }
#else
    if (!IsRangeReadableQuery(addr, sizeof(std::uintptr_t))) return false;
    std::memcpy(&outVal, reinterpret_cast<const void*>(addr), sizeof(outVal));
    return true;
#endif
}

bool CopyBytesSEH(std::uintptr_t src, void* dst, std::size_t len) noexcept {
    if (!IsCanonicalUserPtr(src) || !dst || len == 0U) return false;
#if defined(_MSC_VER)
    MHW_HOOK_SEH_TRY {
        std::memcpy(dst, reinterpret_cast<const void*>(src), len);
        return true;
    } MHW_HOOK_SEH_EXCEPT {
        return false;
    }
#else
    if (!IsRangeReadableQuery(src, len)) return false;
    std::memcpy(dst, reinterpret_cast<const void*>(src), len);
    return true;
#endif
}

bool CheckBytesSEH(std::uintptr_t addr, const std::uint8_t* expected, std::size_t len) noexcept {
    if (!IsCanonicalUserPtr(addr) || !expected || len == 0U) return false;
#if defined(_MSC_VER)
    MHW_HOOK_SEH_TRY {
        return std::memcmp(reinterpret_cast<const void*>(addr), expected, len) == 0;
    } MHW_HOOK_SEH_EXCEPT {
        return false;
    }
#else
    if (!IsRangeReadableQuery(addr, len)) return false;
    return std::memcmp(reinterpret_cast<const void*>(addr), expected, len) == 0;
#endif
}

bool WriteCodeBytes(std::uintptr_t addr, const void* bytes, std::size_t len) noexcept {
    if (!IsCanonicalUserPtr(addr) || !bytes || len == 0U) return false;
    ScopedProcessPatchLock lock;
    for (int attempt = 0; attempt < kMaxPatchTries; ++attempt) {
        DWORD oldProt = 0;
        if (!::VirtualProtect(reinterpret_cast<void*>(addr), len, PAGE_EXECUTE_READWRITE, &oldProt)) {
            return false;
        }
        const bool ok = WriteBytesRawSEH(addr, bytes, len);
        DWORD tmp = 0;
        ::VirtualProtect(reinterpret_cast<void*>(addr), len, oldProt, &tmp);
        if (ok) {
            ::FlushInstructionCache(::GetCurrentProcess(), reinterpret_cast<void*>(addr), len);
            return true;
        }
        YieldProcessor();
        ::Sleep(0);
    }
    return false;
}

bool CompareAndPatchBytes(std::uintptr_t      addr,
                          const std::uint8_t* expected,
                          const std::uint8_t* desired,
                          std::size_t         len) noexcept {
    if (!IsCanonicalUserPtr(addr) || !expected || !desired || len == 0U || len > 16U) {
        return false;
    }

    const std::uintptr_t base8  = addr & ~std::uintptr_t(7U);
    const std::size_t    off8   = static_cast<std::size_t>(addr - base8);
    const bool           fits8  = (off8 + len <= 8U);

    const std::uintptr_t base16 = addr & ~std::uintptr_t(15U);
    const std::size_t    off16  = static_cast<std::size_t>(addr - base16);
    const bool           fits16 = (!fits8) && (off16 + len <= 16U);

    const std::uintptr_t protBase = fits8 ? base8 : (fits16 ? base16 : addr);
    const std::size_t    protLen  = fits8 ? 8U : (fits16 ? 16U : len);

    ScopedProcessPatchLock lock;
    for (int attempt = 0; attempt < kMaxPatchTries; ++attempt) {
        // Fast check before flipping protection: if live bytes already mismatch expected, fail immediately.
        if (!CheckBytesSEH(addr, expected, len)) {
            return false;
        }

        DWORD oldProt = 0;
        if (!::VirtualProtect(reinterpret_cast<void*>(protBase), protLen, PAGE_EXECUTE_READWRITE, &oldProt)) {
            return false;
        }

        bool patched = false;
        if (fits8) {
            patched = CompareAndPatch8SEH(base8, off8, expected, desired, len);
        } else if (fits16) {
            patched = CompareAndPatch16SEH(base16, off16, expected, desired, len);
        } else {
            patched = CompareAndPatchFallbackSEH(addr, expected, desired, len);
        }

        DWORD tmp = 0;
        ::VirtualProtect(reinterpret_cast<void*>(protBase), protLen, oldProt, &tmp);
        if (patched) {
            ::FlushInstructionCache(::GetCurrentProcess(), reinterpret_cast<void*>(protBase), protLen);
            return true;
        }
        // If live bytes no longer match expected, this is a true CAS mismatch (not a third-party AV flip).
        if (!CheckBytesSEH(addr, expected, len)) {
            return false;
        }
        YieldProcessor();
        ::Sleep(0);
    }
    return false;
}

void FormatSiteErrorSEH(std::uintptr_t site,
                        const char*    stage,
                        char*          outBuf,
                        std::size_t    outCap) noexcept {
    if (!outBuf || outCap == 0U) return;
    const DWORD gle = ::GetLastError();
    std::uint8_t b[8]{};
    if (site) {
        (void)CopyBytesSEH(site, b, sizeof(b));
    }
    std::snprintf(outBuf, outCap,
                  "%s (gle=%lu, cur=%02X %02X %02X %02X %02X %02X)",
                  stage ? stage : "error",
                  static_cast<unsigned long>(gle),
                  b[0], b[1], b[2], b[3], b[4], b[5]);
}

} // namespace mhw_hook
