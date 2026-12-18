#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mhw_hook/memory.h"
#include "mhw_hook/detour.h"
#include "mhw_hook/ctx_hook.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

#define EXPECT_TRUE(cond)                                                     \
    do {                                                                      \
        if (!(cond)) {                                                        \
            std::printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            ++g_fail;                                                         \
            return false;                                                     \
        }                                                                     \
    } while (0)

#define RUN_TEST(fn)                                                          \
    do {                                                                      \
        if (fn()) {                                                           \
            std::printf("  [PASS] %s\n", #fn);                                \
            ++g_pass;                                                         \
        } else {                                                              \
            std::printf("  [FAIL] %s\n", #fn);                                \
        }                                                                     \
    } while (0)

// Helper: allocate a 4KB executable scratch page containing synthetic x64 test functions.
std::uint8_t* AllocExecScratch(std::uintptr_t refBase, std::uintptr_t refEnd) {
    const std::uintptr_t mem = mhw_hook::ReserveNearModule(
        refBase, refEnd, mhw_hook::kPageSize, /*commit=*/true, /*executable=*/true);
    if (!mem) return nullptr;
    std::memset(reinterpret_cast<void*>(mem), 0xCC, mhw_hook::kPageSize);
    return reinterpret_cast<std::uint8_t*>(mem);
}

// ============================================================================
//  Test 1: Module bounds, .text range, rel32 math, and SEH probes
// ============================================================================
bool Test1_ModuleBoundsAndSEH() {
    std::uintptr_t base = 0U, end = 0U;
    std::uint32_t imgSz = 0U, ts = 0U;
    EXPECT_TRUE(mhw_hook::GetModuleBounds(nullptr, base, end, &imgSz, &ts));
    EXPECT_TRUE(base != 0U && end > base && imgSz == static_cast<std::uint32_t>(end - base));

    std::uintptr_t txtBegin = 0U;
    std::size_t txtLen = 0U;
    EXPECT_TRUE(mhw_hook::GetTextSectionRange(base, txtBegin, txtLen));
    EXPECT_TRUE(txtBegin > base && txtBegin + txtLen <= end);

    EXPECT_TRUE(mhw_hook::InRel32(0x140000000ULL, 0x1455F0000ULL));
    EXPECT_TRUE(!mhw_hook::InRel32(0x140000000ULL, 0x340000000ULL));

    // SEH probes must safely return false on unmapped / null addresses.
    std::uintptr_t val = 0x1234U;
    EXPECT_TRUE(!mhw_hook::TryReadPtrSEH(0U, val));
    EXPECT_TRUE(!mhw_hook::TryReadPtrSEH(0x0000000000010000ULL, val));
    const std::uint8_t dummy[4]{ 0x4D, 0x5A, 0x90, 0x00 };
    EXPECT_TRUE(!mhw_hook::CheckBytesSEH(0x0000000000010000ULL, dummy, 4U));
    EXPECT_TRUE(mhw_hook::CheckBytesSEH(base, dummy, 2U)); // "MZ"
    return true;
}

// ============================================================================
//  Test 2: Upward-first VA scan latency & direction
// ============================================================================
bool Test2_UpwardFirstAllocator() {
    std::uintptr_t base = 0U, end = 0U;
    EXPECT_TRUE(mhw_hook::GetModuleBounds(nullptr, base, end));

    const ULONGLONG t0 = ::GetTickCount64();
    const std::uintptr_t reg = mhw_hook::ReserveNearModule(base, end, 0x10000U, false, false);
    const ULONGLONG dt = ::GetTickCount64() - t0;

    EXPECT_TRUE(reg != 0U);
    EXPECT_TRUE(mhw_hook::InRel32(base, reg));
    EXPECT_TRUE(mhw_hook::InRel32(end, reg));
    EXPECT_TRUE(reg >= end); // Must prefer upward region above module end.
    EXPECT_TRUE(dt < 200ULL);
    mhw_hook::ReleaseRegion(reg);
    return true;
}

// ============================================================================
//  Test 3: CompareAndPatchBytes (8B CAS, 16B CAS, mismatch rejection)
// ============================================================================
bool Test3_AtomicCasPatching() {
    alignas(16) std::uint8_t buf[32]{};
    for (std::size_t i = 0U; i < sizeof(buf); ++i) buf[i] = static_cast<std::uint8_t>(0x10U + i);

    const std::uint8_t exp5[5]{ 0x10, 0x11, 0x12, 0x13, 0x14 };
    const std::uint8_t bad5[5]{ 0xFF, 0x11, 0x12, 0x13, 0x14 };
    const std::uint8_t new5[5]{ 0xE9, 0xAA, 0xBB, 0xCC, 0xDD };

    // Mismatch must fail without modifying buffer.
    EXPECT_TRUE(!mhw_hook::CompareAndPatchBytes(reinterpret_cast<std::uintptr_t>(buf), bad5, new5, 5U));
    EXPECT_TRUE(std::memcmp(buf, exp5, 5U) == 0);

    // 8B-aligned 5-byte CAS must succeed and leave bytes [5..7] intact.
    EXPECT_TRUE(mhw_hook::CompareAndPatchBytes(reinterpret_cast<std::uintptr_t>(buf), exp5, new5, 5U));
    EXPECT_TRUE(std::memcmp(buf, new5, 5U) == 0);
    EXPECT_TRUE(buf[5] == 0x15U && buf[6] == 0x16U && buf[7] == 0x17U);

    // 16B-aligned 12-byte CAS on buf+16.
    const std::uint8_t exp12[12]{ 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B };
    const std::uint8_t new12[12]{ 0xE9, 0x01, 0x02, 0x03, 0x04, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
    EXPECT_TRUE(mhw_hook::CompareAndPatchBytes(reinterpret_cast<std::uintptr_t>(buf + 16U), exp12, new12, 12U));
    EXPECT_TRUE(std::memcmp(buf + 16U, new12, 12U) == 0);
    EXPECT_TRUE(buf[28] == 0x2CU);
    return true;
}

// ============================================================================
//  Test 4: Batch DetourEngine (5B, 8B, E8 rel32 reloc, strict W^X, RemoveAll)
// ============================================================================
using IntFn = int(__fastcall*)(int);
void* g_origFn1 = nullptr;
void* g_origFn2 = nullptr;
void* g_origFn3 = nullptr;

int __fastcall Detour_Add100(int x) {
    return reinterpret_cast<IntFn>(g_origFn1)(x) + 100;
}
int __fastcall Detour_Mul3(int x) {
    return reinterpret_cast<IntFn>(g_origFn2)(x) * 3;
}
int __fastcall Detour_Add7(int x) {
    return reinterpret_cast<IntFn>(g_origFn3)(x) + 7;
}

bool Test4_BatchDetourWXAndE8Reloc() {
    std::uintptr_t base = 0U, end = 0U;
    EXPECT_TRUE(mhw_hook::GetModuleBounds(nullptr, base, end));
    std::uint8_t* scratch = AllocExecScratch(base, end);
    EXPECT_TRUE(scratch != nullptr);

    // Function 1 at +0x000 (16B aligned): 5B clean prologue:
    //   B8 0A 00 00 00  mov eax, 10
    //   01 C8           add eax, ecx
    //   C3              ret
    std::uint8_t* fn1 = scratch + 0x000;
    const std::uint8_t code1[8]{ 0xB8, 0x0A, 0x00, 0x00, 0x00, 0x01, 0xC8, 0xC3 };
    std::memcpy(fn1, code1, sizeof(code1));

    // Function 2 at +0x040 (16B aligned): 8B prologue (4B + 4B):
    //   8D 41 05        lea eax, [rcx+5]   (3B)
    //   0F 1F 44 00 00  nop dword [rax+rax+0] (5B) -> total 8B
    //   C3              ret
    std::uint8_t* fn2 = scratch + 0x040;
    const std::uint8_t code2[9]{ 0x8D, 0x41, 0x05, 0x0F, 0x1F, 0x44, 0x00, 0x00, 0xC3 };
    std::memcpy(fn2, code2, sizeof(code2));

    // Helper callee at +0x100: lea eax, [rcx+20]; ret
    std::uint8_t* callee = scratch + 0x100;
    const std::uint8_t calleeCode[4]{ 0x8D, 0x41, 0x14, 0xC3 };
    std::memcpy(callee, calleeCode, sizeof(calleeCode));

    // Function 3 at +0x080: 9B prologue ending with `E8 rel32` CALL to callee!
    //   48 83 EC 28     sub rsp, 0x28 (4B)
    //   E8 <rel32>      call callee   (5B) -> total 9B
    //   48 83 C4 28     add rsp, 0x28
    //   C3              ret
    std::uint8_t* fn3 = scratch + 0x080;
    std::uint8_t code3[14]{ 0x48, 0x83, 0xEC, 0x28, 0xE8, 0, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3 };
    const auto relCall = static_cast<std::int32_t>(
        reinterpret_cast<std::intptr_t>(callee) - reinterpret_cast<std::intptr_t>(fn3 + 9U));
    std::memcpy(code3 + 5U, &relCall, 4U);
    std::memcpy(fn3, code3, sizeof(code3));

    ::FlushInstructionCache(::GetCurrentProcess(), scratch, mhw_hook::kPageSize);

    auto f1 = reinterpret_cast<IntFn>(fn1);
    auto f2 = reinterpret_cast<IntFn>(fn2);
    auto f3 = reinterpret_cast<IntFn>(fn3);
    EXPECT_TRUE(f1(5) == 15);
    EXPECT_TRUE(f2(5) == 10);
    EXPECT_TRUE(f3(5) == 25);

    mhw_hook::DetourEngine eng;
    EXPECT_TRUE(eng.Init(reinterpret_cast<std::uintptr_t>(scratch),
                         reinterpret_cast<std::uintptr_t>(scratch + mhw_hook::kPageSize)));
    EXPECT_TRUE(eng.PrepareBatch(reinterpret_cast<std::uintptr_t>(fn1), 5U,
                                 reinterpret_cast<void*>(&Detour_Add100), &g_origFn1, code1));
    EXPECT_TRUE(eng.PrepareBatch(reinterpret_cast<std::uintptr_t>(fn2), 8U,
                                 reinterpret_cast<void*>(&Detour_Mul3), &g_origFn2, code2, /*require8ByteAligned=*/true));
    EXPECT_TRUE(eng.PrepareBatch(reinterpret_cast<std::uintptr_t>(fn3), 9U,
                                 reinterpret_cast<void*>(&Detour_Add7), &g_origFn3, code3));
    EXPECT_TRUE(eng.SealAndActivateBatch());

    // Verify strict W^X on batch arena page 0 (PAGE_EXECUTE_READ, NOT RWX).
    MEMORY_BASIC_INFORMATION mbi{};
    EXPECT_TRUE(::VirtualQuery(reinterpret_cast<LPCVOID>(eng.ArenaBase()), &mbi, sizeof(mbi)) != 0U);
    EXPECT_TRUE(mbi.Protect == PAGE_EXECUTE_READ);

    // Live calls through detours & trampolines (including relocated E8 CALL!).
    EXPECT_TRUE(f1(5) == 115);
    EXPECT_TRUE(f2(5) == 30);
    EXPECT_TRUE(f3(5) == 32);

    // RemoveAll must restore original bytes and behavior.
    eng.RemoveAll();
    EXPECT_TRUE(std::memcmp(fn1, code1, 5U) == 0);
    EXPECT_TRUE(std::memcmp(fn2, code2, 8U) == 0);
    EXPECT_TRUE(std::memcmp(fn3, code3, 9U) == 0);
    EXPECT_TRUE(f1(5) == 15 && f2(5) == 10 && f3(5) == 25);

    mhw_hook::ReleaseRegion(reinterpret_cast<std::uintptr_t>(scratch));
    return true;
}

// ============================================================================
//  Test 5: Concurrent CAS race rollback + transparent E9/FF25 chaining + overwrite detect
// ============================================================================
void* g_chainOrigA = nullptr;
void* g_chainOrigB = nullptr;

int __fastcall Detour_ChainA(int x) {
    return reinterpret_cast<IntFn>(g_chainOrigA)(x) + 10;
}
int __fastcall Detour_ChainB(int x) {
    return reinterpret_cast<IntFn>(g_chainOrigB)(x) * 2;
}

bool Test5_ChainingRollbackAndOverwriteDetect() {
    std::uintptr_t base = 0U, end = 0U;
    EXPECT_TRUE(mhw_hook::GetModuleBounds(nullptr, base, end));
    std::uint8_t* scratch = AllocExecScratch(base, end);
    EXPECT_TRUE(scratch != nullptr);

    std::uint8_t* fnA = scratch + 0x000;
    std::uint8_t* fnB = scratch + 0x040;
    const std::uint8_t code[8]{ 0xB8, 0x01, 0x00, 0x00, 0x00, 0x01, 0xC8, 0xC3 }; // x + 1
    std::memcpy(fnA, code, sizeof(code));
    std::memcpy(fnB, code, sizeof(code));
    ::FlushInstructionCache(::GetCurrentProcess(), scratch, mhw_hook::kPageSize);

    // 1. Test CAS rollback: prepare fnA and fnB, then mutate fnB before SealAndActivateBatch.
    mhw_hook::DetourEngine engRace;
    EXPECT_TRUE(engRace.Init(reinterpret_cast<std::uintptr_t>(scratch),
                             reinterpret_cast<std::uintptr_t>(scratch + mhw_hook::kPageSize)));
    void* tmpA = nullptr;
    void* tmpB = nullptr;
    EXPECT_TRUE(engRace.PrepareBatch(reinterpret_cast<std::uintptr_t>(fnA), 5U,
                                     reinterpret_cast<void*>(&Detour_ChainA), &tmpA, code));
    EXPECT_TRUE(engRace.PrepareBatch(reinterpret_cast<std::uintptr_t>(fnB), 5U,
                                     reinterpret_cast<void*>(&Detour_ChainB), &tmpB, code));
    // Simulate another plugin touching fnB before Seal.
    const std::uint8_t raceByte = 0x90U;
    EXPECT_TRUE(mhw_hook::WriteCodeBytes(reinterpret_cast<std::uintptr_t>(fnB), &raceByte, 1U));
    EXPECT_TRUE(!engRace.SealAndActivateBatch());
    // fnA MUST have been rolled back to vanilla bytes, and arena must be unsealed for retry.
    EXPECT_TRUE(std::memcmp(fnA, code, 5U) == 0);
    EXPECT_TRUE(mhw_hook::WriteCodeBytes(reinterpret_cast<std::uintptr_t>(fnB), code, 1U));

    // 2. Test 2-plugin standalone chaining (Plugin A -> Plugin B -> Original) + safe unload.
    mhw_hook::DetourEngine engA;
    mhw_hook::DetourEngine engB;
    EXPECT_TRUE(engA.InitPoolOnly(reinterpret_cast<std::uintptr_t>(scratch),
                                  reinterpret_cast<std::uintptr_t>(scratch + mhw_hook::kPageSize), 4U));
    EXPECT_TRUE(engB.InitPoolOnly(reinterpret_cast<std::uintptr_t>(scratch),
                                  reinterpret_cast<std::uintptr_t>(scratch + mhw_hook::kPageSize), 4U));

    mhw_hook::DetourInfo infoA{}, infoB{};
    EXPECT_TRUE(engA.InstallStandalone5(reinterpret_cast<std::uintptr_t>(fnA),
                                        reinterpret_cast<void*>(&Detour_ChainA),
                                        &g_chainOrigA, code, &infoA));
    EXPECT_TRUE(infoA.ok && !infoA.wasChained && infoA.relay != 0U);

    EXPECT_TRUE(engB.InstallStandalone5(reinterpret_cast<std::uintptr_t>(fnA),
                                        reinterpret_cast<void*>(&Detour_ChainB),
                                        &g_chainOrigB, code, &infoB));
    EXPECT_TRUE(infoB.ok && infoB.wasChained && infoB.chainedTarget == infoA.relay);

    auto f = reinterpret_cast<IntFn>(fnA);
    // Call order: ChainB -> ChainA -> orig(5)=6 -> +10=16 -> *2=32
    EXPECT_TRUE(f(5) == 32);

    // Chained hook is NOT an unchained overwrite.
    EXPECT_TRUE(!mhw_hook::WasUnchainedOverwrite5(reinterpret_cast<std::uintptr_t>(fnA), infoA.relay, code));
    EXPECT_TRUE(!mhw_hook::WasUnchainedOverwrite5(reinterpret_cast<std::uintptr_t>(fnA), infoB.relay, code));

    // Unloading A while B is on top must NOT clobber B's patch!
    engA.RemoveAll();
    EXPECT_TRUE(f(5) == 32);

    // Unloading B restores A's E9 at head.
    engB.RemoveAll();
    EXPECT_TRUE(f(5) == 16);

    // Simulate hostile restore to vanilla bytes -> WasUnchainedOverwrite5 must detect it.
    EXPECT_TRUE(mhw_hook::WriteCodeBytes(reinterpret_cast<std::uintptr_t>(fnA), code, 5U));
    EXPECT_TRUE(mhw_hook::WasUnchainedOverwrite5(reinterpret_cast<std::uintptr_t>(fnA), infoA.relay, code));

    // 3. Test FF 25 [rip+disp32] indirect-jump chaining on fnB.
    // Place an 8B target pointer at scratch + 0x200 pointing to fnA (which now returns x + 1).
    auto* indSlot = reinterpret_cast<std::uintptr_t*>(scratch + 0x200);
    *indSlot = reinterpret_cast<std::uintptr_t>(fnA);
    std::uint8_t ff25[6]{ 0xFF, 0x25, 0, 0, 0, 0 };
    const auto disp = static_cast<std::int32_t>(
        reinterpret_cast<std::intptr_t>(indSlot) - reinterpret_cast<std::intptr_t>(fnB + 6U));
    std::memcpy(ff25 + 2U, &disp, 4U);
    EXPECT_TRUE(mhw_hook::WriteCodeBytes(reinterpret_cast<std::uintptr_t>(fnB), ff25, sizeof(ff25)));

    mhw_hook::DetourEngine engInd;
    EXPECT_TRUE(engInd.InitPoolOnly(reinterpret_cast<std::uintptr_t>(scratch),
                                    reinterpret_cast<std::uintptr_t>(scratch + mhw_hook::kPageSize), 2U));
    mhw_hook::DetourInfo infoInd{};
    EXPECT_TRUE(engInd.InstallStandalone5(reinterpret_cast<std::uintptr_t>(fnB),
                                          reinterpret_cast<void*>(&Detour_ChainA),
                                          &g_chainOrigA, code, &infoInd));
    EXPECT_TRUE(infoInd.ok && infoInd.wasChained && infoInd.chainedTarget == reinterpret_cast<std::uintptr_t>(fnA));
    EXPECT_TRUE(reinterpret_cast<IntFn>(fnB)(5) == 16); // fnA(5)=6 -> +10=16
    engInd.RemoveAll();
    EXPECT_TRUE(std::memcmp(fnB, ff25, 5U) == 0);

    mhw_hook::ReleaseRegion(reinterpret_cast<std::uintptr_t>(scratch));
    return true;
}

// ============================================================================
//  Test 6: CtxArena (InstallCtxHook, InstallCallGate, RestorePatchedJump, FindPatternAll)
// ============================================================================
void MyCtxHandler(mhw_hook::Ctx* ctx) {
    ctx->rax += 42U;
}

bool Test6_CtxHookCallGateAndPattern() {
    std::uintptr_t base = 0U, end = 0U;
    EXPECT_TRUE(mhw_hook::GetModuleBounds(nullptr, base, end));
    std::uint8_t* scratch = AllocExecScratch(base, end);
    EXPECT_TRUE(scratch != nullptr);

    mhw_hook::CtxArena arena;
    EXPECT_TRUE(arena.Init(reinterpret_cast<std::uintptr_t>(scratch),
                           reinterpret_cast<std::uintptr_t>(scratch + mhw_hook::kPageSize),
                           0x4000U));

    // Synthetic function at +0x000:
    //   89 C8           mov eax, ecx
    //   90 90 90 90 90  5x NOP (5B hook site at +2)
    //   C3              ret
    std::uint8_t* fnCtx = scratch + 0x000;
    const std::uint8_t ctxCode[8]{ 0x89, 0xC8, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3 };
    std::memcpy(fnCtx, ctxCode, sizeof(ctxCode));
    ::FlushInstructionCache(::GetCurrentProcess(), scratch, mhw_hook::kPageSize);

    auto fCtx = reinterpret_cast<IntFn>(fnCtx);
    EXPECT_TRUE(fCtx(7) == 7);

    const std::uint8_t nops5[5]{ 0x90, 0x90, 0x90, 0x90, 0x90 };
    EXPECT_TRUE(arena.InstallCtxHook(reinterpret_cast<std::uintptr_t>(fnCtx + 2U), 5U,
                                     &MyCtxHandler, nops5, 5U));
    EXPECT_TRUE(fCtx(7) == 49);

    // RestorePatchedJump restores original 5 NOPs cleanly.
    EXPECT_TRUE(arena.RestorePatchedJump(reinterpret_cast<std::uintptr_t>(fnCtx + 2U), 5U, nops5));
    EXPECT_TRUE(fCtx(7) == 7);

    // CallGate test:
    //   callee at +0x100: add eax, 10; ret -> 83 C0 0A C3
    //   caller at +0x080:
    //     48 83 EC 28   sub rsp, 0x28
    //     89 C8         mov eax, ecx
    //     E8 <rel32>    call callee    (site at +0x086)
    //     48 83 C4 28   add rsp, 0x28
    //     C3            ret
    std::uint8_t* callee = scratch + 0x100;
    const std::uint8_t calleeBytes[4]{ 0x83, 0xC0, 0x0A, 0xC3 };
    std::memcpy(callee, calleeBytes, sizeof(calleeBytes));

    std::uint8_t* caller = scratch + 0x080;
    std::uint8_t callerBytes[16]{ 0x48, 0x83, 0xEC, 0x28, 0x89, 0xC8, 0xE8, 0, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3 };
    const auto rel = static_cast<std::int32_t>(
        reinterpret_cast<std::intptr_t>(callee) - reinterpret_cast<std::intptr_t>(caller + 11U));
    std::memcpy(callerBytes + 7U, &rel, 4U);
    std::memcpy(caller, callerBytes, sizeof(callerBytes));
    ::FlushInstructionCache(::GetCurrentProcess(), scratch, mhw_hook::kPageSize);

    auto fCaller = reinterpret_cast<IntFn>(caller);
    EXPECT_TRUE(fCaller(5) == 15);

    volatile std::int32_t flag     = 0;
    volatile std::int32_t enabled  = 1;
    volatile std::int32_t inflight = 0;
    EXPECT_TRUE(arena.InstallCallGate(reinterpret_cast<std::uintptr_t>(caller + 6U),
                                      &flag, /*skipWhen=*/1, /*setOnSkip=*/2,
                                      &enabled, &inflight));

    // flag=0 -> call runs -> 5 + 10 = 15
    EXPECT_TRUE(fCaller(5) == 15 && flag == 0 && inflight == 0);
    // flag=1, enabled=1 -> call skipped, flag reset to 2 -> returns 5
    flag = 1;
    EXPECT_TRUE(fCaller(5) == 5 && flag == 2 && inflight == 0);
    // flag=1, enabled=0 -> gate inactive, call runs, flag stays 1 -> returns 15
    flag = 1;
    enabled = 0;
    EXPECT_TRUE(fCaller(5) == 15 && flag == 1 && inflight == 0);

    // Pattern scan test.
    const auto hits = mhw_hook::FindPatternAll(
        reinterpret_cast<std::uintptr_t>(scratch), 0x200U, "83 ?? 0A C3");
    EXPECT_TRUE(hits.size() == 1U && hits[0] == reinterpret_cast<std::uintptr_t>(callee));

    mhw_hook::ReleaseRegion(reinterpret_cast<std::uintptr_t>(scratch));
    return true;
}

} // namespace

int main() {
    std::printf("=== mhw_hook Offline Unit Test Suite ===\n");
    RUN_TEST(Test1_ModuleBoundsAndSEH);
    RUN_TEST(Test2_UpwardFirstAllocator);
    RUN_TEST(Test3_AtomicCasPatching);
    RUN_TEST(Test4_BatchDetourWXAndE8Reloc);
    RUN_TEST(Test5_ChainingRollbackAndOverwriteDetect);
    RUN_TEST(Test6_CtxHookCallGateAndPattern);
    std::printf("Summary: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
