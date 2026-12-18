# mhw_hook

Lightweight, zero-dependency C++17 static hook library for x64 Windows game mods (designed as a compile-time Git submodule with zero runtime DLL dependencies).

## Layers

| Header | Source | Responsibility |
| :--- | :--- | :--- |
| `include/mhw_hook/memory.h` | `src/memory.cpp` | Upward-first `+-2GB` near-region VA allocator (`AllocationBase` leapfrogging, 64 KB alignment, bounded scans), PE bounds, SEH probes, W^X page helpers, cross-DLL serialized `VirtualProtect` + 8B/16B atomic CAS code patching |
| `include/mhw_hook/detour.h` | `src/detour.cpp` | Strict W^X `DetourEngine` with unbounded dynamic multi-arena pools (scales seamlessly to 500+ hooks across multiple waves), real x64 instruction-boundary decoder & RIP-relative relocator (`RelocatePrologueX64`), DEP-safe CAS rollback, isolated standalone 5B pages, transparent `E9` / `FF 25` chaining, and overwrite detection |
| `include/mhw_hook/ctx_hook.h` | `src/ctx_hook.cpp` | Auto-growing `CtxArena` for mid-function context hooks (`Emitter`, GPR+RFLAGS+XMM0-5 save/restore), atomic `E8` call-site gates, and IDA-style pattern scanning |

## Submodule Integration

Add as a submodule (typically under `third_party/mhw_hook`):

```bash
git submodule add https://github.com/Miraboreasyu/mhw-hook.git third_party/mhw_hook
```

In your `build.bat` (MSVC x64, `/std:c++17 /W4 /WX /GR-` compatible):
- Add `/I "third_party\mhw_hook\include"`
- Compile only the `.cpp` layers you use:
  - `memory.cpp` (always required)
  - `detour.cpp` (if using `mhw_hook/detour.h`)
  - `ctx_hook.cpp` (if using `mhw_hook/ctx_hook.h`)
- Link `kernel32.lib`.

## Running Offline Tests

```bat
run_tests.bat
```
