# SKInlineHook

**English** | [简体中文](README.zh-CN.md)

A same-process inline hook and instrumentation library for Windows, Linux and Android.
It rewrites the entry of a target function to divert execution to your replacement, and
hands back a trampoline so you can still call the original.

- C API with C99-compatible public headers; the library itself is built as C++17.
- Apache-2.0 licensed.

## Supported platforms and architectures

| OS      | x86 | x64 | ARM32 | ARM64 |
| ------- | --- | --- | ----- | ----- |
| Windows | Yes | Yes | -     | -     |
| Linux   | Yes | Yes | Yes   | Yes   |
| Android | Yes | Yes | Yes   | Yes   |

Supported combinations are enforced at configure time: an unsupported `(OS, ARCH)` pair
fails immediately instead of producing a mislabeled library. The architecture is taken
from the compiler's own target, so wrapper compilers and `-A Win32` are handled correctly.

Code is patched through per-architecture decoders and relocators; the jump form used at
each site (relative branch, absolute pointer, literal load, ...) is chosen from the range
and alignment that the site can actually satisfy.

## Building

Requirements: CMake 3.13+, a C++17 compiler. MSVC, clang and GCC are supported.

Native build:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Windows x86 (32-bit) from a 64-bit host, using the shipped toolchain file:

```sh
cmake -S . -B build/x86 -G Ninja \
      -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/windows-x86.cmake
cmake --build build/x86
```

Toolchain files for Linux ARM32 and ARM64 are in `cmake/toolchains/`. With MSVC, use your
usual Visual Studio generator and `-A x64` or `-A Win32`.

Optional build switches (all `OFF` by default):

| Option                      | Effect                                                            |
| --------------------------- | ----------------------------------------------------------------- |
| `SKIHOOK_ENABLE_INSTRUMENT` | Builds `skihook_instrument`; when off the symbol does not exist    |
| `SKIHOOK_ENABLE_LOG`        | Builds the logger and `skihook_set_logger`                         |
| `SKIHOOK_FULL_FP_CONTEXT`   | Exposes vector registers to instrumentation handlers               |
| `BUILD_SHARED_LIBS`         | Builds a shared library instead of a static one                    |

## Using it from CMake

```sh
cmake --install build --prefix <prefix>
```

```cmake
find_package(SKInlineHook REQUIRED)
target_link_libraries(app PRIVATE skihook::skihook)
```

## Hook a function

```c
#include <skihook/skihook.h>

/* The target must not be inlined into its callers; see the note below.
   MSVC spells this __declspec(noinline).
   The body is deliberately non-trivial: at -O2 a plain `return x + 1` collapses to four
   bytes on x64, less than the five a relative jump needs. */
__attribute__((noinline)) static int target_fn(int x) {
    if (x > 1000) {
        return x - 1;
    }
    return x + 1;
}
static int replace_fn(int x) { return x * 10; }

int main(void) {
    void* trampoline = NULL;
    int rc = skihook_hook((void*)&target_fn, (void*)&replace_fn, &trampoline);
    if (rc != SKIHOOK_OK) {
        return 1; /* SKIHOOK_E_* in <skihook/status.h> */
    }

    int hooked = target_fn(5);                          /* 50: replacement ran        */

    int (*original)(int) = (int (*)(int))trampoline;
    int via_trampoline = original(5);                   /* 6: original still callable */

    skihook_unhook((void*)&target_fn);                  /* bytes restored             */
    (void)hooked;
    (void)via_trampoline;
    return 0;
}
```

Pass `NULL` for `trampoline` if you never need to call the original. `skihook_unhook_all`
removes every hook at once; `SKIHOOK_UNHOOK_RELEASE_MEMORY` also returns the pages it
allocated and requires that no thread is inside a trampoline at that moment.

Other entry points:

- `skihook_patch(address, bytes, size)` - overwrite code bytes, no jump, no trampoline.
- `skihook_instrument(target, handler, user)` - call a handler on every hit; the handler
  sees and may modify registers, flags and the resume address. Only exists with
  `SKIHOOK_ENABLE_INSTRUMENT=ON`.
- `skihook_rules_get` / `skihook_rules_set` / `skihook_rules_reset` - inspect or replace
  the global rules (allowed jump forms, scratch registers, boundary policy, ...). A new
  rule set applies to hooks installed after it.

## Things to keep in mind

- The target needs enough patchable bytes at its entry (5 on x86/x64). Functions that
  compile down to a couple of instructions are rejected with
  `SKIHOOK_E_TARGET_TOO_SHORT` rather than being patched unsafely.
- The target must not be inlined into its callers, and its address must be taken at run
  time; otherwise the call site never goes through the patched entry.
- The `skihook_register_context` layout is frozen and guarded by compile-time assertions,
  so handlers can rely on the field offsets.
- The public headers are C99-compatible, but the library is built from C++. A CMake
  project written in C must also enable the CXX language (`project(app C CXX)`) so that
  CMake links with the C++ driver; a hand-written command line needs the C++ runtime too
  (`-lstdc++` with GCC, `-lc++` with the llvm-mingw toolchain).

## License

[Apache License 2.0](LICENSE)
