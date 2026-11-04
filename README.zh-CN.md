# SKInlineHook

[English](README.md) | **简体中文**

面向 Windows、Linux 与 Android 的进程内 inline hook 与插桩库。它改写目标函数的入口，
把执行流引向你的替换函数，同时交还一个跳板（trampoline），让你仍能调用原函数。

- C API，公开头兼容 C99；库本身以 C++17 构建。
- Apache-2.0 许可。

## 支持的平台与架构

| 操作系统 | x86 | x64 | ARM32 | ARM64 |
| -------- | --- | --- | ----- | ----- |
| Windows  | 是  | 是  | -     | -     |
| Linux    | 是  | 是  | 是    | 是    |
| Android  | 是  | 是  | 是    | 是    |

支持的组合在配置期强制校验：不支持的 `(OS, ARCH)` 组合会立即失败，而不会产出一个架构
标签错误的库。架构取自编译器自身的目标，因此包装器编译器与 `-A Win32` 都能被正确处理。

代码改写由各架构的解码器与重定位器完成；每个站点采用哪种跳转形态（相对分支、绝对指针、
字面量加载……）由该站点实际能满足的射程与对齐条件决定。

## 构建

要求：CMake 3.13+、C++17 编译器。支持 MSVC、clang 与 GCC。

本机构建：

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

在 64 位宿主上构建 Windows x86（32 位），使用仓库自带的工具链文件：

```sh
cmake -S . -B build/x86 -G Ninja \
      -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/windows-x86.cmake
cmake --build build/x86
```

Linux ARM32 与 ARM64 的工具链文件位于 `cmake/toolchains/`。使用 MSVC 时，用你惯常的
Visual Studio 生成器并加 `-A x64` 或 `-A Win32`。

可选构建开关（默认全部为 `OFF`）：

| 选项                        | 作用                                                       |
| --------------------------- | ---------------------------------------------------------- |
| `SKIHOOK_ENABLE_INSTRUMENT` | 编译 `skihook_instrument`；关闭时该符号不存在              |
| `SKIHOOK_ENABLE_LOG`        | 编译日志器与 `skihook_set_logger`                          |
| `SKIHOOK_FULL_FP_CONTEXT`   | 向插桩 handler 暴露向量寄存器                              |
| `BUILD_SHARED_LIBS`         | 构建动态库而非静态库                                       |

## 在 CMake 工程中使用

```sh
cmake --install build --prefix <prefix>
```

```cmake
find_package(SKInlineHook REQUIRED)
target_link_libraries(app PRIVATE skihook::skihook)
```

## 挂钩一个函数

```c
#include <skihook/skihook.h>

/* 目标函数不能被内联进调用方；见下方注意事项。MSVC 写作 __declspec(noinline)。
   函数体刻意写得非平凡：-O2 下 `return x + 1` 在 x64 上只剩 4 字节，
   不足相对跳转所需的 5 字节。 */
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
        return 1; /* 错误码见 <skihook/status.h> 中的 SKIHOOK_E_* */
    }

    int hooked = target_fn(5);                          /* 50：执行的是替换函数      */

    int (*original)(int) = (int (*)(int))trampoline;
    int via_trampoline = original(5);                   /* 6：原函数仍可调用         */

    skihook_unhook((void*)&target_fn);                  /* 字节已还原                */
    (void)hooked;
    (void)via_trampoline;
    return 0;
}
```

如果不需要调用原函数，`trampoline` 传 `NULL` 即可。`skihook_unhook_all` 一次移除全部
挂钩；策略 `SKIHOOK_UNHOOK_RELEASE_MEMORY` 会额外归还已分配的页，并要求此刻没有线程
正在跳板内执行。

其他入口：

- `skihook_patch(address, bytes, size)` —— 直接覆盖代码字节，不建跳转、不建跳板。
- `skihook_instrument(target, handler, user)` —— 每次命中回调 handler；handler 可以读写
  寄存器、flags 与返回地址。仅在 `SKIHOOK_ENABLE_INSTRUMENT=ON` 时存在。
- `skihook_rules_get` / `skihook_rules_set` / `skihook_rules_reset` —— 查看或整份替换全局
  规则（允许的跳转形态、scratch 寄存器、边界策略等）。新规则只对其后安装的挂钩生效。

## 注意事项

- 目标函数入口必须有足够的可改写字节（x86/x64 上为 5 字节）。若函数被优化成寥寥几条
  指令，库会返回 `SKIHOOK_E_TARGET_TOO_SHORT` 而不是冒险改写。
- 目标函数不能被内联进调用方，且其地址须在运行期取得；否则调用点不会经过被改写的入口。
- `skihook_register_context` 的布局已冻结，并由编译期断言保护，handler 可以依赖其字段偏移。
- 公开头兼容 C99，但库本身由 C++ 构建。用 C 写的 CMake 工程必须同时启用 CXX 语言
  （`project(app C CXX)`），CMake 才会用 C++ 链接器；手写编译命令行也需要带上 C++ 运行时
  （GCC 用 `-lstdc++`，llvm-mingw 工具链用 `-lc++`）。

## 许可

[Apache License 2.0](LICENSE)
