# Kernex

面向 Android ARM64（Linux 5.10–6.12 GKI）的免内核源码内核模块框架。

内置纯 PIC 自举共享微核（多模块 Inline Hook 链仲裁、统一 `prctl` RPC、共享 BTF 查询）与 Cortex 单文件运行时。开发者只需写一个 `.c` 文件并 `#include "kernex.h"`，即可直接编译为内嵌压缩 `.ko` 的单个 Android 可执行程序——运行时纯内存解压、自适应目标机内核（vermagic / CRC / `struct module` / LTO-CFI / KCFI）并加载，退出自动卸载。

## 目录结构

```text
kernex/
├── include/
│   ├── kernex.h              # 公共核心头文件
│   └── syscall.h             # ARM64 系统调用符号常量（按需引入）
├── src/
│   ├── core/                 # 纯 PIC 嵌入式共享微核（base / ctrl / hook）
│   ├── sdk/                  # EL1 内核静态库 -> libkernex.a
│   └── user/                 # EL0 单文件运行时 -> libcortex.a
├── demo/
│   ├── mini/main.c           # 最小入门：单行 Hook，省略 KX_EXIT 自动回收
│   ├── hook/main.c           # Hook 链进阶：优先级叠加、重入保护、before/after、local[]、动态启停
│   ├── probe/main.c          # 内核探测：共享 BTF 结构体/成员偏移查询、符号解析与版本获取
│   └── rpc/main.c            # 自定义 prctl RPC + 可选用户态 KX_APP_MAIN/KX_APP_EXIT 单文件联动
├── tools/                    # check.py / kcfi.py / pack.py / sym.py / kernex.cmake
└── CMakeLists.txt
```

## 最小示例（[demo/mini/main.c](demo/mini/main.c)）

```c
#include "kernex.h"
#include "syscall.h"

KX_NAME("demo_mini");
KX_VERSION("1.0");
KX_LICENSE("GPL");

static uint64_t g_hook;

static void on_getpid(struct kx_hook_args *args) {
	(void)args;
}

static int mini_init(struct kx_client *c) {
	kx_log(c, KX_LOG_INFO, "demo_mini: loaded (cid=%u)\n", (uint64_t)kx_client_id(c));
	return kx_hook_add_sym(c, KX_SYS_GETPID, on_getpid, NULL, c, &g_hook);
}

KX_INIT(mini_init);
```

## 构建与导出 SDK

依赖 Android NDK（自动探测 `ANDROID_NDK_HOME` / `~/Library/Android/sdk/ndk/*`，或通过 `-DNDK_BIN=...` 指定）与 CMake / Python 3。

```bash
# 构建 libkernex.a、libcortex.a 与全部单文件示例 build/demo/*
cmake -B build
cmake --build build

# 导出独立 SDK 包到 build/dist/
cmake --build build --target dist
```

导出结构：

```text
build/dist/
├── include/
│   ├── kernex.h
│   ├── syscall.h
│   └── bin/
│       ├── libkernex.a       # 内核态静态库
│       ├── libcortex.a       # 用户态运行时静态库
│       └── kx_hub.elf        # 保留符号的微核 ELF（供离线反解栈）
└── tools/
    ├── check.py
    ├── kcfi.py
    ├── pack.py
    ├── sym.py
    ├── ko.lds
    └── kernex.cmake
```

## 外部项目接入（CMake）

```cmake
include(/path/to/dist/tools/kernex.cmake)
kernex_add_module(my_mod
    SOURCES main.c helper.S
    KCFI_SOURCES callbacks.c
)
```

- `SOURCES` 支持 `.c` 以及 `.S` / `.s` 汇编源文件；可选 `CFLAGS` 仅作用于 C 源文件。
- `KCFI_SOURCES` 用于存放需被内核间接调用的导出回调函数（或薄封装），构建时自动启用 `-fsanitize=kcfi` 并提取双 hash（default + `normalize-integers`）写入 `.kx_cfi_alt`，同时在构建期拦截误生成的 KCFI caller 检查（`brk #0x8xxx`）；回调体建议保持直接调用，若需做间接调用请标注 `KX_KCFI_CALLBACK`（保留 callee hash 同时关闭 caller 检查）；不支持自动提取或需注册 `static` 回调时可使用 `KX_CFI_ALT_ENTRY(fn, def_hash, norm_hash)` 兜底。

## 设备端运行

```bash
adb push build/demo/mini /data/local/tmp/mini
adb shell su -c '/data/local/tmp/mini'           # 前台运行，Ctrl+C 自动卸载
adb shell su -c '/data/local/tmp/mini --keep'    # 加载并常驻内核
adb shell su -c '/data/local/tmp/mini --status'  # 查看共享微核与模块状态
adb shell su -c '/data/local/tmp/mini --unload'  # 卸载模块
```

## 离线调用栈反解

```bash
python3 build/dist/tools/sym.py --elf build/dist/include/bin/kx_hub.elf --base <hub_base> <pc...>
```
