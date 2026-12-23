# 从源码构建

不想自己编译可以直接从 [Releases](https://github.com/PIKACHUIM/CertumSigner/releases) 下载正式版，详见 [下载与使用](/client/)。

## 依赖

| 平台 | 依赖 |
| --- | --- |
| Windows | Visual Studio 2019+（C++ 工作负载）、OpenSSL 3.x（vcpkg 或自建静态库）、zlib（vcpkg 或自建）；HTTP 用系统自带 WinHTTP，GUI 用 Win32 |
| Linux | `cmake`、`g++`、`libssl-dev`、`zlib1g-dev`、`libcurl4-openssl-dev`、`libgtk-3-dev`（不要 GUI 可省） |

## Windows

CMake 会带 `UNICODE` / `_UNICODE` / `/utf-8` 等必要定义，源码里的中文提示和 `IDC_ARROW` 之类的宏都依赖它们；用自己写的构建脚本时别漏。

OpenSSL 有两种方式：

**1) vcpkg**

```powershell
vcpkg install openssl:x64-windows zlib:x64-windows
cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE=C:\vcpkg\scripts\buildsystems\vcpkg.cmake
cmake --build build --config Release
# 产物：build\Release\certumsigner.exe
```

**2) 自建静态 OpenSSL**（本项目实测走的就是这条：MSVC 14.44 + Windows SDK 10.0.22621 + OpenSSL 3.5.9）

```powershell
# 在 OpenSSL 源码目录里（需要 Strawberry Perl 在 PATH 里）
perl Configure VC-WIN64A no-shared no-asm no-tests no-docs --prefix=D:\openssl
nmake                # 并行可用 jom -j16
nmake install_dev    # 只装头文件和库

cmake -B build -S . -A x64 -DOPENSSL_ROOT_DIR=D:\openssl -DOPENSSL_USE_STATIC_LIBS=TRUE -DZLIB_ROOT=D:\zlib
cmake --build build --config Release
```

`zlib` 也可以用 vcpkg 安装（`vcpkg install zlib:x64-windows`），CMake 用 `find_package(ZLIB REQUIRED)` 查找。

静态链接 OpenSSL 时注意运行库要一致：OpenSSL 的 `makefile` 里 `LIB_CFLAGS` 默认是 `/MT`，CMake 默认 `/MD`，混链会报 `LNK2038 mismatch detected for 'RuntimeLibrary'`。要么把 `LIB_CFLAGS` 的 `/MT` 改成 `/MD`，要么给客户端加 `-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`。`/Zi` 会让多个 `cl.exe` 抢同一个 `.pdb`，并行编译时去掉它或加 `/FS`。

不需要 GUI：

```powershell
cmake -B build -S . -DCS_BUILD_GUI=OFF -DOPENSSL_ROOT_DIR=D:\openssl -DOPENSSL_USE_STATIC_LIBS=TRUE
```

## Linux

```bash
sudo apt install build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
sudo cmake --install build
```
