# CertumSigner 客户端（nsgo 图形界面）

用 [nsgo](https://nsgo.dev/)（Go + 原生控件）重写的图形界面。签名、验签、配置读写、联网登录 / Key 管理 / 签名队列 / 文件详情等逻辑仍由原来的 C++ 核心完成，Go 只负责界面和交互。

## 结构

```
client-go/
├── main.go        应用状态、轮询 C++ 快照、命令调用、事件处理
├── pages.go       侧边栏、登录页、凭据（Key）页
├── pages2.go      签名页、日志页、设置页、许可页、toast
├── dialogs.go     确认框、明文提示框、文件详情对话框
├── widgets.go     自绘按钮 / 输入框 / 卡片 / 标签等组件
├── i18n.go        中英文文案（与原界面一致）
├── theme.go       明暗两套调色板
├── app_test.go    基于模拟 Worker 的端到端界面测试
└── corelib/       C ABI 动态库加载与类型
    ├── corelib.go / loader_windows.go / loader_linux.go
    ├── types.go
    ├── nsgo-natives.yaml
    └── lib/       构建脚本生成的 certumcore.dll / libcertumcore.so
```

C++ 侧对应改动：

- `client/src/capi.h`、`client/src/capi.cpp`：导出 `cs_call`、`cs_snapshot`、`cs_free`、`cs_set_config_dir`，把原 `gui_win.cpp` 里的登录、Key 管理、签名队列、校验、文件详情逻辑原样搬入核心。
- `client/CMakeLists.txt`：新增共享库目标 `certumcore`（`CS_BUILD_CAPI`，默认 ON），原 `certumsigner` CLI / 旧 GUI 目标保持不变。
- `client/src/util.h`、`util.cpp`：新增 `set_config_dir_override()`，用于便携运行与测试隔离（环境变量 `CERTUM_SIGNER_CONFIG_DIR`）。

## 构建

### 1. 构建 C++ 核心动态库

Windows（需要 MSVC、CMake、vcpkg 的 OpenSSL 与 zlib）：

```powershell
vcpkg install openssl:x64-windows-static-md zlib:x64-windows-static-md
cmake -B build-capi -S client -A x64 `
  -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake `
  -DVCPKG_TARGET_TRIPLET=x64-windows-static-md -DCS_BUILD_GUI=OFF
cmake --build build-capi --config Release --target certumcore --parallel
./client-go/scripts/build-core.ps1   # 复制 DLL 到 corelib/lib/windows-x64 并写入 SHA-256
```

Linux：

```bash
sudo apt install build-essential cmake libssl-dev libcurl4-openssl-dev zlib1g-dev
cmake -B build-capi -S client -DCMAKE_BUILD_TYPE=Release -DCS_BUILD_GUI=OFF
cmake --build build-capi --target certumcore --parallel
./client-go/scripts/build-core.sh    # 复制 .so 到 corelib/lib/linux-<arch> 并写入 SHA-256
```

### 2. 构建并运行界面

需要 Go 1.27.5+ 与 nsgo（`go install github.com/nsgo-dev/nsgo/cmd/nsgo@latest`）：

```bash
cd client-go
nsgo dev                              # 本机调试（热重载）
nsgo test ./...                       # 无窗口测试
nsgo build -target windows_x64        # 产物在 dist/
```

开发时 `corelib` 会依次查找：环境变量 `CERTUMCORE_LIB`、可执行文件同目录、包目录 `lib/<os>-<arch>/`、仓库 `build-capi/`；打包后 `nsgo-natives.yaml` 会把动态库放到可执行文件旁。设置 `CERTUM_SIGNER_CONFIG_DIR` 可把配置文件隔离到指定目录。

## 界面功能

- 登录：平台地址 / 邮箱 / 密码，回车提交，错误提示本地化；平台开启登录验证码时显示图形验证码并支持点击刷新，可选记住密码。
- 凭据：与平台同步 Key 列表、本机保存状态 / 当前使用 / 平台已删除 / 证书未分配标签，使用（无本机明文时确认换发）、换发、删除、同步、刷新证书，新建 Key（名称 + 证书下拉）。
- 签名：拖放或点击上传、队列增删清空、生成 CAT（多选文件生成 .cat 并加入队列）、跳过已有签名、分离式签名（可多选 .p7s / .sig / .cat）、开始签名（查杀中 / 签名中 / 成功 / 失败 / 已跳过状态与进度条动画）、验证签名、文件详情（摘要哈希、签名链信息、双击打开系统属性）、toast 提示。
- 日志：完整输出、清空。
- 设置：服务器地址、API Key 显示/隐藏、账号与当前 Key、摘要算法多选、时间戳开关与内置 TSA 下拉、备份原文件、语言 / 主题 / 字体（更纱黑体、Maple Mono CN、系统默认）、软件许可页、项目地址、重新登录。
- 支持从命令行传入文件、中英文切换、跟随系统 / 明暗主题。
- 界面为中性桌面工具风格：可折叠侧边栏（展开显示图标+名称，折叠后显示图标+两字简写）+ 顶栏页面操作、浅灰底白色卡片、蓝色主操作；应用图标复用仓库 docs/assets/logo.svg 渲染的 assets/Icon.png，窗口内 Logo 与 exe 图标一致。
- 分离式签名（.p7s / .sig / .cat）不限制文件类型：勾选后隐藏跳过已有 / 备份原文件 / 驱动交叉选项，可选择可多选的输出格式；各项选项旁有信息图标说明。严格模式下 `.cat` 目录签名的病毒查杀针对目录里记录的原始文件，而不是 `.cat` 本身。
- 生成 CAT：工具栏「生成 CAT」可多选文件生成未签名目录（SHA-256 成员摘要、区分 PE 与通用文件），自动加入签名队列，并在本机记录原始文件路径供严格模式查杀核对。

## 界面交互补充

- 签名页：拖拽区与文件队列合并为同一面板——无文件时显示拖拽提示，有文件时显示列表与队列；两种状态都支持拖入文件继续添加。
- 凭据页：右上角「新建密钥」按钮打开弹窗选择名称与证书；当前使用的 Key 会自动选中。
- 日志页：跟随亮色 / 暗色主题。
- 设置页：连接、签名选项、界面、关于四组卡片双列布局。
- 多语言：支持简体中文、繁體中文、English、日本語、한국어、Français、Deutsch、Español、Italiano、Português、Русский、Polski 共 12 种（`lang_*.go`，测试会校验每条文案均有翻译）。
- 侧边栏默认收起；展开/收起状态写入配置文件 `sidebar_collapsed` 并在下次启动恢复。
- 签名列表工具条提供「添加文件」「添加目录」按钮，可直接选择文件或整个目录递归加入队列。
