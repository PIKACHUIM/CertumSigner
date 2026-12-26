package main

import (
	"fmt"
	"strings"
)

type textRow struct {
	key    string
	zh, en string
}

// 与原 gui_win.cpp 的 kTexts 保持一致。
var texts = []textRow{
	{"app.tag", "代码签名", "Code signing"},
	{"nav.local", "本地", "Local"},
	{"local.mode", "本地模式", "Local mode"},
	{"local.enter", "进入本地模式", "Use local mode"},
	{"local.title", "本地证书", "Local certificates"},
	{"local.store", "Windows 当前用户 · 个人证书库", "Windows · Current user · Personal"},
	{"local.hint", "启用和停用仅影响本工具。签名需要有效的 RSA 证书和关联私钥。", "Enable and disable apply only to this app. Signing requires a valid RSA certificate with a private key."},
	{"local.empty", "个人证书库为空，可导入 PFX、P12、CER 或 CRT 文件。", "No personal certificates. Import a PFX, P12, CER or CRT file."},
	{"local.import", "导入证书", "Import certificate"},
	{"local.filtered", "当前没有显示可用于签名的证书，可切换底部「显示非签名证书」查看其他证书。", "No signing certificates to show. Toggle “Show non-signing certificates” below."},
	{"local.showOther", "显示非签名证书", "Show non-signing certificates"},
	{"local.purposes", "证书用途", "Certificate purposes"},
	{"local.key", "关联私钥", "Associated private key"},
	{"local.public", "公钥算法", "Public-key algorithm"},
	{"local.other", "非签名证书", "Non-signing certificate"},
	{"local.any", "签名（未限制用途）", "Signing (no EKU restriction)"},
	{"local.importDetail", "Windows 会打开证书导入向导；可导入证书链，CA 证书会列出但不会用于签名。", "Windows opens its certificate import wizard. Certificate chains can be imported; CA certificates are listed but cannot sign."},
	{"local.details", "证书详情", "Certificate details"},
	{"local.org", "组织", "Organization"},
	{"local.unit", "部门", "Department"},
	{"local.country", "国家/地区", "Country/region"},
	{"local.description", "说明", "Description"},
	{"local.business", "业务类别", "Business category"},
	{"local.jurisdiction", "注册地", "Jurisdiction"},
	{"local.from", "生效时间", "Valid from"},
	{"local.until", "到期时间", "Valid until"},
	{"local.more", "更多字段", "More fields"},
	{"local.less", "收起", "Show less"},
	{"local.dn", "原始名称", "Full DN"},
	{"local.enable", "启用", "Enable"},
	{"local.disable", "停用", "Disable"},
	{"local.enabled", "已启用", "Enabled"},
	{"local.noKey", "无私钥", "No private key"},
	{"local.invalid", "不在有效期内", "Outside validity period"},
	{"set.allowExpiredSelection", "允许选择已过期的本地证书用于签名", "Allow selecting expired local certificates for signing"},
	{"local.expired", "已过期", "Expired"},
	{"local.readOnly", "仅查看", "View only"},
	{"local.remove", "从 Windows 个人证书库删除", "Delete from Windows Personal store"},
	{"local.warning", "删除会影响其他使用此证书的程序，无法在此撤销。请核对指纹，输入以下完整证书名后再确认。", "Other apps will lose access to this certificate. This cannot be undone here. Verify the fingerprint and enter the full certificate name below."},
	{"local.type", "输入完整证书名", "Enter the full certificate name"},
	{"local.deleted", "已从 Windows 个人证书库删除", "Deleted from Windows Personal store"},
	{"local.missing", "请在「本地」中选择已启用且带私钥的有效证书", "Select an enabled signing certificate in Local"},
	{"local.noProxy", "本地签名请直接选择时间戳服务，或关闭时间戳", "For local signing, choose a direct timestamp service or turn timestamping off"},
	{"tsa.manage", "管理", "Manage"},
	{"tsa.title", "管理时间戳服务", "Timestamp services"},
	{"tsa.new", "新增服务", "Add service"},
	{"tsa.url", "服务地址", "Service URL"},
	{"tsa.allow", "允许自定义时间（仅测试）", "Allow custom time (testing only)"},
	{"tsa.bad", "请填写不重复的名称和有效的 HTTP(S) 地址", "Use a unique name and a valid HTTP(S) URL"},
	{"tsa.remove", "删除此时间戳服务？若为默认服务，将恢复为 DigiCert。", "Delete this service? If selected, the default will revert to DigiCert."},
	{"tsa.off", "无时间戳", "No timestamp"},
	{"tsa.follow", "跟随设置", "Use settings"},
	{"tsa.time", "测试时间戳", "Test timestamp"},
	{"tsa.pickTime", "测试时间", "Test time"},
	{"tsa.untrusted", "不受信任", "Untrusted"},
	{"tsa.warning", "PikaTest 允许自定义时间，不能证明实际签署时间。仅限测试，请勿用于正式签名。", "PikaTest allows a custom time and cannot prove when a file was signed. For testing only. Do not use for production signatures."},
	{"tsa.accept", "我已知晓，仅用于测试", "I understand, use for testing"},
	{"tsa.current", "使用当前时间", "Use current time"},
	{"tsa.explain", "时间按服务端约定解释。指定时间仅供测试，不证明实际签署时间。本次任务结束后不保留。", "Time is interpreted by the service. A custom time is for testing, not proof of signing time. It applies only to this job."},
	{"tsa.invalid", "请输入有效日期时间，格式为 YYYY-MM-DD HH:mm:ss", "Enter a valid date and time: YYYY-MM-DD HH:mm:ss"},
	{"nav.sign", "签名", "Sign"},
	{"nav.keys", "凭据", "Credentials"},
	{"nav.settings", "设置", "Settings"},
	{"nav.log", "日志", "Log"},
	{"tool.lang", "切换语言", "Language"},
	{"tool.theme", "切换明暗", "Light / dark"},
	{"tool.logout", "退出登录", "Sign out"},
	{"common.show", "显示", "Show"},
	{"common.hide", "隐藏", "Hide"},
	{"common.collapse", "收起侧栏", "Collapse sidebar"},
	{"common.expand", "展开侧栏", "Expand sidebar"},

	{"login.title", "登录", "Sign in"},
	{"login.modeTitle", "登录模式", "Sign-in mode"},
	{"login.modeDesc", "使用平台账号与 API Key，云端私钥签名", "Use your platform account and API key with a cloud-hosted key"},
	{"login.selected", "已选择", "Selected"},
	{"local.modeDesc", "使用 Windows 个人证书，在本机完成签名", "Sign on this PC with your Windows personal certificates"},
	{"local.featureManage", "管理个人证书", "Manage personal certificates"},
	{"local.featureSign", "本地私钥签名", "Sign with a local private key"},
	{"local.featureReady", "自动保存选择", "Remember the selected mode"},
	{"login.sub", "用平台账号登录，选择或新建一把 API Key", "Sign in to pick or create an API key"},
	{"login.server", "平台地址（如 https://xxx.workers.dev）", "Server URL (e.g. https://xxx.workers.dev)"},
	{"login.user", "邮箱", "Email"},
	{"login.pass", "登录密码", "Password"},
	{"login.submit", "登录", "Sign in"},
	{"login.busy", "登录中…", "Signing in…"},
	{"login.hint", "Key 会保存在本机，下次启动直接进入签名页。", "Your key is stored locally; next launch skips this page."},
	{"login.empty", "请填写平台地址、邮箱和密码", "Server, email and password are required"},
	{"login.captcha", "验证码", "Verification code"},
	{"login.captchaPlaceholder", "4 位数字", "4 digits"},
	{"login.captchaRefresh", "换一张", "New code"},

	{"keys.title", "密钥管理", "API keys"},
	{"keys.sub", "与平台实时同步；明文只存在本机，平台只存 SHA-256",
		"Synced with the platform; the secret lives only here, the platform keeps a SHA-256"},
	{"keys.use", "使用", "Use"},
	{"keys.empty", "平台上还没有 Key，先在下面新建一把", "No keys on the platform yet — create one below"},
	{"keys.newTitle", "新建密钥", "Create a new key"},
	{"keys.name", "名称", "Name"},
	{"keys.namePlaceholder", "例如 laptop", "e.g. laptop"},
	{"keys.cred", "证书凭据", "Certificate"},
	{"keys.create", "新建并保存到本机", "Create and keep locally"},
	{"keys.reissue", "换发新值", "Rotate"},
	{"keys.del", "删除", "Delete"},
	{"keys.sync", "同步", "Sync"},
	{"keys.local", "本机已保存", "Saved locally"},
	{"keys.remote", "仅平台", "Platform only"},
	{"keys.orphan", "平台已删除", "Gone on platform"},
	{"keys.disabled", "已停用", "Disabled"},
	{"keys.using", "当前使用", "In use"},
	{"keys.countLocal", "本机保存 %d 把", "%d saved locally"},
	{"keys.confirmUseRotate", "本机没有这把 Key 的明文，使用会换发新值，其他设备上的旧值立即失效。继续？",
		"No local secret for this key. Using it rotates the secret and breaks other devices. Continue?"},
	{"keys.confirmDelete", "删除后这把 Key 立即失效，所有设备都无法再用它签名。继续？",
		"Deleting revokes the key everywhere immediately. Continue?"},
	{"keys.confirmDeleteLocal", "这把 Key 在平台上已经不存在，只删除本机保存的副本？",
		"This key is gone on the platform. Remove the local copy?"},
	{"keys.confirmReissue", "换发新值后，其他设备上的旧 Key 立即失效。继续？",
		"Rotating invalidates the old secret on every other device. Continue?"},
	{"keys.created", "已创建并保存到本机", "Created and saved on this machine"},
	{"keys.used", "已切换到这把 Key", "Switched to this key"},
	{"keys.reissued", "已换发新值并保存到本机", "Rotated; the new secret is saved locally"},
	{"keys.deleted", "已删除平台上的 Key", "Deleted on the platform"},
	{"keys.localDeleted", "已删除本机副本", "Local copy removed"},
	{"keys.synced", "已与平台同步", "Synced with the platform"},
	{"keys.needLogin", "未登录平台，点「同步」先登录", "Not signed in — press Sync to sign in"},
	{"keys.sessionExpired", "会话已过期，点「同步」重新登录", "Session expired — press Sync to sign in again"},
	{"keys.busy", "正在同步平台 Key…", "Syncing keys…"},
	{"keys.rotateBusy", "正在换发新值…", "Rotating the secret…"},
	{"keys.deleteBusy", "正在删除平台上的 Key…", "Deleting the key…"},
	{"keys.defaultName", "桌面端", "desktop"},
	{"keys.noCred", "暂无可用证书", "No certificate"},
	{"keys.refreshCreds", "刷新证书", "Reload"},
	{"keys.credCount", "可用 %d 张", "%d available"},
	{"keys.credRevoked", "证书未分配", "Cert unassigned"},
	{"keys.credRevokedHint", "这把 Key 绑定的证书已不再分配给你，请让管理员重新分配或删除后重建",
		"This key's certificate is no longer assigned to you — ask the admin to reassign or recreate it"},
	{"keys.current", "当前使用", "In use"},
	{"keys.revealed", "新的 API Key", "Your new API key"},
	{"keys.revealedBody", "已保存到本机；旧值立即失效，请在其他设备上重新换发。",
		"Saved on this machine. The old secret no longer works — rotate again on your other devices."},

	{"sign.title", "文件签名", "Sign files"},
	{"sign.sub", "拖入文件或点击上传，批量签名后写回原文件", "Drop files or click to upload, then sign the whole batch"},
	{"sign.drop", "拖拽文件到这里，或点击上传", "Drop files here, or click to upload"},
	{"sign.dropHint", "支持 PE / Office / PDF / JAR / APK / .ko / .cat / RPM / DEB / AppImage 等，可一次添加多个",
		"PE / Office / PDF / JAR / APK / .ko / .cat / RPM / DEB / AppImage and more; add multiple at once"},
	{"sign.dropHintDetached", "摘要签名已开启：可选择任意类型文件（输出 .p7s / .sig / .cat）",
		"Digest signing is on: any file type can be selected (.p7s / .sig / .cat output)"},
	{"sign.dropMore", "拖拽文件到这里可继续添加到队列", "Drop more files here to add them to the queue"},
	{"sign.queue", "待签名", "Queue"},
	{"sign.add", "添加", "Add"},
	{"sign.addFile", "添加文件", "Add"},
	{"sign.addDir", "添加目录", "Dir"},
	{"sign.genCat", "生成 CAT", "CAT"},
	{"sign.catPickTitle", "选择要生成 CAT 的文件", "Choose files for the catalog"},
	{"sign.catCreated", "已生成 CAT：%s", "Catalog created: %s"},
	{"sign.catFailed", "生成 CAT 失败", "Failed to create catalog"},
	{"sign.remove", "移除", "Del"},
	{"sign.clear", "清空", "Clr"},
	{"sign.start", "开始签名", "Sign all"},
	{"sign.verify", "验证签名", "Verify"},
	{"sign.empty", "还没有文件", "No files yet"},
	{"st.wait", "等待", "Queued"},
	{"st.work", "签名中", "Signing"},
	{"st.scan", "查杀中", "Scanning"},
	{"st.ok", "成功", "Signed"},
	{"st.fail", "失败", "Failed"},
	{"st.skip", "已跳过", "Skipped"},
	{"sign.done", "完成：%d 成功，%d 失败", "Done: %d signed, %d failed"},
	{"sign.busy", "签名中…", "Signing…"},
	{"sign.scanning", "病毒查杀中…", "Scanning for malware…"},
	{"sign.pickFirst", "请先添加文件", "Add a file first"},
	{"sign.log", "日志", "Log"},
	{"sign.logClear", "清空", "Clear"},
	{"sign.skipSigned", "跳过已有", "Skip"},
	{"sign.detached", "摘要签名", "Dig."},
	{"sign.fmtP7s", ".p7s", ".p7s"},
	{"sign.fmtSig", ".sig", ".sig"},
	{"sign.fmtCat", ".cat", ".cat"},
	{"sign.detachedHint", "为每个文件单独生成摘要签名文件，不修改原文件；下方可多选输出格式：.p7s 为 CMS 摘要签名，.sig 为 OpenPGP 摘要签名，.cat 为单文件目录签名。",
		"Create a separate digest signature file for each file without changing it. Pick one or more outputs below: .p7s is a detached CMS digest signature, .sig is a detached OpenPGP digest signature, .cat is a signed single-file catalog."},
	{"sign.skipSignedHint", "文件里已经有有效签名时直接跳过，避免重复签名。",
		"Skip files that already contain a valid signature."},
	{"sign.backupHint", "在写回或覆盖前，把原文件另存为同名的 .orig 备份文件。",
		"Keep a copy of the original file as .orig before writing or overwriting."},
	{"sign.detachP7sHint", "输出 <文件>.p7s：CMS 摘要签名，适用于 X.509 / 云端 / 代理凭据。",
		"Output <file>.p7s: detached CMS digest signature for X.509 / cloud / proxy credentials."},
	{"sign.detachSigHint", "输出 <文件>.sig：OpenPGP 摘要签名，仅 OpenPGP 凭据可用。",
		"Output <file>.sig: detached OpenPGP digest signature, available only for OpenPGP credentials."},
	{"sign.detachCatHint", "输出 <文件>.cat：只包含该文件的签名目录，原文件保持不变。",
		"Output <file>.cat: a signed catalog containing only this file; the original stays unchanged."},
	{"sign.cert", "签名证书", "Signing certificate"},
	{"sign.noCert", "请选择证书", "Select a certificate"},
	{"sign.driverCross", "驱动交叉", "Cross"},
	{"sign.driverCrossHint", "在 PE / .cat 的证书链中内置 Microsoft 交叉证书；仅驱动交叉 CA 签发的证书可用。",
		"Embed the Microsoft cross certificate in the PE / .cat chain; available only for certificates issued under a driver cross-signing CA."},
	{"sign.ready", "就绪", "Ready"},
	{"sign.valid", "签名有效", "Signature valid"},
	{"sign.invalid", "签名无效", "Signature invalid"},
	{"sign.noFile", "请先在列表里选择文件", "Select a file in the list first"},
	{"sign.cross", "交叉签名", "Cross-signed"},

	{"log.title", "签名历史", "Sign history"},
	{"log.sub", "签名、校验与时间戳的完整输出都记在这里", "Everything the signer and verifier print"},
	{"log.empty", "还没有日志", "Nothing logged yet"},

	{"details.title", "文件详情", "File details"},
	{"details.certTitle", "签名证书", "Signature certificate"},
	{"details.close", "关闭", "Close"},
	{"details.path", "文件路径", "Path"},
	{"details.size", "文件大小", "Size"},
	{"details.status", "签名状态", "Status"},
	{"details.error", "失败原因", "Failure reason"},
	{"details.verify", "校验结果", "Verification"},
	{"details.notVerified", "尚未校验", "Not verified"},
	{"details.digests", "摘要算法", "Digest algorithms"},
	{"details.cross", "交叉签名", "Cross-signed"},
	{"details.subject", "证书主题", "Subject"},
	{"details.issuer", "颁发者", "Issuer"},
	{"details.serial", "序列号", "Serial"},
	{"details.validity", "有效期", "Validity"},
	{"details.fingerprint", "SHA-256 指纹", "SHA-256 fingerprint"},
	{"details.nested", "嵌套签名", "Nested"},
	{"details.timestamp", "时间戳", "Timestamp"},
	{"details.hash", "签名哈希", "Signature hash"},
	{"details.algorithm", "签名算法", "Algorithm"},
	{"details.notSigned", "文件里没有 Authenticode 签名", "No Authenticode signature in this file"},
	{"details.catalogSigned", "校验通过，但文件没有内嵌签名（多为系统目录签名）",
		"Verified, but the file has no embedded signature (usually catalog-signed)"},
	{"details.yes", "有", "Yes"},
	{"details.no", "无", "No"},
	{"details.hint", "双击文件可打开系统「属性 - 数字签名」", "Double-click a file to open Properties - Digital Signatures"},
	{"details.scroll", "滚轮或 ↑↓ 查看更多", "Scroll or press ↑↓ for more"},

	{"set.title", "系统设置", "Settings"},
	{"set.sub", "连接、签名选项与界面偏好都保存在本机", "Connection, signing options and appearance are stored locally"},
	{"set.conn", "连接", "Connection"},
	{"set.server", "平台地址", "Server URL"},
	{"set.key", "API Key", "API Key"},
	{"set.account", "当前账号", "Account"},
	{"set.keyName", "当前 Key", "Current key"},
	{"set.signing", "签名选项", "Signing"},
	{"set.algo", "摘要算法（可多选）", "Digest (pick one or more)"},
	{"set.ts", "时间戳服务", "Timestamp server"},
	{"set.tsOn", "添加时间戳", "Add timestamp"},
	{"set.backup", "备份源文件", "Backup"},
	{"set.tsHint", "直连失败会自动改走 Worker 的 /v1/timestamp 代理；也可以直接勾选「使用 Worker 时间戳代理」",
		"Falls back to the Worker /v1/timestamp proxy if direct access fails; tick the proxy box to always use it"},
	{"set.ui", "界面", "Appearance"},
	{"set.lang", "语言", "Language"},
	{"set.theme", "主题", "Theme"},
	{"set.mode", "外观", "Mode"},
	{"set.font", "字体", "Font"},
	{"font.sarasa", "更纱黑体", "Sarasa Gothic"},
	{"font.maple", "Maple Mono CN", "Maple Mono CN"},
	{"font.system", "系统默认", "System default"},
	{"theme.minimal", "简约", "Minimal"},
	{"theme.executive", "商务", "Executive"},
	{"theme.tech", "科技", "Tech"},
	{"theme.gold", "黑金", "Gold"},
	{"theme.cute", "清新", "Cute"},
	{"theme.glass", "玻璃", "Glass"},
	{"set.transparent", "透明模式", "Transparent mode"},
	{"set.transparentHint", "毛玻璃透明窗口，可搭配自定义背景图片", "Frosted transparent window, with optional custom background image"},
	{"set.bgImage", "背景图片", "Background image"},
	{"set.bgPick", "选择图片", "Choose image"},
	{"set.bgClear", "清除", "Clear"},
	{"set.bgNone", "未选择图片", "No image selected"},
	{"set.bgPickTitle", "选择背景图片", "Choose background image"},
	{"set.bgImages", "图片", "Images"},
	{"set.auto", "跟随系统", "System"},
	{"set.dark", "暗色", "Dark"},
	{"set.light", "亮色", "Light"},
	{"set.about", "关于", "About"},
	{"set.license", "软件许可", "License"},
	{"set.project", "项目地址", "Project"},
	{"set.relogin", "重新登录", "Sign in again"},
	{"set.saved", "已保存", "Saved"},
	{"update.check", "检查更新", "Check for updates"},
	{"update.checking", "正在检查更新…", "Checking for updates…"},
	{"update.latest", "当前已是最新版本", "You are up to date"},
	{"update.failed", "更新失败", "Update failed"},
	{"update.available", "发现新版本", "New version available"},
	{"update.rebuild", "重新发布", "Re-released"},
	{"update.notes", "更新内容", "What's new"},
	{"update.download", "下载并更新", "Download and update"},
	{"update.downloading", "正在下载更新… %d%%", "Downloading update… %d%%"},
	{"update.preparing", "正在准备更新…", "Preparing update…"},
	{"update.retry", "重试", "Retry"},
	{"update.portableHint", "将替换当前单文件程序并自动重启", "Replaces this portable executable and restarts automatically"},
	{"update.installerHint", "将下载安装包并自动覆盖安装，完成后重新启动", "Downloads the installer, installs the update, and restarts automatically"},
	{"common.unlimited", "不限", "Unlimited"},
	{"keys.perDay", " 次/天", " / day"},
	{"keys.totalQuota", "总限额", "Total limit"},

	{"lic.title", "软件许可", "License"},
	{"lic.sub", "本程序以 AGPL-3.0 许可发布，许可全文与源码地址见下方",
		"Released under AGPL-3.0 — full text and source links below"},
	{"lic.docTitle", "AGPL-3.0 许可证", "AGPL-3.0 License"},
	{"lic.back", "返回设置", "Back to settings"},
	{"lic.readonly", "只读", "Read only"},

	{"err.badCredentials", "邮箱或密码错误", "Wrong email or password"},
	{"err.tooMany", "尝试次数过多，请稍后再试", "Too many attempts, try again later"},
	{"err.expired", "登录已过期，请重新登录", "Session expired, please sign in again"},
	{"err.account", "账号已停用或已过期", "Account disabled or expired"},
	{"err.credRequired", "请选择证书凭据", "Pick a certificate"},
	{"err.credAssigned", "这套证书没有分配给你", "That certificate is not assigned to you"},
	{"err.keyMissing", "找不到该 Key", "Key not found"},
	{"err.keyDisabled", "该 Key 已停用", "That key is disabled"},
	{"err.missing", "请把信息填写完整", "Please fill in every field"},
	{"err.network", "连接失败：", "Connection failed: "},
	{"err.oldServer", "服务端缺少客户端登录接口，请先升级 Worker", "Server is missing the client API — upgrade the Worker"},
	{"err.server", "服务端错误：", "Server error: "},

	// 界面补充（原 Win32 用的是系统 MessageBox 按钮与默认提示）
	{"dialog.ok", "确定", "OK"},
	{"dialog.cancel", "取消", "Cancel"},

	// 2.0 新功能
	{"set.tsProxy", "使用 Worker 时间戳代理", "Use Worker timestamp proxy"},
	{"set.tsTest", "测速", "Speed test"},
	{"set.tsTesting", "测速中…", "Testing…"},
	{"set.tsFail", "测速失败", "Test failed"},
	{"set.reloginConfirm", "重新登录会清除当前会话和已选 Key（本机保存的密钥仍保留）。继续？",
		"Signing in again clears the current session and selected key (locally saved keys are kept). Continue?"},
	{"set.aboutDesc", "云端代码签名客户端：私钥始终保存在 Certum 云端，本机只发送摘要；支持 PE、JAR、APK、PDF、Office、.cat、.ko 等多种格式。",
		"Cloud code-signing client: the private key stays in Certum's cloud and only digests leave this machine. Supports PE, JAR, APK, PDF, Office, .cat, .ko and more."},
	{"set.aboutFeatures", "支持 PE / JAR / APK / PDF / Office / .cat / .ko / RPM / DEB / AppImage / Flatpak 签名；支持摘要签名、驱动交叉签名、RFC3161 时间戳、VirusTotal / MetaDefender 查杀、多算法摘要与批量队列；API Key 明文只保存在本机，平台只保存 SHA-256 哈希。",
		"Signs PE / JAR / APK / PDF / Office / .cat / .ko / RPM / DEB / AppImage / Flatpak, with digest signing and driver cross-signing, RFC3161 timestamps, VirusTotal / MetaDefender scans, multiple digests and batch queues. API key secrets stay on this machine; the platform only stores SHA-256 hashes."},
	{"set.password", "账号密码", "Account password"},
	{"set.rememberPassword", "记住密码（保存到本机配置）", "Remember password (saved in local config)"},
	{"set.ignoreUsage", "无视证书签名类型限制（可能产生无效签名）", "Ignore certificate type limits (may produce invalid signatures)"},
	{"set.userQuota", "账户额度", "Account quota"},
	{"set.credQuota", "证书额度", "Certificate quota"},
	{"login.remember", "记住密码", "Remember password"},

	{"keys.usage", "类型", "Type"},
	{"keys.certType", "证书类型", "Certificate type"},
	{"keys.supported", "支持格式", "Supported formats"},
	{"keys.currentCert", "当前证书", "Current certificate"},
	{"keys.passwordTitle", "输入账号密码", "Enter account password"},
	{"keys.passwordBody", "新建或换发密钥前需要验证账号密码。", "Enter your account password to create or rotate a key."},
	{"keys.passwordBodyReveal", "换发新值或切换密钥前需要验证账号密码，旧值会立即失效。",
		"Enter your account password to rotate or switch keys; the old secret stops working immediately."},
	{"keys.password", "账号密码", "Account password"},
	{"keys.rememberPassword", "记住密码（保存到本机配置）", "Remember password (saved in local config)"},
	{"keys.forget", "忘记本机密钥", "Forget local key"},
	{"keys.confirmForget", "忘记后本机不再保存这把 Key 的明文，需要重新输入密码换发才能再次使用。继续？",
		"This machine will no longer keep the secret for this key; you must enter your password to rotate it before using it again. Continue?"},
	{"keys.forgotten", "已忘记本机保存的密钥", "Local key forgotten"},
	{"keys.notLocal", "本机没有保存这把 Key 的明文", "No local copy of this key"},
	{"keys.switchTitle", "切换密钥", "Switch key"},
	{"keys.switchAsk", "切换前是否忘记之前保存的密钥？", "Forget the previously saved key before switching?"},
	{"keys.switchForget", "忘记旧密钥并切换", "Forget old key and switch"},
	{"keys.switchKeep", "保留旧密钥并切换", "Keep old key and switch"},
	{"keys.switchCancel", "取消", "Cancel"},
	{"quota.used", "已用 %d / 总计 %d / 可用 %d", "Used %d / %d total / %d left"},
	{"quota.unlimited", "已用 %d / 不限", "Used %d / unlimited"},
	{"quota.daily", "每日", "Daily"},
	{"quota.total", "累计", "Total"},
	{"quota.compact", "已用 %d/%d · 可用 %d", "Used %d/%d · %d left"},
	{"usage.code", "代码签名", "Code signing"},
	{"usage.document", "文档签名", "Document signing"},
	{"usage.digest", "摘要签名 / 安装包", "Digest signing / packages"},
	{"usage.kernel", "内核模块", "Kernel module"},
	{"usage.unknown", "未知用途", "Unknown usage"},
	{"sign.usageFiltered", "%d 个文件与当前证书类型不匹配，已忽略", "%d files do not match the current certificate type and were ignored"},
	{"err.badPassword", "账号密码不正确", "Wrong account password"},
	{"err.passwordRequired", "请输入账号密码", "Account password is required"},
}

var zhTexts = map[string]string{}
var enTexts = map[string]string{}

func init() {
	for _, row := range texts {
		zhTexts[row.key] = row.zh
		enTexts[row.key] = row.en
	}
}

// licenseNotice 与原 gui_win.cpp 的 kLicenseNoticeText 一致。
const licenseNotice = "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\r\n" +
	"\r\n" +
	"Copyright (C) 2026 pikachuren\r\n" +
	"\r\n" +
	"This program is free software: you can redistribute it and/or modify it\r\n" +
	"under the terms of the GNU Affero General Public License as published by\r\n" +
	"the Free Software Foundation, either version 3 of the License, or (at your\r\n" +
	"option) any later version.\r\n" +
	"\r\n" +
	"This program is distributed in the hope that it will be useful, but WITHOUT\r\n" +
	"ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or\r\n" +
	"FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Affero General Public\r\n" +
	"License for more details.\r\n" +
	"\r\n" +
	"You should have received a copy of the GNU Affero General Public License\r\n" +
	"along with this program.  If not, see <https://www.gnu.org/licenses/>.\r\n" +
	"\r\n" +
	"许可证全文（official license text）\r\n" +
	"https://www.gnu.org/licenses/agpl-3.0.txt\r\n" +
	"\r\n" +
	"源代码（AGPL 第 13 条要求的 Corresponding Source）\r\n" +
	"https://github.com/PIKACHUIM/CertumSigner\r\n"

func trIn(lang, key string) string {
	if table, ok := langTables[lang]; ok {
		if v, ok := table[key]; ok {
			return v
		}
	}
	if v, ok := enTexts[key]; ok {
		return v
	}
	if v, ok := zhTexts[key]; ok {
		return v
	}
	return key
}

func trfIn(lang, key string, args ...any) string {
	return fmt.Sprintf(trIn(lang, key), args...)
}

// 支持 README 列出的 12 种语言。
type langDef struct {
	code, label string
}

var supportedLangs = []langDef{
	{"zh", "简体中文"},
	{"zh-TW", "繁體中文"},
	{"en", "English"},
	{"ja", "日本語"},
	{"ko", "한국어"},
	{"fr", "Français"},
	{"de", "Deutsch"},
	{"es", "Español"},
	{"it", "Italiano"},
	{"pt", "Português"},
	{"ru", "Русский"},
	{"pl", "Polski"},
}

var langTables = map[string]map[string]string{}

func validLang(code string) bool {
	for _, l := range supportedLangs {
		if l.code == code {
			return true
		}
	}
	return false
}

// parseLang 解析 "key=text" 每行一条的翻译表。
func parseLang(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.IndexByte(line, '=')
		if i <= 0 {
			continue
		}
		out[strings.TrimSpace(line[:i])] = line[i+1:]
	}
	return out
}

func init() {
	langTables["zh"] = zhTexts
	langTables["en"] = enTexts
	for code, raw := range rawTranslations {
		langTables[code] = parseLang(raw)
	}
}

var rawTranslations = map[string]string{
	"zh-TW": zhTWRaw,
	"ja":    jaRaw,
	"ko":    koRaw,
	"fr":    frRaw,
	"de":    deRaw,
	"es":    esRaw,
	"it":    itRaw,
	"pt":    ptRaw,
	"ru":    ruRaw,
	"pl":    plRaw,
}
