package main

import (
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"

	"github.com/PIKACHUIM/CertumSigner/client-go/corelib"
)

// App 持有界面信号与对 C++ 核心的命令调用。
type App struct {
	cx *core.Scope

	state *core.Signal[*corelib.State]

	// 登录页输入
	loginServer   *core.Signal[string]
	loginUser     *core.Signal[string]
	loginPass     *core.Signal[string]
	loginCaptcha  *core.Signal[string]
	loginRemember *core.Signal[bool]
	loginMode     *core.Signal[string]

	// 设置页输入
	setServer   *core.Signal[string]
	setKey      *core.Signal[string]
	setPassword *core.Signal[string]
	showKey     *core.Signal[bool]
	savedNote   *core.Signal[bool]

	// 密钥页
	keyName     *core.Signal[string]
	keyPassword *core.Signal[string]
	keyRemember *core.Signal[bool]
	credIndex   *core.Signal[int]
	selectedKey *core.Signal[string]

	// 密码确认弹窗（新建/换发/切换密钥）
	passOpen     *core.Signal[bool]
	passTitle    *core.Signal[string]
	passBody     *core.Signal[string]
	passValue    *core.Signal[string]
	passRemember *core.Signal[bool]
	passAction   func(pwd string, remember bool)

	// 切换密钥时询问是否忘记旧密钥
	switchOpen   *core.Signal[bool]
	switchTarget *core.Signal[string]

	// 签名页
	selectedFile   *core.Signal[int]
	personalCerts  *core.Signal[[]personalCert]
	selectedCert   *core.Signal[string]
	showOtherCerts *core.Signal[bool]
	certBusy       *core.Signal[bool]
	certError      *core.Signal[string]
	deleteTarget   *core.Signal[personalCert]
	deleteName     *core.Signal[string]

	// 时间戳服务和单次测试时间
	tsaChoice                   *core.Signal[string]
	tsaWarning                  *core.Signal[bool]
	acceptTSA                   func()
	tsaEdit                     *core.Signal[string]
	tsaName                     *core.Signal[string]
	tsaURL                      *core.Signal[string]
	tsaPicked                   *core.Signal[time.Time]
	tsaError                    *core.Signal[string]
	tsaOpen, tsaAllow, timeOpen *core.Signal[bool]

	// 软件更新
	upd        *core.Signal[updateState]
	updateOpen *core.Signal[bool]

	// 确认对话框
	confirmOpen   *core.Signal[bool]
	confirmBody   *core.Signal[string]
	confirmAction func()

	// 信息对话框（新建 / 换发 Key 的明文提示）
	infoOpen *core.Signal[bool]
	infoBody *core.Signal[string]

	// 文件详情对话框
	detailsOpen      *core.Signal[bool]
	detailsCertFirst *core.Signal[bool]
	detailsData      *core.Signal[*corelib.Details]

	// toast
	toastText *core.Signal[string]
	toastOK   *core.Signal[bool]
	toastSeq  int

	// 签名进度条动画相位
	busyPhase *core.Signal[int]

	// 侧边栏展开/折叠
	sidebarOpen *core.Signal[bool]

	// 新建 Key 弹窗
	keyDialogOpen *core.Signal[bool]

	// 签名历史展开的条目 ID
	expandedHistory *core.Signal[string]

	lastServer      string
	lastKey         string
	lastDark        int
	lastActiveKey   string
	lastProbeKey    string
	sidebarSynced   bool
	lastClickedPath string
	lastClickedAt   time.Time
	polling         bool
	captchaSVG      string
	captchaParsed   *core.SVG
	bgPath          string
	bgMod           time.Time
	bgData          []byte
	lastGlass       int
	sarasaFont      string
	mapleFont       string
}

var gApp *App
var bootErr error

func main() {
	bootErr = corelib.Start()
	nsgo.Run(func(cx *core.Scope) core.Node { return appRoot(cx, os.Args[1:]) },
		nsgo.WindowSize(1280, 740),
		nsgo.WindowConstraints(core.WindowConstraints{MinWidth: 1280, MinHeight: 740}),
		// 先以系统材质开窗，设置里的透明模式开启时才能实时切到毛玻璃
		nsgo.WindowMaterial(core.WindowMaterialAcrylic),
	)
}

// 测试挂载时不将测试运行器的参数作为待签名文件。
func Root(cx *core.Scope) core.Node { return appRoot(cx, nil) }

func appRoot(cx *core.Scope, args []string) core.Node {
	a := &App{cx: cx}
	gApp = a
	a.sarasaFont = "Sarasa Gothic SC"
	a.mapleFont = "Maple Mono NF CN"
	if names, err := cx.RegisterFont(sarasaFontData); err == nil && len(names) > 0 {
		a.sarasaFont = names[0]
	}
	if names, err := cx.RegisterFont(mapleFontData); err == nil && len(names) > 0 {
		a.mapleFont = names[0]
	}
	empty := &corelib.State{}
	a.state = core.NewSignal(cx, empty)
	a.loginServer = core.NewSignal(cx, "")
	a.loginUser = core.NewSignal(cx, "")
	a.loginPass = core.NewSignal(cx, "")
	a.loginCaptcha = core.NewSignal(cx, "")
	a.loginRemember = core.NewSignal(cx, false)
	a.loginMode = core.NewSignal(cx, "login")
	a.setServer = core.NewSignal(cx, "")
	a.setKey = core.NewSignal(cx, "")
	a.setPassword = core.NewSignal(cx, "")
	a.showKey = core.NewSignal(cx, false)
	a.savedNote = core.NewSignal(cx, false)
	a.keyName = core.NewSignal(cx, "")
	a.keyPassword = core.NewSignal(cx, "")
	a.keyRemember = core.NewSignal(cx, false)
	a.credIndex = core.NewSignal(cx, 0)
	a.selectedKey = core.NewSignal(cx, "")
	a.passOpen = core.NewSignal(cx, false)
	a.passTitle = core.NewSignal(cx, "")
	a.passBody = core.NewSignal(cx, "")
	a.passValue = core.NewSignal(cx, "")
	a.passRemember = core.NewSignal(cx, false)
	a.switchOpen = core.NewSignal(cx, false)
	a.switchTarget = core.NewSignal(cx, "")
	a.selectedFile = core.NewSignal(cx, -1)
	a.personalCerts = core.NewSignalFunc[[]personalCert](cx, nil, slices.Equal[[]personalCert])
	a.selectedCert = core.NewSignal(cx, "")
	a.showOtherCerts = core.NewSignal(cx, false)
	a.certBusy = core.NewSignal(cx, false)
	a.certError = core.NewSignal(cx, "")
	a.deleteTarget = core.NewSignal(cx, personalCert{})
	a.deleteName = core.NewSignal(cx, "")
	a.tsaChoice = core.NewSignal(cx, "")
	a.tsaWarning = core.NewSignal(cx, false)
	a.tsaEdit = core.NewSignal(cx, "")
	a.tsaName = core.NewSignal(cx, "")
	a.tsaURL = core.NewSignal(cx, "")
	a.tsaPicked = core.NewSignal(cx, pickerNow())
	a.tsaError = core.NewSignal(cx, "")
	a.tsaOpen = core.NewSignal(cx, false)
	a.tsaAllow = core.NewSignal(cx, false)
	a.timeOpen = core.NewSignal(cx, false)
	a.upd = core.NewSignal(cx, updateState{Phase: updateIdle})
	a.updateOpen = core.NewSignal(cx, false)
	a.confirmOpen = core.NewSignal(cx, false)
	a.confirmBody = core.NewSignal(cx, "")
	a.infoOpen = core.NewSignal(cx, false)
	a.infoBody = core.NewSignal(cx, "")
	a.detailsOpen = core.NewSignal(cx, false)
	a.detailsCertFirst = core.NewSignal(cx, false)
	a.detailsData = core.NewSignal[*corelib.Details](cx, nil)
	a.toastText = core.NewSignal(cx, "")
	a.toastOK = core.NewSignal(cx, true)
	a.busyPhase = core.NewSignal(cx, 0)
	a.sidebarOpen = core.NewSignal(cx, false)
	a.keyDialogOpen = core.NewSignal(cx, false)
	a.expandedHistory = core.NewSignal(cx, "")
	a.lastDark = -1
	a.lastGlass = 0

	desktop.SetTitle(cx, "CertumSigner")
	desktop.OnOpenFiles(cx, func(paths []string) {
		a.addPaths(paths)
	})
	cx.Cleanup(func() { a.polling = false })

	// 命令行带文件时直接入队（支持“打开方式 / 拖到 exe 上”）
	var launchPaths []string
	for _, arg := range args {
		if arg == "" || strings.HasPrefix(arg, "-") {
			continue
		}
		launchPaths = append(launchPaths, arg)
	}

	if bootErr == nil {
		st, events, err := corelib.Poll()
		if err == nil {
			a.applySnapshot(st, events)
			if len(launchPaths) > 0 {
				// 与旧客户端一致：启动参数里的文件先入队，有 Key 才直接进签名页
				a.queuePaths(launchPaths)
			}
		}
		// 初始化后马上刷新一次，把登录成功 / 页面切换等变化带进来
		a.cx.AfterFunc(120*time.Millisecond, func() {
			a.refreshNow()
			a.schedulePoll(120 * time.Millisecond)
		})
		if updateSupportedPlatform() {
			a.cx.AfterFunc(900*time.Millisecond, func() { go cleanupOldUpdateBinaries() })
		}
		// 窗口挂载后再同步一次毛玻璃材质，避免启动时在窗口创建前调用被忽略
		a.cx.AfterFunc(350*time.Millisecond, func() {
			if a.transparentMode() {
				desktop.SetWindowMaterial(a.cx, core.WindowMaterialAcrylic)
			} else {
				desktop.SetWindowMaterial(a.cx, core.WindowMaterialNone)
			}
		})
		var tick func()
		tick = func() {
			a.cx.AfterFunc(33*time.Millisecond, func() {
				st := a.state.Get()
				if st != nil && st.Busy {
					a.busyPhase.Set((a.busyPhase.Get() + 2) % 1000)
				}
				if a.polling {
					tick()
				}
			})
		}
		tick()
	}

	return a.rootView()
}

func (a *App) schedulePoll(interval time.Duration) {
	if !a.polling {
		a.polling = true
		a.cx.Cleanup(func() { a.polling = false })
	}
	a.cx.AfterFunc(interval, func() {
		if !a.polling {
			return
		}
		a.refreshNow()
		a.schedulePoll(interval)
	})
}

func (a *App) refreshNow() {
	if bootErr != nil {
		return
	}
	st, events, err := corelib.Poll()
	if err != nil {
		return
	}
	a.applySnapshot(st, events)
}

func (a *App) applySnapshot(st corelib.State, events []corelib.Event) {
	prev := a.state.Get()
	changed := prev == nil || !reflect.DeepEqual(*prev, st)
	if changed {
		copyState := st
		a.state.Set(&copyState)
		if a.tsaPicked != nil {
			a.syncPickedTime(st.Settings.TSACustomTime)
		}
		if prev == nil || prev.Page != st.Page {
			if st.Page != "local" {
				a.selectedCert.Set("")
			}
			if st.Page == "sign" || st.Page == "local" {
				a.refreshPersonal()
			}
			if st.Page == "login" {
				a.tsaChoice.Set("")
				a.personalCerts.Set(nil)
				a.showOtherCerts.Set(false)
				if prev != nil {
					a.loginMode.Set("login")
				}
			}
		}
		if prev != nil && (prev.Settings.TSAName != st.Settings.TSAName || prev.Settings.TSAURL != st.Settings.TSAURL || prev.Settings.Timestamp != st.Settings.Timestamp || prev.Settings.TSAProxy != st.Settings.TSAProxy) {
			a.tsaChoice.Set("")
		}

		// 选中项随列表变化修正
		// 当前使用的 Key 变化时自动选中它；没有可用 Key 时回退到第一把
		activeID := ""
		for _, k := range st.Keys {
			if k.Active {
				activeID = k.ID
				break
			}
		}
		if activeID != "" && activeID != a.lastActiveKey {
			a.selectedKey.Set(activeID)
		}
		a.lastActiveKey = activeID
		// 当前使用的 Key 变化时，后台探测其证书是否支持驱动交叉签名
		if st.Settings.PersonalID != "" || st.Settings.LocalMode {
			a.lastProbeKey = ""
		} else if activeID != a.lastProbeKey {
			a.lastProbeKey = activeID
			go func() {
				_, _, _ = corelib.Command("cert.probe", nil)
			}()
		}
		selKey := a.selectedKey.Get()
		keyFound := false
		for _, k := range st.Keys {
			if k.ID == selKey {
				keyFound = true
				break
			}
		}
		if !keyFound {
			if activeID != "" {
				a.selectedKey.Set(activeID)
			} else if len(st.Keys) > 0 {
				a.selectedKey.Set(st.Keys[0].ID)
			} else {
				a.selectedKey.Set("")
			}
		}
		selFile := a.selectedFile.Get()
		if len(st.Files) == 0 {
			a.selectedFile.Set(-1)
		} else if selFile >= len(st.Files) {
			a.selectedFile.Set(len(st.Files) - 1)
		}
		ci := a.credIndex.Get()
		if n := len(st.Credentials); n == 0 {
			a.credIndex.Set(0)
		} else if ci >= n {
			a.credIndex.Set(n - 1)
		} else if ci < 0 {
			a.credIndex.Set(0)
		}
	}

	// 外部变化（登录成功、换发、删除、重登）同步到设置页输入框
	if prev == nil || prev.Settings.Server != st.Settings.Server {
		a.setServer.Set(st.Settings.Server)
	}
	if prev == nil || prev.Settings.APIKey != st.Settings.APIKey {
		a.setKey.Set(st.Settings.APIKey)
	}
	if prev == nil {
		a.loginServer.Set(st.Settings.Server)
		a.loginUser.Set(st.Settings.Username)
		a.loginPass.Set(st.Settings.SavedPassword)
		a.loginRemember.Set(st.Settings.RememberPassword)
		a.setPassword.Set(st.Settings.SavedPassword)
	} else {
		if prev.Settings.SavedPassword != st.Settings.SavedPassword {
			if st.Settings.SavedPassword != "" {
				a.loginPass.Set(st.Settings.SavedPassword)
				a.setPassword.Set(st.Settings.SavedPassword)
			} else {
				a.setPassword.Set("")
			}
		}
		if prev.Settings.RememberPassword != st.Settings.RememberPassword {
			a.loginRemember.Set(st.Settings.RememberPassword)
			if !st.Settings.RememberPassword {
				a.setPassword.Set("")
			}
		}
	}

	// 透明模式切换：开=毛玻璃材质，关=系统默认不透明窗口
	glass := 0
	if st.Settings.TransparentMode {
		glass = 1
	}
	if glass != a.lastGlass {
		a.lastGlass = glass
		if glass == 1 {
			desktop.SetWindowMaterial(a.cx, core.WindowMaterialAcrylic)
		} else {
			desktop.SetWindowMaterial(a.cx, core.WindowMaterialNone)
		}
	}

	// 验证码换新（登录失败或点刷新）时清空输入框
	if prev == nil || prev.CaptchaID != st.CaptchaID {
		a.loginCaptcha.Set("")
	}

	// 侧边栏折叠状态从设置同步（用户点击切换时也会写回设置）
	if !a.sidebarSynced || prev == nil || prev.Settings.SidebarCollapsed != st.Settings.SidebarCollapsed {
		a.sidebarSynced = true
		a.sidebarOpen.Set(!st.Settings.SidebarCollapsed)
	}

	// 跟随明暗切换 nsgo 自带控件（输入框、对话框等）的外观
	dark := 0
	if a.dark() {
		dark = 1
	}
	if dark != a.lastDark {
		a.lastDark = dark
		if dark == 1 {
			a.cx.SetAppearance(core.AppearanceDark)
		} else {
			a.cx.SetAppearance(core.AppearanceLight)
		}
	}

	for _, ev := range events {
		a.handleEvent(ev)
	}
}

func (a *App) handleEvent(ev corelib.Event) {
	switch ev.Type {
	case "toast":
		text := ""
		ok := ev.OK
		switch ev.Code {
		case "batch_done":
			text = trfIn(a.lang(), "sign.done", ev.OKCount, ev.FailCount)
		case "verify_valid":
			text = a.tr("sign.valid") + " · " + ev.Text
		case "verify_invalid":
			text = a.tr("sign.invalid") + " · " + ev.Text
		case "pick_first":
			text = a.tr("sign.pickFirst")
			ok = false
		case "usage_filtered":
			n, _ := strconv.Atoi(ev.Text)
			text = trfIn(a.lang(), "sign.usageFiltered", n)
			ok = false
		case "cat_created":
			text = trfIn(a.lang(), "sign.catCreated", ev.Text)
		default:
			text = ev.Text
		}
		if text != "" {
			a.showToast(text, ok)
		}
	case "prompt":
		heading := a.tr("keys.create")
		body := heading
		if ev.Kind == "revealed" {
			heading = a.tr("keys.revealed")
			body = heading + "\n" + a.tr("keys.revealedBody")
		}
		a.showInfo(body + "\n\n" + ev.Plaintext)
	}
}

func (a *App) showToast(text string, ok bool) {
	a.toastSeq++
	seq := a.toastSeq
	a.toastText.Set(text)
	a.toastOK.Set(ok)
	a.cx.AfterFunc(3600*time.Millisecond, func() {
		if a.toastSeq == seq {
			a.toastText.Set("")
		}
	})
}

func (a *App) showConfirm(body string, action func()) {
	a.confirmBody.Set(body)
	a.confirmAction = action
	a.confirmOpen.Set(true)
}

func (a *App) showInfo(body string) {
	a.infoBody.Set(body)
	a.infoOpen.Set(true)
}

// requestPassword 弹出密码确认框；回调收到密码与「记住密码」勾选状态。
func (a *App) requestPassword(titleKey, bodyKey string, action func(pwd string, remember bool)) {
	st := a.st()
	a.passTitle.Set(a.tr(titleKey))
	a.passBody.Set(a.tr(bodyKey))
	a.passValue.Set(st.Settings.SavedPassword)
	a.passRemember.Set(st.Settings.RememberPassword)
	a.passAction = action
	a.passOpen.Set(true)
}

func (a *App) doRelogin() {
	a.loginPass.Set("")
	a.savedNote.Set(false)
	a.cmd("relogin", nil)
}

func (a *App) confirmRelogin() {
	if a.st().Busy || a.certBusy.Get() {
		return
	}
	if a.st().Settings.LocalMode {
		a.doRelogin()
		return
	}
	a.showConfirm(a.tr("set.reloginConfirm"), a.doRelogin)
}

// cmd 执行命令并立即刷新快照。
func (a *App) cmd(name string, payload map[string]any) {
	if bootErr != nil {
		return
	}
	ok, msg, err := corelib.Command(name, payload)
	if err != nil {
		a.showToast(err.Error(), false)
		return
	}
	if !ok && msg != "" {
		a.showToast(msg, false)
	}
	a.refreshNow()
}

// runAsync 在后台执行可能耗时的命令（读文件、验证、取详情），完成后刷新。
func (a *App) runAsync(fn func()) {
	go func() {
		fn()
		a.cx.Post(func() { a.refreshNow() })
	}()
}

// queuePaths 只把文件加入队列，不切换页面（启动参数用）。
func (a *App) queuePaths(paths []string) {
	clean := make([]string, 0, len(paths))
	for _, p := range paths {
		if p != "" {
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return
	}
	a.runAsync(func() {
		_, _, _ = corelib.Command("files.add", map[string]any{"paths": clean})
	})
}

func (a *App) addPaths(paths []string) {
	if len(paths) == 0 {
		return
	}
	if a.state.Get().Page != "sign" {
		a.cmd("page.set", map[string]any{"page": "sign"})
	}
	a.queuePaths(paths)
}

/* ------------------------------- 派生值 -------------------------------- */

func (a *App) st() *corelib.State { return a.state.Get() }

func (a *App) lang() string {
	st := a.st()
	if st == nil {
		return "zh"
	}
	if validLang(st.Settings.Lang) {
		return st.Settings.Lang
	}
	if st.SystemLang == "en" {
		return "en"
	}
	return "zh"
}

func (a *App) dark() bool {
	st := a.st()
	if st == nil {
		return true
	}
	switch st.Settings.Theme {
	case "dark":
		return true
	case "light":
		return false
	default:
		return st.SystemDark
	}
}

func (a *App) pal() palette {
	preset := "minimal"
	st := a.st()
	if st != nil && st.Settings.ThemePreset != "" {
		preset = st.Settings.ThemePreset
	}
	base := paletteForPreset(preset, a.dark())
	if st != nil && st.Settings.TransparentMode {
		return translucent(base, a.dark())
	}
	return base
}

func (a *App) fontFamily() string {
	st := a.st()
	if st == nil {
		return a.sarasaFont
	}
	switch st.Settings.FontFamily {
	case "system":
		return ""
	case "maple":
		return a.mapleFont
	default:
		return a.sarasaFont
	}
}

func (a *App) transparentMode() bool {
	st := a.st()
	return st != nil && st.Settings.TransparentMode
}

// backgroundImageData 读取自定义背景图片并按路径/修改时间缓存，避免每帧重读磁盘。
func (a *App) backgroundImageData() []byte {
	st := a.st()
	if st == nil || st.Settings.BackgroundImage == "" {
		a.bgPath, a.bgData = "", nil
		return nil
	}
	path := st.Settings.BackgroundImage
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		a.bgPath, a.bgData = "", nil
		return nil
	}
	if a.bgPath != path || !info.ModTime().Equal(a.bgMod) {
		data, err := os.ReadFile(path)
		if err != nil {
			a.bgPath, a.bgData = "", nil
			return nil
		}
		a.bgPath, a.bgData, a.bgMod = path, data, info.ModTime()
	}
	return a.bgData
}

func (a *App) tr(key string) string { return trIn(a.lang(), key) }

func (a *App) trf(key string, args ...any) string { return trfIn(a.lang(), key, args...) }

// errorText 复刻原 localize_error：已知错误码用本地文案，否则用服务端消息，再退回通用文案。
func (a *App) errorText(e *corelib.ErrorInfo) string {
	if e == nil {
		return ""
	}
	lang := a.lang()
	switch e.Code {
	case "bad_credentials":
		return trIn(lang, "err.badCredentials")
	case "too_many_attempts":
		return trIn(lang, "err.tooMany")
	case "unauthorized":
		return trIn(lang, "err.expired")
	case "account_unavailable":
		return trIn(lang, "err.account")
	case "credential_required":
		return trIn(lang, "err.credRequired")
	case "credential_not_assigned":
		return trIn(lang, "err.credAssigned")
	case "key_not_found":
		return trIn(lang, "err.keyMissing")
	case "key_disabled":
		return trIn(lang, "err.keyDisabled")
	case "missing_fields":
		return trIn(lang, "err.missing")
	case "network":
		return trIn(lang, "err.network") + e.Message
	case "old_server":
		return trIn(lang, "err.oldServer")
	case "server":
		return trIn(lang, "err.server") + e.Message
	case "login_empty":
		return trIn(lang, "login.empty")
	case "no_credential":
		return trIn(lang, "keys.noCred")
	case "cred_revoked":
		if e.Message != "" {
			return e.Message
		}
		return trIn(lang, "keys.credRevokedHint")
	case "bad_password":
		return trIn(lang, "err.badPassword")
	case "password_required":
		return trIn(lang, "err.passwordRequired")
	}
	if e.Message != "" {
		return e.Message
	}
	return trIn(lang, "err.server")
}

// statusText 把 C++ 的状态码转成界面文案（成功 / 失败计数等）。
func (a *App) statusText(st *corelib.State) string {
	if st == nil {
		return ""
	}
	lang := a.lang()
	switch st.Status.Code {
	case "", "ready":
		return trIn(lang, "sign.ready")
	case "login_busy":
		return trIn(lang, "login.busy")
	case "keys_busy":
		return trIn(lang, "keys.busy")
	case "rotate_busy":
		return trIn(lang, "keys.rotateBusy")
	case "delete_busy":
		return trIn(lang, "keys.deleteBusy")
	case "sign_busy":
		return trIn(lang, "sign.busy")
	case "scanning":
		return trIn(lang, "sign.scanning")
	case "batch_done":
		return trfIn(lang, "sign.done", st.Status.OK, st.Status.Fail)
	case "synced":
		return trIn(lang, "keys.synced")
	case "used":
		return trIn(lang, "keys.used")
	case "created":
		return trIn(lang, "keys.created")
	case "reissued":
		return trIn(lang, "keys.reissued")
	case "deleted":
		return trIn(lang, "keys.deleted")
	case "local_deleted":
		return trIn(lang, "keys.localDeleted")
	case "forgotten":
		return trIn(lang, "keys.forgotten")
	case "not_local":
		return trIn(lang, "keys.notLocal")
	case "need_login":
		return trIn(lang, "keys.needLogin")
	case "session_expired":
		return trIn(lang, "keys.sessionExpired")
	case "cred_revoked":
		if st.Status.Text != "" {
			return st.Status.Text
		}
		return trIn(lang, "keys.credRevokedHint")
	case "error":
		if st.Error != nil {
			return a.errorText(st.Error)
		}
		return trIn(lang, "err.server")
	}
	if st.Status.Text != "" {
		return st.Status.Text
	}
	return trIn(lang, "sign.ready")
}

// keyNoteText 把密钥页右上角的同步说明转成文案。
func (a *App) keyNoteText(st *corelib.State) string {
	if st == nil {
		return ""
	}
	lang := a.lang()
	code := st.KeysNote.Code
	if code == "" {
		if !st.HasSession {
			return trIn(lang, "keys.needLogin")
		}
		return trIn(lang, "keys.synced")
	}
	switch code {
	case "synced":
		return trIn(lang, "keys.synced")
	case "used":
		return trIn(lang, "keys.used")
	case "created":
		return trIn(lang, "keys.created")
	case "reissued":
		return trIn(lang, "keys.reissued")
	case "deleted":
		return trIn(lang, "keys.deleted")
	case "local_deleted":
		return trIn(lang, "keys.localDeleted")
	case "forgotten":
		return trIn(lang, "keys.forgotten")
	case "not_local":
		return trIn(lang, "keys.notLocal")
	case "need_login":
		return trIn(lang, "keys.needLogin")
	case "session_expired":
		return trIn(lang, "keys.sessionExpired")
	case "busy":
		return trIn(lang, "keys.busy")
	case "orphan":
		return trIn(lang, "keys.orphan")
	case "cred_revoked":
		if st.KeysNote.Text != "" {
			return st.KeysNote.Text
		}
		return trIn(lang, "keys.credRevokedHint")
	case "error":
		if st.Error != nil {
			return a.errorText(st.Error)
		}
		return trIn(lang, "err.server")
	}
	if st.KeysNote.Text != "" {
		return st.KeysNote.Text
	}
	return trIn(lang, "keys.synced")
}
