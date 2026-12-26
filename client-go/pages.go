package main

import (
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/PIKACHUIM/CertumSigner/client-go/corelib"
)

func (a *App) rootView() core.Node {
	if bootErr != nil {
		return a.bootErrorView()
	}
	return core.View{
		Style: core.Style{Width: core.Pct(100), Height: core.Pct(100), Position: core.Relative},
		StyleFunc: func() core.Style {
			return core.Style{Background: a.pal().Bg, FontFamily: a.fontFamily()}
		},
		Children: []core.Node{
			core.Show{
				When: func() bool {
					st := a.st()
					return st != nil && st.Settings.TransparentMode && st.Settings.BackgroundImage != ""
				},
				Then: func(cx *core.Scope) core.Node {
					return core.Image{
						SourceFunc: func() core.ImageSource {
							data := a.backgroundImageData()
							if len(data) == 0 {
								return core.ImageSource{}
							}
							return core.ImageSource{Data: data}
						},
						ResizeMode: core.Cover,
						Style: core.Style{Position: core.Absolute, Left: core.Pt(0), Top: core.Pt(0),
							Width: core.Pct(100), Height: core.Pct(100)},
						TestID: "app-bg-image",
					}
				},
			},
			// 背景图片上叠一层轻色遮罩，避免半透明卡片和文字看不清
			core.Show{
				When: func() bool {
					st := a.st()
					return st != nil && st.Settings.TransparentMode && st.Settings.BackgroundImage != ""
				},
				Then: func(cx *core.Scope) core.Node {
					return core.View{
						Style: core.Style{Position: core.Absolute, Left: core.Pt(0), Top: core.Pt(0),
							Width: core.Pct(100), Height: core.Pct(100)},
						StyleFunc: func() core.Style {
							if a.dark() {
								return core.Style{Background: core.RGBA(0x0F1115, 0.42)}
							}
							return core.Style{Background: core.RGBA(0xFFFFFF, 0.32)}
						},
					}
				},
			},
			core.Show{
				When: func() bool { return a.st().Page == "login" },
				Then: func(cx *core.Scope) core.Node { return a.loginScreen() },
				Else: func(cx *core.Scope) core.Node { return a.shell() },
			},
			a.confirmDialog(),
			a.infoDialog(),
			a.passDialogNode(),
			a.switchDialogNode(),
			a.detailsDialog(),
			a.keyDialog(),
			a.deleteCertDialog(),
			a.tsaDialog(),
			a.timeDialog(),
			a.tsaWarningDialog(),
			a.updateDialogNode(),
		},
	}
}

// 这两个包装只是为了让 rootView 读起来更清楚（实现分别在同文件的 dialogs.go 中）。
func (a *App) passDialogNode() core.Node   { return a.passwordDialog() }
func (a *App) switchDialogNode() core.Node { return a.switchDialog() }

func (a *App) bootErrorView() core.Node {
	return core.View{
		Style:     core.Style{Width: core.Pct(100), Height: core.Pct(100), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, Padding: core.All(48), Gap: 12},
		StyleFunc: func() core.Style { return core.Style{Background: a.pal().Bg} },
		Children: []core.Node{
			a.rawText("CertumSigner", 20, core.FontWeightSemibold, func(p palette) core.Color { return p.Text }),
			a.rawText("无法加载 certumcore 动态库："+bootErr.Error(), 13, core.FontWeightNormal, func(p palette) core.Color { return p.Bad }),
			a.rawText("请把 certumcore.dll 放到程序目录，或设置环境变量 CERTUMCORE_LIB 指定路径。", 12, core.FontWeightNormal, func(p palette) core.Color { return p.Muted }),
		},
	}
}

func (a *App) rawText(content string, size core.Points, weight core.FontWeight, color colorFn) core.Text {
	return core.Text{
		Content: content,
		Style:   core.Style{FontSize: size, FontWeight: weight},
		StyleFunc: func() core.Style {
			return core.Style{Color: color(a.pal())}
		},
	}
}

func pageMeta(page string) (string, string) {
	switch page {
	case "local":
		return "local.title", "local.store"
	case "keys":
		return "keys.title", "keys.sub"
	case "log":
		return "log.title", "log.sub"
	case "settings":
		return "set.title", "set.sub"
	case "license":
		return "lic.title", "lic.sub"
	default:
		return "sign.title", "sign.sub"
	}
}

/* ------------------------------ 通用图标按钮 ----------------------------- */

func (a *App) ghostIconButton(testID, tooltipKey string, svg func() *core.SVG, label func() string, onPress func()) core.Node {
	hovered := core.NewSignal(a.cx, false)
	var children []core.Node
	if svg != nil {
		children = append(children, core.Icon{
			SVG:   svg(),
			Style: core.Style{Width: core.Pt(17), Height: core.Pt(17)},
			StyleFunc: func() core.Style {
				p := a.pal()
				if hovered.Get() {
					return core.Style{Color: p.Text}
				}
				return core.Style{Color: p.Muted}
			},
		})
	}
	if label != nil {
		children = append(children, core.Text{
			ContentFunc: label,
			Style:       core.Style{FontSize: 13, FontWeight: core.FontWeightMedium},
			StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Text} },
		})
	}
	return core.View{
		TestID:       testID,
		Role:         core.RoleButton,
		OnPress:      func(core.PressEvent) { onPress() },
		OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
		OnMouseLeave: func(core.MouseEvent) { hovered.Set(false) },
		Tooltip:      a.tooltipBox(func() string { return a.tr(tooltipKey) }),
		Style:        core.Style{Width: core.Pt(30), Height: core.Pt(30), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, CornerRadius: 6},
		StyleFunc: func() core.Style {
			p := a.pal()
			if hovered.Get() {
				return core.Style{Background: p.Hover}
			}
			return core.Style{}
		},
		Children: children,
	}
}

func (a *App) langButton() core.Node {
	items := make([]core.Node, 0, len(supportedLangs))
	for _, l := range supportedLangs {
		code := l.code
		label := l.label
		items = append(items, ui.MenuItem{
			TextFunc: func() string { return label },
			Checked:  func() bool { return a.lang() == code },
			OnSelect: func() { a.cmd("settings.save", map[string]any{"lang": code}) },
			TestID:   "lang-menu-" + code,
		})
	}
	return ui.Menu{
		TestID: "btn-lang",
		Trigger: ui.Button{
			Variant:   ui.ButtonGhost,
			Icon:      lucide.Globe,
			LabelFunc: func() string { return a.tr("tool.lang") },
			Side:      30,
			IconSize:  17,
		},
		Align:     core.AlignEnd,
		MaxHeight: 430,
		Children:  items,
	}
}

func (a *App) themeButton() core.Node {
	themeSvg := func() *core.SVG {
		if a.dark() {
			return lucide.Moon()
		}
		return lucide.Sun()
	}
	return a.ghostIconButton("btn-theme", "tool.theme", themeSvg, nil, func() {
		next := "light"
		if a.dark() {
			next = "light"
		} else {
			next = "dark"
		}
		a.cmd("settings.save", map[string]any{"theme": next})
	})
}

func (a *App) logoutButton() core.Node {
	if a.st().Settings.LocalMode {
		return a.ghostIconButton("btn-logout", "login.submit", lucide.LogIn, nil, a.confirmRelogin)
	}
	return a.ghostIconButton("btn-logout", "tool.logout", lucide.LogOut, nil, a.confirmRelogin)
}

func (a *App) appLogo(size core.Points, _ core.Points) core.View { return appIconView(size) }

/* --------------------------- 证书类型 / 额度辅助 -------------------------- */

func usageLabelKey(usage string) string {
	switch usage {
	case "code", "kernel_cross":
		return "usage.code"
	case "document":
		return "usage.document"
	case "digest":
		return "usage.digest"
	case "kernel":
		return "usage.kernel"
	}
	return "usage.unknown"
}

func usageLabel(lang, usage string) string { return trIn(lang, usageLabelKey(usage)) }

// normalizeUsages 统一成去重后的多用途列表（旧版 kernel_cross 归并到 code）。
func normalizeUsages(list []string, fallback string) []string {
	order := []string{"code", "document", "digest", "kernel"}
	seen := map[string]bool{}
	add := func(raw string) {
		u := raw
		if u == "kernel_cross" {
			u = "code"
		}
		switch u {
		case "code", "document", "digest", "kernel":
			seen[u] = true
		}
	}
	for _, u := range list {
		add(u)
	}
	if len(seen) == 0 && fallback != "" {
		add(fallback)
	}
	out := make([]string, 0, len(seen))
	for _, u := range order {
		if seen[u] {
			out = append(out, u)
		}
	}
	return out
}

func usageLabels(lang string, usages []string) string {
	norm := normalizeUsages(usages, "")
	if len(norm) == 0 {
		return usageLabel(lang, "unknown")
	}
	parts := make([]string, 0, len(norm))
	for _, u := range norm {
		parts = append(parts, usageLabel(lang, u))
	}
	return strings.Join(parts, " / ")
}

func quotaText(lang string, used, quota int) string {
	if used < 0 {
		used = 0
	}
	if quota > 0 {
		left := quota - used
		if left < 0 {
			left = 0
		}
		return trfIn(lang, "quota.used", used, quota, left)
	}
	return trfIn(lang, "quota.unlimited", used)
}

// quotaCompactText 是列表行里用的短文案：已用/总计/可用，无限额时保留「不限」。
func quotaCompactText(lang string, used, quota int) string {
	if used < 0 {
		used = 0
	}
	if quota > 0 {
		left := quota - used
		if left < 0 {
			left = 0
		}
		return trfIn(lang, "quota.compact", used, quota, left)
	}
	return trfIn(lang, "quota.unlimited", used)
}

// quotaPercent 返回 0~100 的进度百分比；未设上限时返回 0（只有空轨道）。
func quotaPercent(used, quota int) float32 {
	if quota <= 0 || used <= 0 {
		return 0
	}
	p := float32(used) / float32(quota) * 100
	if p > 100 {
		return 100
	}
	return p
}

// quotaFillColor 进度条填充色：接近上限变黄，用满/超限变红。
func quotaFillColor(p palette, used, quota int) core.Color {
	if quota > 0 && used >= quota {
		return p.Bad
	}
	if quota > 0 && used*100 >= quota*90 {
		return p.Warn
	}
	return p.Accent
}

// suffixesForUsages 按证书用途（可多选）返回允许添加的后缀并集；.cat 无视证书类型，始终允许。
func suffixesForUsages(usages []string, ignore bool) []string {
	if ignore {
		return append([]string{}, pickerTypes...)
	}
	norm := normalizeUsages(usages, "")
	if len(norm) == 0 {
		return append([]string{}, pickerTypes...)
	}
	seen := map[string]bool{}
	out := make([]string, 0, 16)
	add := func(list []string) {
		for _, s := range list {
			if seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, u := range norm {
		switch u {
		case "code":
			add([]string{".exe", ".dll", ".ocx", ".cpl", ".scr", ".node", ".bin", ".sys", ".jar", ".apk"})
		case "document":
			add([]string{".pdf", ".docx", ".xlsx", ".pptx"})
		case "kernel":
			add([]string{".ko", ".efi"})
		case "digest":
			add([]string{".rpm", ".deb", ".appimage", ".flatpak"})
		}
	}
	add([]string{".cat"})
	return out
}

func (a *App) activeKey() *corelib.KeyItem {
	st := a.st()
	if st.Settings.PersonalID != "" || st.Settings.LocalMode {
		return nil
	}
	for i := range st.Keys {
		if st.Keys[i].Active && !st.Keys[i].Orphan {
			return &st.Keys[i]
		}
	}
	return nil
}

func (a *App) activeLocalKeyID() string {
	if k := a.activeKey(); k != nil && k.Local {
		return k.ID
	}
	return ""
}

// displayKey 优先当前生效的 Key，其次选中项，再次列表第一把（用于 P5 / P6 摘要显示）。
func (a *App) displayKey() *corelib.KeyItem {
	if k := a.activeKey(); k != nil {
		return k
	}
	if k := a.selectedKeyItem(); k != nil && !k.Orphan {
		return k
	}
	st := a.st()
	for i := range st.Keys {
		if !st.Keys[i].Orphan {
			return &st.Keys[i]
		}
	}
	return nil
}

func (a *App) displayCredential() *corelib.CredentialItem {
	st := a.st()
	k := a.displayKey()
	if k == nil {
		return nil
	}
	for i := range st.Credentials {
		if st.Credentials[i].ID == k.CredentialID {
			return &st.Credentials[i]
		}
	}
	return nil
}

func (a *App) activeCredential() *corelib.CredentialItem {
	st := a.st()
	k := a.activeKey()
	if k == nil {
		return nil
	}
	for i := range st.Credentials {
		if st.Credentials[i].ID == k.CredentialID {
			return &st.Credentials[i]
		}
	}
	return nil
}

func keyUsages(k *corelib.KeyItem) []string {
	if k == nil {
		return nil
	}
	return normalizeUsages(k.Usages, k.Usage)
}

func credentialUsages(c *corelib.CredentialItem) []string {
	if c == nil {
		return nil
	}
	return normalizeUsages(c.Usages, c.Usage)
}

func (a *App) activeUsages() []string {
	if a.st().Settings.PersonalID != "" || a.st().Settings.LocalMode {
		return []string{"code", "document", "kernel"}
	}
	if k := a.activeKey(); k != nil {
		if list := keyUsages(k); len(list) > 0 {
			return list
		}
	}
	return credentialUsages(a.activeCredential())
}

func (a *App) displayUsages() []string {
	if k := a.displayKey(); k != nil {
		if list := keyUsages(k); len(list) > 0 {
			return list
		}
	}
	return credentialUsages(a.displayCredential())
}

/* -------------------------------- 应用壳层 ------------------------------- */

func (a *App) shell() core.Node {
	return core.View{
		Style: core.Style{Direction: core.Row, Width: core.Pct(100), Height: core.Pct(100)},
		StyleFunc: func() core.Style {
			return core.Style{Background: a.pal().Bg}
		},
		Children: []core.Node{
			a.rail(),
			core.View{
				Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Height: core.Pct(100)},
				Children: []core.Node{
					a.topBar(),
					a.mainArea(),
				},
			},
		},
	}
}

// navShortLabel 折叠态显示的两字简写。
func navShortLabel(lang, key string) string {
	if lang == "en" {
		switch key {
		case "nav.sign":
			return "SG"
		case "nav.keys":
			return "KY"
		case "nav.log":
			return "LG"
		case "nav.settings":
			return "ST"
		}
	}
	return trIn(lang, key)
}

// rail 可折叠侧边栏：展开时显示图标 + 名称，折叠后显示图标 + 两字简写。
func (a *App) rail() core.Node {
	navDefs := []struct {
		id, key, titleKey string
		svg               func() *core.SVG
	}{
		{"sign", "nav.sign", "sign.title", lucide.PenLine},
		{"keys", "nav.keys", "keys.title", lucide.KeyRound},
		{"local", "nav.local", "local.title", lucide.ShieldCheck},
		{"log", "nav.log", "log.title", lucide.ScrollText},
		{"settings", "nav.settings", "set.title", lucide.Settings},
	}

	activeFor := func(id string) func() bool {
		return func() bool {
			st := a.st()
			if id == "settings" {
				return st.Page == "settings" || st.Page == "license"
			}
			return st.Page == id
		}
	}

	tooltipFor := func(key string) core.Node {
		return a.tooltipBox(func() string { return a.tr(key) })
	}

	// 展开态：图标 + 完整名称。
	expandedItems := make([]core.Node, 0, len(navDefs))
	for _, def := range navDefs {
		if (def.id == "local" && personal == nil) || (def.id == "keys" && a.st().Settings.LocalMode) {
			continue
		}
		hovered := core.NewSignal(a.cx, false)
		active := activeFor(def.id)
		expandedItems = append(expandedItems, core.View{
			TestID:       "nav-" + def.id,
			Role:         core.RoleButton,
			OnPress:      func(core.PressEvent) { a.cmd("page.set", map[string]any{"page": def.id}) },
			OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
			OnMouseLeave: func(core.MouseEvent) { hovered.Set(false) },
			Tooltip:      tooltipFor(def.titleKey),
			Style: core.Style{Width: core.Pct(100), Height: core.Pt(38), Direction: core.Row, AlignItems: core.AlignCenter,
				Padding: core.Symmetric(0, 10), CornerRadius: 6, Gap: 10},
			StyleFunc: func() core.Style {
				p := a.pal()
				switch {
				case active():
					return core.Style{Background: p.AccentSoft}
				case hovered.Get():
					return core.Style{Background: p.Hover}
				default:
					return core.Style{}
				}
			},
			Children: []core.Node{
				a.icon(def.svg, 18, func(p palette) core.Color {
					if active() {
						return p.Accent
					}
					return p.Muted
				}),
				core.Text{
					ContentFunc: func() string { return a.tr(def.titleKey) },
					MaxLines:    1,
					Style:       core.Style{FontSize: 14, FontWeight: core.FontWeightMedium},
					StyleFunc: func() core.Style {
						p := a.pal()
						if active() {
							return core.Style{Color: p.Accent}
						}
						return core.Style{Color: p.Text}
					},
				},
			},
		})
	}

	// 折叠态：图标 + 两字简写纵向排列。
	collapsedItems := make([]core.Node, 0, len(navDefs))
	for _, def := range navDefs {
		if (def.id == "local" && personal == nil) || (def.id == "keys" && a.st().Settings.LocalMode) {
			continue
		}
		hovered := core.NewSignal(a.cx, false)
		active := activeFor(def.id)
		collapsedItems = append(collapsedItems, core.View{
			TestID:       "nav-" + def.id,
			Role:         core.RoleButton,
			OnPress:      func(core.PressEvent) { a.cmd("page.set", map[string]any{"page": def.id}) },
			OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
			OnMouseLeave: func(core.MouseEvent) { hovered.Set(false) },
			Tooltip:      tooltipFor(def.key),
			Style: core.Style{Width: core.Pt(54), Height: core.Pt(52), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
				CornerRadius: 8, Gap: 2},
			StyleFunc: func() core.Style {
				p := a.pal()
				switch {
				case active():
					return core.Style{Background: p.AccentSoft}
				case hovered.Get():
					return core.Style{Background: p.Hover}
				default:
					return core.Style{}
				}
			},
			Children: []core.Node{
				a.icon(def.svg, 18, func(p palette) core.Color {
					if active() {
						return p.Accent
					}
					return p.Muted
				}),
				core.Text{
					ContentFunc: func() string { return navShortLabel(a.lang(), def.key) },
					MaxLines:    1,
					Style:       core.Style{FontSize: 11, FontWeight: core.FontWeightMedium},
					StyleFunc: func() core.Style {
						p := a.pal()
						if active() {
							return core.Style{Color: p.Accent}
						}
						return core.Style{Color: p.Muted}
					},
				},
			},
		})
	}

	expanded := core.View{
		Style: core.Style{Width: core.Pct(100), Height: core.Pct(100)},
		Children: []core.Node{
			core.View{Style: core.Style{Height: core.Pt(56), Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8, Padding: core.Symmetric(0, 14)}, Children: []core.Node{
				a.appLogo(28, 16),
				a.text(func() string { return "CertumSigner" }, 15, core.FontWeightSemibold, func(p palette) core.Color { return p.Text }),
			}},
			core.View{Style: core.Style{Gap: 2, Padding: core.Symmetric(0, 10)}, Children: expandedItems},
			a.growSpacer(),
			core.View{Style: core.Style{Padding: core.Edges{Left: 10, Right: 10, Bottom: 12}}, Children: []core.Node{
				func() core.Node {
					hovered := core.NewSignal(a.cx, false)
					return core.View{
						TestID: "btn-sidebar-toggle",
						Role:   core.RoleButton,
						OnPress: func(core.PressEvent) {
							a.sidebarOpen.Set(false)
							a.cmd("settings.save", map[string]any{"sidebar_collapsed": true})
						},
						OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
						OnMouseLeave: func(core.MouseEvent) { hovered.Set(false) },
						Tooltip:      a.tooltipBox(func() string { return a.tr("common.collapse") }),
						Style: core.Style{Width: core.Pct(100), Height: core.Pt(36), Direction: core.Row, AlignItems: core.AlignCenter,
							Gap: 8, Padding: core.Symmetric(0, 10), CornerRadius: 6},
						StyleFunc: func() core.Style {
							p := a.pal()
							if hovered.Get() {
								return core.Style{Background: p.Hover}
							}
							return core.Style{}
						},
						Children: []core.Node{
							a.icon(lucide.PanelLeftClose, 17, func(p palette) core.Color { return p.Muted }),
							core.Text{
								ContentFunc: func() string { return a.tr("common.collapse") },
								MaxLines:    1,
								Style:       core.Style{FontSize: 12},
								StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Muted} },
							},
						},
					}
				}(),
			}},
		},
	}

	collapsed := core.View{
		Style: core.Style{Width: core.Pct(100), Height: core.Pct(100), AlignItems: core.AlignCenter},
		Children: []core.Node{
			core.View{Style: core.Style{Height: core.Pt(56), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter}, Children: []core.Node{
				a.appLogo(30, 17),
			}},
			core.View{Style: core.Style{Gap: 4, AlignItems: core.AlignCenter}, Children: collapsedItems},
			a.growSpacer(),
			core.View{Style: core.Style{Padding: core.Edges{Bottom: 12}}, Children: []core.Node{
				func() core.Node {
					hovered := core.NewSignal(a.cx, false)
					return core.View{
						TestID: "btn-sidebar-toggle",
						Role:   core.RoleButton,
						OnPress: func(core.PressEvent) {
							a.sidebarOpen.Set(true)
							a.cmd("settings.save", map[string]any{"sidebar_collapsed": false})
						},
						OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
						OnMouseLeave: func(core.MouseEvent) { hovered.Set(false) },
						Tooltip:      a.tooltipBox(func() string { return a.tr("common.expand") }),
						Style:        core.Style{Width: core.Pt(40), Height: core.Pt(36), CornerRadius: 6, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter},
						StyleFunc: func() core.Style {
							p := a.pal()
							if hovered.Get() {
								return core.Style{Background: p.Hover}
							}
							return core.Style{}
						},
						Children: []core.Node{a.icon(lucide.PanelLeftOpen, 17, func(p palette) core.Color { return p.Muted })},
					}
				}(),
			}},
		},
	}

	return core.View{
		Style: core.Style{Height: core.Pct(100), FlexShrink: core.NoShrink},
		StyleFunc: func() core.Style {
			p := a.pal()
			out := core.Style{Background: p.Rail, BorderColors: core.EdgeColors{Right: p.Border}, Borders: core.Edges{Right: 1}}
			if a.sidebarOpen.Get() {
				out.Width = core.Pt(200)
			} else {
				out.Width = core.Pt(68)
			}
			return out
		},
		Children: []core.Node{core.Show{
			When: func() bool { return a.sidebarOpen.Get() },
			Then: func(cx *core.Scope) core.Node { return expanded },
			Else: func(cx *core.Scope) core.Node { return collapsed },
		}},
	}
}

// topBar 56px 顶栏：左侧当前页面标题与说明，右侧页面操作、账号与工具按钮。
func (a *App) topBar() core.Node {
	initial := func() string {
		if a.st().Settings.LocalMode {
			return "L"
		}
		name := a.st().Settings.Username
		if name == "" {
			return "?"
		}
		runes := []rune(strings.ToUpper(name))
		if len(runes) == 0 {
			return "?"
		}
		return string(runes[0])
	}
	username := func() string {
		if a.st().Settings.LocalMode {
			return a.tr("local.mode")
		}
		if v := a.st().Settings.Username; v != "" {
			return v
		}
		return "—"
	}
	keyname := func() string {
		if v := a.st().Settings.KeyName; v != "" {
			return v
		}
		return "—"
	}
	summary := func() string {
		if id := a.st().Settings.PersonalID; id != "" || a.st().Settings.LocalMode {
			c := a.certByID(id)
			if a.canSelectPersonal(c) {
				return a.tr("nav.local") + " · " + a.personalLabel(c)
			}
			return a.tr("sign.noCert")
		}
		name := a.st().Settings.KeyName
		cert := ""
		if k := a.displayKey(); k != nil {
			if name == "" {
				name = k.Name
			}
			cert = k.CredentialLabel
		}
		if cert == "" {
			if c := a.displayCredential(); c != nil {
				cert = c.Label
			}
		}
		if name == "" {
			name = "—"
		}
		if cert != "" {
			return name + " · " + cert
		}
		return name
	}
	_ = keyname

	actions := core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8}, Children: []core.Node{
		core.Show{When: func() bool { return a.st().Page == "sign" }, Then: func(cx *core.Scope) core.Node {
			return core.View{Style: core.Style{Direction: core.Row, Gap: 8}, Children: []core.Node{
				withID(a.btnWithIcon(lucide.BadgeCheck, func() string { return a.tr("sign.verify") }, a.verifySelected, "outline", func() bool { return a.st().Busy }, 13,
					core.Style{Height: core.Pt(34), Padding: core.Symmetric(0, 14)}), "sign-verify"),
				withID(a.btnWithIcon(lucide.Play, func() string { return a.tr("sign.start") }, a.startSign, "primary", func() bool { return a.st().Busy }, 13,
					core.Style{Height: core.Pt(34), Padding: core.Symmetric(0, 16)}), "sign-start"),
			}}
		}},
		core.Show{When: func() bool { return a.st().Page == "keys" }, Then: func(cx *core.Scope) core.Node {
			return withID(a.btnWithIcon(lucide.RefreshCw, func() string { return a.tr("keys.sync") }, a.syncKeys, "outline", func() bool { return a.st().Busy }, 13,
				core.Style{Height: core.Pt(34), Padding: core.Symmetric(0, 14)}), "key-sync")
		}},
		core.Show{When: func() bool { return a.st().Page == "log" }, Then: func(cx *core.Scope) core.Node {
			return withID(a.btnWithIcon(lucide.Eraser, func() string { return a.tr("sign.logClear") }, func() {
				a.cmd("logs.clear", nil)
			}, "outline", func() bool { return len(a.st().Logs) == 0 }, 13,
				core.Style{Height: core.Pt(34), Padding: core.Symmetric(0, 14)}), "log-clear")
		}},
		core.Show{When: func() bool { return a.st().Page == "license" }, Then: func(cx *core.Scope) core.Node {
			return withID(a.btnWithIcon(lucide.ArrowLeft, func() string { return a.tr("lic.back") }, func() {
				a.cmd("page.set", map[string]any{"page": "settings"})
			}, "outline", nil, 13, core.Style{Height: core.Pt(34), Padding: core.Symmetric(0, 14)}), "lic-back")
		}},
	}}

	return core.View{
		Style: core.Style{Height: core.Pt(56), MinHeight: core.Pt(56), FlexShrink: core.NoShrink,
			Direction: core.Row, AlignItems: core.AlignCenter, JustifyContent: core.JustifySpaceBetween, Padding: core.Edges{Left: 24, Right: 16}},
		StyleFunc: func() core.Style {
			return core.Style{Background: a.pal().Bg}
		},
		Children: []core.Node{
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)}, Children: []core.Node{
				a.text(func() string {
					title, _ := pageMeta(a.st().Page)
					return a.tr(title)
				}, 18, core.FontWeightSemibold, func(p palette) core.Color { return p.Text }),
				core.Show{When: func() bool { return a.st().Page == "sign" }, Then: func(cx *core.Scope) core.Node {
					return a.badge(func() string { return itoa(len(a.st().Files)) },
						func(p palette) core.Color { return p.Muted },
						func(p palette) core.Color { return p.Hover },
						core.Style{Padding: core.Symmetric(1, 7), MinHeight: core.Pt(20)})
				}},
			}},
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 4, FlexShrink: core.NoShrink}, Children: []core.Node{
				actions,
				core.View{
					Style:     core.Style{Width: core.Pt(1), Height: core.Pt(22), Margin: core.Edges{Left: 8, Right: 6}},
					StyleFunc: func() core.Style { return core.Style{Background: a.pal().Border} },
				},
				core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8}, Children: []core.Node{
					core.View{
						Style:     core.Style{Width: core.Pt(26), Height: core.Pt(26), CornerRadius: 13, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter},
						StyleFunc: func() core.Style { return core.Style{Background: a.pal().AccentSoft} },
						Children: []core.Node{core.Text{
							ContentFunc: initial,
							Style:       core.Style{FontSize: 12, FontWeight: core.FontWeightSemibold},
							StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Accent} },
						}},
					},
					core.View{Style: core.Style{MaxWidth: core.Pt(230), MinWidth: core.Pt(0), Gap: 0}, Children: []core.Node{
						a.text(username, 13, core.FontWeightMedium, func(p palette) core.Color { return p.Text }),
						a.text(summary, 11, core.FontWeightNormal, func(p palette) core.Color { return p.Muted }),
					}},
				}},
				a.langButton(),
				a.themeButton(),
				a.logoutButton(),
			}},
		},
	}
}

func (a *App) mainArea() core.Node {
	return core.View{
		Style: core.Style{FlexGrow: 1, Height: core.Pct(100), Position: core.Relative, AlignItems: core.AlignCenter,
			Padding: core.Edges{Left: 24, Right: 24, Bottom: 20}},
		StyleFunc: func() core.Style {
			return core.Style{Background: a.pal().Bg}
		},
		Children: []core.Node{
			core.View{
				Style: core.Style{Width: core.Pct(100), Height: core.Pct(100)},
				Children: []core.Node{
					core.Show{When: func() bool { return a.st().Page == "keys" }, Then: func(cx *core.Scope) core.Node { return a.keysPage() }},
					core.Show{When: func() bool { return a.st().Page == "local" }, Then: func(cx *core.Scope) core.Node { return a.localPage() }},
					core.Show{When: func() bool { return a.st().Page == "sign" }, Then: func(cx *core.Scope) core.Node { return a.signPage() }},
					core.Show{When: func() bool { return a.st().Page == "log" }, Then: func(cx *core.Scope) core.Node { return a.logPage() }},
					core.Show{When: func() bool { return a.st().Page == "settings" }, Then: func(cx *core.Scope) core.Node { return a.settingsPage() }},
					core.Show{When: func() bool { return a.st().Page == "license" }, Then: func(cx *core.Scope) core.Node { return a.licensePage() }},
				},
			},
			a.toastOverlay(),
		},
	}
}

/* --------------------------------- 登录 --------------------------------- */

func (a *App) doLogin() {
	st := a.st()
	if st.Busy {
		return
	}
	payload := map[string]any{
		"server":   a.loginServer.Get(),
		"username": a.loginUser.Get(),
		"password": a.loginPass.Get(),
		"remember": a.loginRemember.Get(),
	}
	if st.CaptchaID != "" {
		payload["captcha_id"] = st.CaptchaID
		payload["captcha"] = a.loginCaptcha.Get()
	}
	a.cmd("login", payload)
}

// captchaSVGView 把服务端返回的图形验证码 SVG 直接画出来（矢量，不依赖位图解码）。
func (a *App) captchaSVGView() core.Node {
	return core.SVGView{
		SVGFunc: func() *core.SVG {
			svg := a.st().CaptchaSVG
			if svg == "" {
				return nil
			}
			if a.captchaSVG != svg {
				parsed, err := core.ParseSVG([]byte(svg))
				if err != nil {
					return nil
				}
				a.captchaParsed = parsed
				a.captchaSVG = svg
			}
			return a.captchaParsed
		},
		Style:  core.Style{Width: core.Pt(120), Height: core.Pt(40)},
		TestID: "login-captcha-image",
	}
}

func (a *App) loginScreen() core.Node {
	serverInput := a.input("login-server", a.loginServer.Get, a.loginServer.Set, func() string { return a.tr("login.server") }, false,
		func(string) { a.doLogin() }, nil, nil, 0, 36)
	userInput := a.input("login-user", a.loginUser.Get, a.loginUser.Set, func() string { return a.tr("login.user") }, false,
		func(string) { a.doLogin() }, nil, nil, 0, 36)
	passInput := a.input("login-pass", a.loginPass.Get, a.loginPass.Set, func() string { return a.tr("login.pass") }, true,
		func(string) { a.doLogin() }, nil, nil, 0, 36)
	loginBtn := withID(a.btnWithIcon(lucide.LogIn, func() string {
		if a.st().Busy {
			return a.tr("login.busy")
		}
		return a.tr("login.submit")
	}, a.doLogin, "primary", func() bool { return a.st().Busy }, 14, core.Style{Width: core.Pct(100), Height: core.Pt(38), Margin: core.Edges{Top: 4}}), "login-submit")

	field := func(labelKey string, input core.Node) core.Node {
		return core.View{Style: core.Style{Gap: 5}, Children: []core.Node{
			a.i18n(labelKey, 12, core.FontWeightMedium, func(p palette) core.Color { return p.Muted }),
			input,
		}}
	}

	errorLine := core.Show{
		When: func() bool { return a.st().Error != nil },
		Then: func(cx *core.Scope) core.Node {
			return a.text(func() string { return a.errorText(a.st().Error) }, 12, core.FontWeightNormal,
				func(p palette) core.Color { return p.Bad })
		},
	}

	captchaRow := core.Show{
		When: func() bool { return a.st().CaptchaID != "" },
		Then: func(cx *core.Scope) core.Node {
			captchaInput := a.input("login-captcha", a.loginCaptcha.Get, a.loginCaptcha.Set,
				func() string { return a.tr("login.captchaPlaceholder") }, false,
				func(string) { a.doLogin() }, nil, nil, -1, 36)
			return core.View{Style: core.Style{Gap: 5}, Children: []core.Node{
				a.i18n("login.captcha", 12, core.FontWeightMedium, func(p palette) core.Color { return p.Muted }),
				core.View{Style: core.Style{Direction: core.Row, Gap: 8, AlignItems: core.AlignCenter}, Children: []core.Node{
					core.View{
						Role:   core.RoleButton,
						TestID: "login-captcha-box",
						OnPress: func(core.PressEvent) {
							a.cmd("login.captcha", map[string]any{"server": a.loginServer.Get()})
						},
						Style: core.Style{Width: core.Pt(126), Height: core.Pt(42), CornerRadius: 6, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter},
						StyleFunc: func() core.Style {
							return core.Style{Background: a.pal().CardAlt, BorderWidth: 1, BorderColor: a.pal().Border}
						},
						Children: []core.Node{a.captchaSVGView()},
					},
					captchaInput,
					withID(a.smallIconButton(lucide.RefreshCw, func() string { return a.tr("login.captchaRefresh") }, func() {
						a.cmd("login.captcha", map[string]any{"server": a.loginServer.Get()})
					}, func() bool { return a.st().Busy }, 84, 36), "login-captcha-refresh"),
				}},
			}}
		},
	}

	rememberBox := ui.Checkbox{
		TestID:   "chk-login-remember",
		Checked:  func() bool { return a.loginRemember.Get() },
		OnChange: func(v bool) { a.loginRemember.Set(v) },
		TextFunc: func() string { return a.tr("login.remember") },
		Style:    core.Style{FontSize: 12},
	}
	modeTitle := func(mode, titleKey, descKey string, icon func() *core.SVG) core.Node {
		selected := func() bool { return a.loginMode.Get() == mode }
		return core.View{Style: core.Style{Direction: core.Row, Gap: 12, AlignItems: core.AlignCenter}, Children: []core.Node{
			core.View{Style: core.Style{Width: core.Pt(42), Height: core.Pt(42), CornerRadius: 10, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, FlexShrink: core.NoShrink},
				StyleFunc: func() core.Style { return core.Style{Background: a.pal().AccentSoft} }, Children: []core.Node{a.icon(icon, 21, func(p palette) core.Color { return p.Accent })}},
			core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Gap: 3}, Children: []core.Node{
				a.i18n(titleKey, 17, core.FontWeightSemibold, func(p palette) core.Color { return p.Text }),
				core.Text{ContentFunc: func() string { return a.tr(descKey) }, Style: core.Style{FontSize: 12, LineHeight: 18, FlexShrink: core.Shrink(1)},
					StyleFunc: func() core.Style { return core.Style{Color: a.pal().Muted} }},
			}},
			core.Show{When: selected, Then: func(*core.Scope) core.Node {
				return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 4, Padding: core.Symmetric(4, 8), CornerRadius: 6},
					StyleFunc: func() core.Style { return core.Style{Background: a.pal().AccentSoft} }, Children: []core.Node{
						a.icon(lucide.Check, 12, func(p palette) core.Color { return p.Accent }),
						a.i18n("login.selected", 11, core.FontWeightSemibold, func(p palette) core.Color { return p.Accent }),
					}}
			}},
		}}
	}
	modeCard := func(id, mode string, children ...core.Node) core.View {
		selected := func() bool { return a.loginMode.Get() == mode }
		return core.View{
			TestID:  id,
			OnPress: func(core.PressEvent) { a.loginMode.Set(mode) },
			Style:   core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Padding: core.All(24), Gap: 13, CornerRadius: 12, BorderWidth: 2},
			StyleFunc: func() core.Style {
				p := a.pal()
				style := core.Style{Background: p.Card, BorderColor: p.Border}
				if selected() {
					style.BorderColor = p.Accent
				}
				return style
			},
			Children: children,
		}
	}
	featureRow := func(key string) core.Node {
		return core.View{Style: core.Style{Direction: core.Row, Gap: 9, AlignItems: core.AlignCenter}, Children: []core.Node{
			core.View{Style: core.Style{Width: core.Pt(20), Height: core.Pt(20), CornerRadius: 10, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, FlexShrink: core.NoShrink},
				StyleFunc: func() core.Style { return core.Style{Background: a.pal().OkSoft} }, Children: []core.Node{a.icon(lucide.Check, 12, func(p palette) core.Color { return p.Ok })}},
			core.Text{ContentFunc: func() string { return a.tr(key) }, Style: core.Style{FontSize: 13, LineHeight: 20}, StyleFunc: func() core.Style { return core.Style{Color: a.pal().Text} }},
		}}
	}

	accountCard := modeCard("login-card-account", "login",
		modeTitle("login", "login.modeTitle", "login.modeDesc", lucide.LogIn),
		field("login.server", serverInput),
		core.View{Style: core.Style{Direction: core.Row, Gap: 12}, Children: []core.Node{
			core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Gap: 5}, Children: []core.Node{field("login.user", userInput)}},
			core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Gap: 5}, Children: []core.Node{field("login.pass", passInput)}},
		}},
		captchaRow,
		rememberBox,
		core.View{Style: core.Style{MinHeight: core.Pt(16), JustifyContent: core.JustifyCenter}, Children: []core.Node{errorLine}},
		a.growSpacer(),
		loginBtn,
	)
	localCard := core.Show{When: func() bool { return personal != nil }, Then: func(cx *core.Scope) core.Node {
		return modeCard("login-card-local", "local",
			modeTitle("local", "local.mode", "local.modeDesc", lucide.ShieldCheck),
			core.View{Style: core.Style{Height: core.Pt(6)}},
			featureRow("local.featureManage"),
			featureRow("local.featureSign"),
			featureRow("local.featureReady"),
			a.growSpacer(),
			withID(a.btnWithIcon(lucide.ShieldCheck, func() string { return a.tr("local.enter") }, func() { a.loginPass.Set(""); a.cmd("local.enter", nil) }, "primary", func() bool { return a.st().Busy }, 14, core.Style{Width: core.Pct(100), Height: core.Pt(40)}), "login-local"),
		)
	}}

	return core.View{
		Style:     core.Style{Width: core.Pct(100), Height: core.Pct(100), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, Gap: 22},
		StyleFunc: func() core.Style { return core.Style{Background: a.pal().Bg} },
		Children: []core.Node{
			core.View{Style: core.Style{Position: core.Absolute, Top: core.Pt(14), Right: core.Pt(16), Direction: core.Row, Gap: 2}, Children: []core.Node{
				a.langButton(),
				a.themeButton(),
			}},
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12}, Children: []core.Node{
				a.appLogo(48, 26),
				core.View{Style: core.Style{Gap: 1}, Children: []core.Node{
					a.rawText("CertumSigner", 24, core.FontWeightSemibold, func(p palette) core.Color { return p.Text }),
					a.i18n("app.tag", 12, core.FontWeightNormal, func(p palette) core.Color { return p.Muted }),
				}},
			}},
			core.View{Style: core.Style{Direction: core.Row, Gap: 20, AlignItems: core.AlignStretch, Width: core.Pt(900)}, Children: []core.Node{accountCard, localCard}},
		},
	}
}

/* --------------------------------- 凭据 --------------------------------- */

func (a *App) selectedKeyItem() *corelib.KeyItem {
	st := a.st()
	id := a.selectedKey.Get()
	for i := range st.Keys {
		if st.Keys[i].ID == id {
			return &st.Keys[i]
		}
	}
	if len(st.Keys) > 0 {
		return &st.Keys[0]
	}
	return nil
}

func (a *App) keyRow(item func() corelib.KeyItem, index func() int) core.Node {
	hovered := core.NewSignal(a.cx, false)
	selected := func() bool { return a.selectedKey.Get() == item().ID }

	tag := func(content func() string, fg colorFn, bg colorFn) core.Node {
		return a.badge(content, fg, bg, core.Style{Padding: core.Symmetric(2, 8), MinHeight: core.Pt(22)})
	}

	revokedTag := core.Show{
		When: func() bool { k := item(); return !k.CredentialAssigned && !k.Orphan },
		Then: func(cx *core.Scope) core.Node {
			return tag(func() string { return a.tr("keys.credRevoked") },
				func(p palette) core.Color { return p.Bad },
				func(p palette) core.Color { return p.BadSoft })
		},
	}
	currentTag := core.Show{
		When: func() bool { return a.keyActive(item()) },
		Then: func(cx *core.Scope) core.Node {
			return tag(func() string { return a.tr("keys.current") },
				func(p palette) core.Color { return p.Accent },
				func(p palette) core.Color { return p.AccentSoft })
		},
	}
	statusTag := core.Show{
		When: func() bool { return true },
		Then: func(cx *core.Scope) core.Node {
			return core.View{
				Style: core.Style{Padding: core.Symmetric(2, 8), MinHeight: core.Pt(22), CornerRadius: 6, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter},
				StyleFunc: func() core.Style {
					p := a.pal()
					k := item()
					switch {
					case k.Orphan:
						return core.Style{Background: p.BadSoft}
					case k.Local:
						return core.Style{Background: p.OkSoft}
					default:
						return core.Style{Background: p.Hover}
					}
				},
				Children: []core.Node{core.Text{
					ContentFunc: func() string {
						k := item()
						switch {
						case k.Orphan:
							return a.tr("keys.orphan")
						case k.Local:
							return a.tr("keys.local")
						default:
							return a.tr("keys.remote")
						}
					},
					MaxLines: 1,
					Style:    core.Style{FontSize: 12, FontWeight: core.FontWeightMedium},
					StyleFunc: func() core.Style {
						p := a.pal()
						k := item()
						switch {
						case k.Orphan:
							return core.Style{Color: p.Bad}
						case k.Local:
							return core.Style{Color: p.Ok}
						default:
							return core.Style{Color: p.Muted}
						}
					},
				}},
			}
		},
	}

	line2 := func() string {
		k := item()
		lang := a.lang()
		line := k.CredentialLabel
		if line == "" {
			if k.CredentialID == "" {
				line = trIn(lang, "keys.cred") + " —"
			} else {
				id := k.CredentialID
				tail := id
				if len(id) > 8 {
					tail = id[len(id)-8:]
				}
				line = trIn(lang, "keys.cred") + " " + tail
			}
		}
		line += "  ·  " + trIn(lang, "keys.usage") + "：" + usageLabels(lang, normalizeUsages(k.Usages, k.Usage))
		if !k.Enabled {
			line += "  ·  " + trIn(lang, "keys.disabled")
		}
		if k.Prefix != "" {
			line += "  ·  " + k.Prefix + "…"
		}
		return line
	}

	return core.View{
		TestID: "key-row-" + item().ID,
		Role:   core.RoleButton,
		OnPress: func(core.PressEvent) {
			a.selectedKey.Set(item().ID)
		},
		OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
		OnMouseLeave: func(core.MouseEvent) { hovered.Set(false) },
		Style:        core.Style{MinHeight: core.Pt(76), Direction: core.Row, AlignItems: core.AlignCenter, Padding: core.Symmetric(8, 16), Gap: 12},
		StyleFunc: func() core.Style {
			p := a.pal()
			switch {
			case selected():
				return core.Style{Background: p.AccentSoft}
			case hovered.Get():
				return core.Style{Background: p.Hover}
			default:
				return core.Style{Background: p.Card}
			}
		},
		Children: []core.Node{
			core.View{
				Style:     core.Style{Width: core.Pt(32), Height: core.Pt(32), CornerRadius: 8, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter},
				StyleFunc: func() core.Style { return core.Style{Background: a.pal().CardAlt} },
				Children:  []core.Node{a.icon(lucide.KeyRound, 16, func(p palette) core.Color { return p.Muted })},
			},
			core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Gap: 3}, Children: []core.Node{
				core.Text{
					ContentFunc: func() string { return item().Name },
					MaxLines:    1,
					Style:       core.Style{FontSize: 14, FontWeight: core.FontWeightMedium, FlexShrink: core.Shrink(1)},
					StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Text} },
				},
				core.Text{
					ContentFunc: line2,
					MaxLines:    1,
					Style:       core.Style{FontFamily: core.FontMonospace, FontSize: 11, FontWeight: core.FontWeightNormal},
					StyleFunc: func() core.Style {
						p := a.pal()
						if !item().Enabled {
							return core.Style{Color: p.Bad}
						}
						return core.Style{Color: p.Muted}
					},
				},
				core.View{Style: core.Style{Direction: core.Row, Gap: 14, AlignItems: core.AlignCenter}, Children: []core.Node{
					a.quotaProgress("quota.daily",
						func() int { return item().UsedToday }, func() int { return item().Quota }, true),
					a.quotaProgress("quota.total",
						func() int { return item().TotalSigns }, func() int { return item().TotalQuota }, true),
				}},
			}},
			core.View{Style: core.Style{Direction: core.Row, Gap: 6, FlexShrink: core.NoShrink, AlignItems: core.AlignCenter, JustifyContent: core.JustifyEnd, Width: core.Pt(190)}, Children: []core.Node{revokedTag, currentTag, statusTag}},
		},
	}
}

func (a *App) keyActive(k corelib.KeyItem) bool {
	return k.Active && a.st().Settings.PersonalID == ""
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func (a *App) useSelectedKey() {
	k := a.selectedKeyItem()
	if k == nil {
		return
	}
	if k.Orphan {
		a.cmd("key.use", map[string]any{"id": k.ID})
		return
	}
	oldID := a.activeLocalKeyID()
	if oldID != "" && oldID != k.ID {
		a.switchTarget.Set(k.ID)
		a.switchOpen.Set(true)
		return
	}
	a.performUse(k.ID, "")
}

// switchSignKey 在签名页切换签名证书（仅限本机已保存的 Key，即已绑定证书的密钥）。
func (a *App) switchSignKey(id string) {
	if id == "" {
		return
	}
	if id == a.activeLocalKeyID() {
		return
	}
	oldID := a.activeLocalKeyID()
	if oldID != "" && oldID != id {
		a.switchTarget.Set(id)
		a.switchOpen.Set(true)
		return
	}
	a.performUse(id, "")
}

// performUse 切换 Key：本机已有明文直接切换，否则先输入账号密码换发；forgetID 不为空时成功后忘记旧密钥。
func (a *App) performUse(id, forgetID string) {
	var target *corelib.KeyItem
	st := a.st()
	for i := range st.Keys {
		if st.Keys[i].ID == id {
			k := st.Keys[i]
			target = &k
			break
		}
	}
	if target == nil {
		return
	}
	if target.Orphan || target.Local {
		payload := map[string]any{"id": id}
		if forgetID != "" {
			payload["forget_id"] = forgetID
		}
		a.cmd("key.use", payload)
		return
	}
	a.requestPassword("keys.passwordTitle", "keys.passwordBodyReveal", func(pwd string, remember bool) {
		payload := map[string]any{"id": id, "password": pwd, "remember": remember}
		if forgetID != "" {
			payload["forget_id"] = forgetID
		}
		a.cmd("key.reveal", payload)
	})
}

func (a *App) reissueSelectedKey() {
	k := a.selectedKeyItem()
	if k == nil {
		return
	}
	id := k.ID
	a.showConfirm(a.tr("keys.confirmReissue"), func() {
		a.requestPassword("keys.passwordTitle", "keys.passwordBodyReveal", func(pwd string, remember bool) {
			a.cmd("key.reveal", map[string]any{"id": id, "password": pwd, "remember": remember})
		})
	})
}

// forgetSelectedKey 忘记本机保存的 Key 明文。
func (a *App) forgetSelectedKey() {
	k := a.selectedKeyItem()
	if k == nil || !k.Local {
		return
	}
	id := k.ID
	a.showConfirm(a.tr("keys.confirmForget"), func() {
		a.cmd("key.forget", map[string]any{"id": id})
	})
}

func (a *App) deleteSelectedKey() {
	k := a.selectedKeyItem()
	if k == nil {
		return
	}
	id := k.ID
	if k.Orphan {
		a.showConfirm(a.tr("keys.confirmDeleteLocal"), func() {
			a.cmd("key.delete", map[string]any{"id": id})
		})
		return
	}
	a.showConfirm(a.tr("keys.confirmDelete"), func() {
		a.cmd("key.delete", map[string]any{"id": id})
	})
}

func (a *App) syncKeys() {
	if !a.st().HasSession {
		a.cmd("page.set", map[string]any{"page": "login"})
		return
	}
	a.cmd("keys.sync", map[string]any{"silent": false})
}

func (a *App) createKey() {
	st := a.st()
	credID := ""
	if len(st.Credentials) > 0 {
		idx := a.credIndex.Get()
		if idx < 0 || idx >= len(st.Credentials) {
			idx = 0
		}
		credID = st.Credentials[idx].ID
	}
	name := strings.TrimSpace(a.keyName.Get())
	if name == "" {
		name = a.tr("keys.defaultName")
	}
	a.cmd("key.create", map[string]any{
		"name":         name,
		"credentialId": credID,
		"password":     a.keyPassword.Get(),
		"remember":     a.keyRemember.Get(),
	})
}

func (a *App) credSelectNode(width core.Points) ui.Select[string] {
	return ui.Select[string]{
		TestID: "key-cred",
		OptionsFunc: func() []ui.Option[string] {
			st := a.st()
			out := make([]ui.Option[string], 0, len(st.Credentials))
			for _, c := range st.Credentials {
				label := c.Label
				if label == "" {
					label = c.ID
				}
				if c.Email != "" && c.Email != c.Label {
					if label != "" {
						label += " · "
					}
					label += c.Email
				}
				if c.Usage != "" || len(c.Usages) > 0 {
					label += " · " + usageLabels(a.lang(), normalizeUsages(c.Usages, c.Usage))
				}
				out = append(out, ui.Option[string]{Value: c.ID, Label: label})
			}
			return out
		},
		Value: func() string {
			st := a.st()
			if len(st.Credentials) == 0 {
				return ""
			}
			idx := a.credIndex.Get()
			if idx < 0 || idx >= len(st.Credentials) {
				idx = 0
			}
			return st.Credentials[idx].ID
		},
		OnChange: func(id string) {
			st := a.st()
			for i, c := range st.Credentials {
				if c.ID == id {
					a.credIndex.Set(i)
					return
				}
			}
		},
		Disabled:        func() bool { return len(a.st().Credentials) == 0 },
		PlaceholderFunc: func() string { return a.tr("keys.noCred") },
		LabelFunc:       func() string { return a.tr("keys.cred") },
		Style:           core.Style{Width: core.Pt(width), Height: core.Pt(34), FontSize: 13},
		PopupStyle:      core.Style{MinWidth: core.Pt(320)},
	}
}

func (a *App) credLabelText() func() string {
	return func() string {
		lang := a.lang()
		head := trIn(lang, "keys.cred")
		if n := len(a.st().Credentials); n > 0 {
			head += "  ·  " + trfIn(lang, "keys.credCount", n)
		}
		return head
	}
}

func (a *App) openKeyDialog() {
	a.keyName.Set("")
	a.keyPassword.Set(a.st().Settings.SavedPassword)
	a.keyRemember.Set(a.st().Settings.RememberPassword)
	a.savedNote.Set(false)
	a.keyDialogOpen.Set(true)
}

func (a *App) keysPage() core.Node {
	list := core.Scroll{
		Style: core.Style{Width: core.Pct(100), FlexGrow: 1, MinHeight: core.Pt(0)},
		Children: []core.Node{
			core.Show{
				When: func() bool { return len(a.st().Keys) == 0 },
				Then: func(cx *core.Scope) core.Node {
					return core.View{
						Style: core.Style{Height: core.Pt(480), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, Gap: 8, Padding: core.All(20)},
						Children: []core.Node{
							core.Icon{
								SVG:       lucide.KeyRound(),
								Style:     core.Style{Width: core.Pt(30), Height: core.Pt(30)},
								StyleFunc: func() core.Style { return core.Style{Color: a.pal().Faint} },
							},
							a.i18n("keys.empty", 13, core.FontWeightNormal, func(p palette) core.Color { return p.Muted }),
						},
					}
				},
			},
			core.Each(
				func() []corelib.KeyItem { return a.st().Keys },
				func(k corelib.KeyItem) string { return k.ID },
				func(cx *core.Scope, item func() corelib.KeyItem, index func() int) core.Node {
					return a.keyRow(item, index)
				},
			),
		},
	}

	errorLine := core.Show{
		When: func() bool { return a.st().Error != nil },
		Then: func(cx *core.Scope) core.Node {
			return core.View{Style: core.Style{Padding: core.Symmetric(8, 16)}, Children: []core.Node{
				a.text(func() string { return a.errorText(a.st().Error) }, 12, core.FontWeightNormal,
					func(p palette) core.Color { return p.Bad }),
			}}
		},
	}

	hasSelection := func() bool { return a.selectedKeyItem() != nil || len(a.st().Keys) > 0 }

	infoLabel := func(key string) core.Node {
		return core.Text{
			ContentFunc: func() string { return a.tr(key) },
			MaxLines:    1,
			Style:       core.Style{FontSize: 11, FontWeight: core.FontWeightMedium},
			StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Muted} },
		}
	}
	formatChip := func(suffix func() string) core.Node {
		return core.View{
			Style:     core.Style{Padding: core.Symmetric(2, 4), CornerRadius: 4, MinHeight: core.Pt(18), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter},
			StyleFunc: func() core.Style { return core.Style{Background: a.pal().Hover} },
			Children: []core.Node{core.Text{
				ContentFunc: suffix,
				MaxLines:    1,
				Style:       core.Style{FontFamily: core.FontMonospace, FontSize: 9, FontWeight: core.FontWeightNormal},
				StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Muted} },
			}},
		}
	}
	accountBlock := core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(220), Gap: 6}, Children: []core.Node{
		infoLabel("set.account"),
		core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8, Wrap: core.Wrap}, Children: []core.Node{
			core.Text{
				ContentFunc: func() string {
					if v := a.st().Settings.Username; v != "" {
						return v
					}
					return "—"
				},
				MaxLines:  1,
				Style:     core.Style{FontSize: 14, FontWeight: core.FontWeightSemibold},
				StyleFunc: func() core.Style { return core.Style{Color: a.pal().Text} },
			},
			a.badge(func() string { return a.keyNoteText(a.st()) },
				func(p palette) core.Color { return p.Muted },
				func(p palette) core.Color { return p.Hover },
				core.Style{Padding: core.Symmetric(2, 7), MinHeight: core.Pt(20)}),
			a.badge(func() string { return a.trf("keys.countLocal", a.st().LocalCount) },
				func(p palette) core.Color { return p.Faint },
				func(p palette) core.Color { return p.Hover },
				core.Style{Padding: core.Symmetric(2, 7), MinHeight: core.Pt(20)}),
		}},
	}}
	certBlock := core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(220), Gap: 6}, Children: []core.Node{
		infoLabel("keys.currentCert"),
		core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8, Wrap: core.Wrap}, Children: []core.Node{
			core.Text{
				ContentFunc: func() string {
					if k := a.displayKey(); k != nil && k.CredentialLabel != "" {
						return k.CredentialLabel
					}
					if c := a.displayCredential(); c != nil && c.Label != "" {
						return c.Label
					}
					return "—"
				},
				MaxLines:  1,
				Style:     core.Style{FontSize: 14, FontWeight: core.FontWeightSemibold, FlexShrink: core.Shrink(1)},
				StyleFunc: func() core.Style { return core.Style{Color: a.pal().Text} },
			},
			core.View{TestID: "keys-cert-usage", Style: core.Style{Direction: core.Row, Gap: 5, Wrap: core.Wrap, AlignItems: core.AlignCenter}, Children: []core.Node{
				core.Each(
					func() []string { return normalizeUsages(a.displayUsages(), "") },
					func(u string) string { return u },
					func(cx *core.Scope, item func() string, index func() int) core.Node {
						return a.badge(func() string { return usageLabel(a.lang(), item()) },
							func(p palette) core.Color { return p.Accent },
							func(p palette) core.Color { return p.AccentSoft },
							core.Style{Padding: core.Symmetric(2, 7), MinHeight: core.Pt(20)})
					},
				),
			}},
		}},
	}}
	formatsRow := core.View{Style: core.Style{Direction: core.Row, Gap: 8, AlignItems: core.AlignCenter}, Children: []core.Node{
		infoLabel("keys.supported"),
		core.View{TestID: "keys-format-chips", Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Direction: core.Row, Gap: 3, Wrap: core.Wrap, AlignItems: core.AlignCenter}, Children: []core.Node{
			core.Each(
				func() []string {
					return suffixesForUsages(a.displayUsages(), a.st().Settings.IgnoreUsage)
				},
				func(s string) string { return s },
				func(cx *core.Scope, item func() string, index func() int) core.Node {
					return formatChip(item)
				},
			),
		}},
	}}
	quotaRow := core.View{Style: core.Style{Direction: core.Row, Gap: 8, AlignItems: core.AlignCenter}, Children: []core.Node{
		infoLabel("set.userQuota"),
		a.quotaProgress("quota.daily",
			func() int { return a.st().Quota.DailyUsed }, func() int { return a.st().Quota.DailyQuota }, true),
		a.quotaProgress("quota.total",
			func() int { return a.st().Quota.TotalUsed }, func() int { return a.st().Quota.TotalQuota }, true),
	}}
	header := core.View{
		Style: core.Style{Padding: core.Symmetric(12, 16), FlexShrink: core.NoShrink, Gap: 10},
		Children: []core.Node{
			core.View{Style: core.Style{Direction: core.Row, JustifyContent: core.JustifySpaceBetween, AlignItems: core.AlignStart, Gap: 14}, Children: []core.Node{
				core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Direction: core.Row, Gap: 20, Wrap: core.Wrap, AlignItems: core.AlignStart}, Children: []core.Node{
					accountBlock, certBlock,
				}},
				withID(a.btnWithIcon(lucide.Plus, func() string { return a.tr("keys.newTitle") }, a.openKeyDialog, "primary", nil, 13,
					core.Style{Height: core.Pt(32), Padding: core.Symmetric(0, 14)}), "key-new"),
			}},
			formatsRow,
			quotaRow,
		},
	}

	return core.View{
		Style: core.Style{Height: core.Pct(100)},
		Children: []core.Node{a.card(core.Style{FlexGrow: 1, MinHeight: core.Pt(0), Padding: core.All(0), Overflow: core.Hidden},
			header,
			a.hairline(func(p palette) core.Color { return p.Border }),
			errorLine,
			list,
			a.hairline(func(p palette) core.Color { return p.Border }),
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8, Padding: core.Symmetric(10, 16), MinHeight: core.Pt(50), FlexShrink: core.NoShrink}, Children: []core.Node{
				a.growSpacer(),
				withID(a.btnWithIcon(lucide.CircleCheck, func() string { return a.tr("keys.use") }, a.useSelectedKey, "primary", func() bool { return a.st().Busy || !hasSelection() }, 13,
					core.Style{Height: core.Pt(32), Padding: core.Symmetric(0, 16)}), "key-use"),
				withID(a.btnWithIcon(lucide.RefreshCw, func() string { return a.tr("keys.reissue") }, a.reissueSelectedKey, "outline", func() bool { return a.st().Busy || !hasSelection() }, 13,
					core.Style{Height: core.Pt(32), Padding: core.Symmetric(0, 14)}), "key-reissue"),
				withID(a.btnWithIcon(lucide.Eraser, func() string { return a.tr("keys.forget") }, a.forgetSelectedKey, "outline", func() bool {
					k := a.selectedKeyItem()
					return a.st().Busy || k == nil || !k.Local
				}, 13, core.Style{Height: core.Pt(32), Padding: core.Symmetric(0, 14)}), "key-forget"),
				withID(a.btnWithIcon(lucide.Trash, func() string { return a.tr("keys.del") }, a.deleteSelectedKey, "danger", func() bool { return a.st().Busy || !hasSelection() }, 13,
					core.Style{Height: core.Pt(32), Padding: core.Symmetric(0, 14)}), "key-delete"),
			}},
		)},
	}
}
