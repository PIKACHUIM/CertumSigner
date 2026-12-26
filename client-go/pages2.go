package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/PIKACHUIM/CertumSigner/client-go/corelib"
)

/* --------------------------------- 签名 --------------------------------- */

var pickerTypes = []string{
	".exe", ".dll", ".sys", ".efi", ".ocx", ".cpl", ".scr", ".node", ".bin",
	".cat", ".jar", ".apk", ".pdf", ".ko", ".docx", ".xlsx", ".pptx",
	".rpm", ".deb", ".appimage", ".flatpak",
}

func (a *App) pickFiles() {
	st := a.st()
	if st.Busy {
		return
	}
	options := core.PickFilesOptions{
		Multiple: true,
		Title:    a.tr("sign.drop"),
	}
	// 分离式签名不限制文件类型：任意文件都可以生成 .p7s / .sig。
	if !st.Settings.Detached {
		if st.Settings.IgnoreUsage {
			options.Types = pickerTypes
		} else if usages := a.activeUsages(); len(usages) > 0 {
			options.Types = suffixesForUsages(usages, false)
		} else {
			options.Types = pickerTypes
		}
	}
	a.cx.PickFiles(options, func(files []core.File, err error) {
		if err != nil || len(files) == 0 {
			return
		}
		paths := make([]string, 0, len(files))
		for _, file := range files {
			if file.Path != "" {
				paths = append(paths, file.Path)
			}
		}
		if len(paths) == 0 {
			return
		}
		a.cx.Post(func() {
			a.cmd("files.add", map[string]any{"paths": paths})
		})
	})
}

// pickCatalogFiles 选择多个文件生成 .cat 目录并加入签名队列。
func (a *App) pickCatalogFiles() {
	if a.st().Busy {
		return
	}
	title := a.tr("sign.catPickTitle")
	a.cx.PickFiles(core.PickFilesOptions{
		Multiple: true,
		Title:    title,
	}, func(files []core.File, err error) {
		if err != nil || len(files) == 0 {
			return
		}
		paths := make([]string, 0, len(files))
		for _, file := range files {
			if file.Path != "" {
				paths = append(paths, file.Path)
			}
		}
		if len(paths) == 0 {
			return
		}
		a.cx.Post(func() {
			failText := a.tr("sign.catFailed")
			a.runAsync(func() {
				ok, msg, err := corelib.Command("files.cat", map[string]any{"paths": paths})
				if err != nil {
					a.cx.Post(func() { a.showToast(err.Error(), false) })
					return
				}
				if !ok {
					if msg == "" {
						msg = failText
					}
					a.cx.Post(func() { a.showToast(msg, false) })
				}
			})
		})
	})
}

// pickDirectory 选择目录后交给核心递归添加其中文件（受格式/分离式签名规则约束）。
func (a *App) pickDirectory() {
	if a.st().Busy {
		return
	}
	a.cx.PickDirectories(core.PickDirectoriesOptions{
		Multiple: true,
		Title:    a.tr("sign.addDir"),
	}, func(dirs []core.Directory, err error) {
		if err != nil || len(dirs) == 0 {
			return
		}
		paths := make([]string, 0, len(dirs))
		for _, dir := range dirs {
			if dir.Path != "" {
				paths = append(paths, dir.Path)
			}
		}
		if len(paths) == 0 {
			return
		}
		a.cx.Post(func() {
			a.addPaths(paths)
		})
	})
}

func (a *App) openDetails(index int, certFirst bool) {
	if index < 0 {
		return
	}
	go func() {
		d, err := corelib.FileDetails(index)
		a.cx.Post(func() {
			if err != nil || !d.OK {
				return
			}
			a.detailsCertFirst.Set(certFirst)
			a.detailsData.Set(&d)
			a.detailsOpen.Set(true)
		})
	}()
}

func stateLabelKey(state int) string {
	switch state {
	case 1:
		return "st.work"
	case 2:
		return "st.ok"
	case 3:
		return "st.fail"
	case 4:
		return "st.skip"
	case 5:
		return "st.scan"
	default:
		return "st.wait"
	}
}

func (a *App) fileRow(item func() corelib.FileItem, index func() int) core.Node {
	hovered := core.NewSignal(a.cx, false)
	selected := func() bool { return a.selectedFile.Get() == index() }

	closeBtn := core.View{
		Role: core.RoleButton,
		OnPress: func(core.PressEvent) {
			idx := index()
			if idx >= 0 {
				a.cmd("files.remove", map[string]any{"index": idx})
			}
		},
		Style:    core.Style{Width: core.Pt(24), Height: core.Pt(24), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, CornerRadius: 6},
		Children: []core.Node{a.rawText("×", 16, core.FontWeightNormal, func(p palette) core.Color { return p.Muted })},
	}

	infoBtn := func(testID string, svg func() *core.SVG, certFirst bool) core.Node {
		return core.View{
			TestID:  testID + "-" + item().Path,
			Role:    core.RoleButton,
			OnPress: func(core.PressEvent) { a.openDetails(index(), certFirst) },
			Style:   core.Style{Width: core.Pt(24), Height: core.Pt(24), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, CornerRadius: 6},
			Children: []core.Node{core.Icon{
				SVG:       svg(),
				Style:     core.Style{Width: core.Pt(15), Height: core.Pt(15)},
				StyleFunc: func() core.Style { return core.Style{Color: a.pal().Muted} },
			}},
		}
	}

	pill := core.View{
		Style: core.Style{Height: core.Pt(22), Padding: core.Symmetric(0, 8), CornerRadius: 6, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, FlexShrink: core.NoShrink},
		StyleFunc: func() core.Style {
			p := a.pal()
			f := item()
			if f.Verified {
				if f.VerifyOK {
					return core.Style{Background: p.OkSoft}
				}
				return core.Style{Background: p.BadSoft}
			}
			return statePillStyle(p, f.State)
		},
		Children: []core.Node{core.Text{
			ContentFunc: func() string {
				f := item()
				if f.Verified {
					if f.VerifyOK {
						return a.tr("sign.valid")
					}
					return a.tr("sign.invalid")
				}
				return a.tr(stateLabelKey(f.State))
			},
			MaxLines: 1,
			Style:    core.Style{FontSize: 12, FontWeight: core.FontWeightMedium},
			StyleFunc: func() core.Style {
				p := a.pal()
				f := item()
				if f.Verified {
					if f.VerifyOK {
						return core.Style{Color: p.Ok}
					}
					return core.Style{Color: p.Bad}
				}
				return core.Style{Color: statePillFg(p, f.State)}
			},
		}},
	}

	digestBadges := core.Show{
		When: func() bool { return len(item().Digests) > 0 },
		Then: func(cx *core.Scope) core.Node {
			return a.badge(func() string {
				parts := make([]string, 0, len(item().Digests))
				for _, d := range item().Digests {
					parts = append(parts, digestDisplay(d))
				}
				return strings.Join(parts, " / ")
			},
				func(p palette) core.Color { return p.Accent },
				func(p palette) core.Color { return p.AccentSoft },
				core.Style{Padding: core.Symmetric(2, 6), MinHeight: core.Pt(20)})
		},
	}

	crossTag := core.Show{
		When: func() bool { return item().CrossSigned },
		Then: func(cx *core.Scope) core.Node {
			return a.badge(func() string { return a.tr("sign.cross") },
				func(p palette) core.Color { return p.Warn },
				func(p palette) core.Color { return p.WarnSoft },
				core.Style{Padding: core.Symmetric(2, 6), MinHeight: core.Pt(20)})
		},
	}

	hasSig := core.Show{
		When: func() bool { return item().HasSignature },
		Then: func(cx *core.Scope) core.Node {
			return infoBtn("file-cert", lucide.FileBadge, true)
		},
	}

	return core.View{
		TestID: "file-row-" + item().Path,
		Role:   core.RoleButton,
		OnPress: func(e core.PressEvent) {
			a.selectedFile.Set(index())
			if e.Clicks >= 2 {
				path := item().Path
				go func() {
					_, _, _ = corelib.Command("file.open_properties", map[string]any{"path": path})
				}()
			}
		},
		OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
		OnMouseLeave: func(core.MouseEvent) { hovered.Set(false) },
		Style:        core.Style{Height: core.Pt(58), Direction: core.Row, AlignItems: core.AlignCenter, Padding: core.Symmetric(0, 14), Gap: 10},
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
				Children:  []core.Node{a.icon(lucide.File, 16, func(p palette) core.Color { return p.Muted })},
			},
			core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Gap: 2}, Children: []core.Node{
				core.Text{
					ContentFunc: func() string { return item().Name },
					MaxLines:    1,
					Style:       core.Style{FontSize: 14, FontWeight: core.FontWeightMedium},
					StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Text} },
				},
				core.Text{
					ContentFunc: func() string {
						f := item()
						if f.State == 3 && f.Error != "" {
							return f.Error
						}
						return f.Dir
					},
					MaxLines: 1,
					Style:    core.Style{FontSize: 12, FontWeight: core.FontWeightNormal},
					StyleFunc: func() core.Style {
						p := a.pal()
						f := item()
						if f.State == 3 && f.Error != "" {
							return core.Style{Color: p.Bad}
						}
						return core.Style{Color: p.Muted}
					},
				},
			}},
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6, FlexShrink: core.NoShrink}, Children: []core.Node{
				a.mono(func() string { return item().SizeText }, 11, core.FontWeightNormal, func(p palette) core.Color { return p.Faint }),
				digestBadges,
				crossTag,
				pill,
				hasSig,
				infoBtn("file-info", lucide.Info, false),
				closeBtn,
			}},
		},
	}
}

func statePillStyle(p palette, state int) core.Style {
	switch state {
	case 1:
		return core.Style{Background: p.AccentSoft}
	case 2:
		return core.Style{Background: p.OkSoft}
	case 3:
		return core.Style{Background: p.BadSoft}
	case 5:
		return core.Style{Background: p.WarnSoft}
	default:
		return core.Style{Background: p.Hover}
	}
}

func statePillFg(p palette, state int) core.Color {
	switch state {
	case 1:
		return p.Accent
	case 2:
		return p.Ok
	case 3:
		return p.Bad
	case 4:
		return p.Muted
	case 5:
		return p.Warn
	default:
		return p.Muted
	}
}

func (a *App) startSign() {
	if a.st().Busy {
		return
	}
	s := a.st().Settings
	if len(a.st().Files) == 0 {
		a.showToast(a.tr("sign.pickFirst"), false)
		return
	}
	if s.LocalMode || s.PersonalID != "" {
		if a.certBusy.Get() || !a.canSelectPersonal(a.certByID(s.PersonalID)) {
			a.showToast(a.tr("local.missing"), false)
			return
		}
		if a.signTSA().URL == "worker" {
			a.showToast(a.tr("local.noProxy"), false)
			return
		}
	}
	if a.signTSA().AllowTime {
		a.tsaError.Set("")
		if a.useSettingsTimePicker() {
			a.submitSigning(a.pickedTimeValue())
			return
		}
		a.timeOpen.Set(true)
		return
	}
	a.submitSigning("")
}

func (a *App) verifySelected() {
	if a.st().Busy {
		return
	}
	idx := a.selectedFile.Get()
	if idx < 0 {
		idx = 0
	}
	if len(a.st().Files) == 0 {
		a.showToast(a.tr("sign.pickFirst"), false)
		return
	}
	a.runAsync(func() {
		_, _, _ = corelib.Command("files.verify", map[string]any{"index": idx})
	})
}

func (a *App) signPage() core.Node {
	hoverDrop := core.NewSignal(a.cx, false)

	checkboxLabel := func(label func() string, testID string, field func(st *corelib.State) bool,
		patch func(bool) map[string]any) core.Node {
		return ui.Checkbox{
			TestID:   testID,
			Checked:  func() bool { return field(a.st()) },
			OnChange: func(v bool) { a.cmd("settings.save", patch(v)) },
			TextFunc: label,
			Style:    core.Style{FontSize: 12},
		}
	}
	checkbox := func(key, testID string, field func(st *corelib.State) bool, patch func(bool) map[string]any) core.Node {
		return checkboxLabel(func() string { return a.tr(key) }, testID, field, patch)
	}
	infoIcon := func(testID, tipKey string) core.Node {
		return core.View{
			TestID:  testID,
			Style:   core.Style{Width: core.Pt(16), Height: core.Pt(16), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, FlexShrink: core.NoShrink},
			Tooltip: a.tooltipBox(func() string { return a.tr(tipKey) }),
			Children: []core.Node{
				a.icon(lucide.Info, 13, func(p palette) core.Color { return p.Muted }),
			},
		}
	}
	checkWithInfo := func(key, testID, tipKey string, field func(st *corelib.State) bool,
		patch func(bool) map[string]any) core.Node {
		return core.View{
			Style:    core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 2},
			Children: []core.Node{checkbox(key, testID, field, patch), infoIcon(testID+"-info", tipKey)},
		}
	}

	savedKeyOptions := func() []ui.Option[string] {
		st := a.st()
		out := make([]ui.Option[string], 0, len(st.Keys))
		for _, k := range st.Keys {
			if st.Settings.LocalMode || !k.Local || k.Orphan {
				continue
			}
			label := k.Name
			if label == "" {
				label = k.ID
			}
			cert := k.CredentialLabel
			if cert == "" {
				cert = trIn(a.lang(), "keys.noCred")
			}
			label += " · " + cert
			// 签名类型只在展开的下拉列表中显示，收起时只显示证书
			kindText := usageLabels(a.lang(), normalizeUsages(k.Usages, k.Usage))
			trailing := core.Text{
				ContentFunc: func() string { return kindText },
				MaxLines:    1,
				Style:       core.Style{FontSize: 11, FontWeight: core.FontWeightNormal, FlexShrink: core.NoShrink},
				StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Muted} },
			}
			out = append(out, ui.Option[string]{Value: k.ID, Label: label, Trailing: trailing})
		}
		for _, c := range a.personalCerts.Get() {
			if !a.canSelectPersonal(c) {
				continue
			}
			out = append(out, ui.Option[string]{Value: "my:" + c.ID, Label: a.personalLabel(c), Trailing: a.rawText(a.tr("nav.local")+" · "+c.ID[:12], 11, core.FontWeightNormal, func(p palette) core.Color { return p.Muted })})
		}
		return out
	}
	signCertSelect := ui.Select[string]{
		TestID:      "sign-cert",
		OptionsFunc: savedKeyOptions,
		Value: func() string {
			if id := a.st().Settings.PersonalID; id != "" {
				if !a.canSelectPersonal(a.certByID(id)) {
					return ""
				}
				return "my:" + id
			}
			if k := a.activeKey(); k != nil {
				return k.ID
			}
			return ""
		},
		OnChange: func(id string) {
			if fingerprint, ok := strings.CutPrefix(id, "my:"); ok {
				a.usePersonal(fingerprint)
				return
			}
			a.switchSignKey(id)
		},
		Disabled: func() bool { return a.st().Busy || len(savedKeyOptions()) == 0 },
		PlaceholderFunc: func() string {
			return a.tr("sign.noCert")
		},
		LabelFunc:  func() string { return a.tr("sign.cert") },
		Style:      core.Style{Width: core.Pct(100), Height: core.Pt(34), FontSize: 12},
		PopupStyle: core.Style{MinWidth: core.Pt(520)},
	}

	fileButtons := core.View{Style: core.Style{Direction: core.Row, Gap: 6, AlignItems: core.AlignCenter, FlexShrink: core.NoShrink}, Children: []core.Node{
		withID(a.smallIconButton(lucide.FilePlus, func() string { return a.tr("sign.addFile") }, a.pickFiles, func() bool { return a.st().Busy }, 78, 28), "file-add"),
		withID(a.smallIconButton(lucide.FolderOpen, func() string { return a.tr("sign.addDir") }, a.pickDirectory, func() bool { return a.st().Busy }, 78, 28), "file-add-dir"),
		withID(a.smallIconButton(lucide.FileArchive, func() string { return a.tr("sign.genCat") }, a.pickCatalogFiles, func() bool { return a.st().Busy }, 80, 28), "file-cat"),
		withID(a.smallIconButton(lucide.X, func() string { return a.tr("sign.remove") }, func() {
			idx := a.selectedFile.Get()
			if idx >= 0 && idx < len(a.st().Files) {
				a.cmd("files.remove", map[string]any{"index": idx})
			}
		}, func() bool { return a.st().Busy || a.selectedFile.Get() < 0 }, 60, 28), "file-remove"),
		withID(a.smallIconButton(lucide.Eraser, func() string { return a.tr("sign.clear") }, func() {
			a.cmd("files.clear", nil)
		}, func() bool { return a.st().Busy || len(a.st().Files) == 0 }, 60, 28), "file-clear"),
	}}

	driverCrossSupported := func() bool { return a.st().DriverCrossChecked && a.st().DriverCrossSupported }
	driverCrossCheck := ui.Checkbox{
		TestID:   "chk-driver-cross",
		Checked:  func() bool { return a.st().Settings.DriverCross && driverCrossSupported() },
		Disabled: func() bool { return a.st().Busy || !driverCrossSupported() },
		OnChange: func(v bool) {
			if v && !driverCrossSupported() {
				a.showToast(a.tr("sign.driverCrossHint"), false)
				return
			}
			a.cmd("settings.save", map[string]any{"driver_cross": v})
		},
		TextFunc: func() string { return a.tr("sign.driverCross") },
		Style:    core.Style{FontSize: 12},
	}
	driverHint := core.View{
		Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 2},
		Children: []core.Node{
			driverCrossCheck,
			infoIcon("chk-driver-cross-info", "sign.driverCrossHint"),
		},
	}
	normalOptions := core.Show{
		When: func() bool { return !a.st().Settings.Detached },
		Then: func(cx *core.Scope) core.Node {
			return core.View{
				Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8},
				Children: []core.Node{
					checkWithInfo("sign.skipSigned", "chk-skip", "sign.skipSignedHint",
						func(st *corelib.State) bool { return st.Settings.SkipSigned },
						func(v bool) map[string]any { return map[string]any{"skip_signed": v} }),
					checkWithInfo("set.backup", "chk-sign-backup", "sign.backupHint",
						func(st *corelib.State) bool { return st.Settings.Backup },
						func(v bool) map[string]any { return map[string]any{"backup": v} }),
					driverHint,
				},
			}
		},
	}
	detachedOptions := core.Show{
		When: func() bool { return a.st().Settings.Detached },
		Then: func(cx *core.Scope) core.Node {
			return core.View{
				Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8},
				Children: []core.Node{
					checkWithInfo("sign.fmtP7s", "chk-detach-p7s", "sign.detachP7sHint",
						func(st *corelib.State) bool { return st.Settings.DetachP7s },
						func(v bool) map[string]any { return map[string]any{"detach_p7s": v} }),
					checkWithInfo("sign.fmtSig", "chk-detach-sig", "sign.detachSigHint",
						func(st *corelib.State) bool { return st.Settings.DetachSig },
						func(v bool) map[string]any { return map[string]any{"detach_sig": v} }),
					checkWithInfo("sign.fmtCat", "chk-detach-cat", "sign.detachCatHint",
						func(st *corelib.State) bool { return st.Settings.DetachCat },
						func(v bool) map[string]any { return map[string]any{"detach_cat": v} }),
				},
			}
		},
	}
	toolbarRow := core.View{
		Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8, FlexShrink: core.NoShrink},
		Children: []core.Node{
			core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(160)}, Children: []core.Node{signCertSelect}},
			core.View{Style: core.Style{Width: core.Pt(100), FlexShrink: core.NoShrink}, Children: []core.Node{a.signTSASelect()}},
			checkWithInfo("sign.detached", "chk-detached", "sign.detachedHint",
				func(st *corelib.State) bool { return st.Settings.Detached },
				func(v bool) map[string]any { return map[string]any{"detached": v} }),
			normalOptions,
			detachedOptions,
			fileButtons,
		},
	}

	dropHint := func() string {
		if a.st().Settings.Detached {
			return a.tr("sign.dropHintDetached")
		}
		return a.tr("sign.dropHint")
	}

	emptyState := core.View{
		Style: core.Style{FlexGrow: 1, MinHeight: core.Pt(0), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, Gap: 6, Padding: core.All(24)},
		Children: []core.Node{
			core.View{
				Style:     core.Style{Width: core.Pt(42), Height: core.Pt(42), CornerRadius: 21, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter},
				StyleFunc: func() core.Style { return core.Style{Background: a.pal().AccentSoft} },
				Children:  []core.Node{a.icon(lucide.Upload, 20, func(p palette) core.Color { return p.Accent })},
			},
			a.i18n("sign.drop", 15, core.FontWeightMedium, func(p palette) core.Color { return p.Text }),
			a.text(dropHint, 12, core.FontWeightNormal, func(p palette) core.Color { return p.Muted }),
		},
	}

	listView := core.Scroll{
		Style: core.Style{Width: core.Pct(100), FlexGrow: 1, MinHeight: core.Pt(0)},
		Children: []core.Node{
			core.Each(
				func() []corelib.FileItem { return a.st().Files },
				func(f corelib.FileItem) string { return f.Path },
				func(cx *core.Scope, item func() corelib.FileItem, index func() int) core.Node {
					return a.fileRow(item, index)
				},
			),
		},
	}

	listFooter := core.View{
		Style: core.Style{Height: core.Pt(32), FlexShrink: core.NoShrink, Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6, Padding: core.Symmetric(0, 14)},
		Children: []core.Node{
			a.icon(lucide.Upload, 13, func(p palette) core.Color { return p.Faint }),
			a.i18n("sign.dropMore", 12, core.FontWeightNormal, func(p palette) core.Color { return p.Faint }),
		},
	}

	filePanel := core.View{
		TestID: "drop-zone",
		Role:   core.RoleButton,
		OnPress: func(core.PressEvent) {
			if len(a.st().Files) == 0 {
				a.pickFiles()
			}
		},
		OnFileDrop: func(uris []string) {
			hoverDrop.Set(false)
			paths := make([]string, 0, len(uris))
			for _, uri := range uris {
				file, err := core.FileFromURL(uri)
				if err == nil && file.Path != "" {
					paths = append(paths, file.Path)
				}
			}
			a.addPaths(paths)
		},
		OnFileDragEnter: func() { hoverDrop.Set(true) },
		OnFileDragLeave: func() { hoverDrop.Set(false) },
		OnMouseEnter:    func(core.MouseEvent) { hoverDrop.Set(true) },
		OnMouseLeave:    func(core.MouseEvent) { hoverDrop.Set(false) },
		Style:           core.Style{FlexGrow: 1, MinHeight: core.Pt(0), CornerRadius: 8, BorderWidth: 1, Overflow: core.Hidden},
		StyleFunc: func() core.Style {
			p := a.pal()
			hasFiles := len(a.st().Files) > 0
			bg := p.Card
			edge := p.Border
			style := core.BorderSolid
			if !hasFiles {
				edge = p.BorderStrong
				style = core.BorderDashed
			}
			if hoverDrop.Get() {
				edge = p.Accent
				bg = p.Hover
			}
			return core.Style{Background: bg, BorderColor: edge, BorderStyle: style}
		},
		Children: []core.Node{core.Show{
			When: func() bool { return len(a.st().Files) == 0 },
			Then: func(cx *core.Scope) core.Node { return emptyState },
			Else: func(cx *core.Scope) core.Node {
				return core.View{Style: core.Style{FlexGrow: 1, MinHeight: core.Pt(0)}, Children: []core.Node{
					listView,
					a.hairline(func(p palette) core.Color { return p.Border }),
					listFooter,
				}}
			},
		}},
	}

	return core.View{
		Style: core.Style{Height: core.Pct(100), Gap: 8},
		Children: []core.Node{
			toolbarRow,
			filePanel,
		},
	}
}

func (a *App) toastOverlay() core.Node {
	return core.View{
		Style: core.Style{Position: core.Absolute, Left: core.Pt(0), Right: core.Pt(0), Bottom: core.Pt(22), AlignItems: core.AlignCenter},
		Children: []core.Node{core.Show{
			When: func() bool { return a.toastText.Get() != "" },
			Then: func(cx *core.Scope) core.Node {
				dot := core.View{
					Style: core.Style{Width: core.Pt(8), Height: core.Pt(8), CornerRadius: 4},
					StyleFunc: func() core.Style {
						p := a.pal()
						if a.toastOK.Get() {
							return core.Style{Background: p.Ok}
						}
						return core.Style{Background: p.Bad}
					},
				}
				return core.View{
					Role:    core.RoleButton,
					OnPress: func(core.PressEvent) { a.toastText.Set("") },
					Style: core.Style{Height: core.Pt(42), Padding: core.Symmetric(0, 16), CornerRadius: 8, BorderWidth: 1,
						Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10, MaxWidth: core.Pt(620)},
					StyleFunc: func() core.Style {
						p := a.pal()
						return core.Style{Background: p.Card, BorderColor: p.Border}
					},
					Children: []core.Node{dot, core.Text{
						ContentFunc: func() string { return a.toastText.Get() },
						MaxLines:    1,
						Style:       core.Style{FontSize: 13, FontWeight: core.FontWeightMedium},
						StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Text} },
					}},
				}
			},
		}},
	}
}

/* --------------------------------- 日志 --------------------------------- */

// historyRow 一条签名历史：标题、时间、结果，点击展开完整日志。
func (a *App) historyRow(item func() corelib.HistoryItem, index func() int) core.Node {
	expanded := func() bool { return a.expandedHistory.Get() == item().ID }
	toggle := func() {
		id := item().ID
		if a.expandedHistory.Get() == id {
			a.expandedHistory.Set("")
		} else {
			a.expandedHistory.Set(id)
		}
	}
	resultText := func() string {
		e := item()
		if e.Running {
			return a.tr("sign.busy")
		}
		return a.trf("sign.done", e.OK, e.Fail)
	}
	resultColor := func() core.Color {
		p := a.pal()
		e := item()
		if e.Running {
			return p.Accent
		}
		if e.Fail > 0 {
			return p.Bad
		}
		return p.Ok
	}
	chevron := core.Show{
		When: expanded,
		Then: func(cx *core.Scope) core.Node {
			return a.icon(lucide.ChevronDown, 15, func(p palette) core.Color { return p.Muted })
		},
		Else: func(cx *core.Scope) core.Node {
			return a.icon(lucide.ChevronRight, 15, func(p palette) core.Color { return p.Muted })
		},
	}
	return a.card(core.Style{Padding: core.All(0), Overflow: core.Hidden},
		core.View{
			TestID: "history-row-" + item().ID,
			Role:   core.RoleButton,
			OnPress: func(core.PressEvent) {
				toggle()
			},
			Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10, Padding: core.Symmetric(10, 14)},
			Children: []core.Node{
				a.icon(lucide.Clock, 15, func(p palette) core.Color { return p.Muted }),
				core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Gap: 2}, Children: []core.Node{
					core.Text{
						ContentFunc: func() string {
							e := item()
							if e.Title != "" {
								return e.Title
							}
							return e.ID
						},
						MaxLines:  1,
						Style:     core.Style{FontSize: 13, FontWeight: core.FontWeightMedium},
						StyleFunc: func() core.Style { return core.Style{Color: a.pal().Text} },
					},
					core.View{Style: core.Style{Direction: core.Row, Gap: 10, AlignItems: core.AlignCenter}, Children: []core.Node{
						core.Text{
							ContentFunc: func() string { return time.UnixMilli(item().At).Format("2006-01-02 15:04:05") },
							MaxLines:    1,
							Style:       core.Style{FontFamily: core.FontMonospace, FontSize: 11},
							StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Muted} },
						},
						core.Text{
							ContentFunc: resultText,
							MaxLines:    1,
							Style:       core.Style{FontSize: 11, FontWeight: core.FontWeightMedium},
							StyleFunc:   func() core.Style { return core.Style{Color: resultColor()} },
						},
					}},
				}},
				chevron,
			},
		},
		core.Show{When: expanded, Then: func(cx *core.Scope) core.Node {
			panel := core.View{
				TestID: "history-lines-" + item().ID,
				Style:  core.Style{Width: core.Pct(100), Padding: core.Symmetric(12, 14)},
				StyleFunc: func() core.Style {
					return core.Style{Background: a.pal().LogBg}
				},
				Children: []core.Node{core.Text{
					ContentFunc: func() string { return strings.Join(item().Lines, "\n") },
					Selectable:  core.SelectableOn,
					Style:       core.Style{FontFamily: core.FontMonospace, FontSize: 12, LineHeight: 20},
					StyleFunc:   func() core.Style { return core.Style{Color: a.pal().LogText} },
				}},
			}
			return core.View{Style: core.Style{Width: core.Pct(100)}, Children: []core.Node{
				a.hairline(func(p palette) core.Color { return p.Border }),
				panel,
			}}
		}},
	)
}

func (a *App) logPage() core.Node {
	empty := core.View{Style: core.Style{Height: core.Pt(460), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, Gap: 8}, Children: []core.Node{
		core.Icon{
			SVG:       lucide.ScrollText(),
			Style:     core.Style{Width: core.Pt(28), Height: core.Pt(28)},
			StyleFunc: func() core.Style { return core.Style{Color: a.pal().Faint} },
		},
		core.Text{
			ContentFunc: func() string { return a.tr("log.empty") },
			Style:       core.Style{FontSize: 13},
			StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Muted} },
		},
	}}
	list := core.Scroll{
		TestID: "history-list",
		Style:  core.Style{Width: core.Pct(100), Height: core.Pct(100), FlexGrow: 1, MinHeight: core.Pt(0)},
		Children: []core.Node{
			core.Show{When: func() bool { return len(a.st().History) == 0 }, Then: func(cx *core.Scope) core.Node { return empty }},
			core.View{Style: core.Style{Gap: 8, Padding: core.All(0)}, Children: []core.Node{
				core.Each(
					func() []corelib.HistoryItem { return a.st().History },
					func(e corelib.HistoryItem) string { return e.ID },
					func(cx *core.Scope, item func() corelib.HistoryItem, index func() int) core.Node {
						return a.historyRow(item, index)
					},
				),
			}},
		},
	}
	return core.View{
		Style:    core.Style{Height: core.Pct(100)},
		Children: []core.Node{list},
	}
}

/* --------------------------------- 设置 --------------------------------- */

func (a *App) saveSettingsInputs() {
	server := a.setServer.Get()
	key := a.setKey.Get()
	a.cmd("settings.save", map[string]any{"server": server, "api_key": key})
	a.savedNote.Set(true)
}

func (a *App) savePasswordInput() {
	a.cmd("settings.save", map[string]any{
		"password":          a.setPassword.Get(),
		"remember_password": a.st().Settings.RememberPassword,
	})
	a.savedNote.Set(true)
}

// chooseBackgroundImage 让用户选一张本地图片作为透明模式背景。
func (a *App) chooseBackgroundImage() {
	a.cx.PickFiles(core.PickFilesOptions{
		Types:     []string{"image/*"},
		TypesName: a.tr("set.bgImages"),
		Title:     a.tr("set.bgPickTitle"),
	}, func(files []core.File, err error) {
		if err != nil || len(files) == 0 || files[0].Path == "" {
			return
		}
		path := files[0].Path
		a.cx.Post(func() {
			a.cmd("settings.save", map[string]any{"background_image": path})
		})
	})
}

func (a *App) settingsPage() core.Node {
	serverInput := a.input("set-server", a.setServer.Get, a.setServer.Set, func() string { return a.tr("set.server") }, false,
		nil, a.saveSettingsInputs, nil, 0, 34)

	keyInputPlain := func(masked bool) core.Node {
		return a.input("set-key", a.setKey.Get, a.setKey.Set, func() string { return a.tr("set.key") }, masked,
			nil, a.saveSettingsInputs, nil, -1, 34)
	}
	keyRow := core.View{
		Style: core.Style{Direction: core.Row, Gap: 8, AlignItems: core.AlignCenter},
		Children: []core.Node{
			core.Show{When: func() bool { return !a.showKey.Get() }, Then: func(cx *core.Scope) core.Node { return keyInputPlain(true) }},
			core.Show{When: func() bool { return a.showKey.Get() }, Then: func(cx *core.Scope) core.Node { return keyInputPlain(false) }},
			withID(a.smallIconButton(lucide.Eye, func() string {
				if a.showKey.Get() {
					return a.tr("common.hide")
				}
				return a.tr("common.show")
			}, func() { a.showKey.Set(!a.showKey.Get()) }, nil, 74, 34), "set-show-key"),
		},
	}

	label := func(key string) core.Node {
		return a.i18n(key, 12, core.FontWeightMedium, func(p palette) core.Color { return p.Muted })
	}
	field := func(labelKey string, control core.Node) core.Node {
		return core.View{Style: core.Style{Gap: 5}, Children: []core.Node{label(labelKey), control}}
	}
	sectionCard := func(svg func() *core.SVG, titleKey string, right core.Node, children ...core.Node) core.Node {
		head := []core.Node{
			core.View{
				Style:     core.Style{Width: core.Pt(28), Height: core.Pt(28), CornerRadius: 6, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter},
				StyleFunc: func() core.Style { return core.Style{Background: a.pal().AccentSoft} },
				Children:  []core.Node{a.icon(svg, 15, func(p palette) core.Color { return p.Accent })},
			},
			a.i18n(titleKey, 15, core.FontWeightSemibold, func(p palette) core.Color { return p.Text }),
			a.growSpacer(),
		}
		if right != nil {
			head = append(head, right)
		}
		body := append([]core.Node{core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8}, Children: head}}, children...)
		card := a.card(core.Style{Padding: core.All(14), Gap: 10}, body...)
		card.TestID = "set-card-" + strings.TrimPrefix(titleKey, "set.")
		return card
	}

	// 连接
	passwordInput := a.input("set-password", a.setPassword.Get, a.setPassword.Set, func() string { return a.tr("set.password") }, true,
		nil, a.savePasswordInput, nil, -1, 34)
	rememberCheck := ui.Checkbox{
		TestID:  "chk-remember-password",
		Checked: func() bool { return a.st().Settings.RememberPassword },
		OnChange: func(v bool) {
			if v {
				pwd := a.setPassword.Get()
				if pwd == "" {
					a.showToast(a.tr("err.passwordRequired"), false)
					return
				}
				a.cmd("settings.save", map[string]any{"remember_password": true, "password": pwd})
			} else {
				a.cmd("settings.save", map[string]any{"remember_password": false})
			}
			a.savedNote.Set(true)
		},
		TextFunc: func() string { return a.tr("set.rememberPassword") },
		Style:    core.Style{FontSize: 12},
	}
	connCard := sectionCard(lucide.ShieldCheck, "set.conn", nil,
		field("set.server", serverInput),
		field("set.key", keyRow),
		field("set.password", passwordInput),
		rememberCheck,
		a.hairline(func(p palette) core.Color { return p.Border }),
		core.View{Style: core.Style{Direction: core.Row, Gap: 16}, Children: []core.Node{
			core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Gap: 3}, Children: []core.Node{
				label("set.account"),
				a.text(func() string {
					if v := a.st().Settings.Username; v != "" {
						return v
					}
					return "—"
				}, 13, core.FontWeightMedium, func(p palette) core.Color { return p.Text }),
			}},
			core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Gap: 3}, Children: []core.Node{
				label("set.keyName"),
				a.text(func() string {
					if v := a.st().Settings.KeyName; v != "" {
						return v
					}
					return "—"
				}, 13, core.FontWeightMedium, func(p palette) core.Color { return p.Text }),
			}},
		}},
		core.View{Style: core.Style{Direction: core.Row, Gap: 8, AlignItems: core.AlignCenter}, Children: []core.Node{
			label("set.userQuota"),
			a.quotaProgress("quota.daily",
				func() int { return a.st().Quota.DailyUsed }, func() int { return a.st().Quota.DailyQuota }, true),
			a.quotaProgress("quota.total",
				func() int { return a.st().Quota.TotalUsed }, func() int { return a.st().Quota.TotalQuota }, true),
		}},
	)

	// 签名选项
	algoChip := func(name string, width core.Points) core.Node {
		hovered := core.NewSignal(a.cx, false)
		active := func() bool {
			for _, item := range effectiveAlgos(a.st().Settings.Algorithms) {
				if item == name {
					return true
				}
			}
			return false
		}
		return core.View{
			TestID: "algo-" + name,
			Role:   core.RoleButton,
			OnPress: func(core.PressEvent) {
				next := toggleAlgo(a.st().Settings.Algorithms, name)
				a.cmd("settings.save", map[string]any{"algorithms": next})
			},
			OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
			OnMouseLeave: func(core.MouseEvent) { hovered.Set(false) },
			Style:        core.Style{Width: core.Pt(width), Height: core.Pt(30), CornerRadius: 6, BorderWidth: 1, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter},
			StyleFunc: func() core.Style {
				p := a.pal()
				if active() {
					return core.Style{Background: p.Accent, BorderColor: p.Accent}
				}
				bg := p.Card
				if hovered.Get() {
					bg = p.Hover
				}
				return core.Style{Background: bg, BorderColor: p.BorderStrong}
			},
			Children: []core.Node{core.Text{
				ContentFunc: func() string { return digestDisplay(name) },
				MaxLines:    1,
				Style:       core.Style{FontSize: 12, FontWeight: core.FontWeightMedium},
				StyleFunc: func() core.Style {
					p := a.pal()
					if active() {
						return core.Style{Color: p.OnAccent}
					}
					return core.Style{Color: p.Text}
				},
			}},
		}
	}

	tsaSelect := ui.Select[string]{
		TestID:      "set-tsa",
		OptionsFunc: a.tsaOptions,
		Value:       func() string { return a.defaultService().Name },
		OnChange:    func(name string) { a.chooseDefault(name) },
		PopupStyle:  core.Style{MinWidth: core.Pt(300)},
		// 未勾选时间戳或选择走 Worker 代理时，时间戳服务下拉不可用
		Disabled:  func() bool { return !a.st().Settings.Timestamp || a.st().Settings.TSAProxy },
		LabelFunc: func() string { return a.tr("set.ts") },
		Style:     core.Style{Width: core.Pt(170), Height: core.Pt(34), FontSize: 13},
	}
	tsaTestBtn := withID(a.smallIconButton(lucide.Play, func() string {
		if a.st().TSAProbe.Active {
			return a.tr("set.tsTesting")
		}
		return a.tr("set.tsTest")
	}, func() {
		a.cmd("tsa.test", nil)
	}, func() bool {
		st := a.st()
		return !st.Settings.Timestamp || st.TSAProbe.Active
	}, 88, 34), "set-tsa-test")
	tsaProbeText := core.Show{
		When: func() bool {
			return !a.st().TSAProbe.Active && (a.st().TSAProbe.URL != "" || a.st().TSAProbe.Error != "")
		},
		Then: func(cx *core.Scope) core.Node {
			return core.Text{
				ContentFunc: func() string {
					p := a.st().TSAProbe
					if p.OK {
						return fmt.Sprintf("%d ms", p.MS)
					}
					return a.tr("set.tsFail")
				},
				MaxLines: 1,
				Style:    core.Style{FontSize: 12, FontWeight: core.FontWeightMedium},
				StyleFunc: func() core.Style {
					if a.st().TSAProbe.OK {
						return core.Style{Color: a.pal().Ok}
					}
					return core.Style{Color: a.pal().Bad}
				},
			}
		},
	}
	tsaProxyCheck := ui.Checkbox{
		TestID:   "chk-tsa-proxy",
		Checked:  func() bool { return a.st().Settings.TSAProxy },
		Disabled: func() bool { return !a.st().Settings.Timestamp },
		OnChange: func(v bool) {
			a.cmd("settings.save", map[string]any{"tsa_proxy": v})
		},
		TextFunc: func() string { return a.tr("set.tsProxy") },
		Style:    core.Style{FontSize: 13},
	}
	ignoreUsageCheck := ui.Checkbox{
		TestID:   "chk-ignore-usage",
		Checked:  func() bool { return a.st().Settings.IgnoreUsage },
		OnChange: func(v bool) { a.cmd("settings.save", map[string]any{"ignore_usage": v}) },
		TextFunc: func() string { return a.tr("set.ignoreUsage") },
		Style:    core.Style{FontSize: 13},
	}

	signingCard := sectionCard(lucide.PenLine, "set.signing", nil,
		field("set.algo", core.View{Style: core.Style{Direction: core.Row, Gap: 8}, Children: []core.Node{
			algoChip("sha256", 80), algoChip("sha1", 62), algoChip("sha384", 72), algoChip("sha512", 72),
		}}),
		field("set.ts", core.View{Style: core.Style{Direction: core.Row, Gap: 8, AlignItems: core.AlignCenter}, Children: []core.Node{
			tsaSelect, withID(a.smallIconButton(lucide.Settings, func() string { return a.tr("tsa.manage") }, func() { a.editService(""); a.tsaOpen.Set(true) }, func() bool { return a.st().Busy }, 76, 34), "set-tsa-manage"), tsaTestBtn, tsaProbeText,
		}}),
		core.Show{When: func() bool { return !a.st().Settings.LocalMode }, Then: func(cx *core.Scope) core.Node { return tsaProxyCheck }},
		core.View{Style: core.Style{Direction: core.Row, Gap: 16, AlignItems: core.AlignStart}, Children: []core.Node{
			core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Gap: 10}, Children: []core.Node{
				core.View{Style: core.Style{Direction: core.Row, Gap: 16, Wrap: core.Wrap}, Children: []core.Node{
					ui.Checkbox{TestID: "chk-timestamp", Checked: func() bool { return a.st().Settings.Timestamp }, OnChange: func(v bool) {
						a.cmd("settings.save", map[string]any{"timestamp": v})
					}, TextFunc: func() string { return a.tr("set.tsOn") }, Style: core.Style{FontSize: 13}},
					ui.Checkbox{TestID: "chk-backup", Checked: func() bool { return a.st().Settings.Backup }, OnChange: func(v bool) {
						a.cmd("settings.save", map[string]any{"backup": v})
					}, TextFunc: func() string { return a.tr("set.backup") }, Style: core.Style{FontSize: 13}},
				}},
				ignoreUsageCheck,
				core.Show{When: func() bool { return personal != nil }, Then: func(cx *core.Scope) core.Node {
					label := func() string { return a.tr("set.allowExpiredSelection") }
					return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10}, Children: []core.Node{
						a.localSwitch("set-allow-expired", label, func() bool { return a.st().Settings.AllowExpiredSelection },
							func() bool { return a.st().Busy || a.certBusy.Get() }, func(v bool) {
								a.cmd("settings.save", map[string]any{"allow_expired_selection": v})
							}),
						core.Text{ContentFunc: label, Style: core.Style{FontSize: 13, LineHeight: 19, FlexGrow: 1, FlexBasis: core.Pt(0)}, StyleFunc: func() core.Style { return core.Style{Color: a.pal().Text} }},
					}}
				}},
			}},
			core.Show{When: func() bool { return a.defaultService().AllowTime && a.st().Settings.Timestamp }, Then: func(cx *core.Scope) core.Node {
				return a.customTimePanel()
			}},
		}},
	)

	// 界面
	langSelect := ui.Select[string]{
		TestID:     "set-lang",
		Options:    langOptions(),
		Value:      func() string { return a.lang() },
		OnChange:   func(v string) { a.cmd("settings.save", map[string]any{"lang": v}) },
		LabelFunc:  func() string { return a.tr("set.lang") },
		Style:      core.Style{Width: core.Pt(150), Height: core.Pt(34), FontSize: 13},
		PopupStyle: core.Style{MinWidth: core.Pt(200)},
	}
	themeSelect := ui.Select[string]{
		TestID: "set-theme",
		OptionsFunc: func() []ui.Option[string] {
			return []ui.Option[string]{
				{Value: "auto", Label: a.tr("set.auto")},
				{Value: "dark", Label: a.tr("set.dark")},
				{Value: "light", Label: a.tr("set.light")},
			}
		},
		Value: func() string {
			v := a.st().Settings.Theme
			if v == "" {
				return "auto"
			}
			return v
		},
		OnChange: func(v string) {
			a.cmd("settings.save", map[string]any{"theme": v})
		},
		LabelFunc: func() string { return a.tr("set.mode") },
		Style:     core.Style{Width: core.Pt(150), Height: core.Pt(34), FontSize: 13},
	}
	themePresetSelect := ui.Select[string]{
		TestID: "set-theme-preset",
		OptionsFunc: func() []ui.Option[string] {
			presets := []string{"minimal", "executive", "tech", "gold", "cute", "glass"}
			out := make([]ui.Option[string], 0, len(presets))
			for _, preset := range presets {
				out = append(out, ui.Option[string]{Value: preset, Label: a.tr("theme." + preset)})
			}
			return out
		},
		Value: func() string {
			v := a.st().Settings.ThemePreset
			if v == "" {
				return "minimal"
			}
			return v
		},
		OnChange: func(v string) {
			a.cmd("settings.save", map[string]any{"theme_preset": v})
		},
		LabelFunc:  func() string { return a.tr("set.theme") },
		Style:      core.Style{Width: core.Pt(150), Height: core.Pt(34), FontSize: 13},
		PopupStyle: core.Style{MinWidth: core.Pt(180)},
	}
	fontSelect := ui.Select[string]{
		TestID: "set-font",
		OptionsFunc: func() []ui.Option[string] {
			return []ui.Option[string]{
				{Value: "sarasa", Label: a.tr("font.sarasa")},
				{Value: "maple", Label: a.tr("font.maple")},
				{Value: "system", Label: a.tr("font.system")},
			}
		},
		Value: func() string {
			switch a.st().Settings.FontFamily {
			case "maple":
				return "maple"
			case "system":
				return "system"
			default:
				return "sarasa"
			}
		},
		OnChange: func(v string) {
			a.cmd("settings.save", map[string]any{"font_family": v})
		},
		LabelFunc: func() string { return a.tr("set.font") },
		Style:     core.Style{Width: core.Pt(150), Height: core.Pt(34), FontSize: 13},
	}

	savedBadge := core.Show{When: func() bool { return a.savedNote.Get() }, Then: func(cx *core.Scope) core.Node {
		return a.badge(func() string { return a.tr("set.saved") },
			func(p palette) core.Color { return p.Ok },
			func(p palette) core.Color { return p.OkSoft },
			core.Style{Padding: core.Symmetric(2, 8), MinHeight: core.Pt(22)})
	}}

	transparentCheck := ui.Checkbox{
		TestID:   "chk-transparent",
		Checked:  func() bool { return a.st().Settings.TransparentMode },
		OnChange: func(v bool) { a.cmd("settings.save", map[string]any{"transparent_mode": v}) },
		TextFunc: func() string { return a.tr("set.transparent") },
		Style:    core.Style{FontSize: 13},
	}
	bgName := func() string {
		path := a.st().Settings.BackgroundImage
		if path == "" {
			return a.tr("set.bgNone")
		}
		if i := strings.LastIndexAny(path, `/\`); i >= 0 && i+1 < len(path) {
			return path[i+1:]
		}
		return path
	}
	bgRow := core.View{Style: core.Style{Direction: core.Row, Gap: 8, AlignItems: core.AlignCenter}, Children: []core.Node{
		core.View{
			Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Height: core.Pt(32), Padding: core.Symmetric(0, 10),
				CornerRadius: 6, BorderWidth: 1, JustifyContent: core.JustifyCenter},
			StyleFunc: func() core.Style {
				p := a.pal()
				return core.Style{Background: p.InputBg, BorderColor: p.BorderStrong}
			},
			Children: []core.Node{core.Text{
				ContentFunc: bgName,
				MaxLines:    1,
				Style:       core.Style{FontSize: 12, FontFamily: core.FontMonospace},
				StyleFunc: func() core.Style {
					if a.st().Settings.BackgroundImage == "" {
						return core.Style{Color: a.pal().Faint}
					}
					return core.Style{Color: a.pal().Text}
				},
			}},
		},
		withID(a.smallIconButton(lucide.Image, func() string { return a.tr("set.bgPick") }, a.chooseBackgroundImage,
			func() bool { return !a.st().Settings.TransparentMode || a.st().Busy }, 100, 32), "btn-bg-image"),
		withID(a.smallIconButton(lucide.X, func() string { return a.tr("set.bgClear") }, func() {
			a.cmd("settings.save", map[string]any{"background_image": ""})
		}, func() bool { return a.st().Settings.BackgroundImage == "" }, 68, 32), "btn-bg-clear"),
	}}

	uiCard := sectionCard(lucide.Languages, "set.ui", savedBadge,
		core.View{Style: core.Style{Direction: core.Row, Gap: 14}, Children: []core.Node{
			field("set.lang", langSelect),
			field("set.theme", themePresetSelect),
		}},
		core.View{Style: core.Style{Direction: core.Row, Gap: 14}, Children: []core.Node{
			field("set.mode", themeSelect),
			field("set.font", fontSelect),
		}},
		a.hairline(func(p palette) core.Color { return p.Border }),
		core.View{Style: core.Style{Direction: core.Row, Gap: 10, AlignItems: core.AlignCenter, Wrap: core.Wrap}, Children: []core.Node{
			transparentCheck,
			a.i18n("set.transparentHint", 11, core.FontWeightNormal, func(p palette) core.Color { return p.Faint }),
		}},
		field("set.bgImage", bgRow),
	)

	// 软件信息
	aboutHeader := core.View{Style: core.Style{Direction: core.Row, Gap: 12, AlignItems: core.AlignCenter}, Children: []core.Node{
		a.appLogo(44, 24),
		core.View{TestID: "set-about-version", Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Gap: 2}, Children: []core.Node{
			a.rawText("CertumSigner", 16, core.FontWeightSemibold, func(p palette) core.Color { return p.Text }),
			core.Text{
				Content:   "v" + corelib.Version(),
				Style:     core.Style{FontSize: 12, LineHeight: 17},
				StyleFunc: func() core.Style { return core.Style{Color: a.pal().Faint} },
			},
		}},
	}}
	aboutCard := sectionCard(lucide.Info, "set.about", nil,
		aboutHeader,
		core.Text{
			ContentFunc: func() string { return a.tr("set.aboutDesc") },
			Style:       core.Style{FontSize: 12, LineHeight: 19},
			StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Muted} },
		},
		core.Text{
			ContentFunc: func() string { return a.tr("set.aboutFeatures") },
			Style:       core.Style{FontSize: 12, LineHeight: 19},
			StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Muted} },
		},
		core.View{
			Role: core.RoleButton,
			OnPress: func(core.PressEvent) {
				a.cx.OpenURL("https://github.com/PIKACHUIM/CertumSigner", nil)
			},
			Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6},
			Children: []core.Node{
				a.icon(lucide.ExternalLink, 14, func(p palette) core.Color { return p.Accent }),
				a.text(func() string { return "https://github.com/PIKACHUIM/CertumSigner" }, 12, core.FontWeightMedium,
					func(p palette) core.Color { return p.Accent }),
			},
		},
		a.growSpacer(),
		a.hairline(func(p palette) core.Color { return p.Border }),
		core.View{Style: core.Style{Direction: core.Row, Gap: 8, Wrap: core.Wrap, AlignItems: core.AlignCenter}, Children: []core.Node{
			withID(a.btnWithIcon(lucide.ScrollText, func() string { return a.tr("set.license") }, func() {
				a.cmd("page.set", map[string]any{"page": "license"})
			}, "outline", nil, 12, core.Style{Height: core.Pt(32), Padding: core.Symmetric(0, 12)}), "btn-license"),
			withID(a.btnWithIcon(lucide.ExternalLink, func() string { return a.tr("set.project") }, func() {
				a.cx.OpenURL("https://github.com/PIKACHUIM/CertumSigner", nil)
			}, "outline", nil, 12, core.Style{Height: core.Pt(32), Padding: core.Symmetric(0, 12)}), "btn-project"),
			core.Show{When: updateSupportedPlatform, Then: func(cx *core.Scope) core.Node {
				return withID(a.btnWithIcon(lucide.RefreshCw, a.updateButtonLabel, a.onUpdateButton, "primary", a.updateButtonDisabled, 12,
					core.Style{Height: core.Pt(32), Padding: core.Symmetric(0, 12)}), "btn-check-update")
			}},
			withID(a.btnWithIcon(lucide.LogOut, func() string {
				if a.st().Settings.LocalMode {
					return a.tr("login.submit")
				}
				return a.tr("set.relogin")
			}, a.confirmRelogin, "ghost", func() bool { return a.st().Busy || a.certBusy.Get() }, 12,
				core.Style{Height: core.Pt(32), Padding: core.Symmetric(0, 12)}), "btn-relogin"),
		}},
	)

	// 左右两列各自撑满页面：顶部卡片保持自然高度，底部卡片吃掉剩余空间，
	// 这样两列最终高度一致且占满整页，又不强迫同一行的卡片等高。
	growCard := func(node core.Node) core.Node {
		if view, ok := node.(core.View); ok {
			view.Style.FlexGrow = 1
			view.Style.MinHeight = core.Pt(0)
			return view
		}
		return node
	}
	leftCol := core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Height: core.Pct(100), MinHeight: core.Pt(0), Gap: 12},
		Children: []core.Node{connCard, growCard(uiCard)}}
	rightCol := core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Height: core.Pct(100), MinHeight: core.Pt(0), Gap: 12},
		Children: []core.Node{signingCard, growCard(aboutCard)}}

	return core.View{
		Style: core.Style{Height: core.Pct(100)},
		Children: []core.Node{
			core.View{
				Style:    core.Style{Direction: core.Row, Gap: 16, FlexGrow: 1, MinHeight: core.Pt(0), Height: core.Pct(100), AlignItems: core.AlignStretch},
				Children: []core.Node{leftCol, rightCol},
			},
		},
	}
}

func effectiveAlgos(list []string) []string {
	order := []string{"sha1", "sha256", "sha384", "sha512"}
	seen := map[string]bool{}
	for _, item := range list {
		if seen[item] {
			continue
		}
		switch item {
		case "sha1", "sha256", "sha384", "sha512":
			seen[item] = true
		}
	}
	out := make([]string, 0, len(seen))
	for _, item := range order {
		if seen[item] {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		out = append(out, "sha256")
	}
	return out
}

// toggleAlgo 复刻设置页摘要算法胶囊的切换规则（至少保留一种）。
func toggleAlgo(list []string, name string) []string {
	current := effectiveAlgos(list)
	next := make([]string, 0, len(current)+1)
	found := false
	for _, item := range current {
		if item == name {
			found = true
			continue
		}
		next = append(next, item)
	}
	if !found {
		next = append(next, name)
	} else if len(next) == 0 {
		return current // 最后一项不能取消
	}
	order := []string{"sha1", "sha256", "sha384", "sha512"}
	present := map[string]bool{}
	for _, item := range next {
		present[item] = true
	}
	out := make([]string, 0, len(next))
	for _, item := range order {
		if present[item] {
			out = append(out, item)
		}
	}
	return out
}

/* --------------------------------- 许可 --------------------------------- */

func (a *App) licensePage() core.Node {
	card := a.card(core.Style{FlexGrow: 1, MinHeight: core.Pt(0), Padding: core.All(20), Gap: 12},
		core.View{Style: core.Style{Direction: core.Row, JustifyContent: core.JustifySpaceBetween, AlignItems: core.AlignCenter}, Children: []core.Node{
			a.i18n("lic.docTitle", 15, core.FontWeightSemibold, func(p palette) core.Color { return p.Text }),
			a.i18n("lic.readonly", 12, core.FontWeightNormal, func(p palette) core.Color { return p.Faint }),
		}},
		a.hairline(func(p palette) core.Color { return p.Border }),
		core.Scroll{
			Style: core.Style{FlexGrow: 1, MinHeight: core.Pt(0)},
			Children: []core.Node{core.Text{
				ContentFunc: func() string { return licenseText(a.lang()) },
				Selectable:  core.SelectableOn,
				Style:       core.Style{FontSize: 13, LineHeight: 22},
				StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Text} },
			}},
		},
	)

	return core.View{
		Style:    core.Style{Height: core.Pct(100)},
		Children: []core.Node{card},
	}
}

func langOptions() []ui.Option[string] {
	out := make([]ui.Option[string], 0, len(supportedLangs))
	for _, l := range supportedLangs {
		out = append(out, ui.Option[string]{Value: l.code, Label: l.label})
	}
	return out
}
