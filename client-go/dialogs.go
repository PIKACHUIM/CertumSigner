package main

import (
	"fmt"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/PIKACHUIM/CertumSigner/client-go/corelib"
)

func (a *App) closeDetails() {
	a.detailsOpen.Set(false)
	a.detailsData.Set(nil)
}

func (a *App) confirmDialog() core.Node {
	return ui.AlertDialog{
		Open: func() bool { return a.confirmOpen.Get() },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				a.confirmOpen.Set(false)
				a.confirmAction = nil
			}
		},
		Title: "CertumSigner",
		DescriptionFunc: func() string {
			return a.confirmBody.Get()
		},
		Actions: []ui.AlertAction{
			{
				TextFunc: func() string { return a.tr("dialog.cancel") },
				Role:     core.AlertCancel,
				OnPress: func() {
					a.confirmOpen.Set(false)
					a.confirmAction = nil
				},
				TestID: "confirm-cancel",
			},
			{
				TextFunc: func() string { return a.tr("dialog.ok") },
				Variant:  ui.ButtonPrimary,
				Default:  true,
				OnPress: func() {
					action := a.confirmAction
					a.confirmAction = nil
					a.confirmOpen.Set(false)
					if action != nil {
						action()
					}
				},
				TestID: "confirm-ok",
			},
		},
		TestID: "confirm-dialog",
	}
}

func (a *App) infoDialog() core.Node {
	return ui.Dialog{
		Open: func() bool { return a.infoOpen.Get() },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				a.infoOpen.Set(false)
			}
		},
		Title: "CertumSigner",
		Style: core.Style{Width: core.Pt(520)},
		Children: []core.Node{
			core.Text{
				ContentFunc: func() string { return a.infoBody.Get() },
				Selectable:  core.SelectableOn,
				Style:       core.Style{FontFamily: core.FontMonospace, FontSize: 12, LineHeight: 20},
				StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Text} },
			},
		},
		Footer: []core.Node{
			ui.Button{
				TextFunc: func() string { return a.tr("dialog.ok") },
				Icon:     lucide.Check,
				Variant:  ui.ButtonPrimary,
				OnPress:  func() { a.infoOpen.Set(false) },
				TestID:   "info-ok",
			},
		},
		TestID: "info-dialog",
	}
}

func groupHex(hex string, group int) string {
	if group <= 0 || len(hex) <= group {
		return hex
	}
	var b strings.Builder
	for i := 0; i < len(hex); i++ {
		if i > 0 && i%group == 0 {
			b.WriteByte(' ')
		}
		b.WriteByte(hex[i])
	}
	return b.String()
}

func (a *App) detailRow(label, value string) core.Node {
	return core.View{
		Style: core.Style{Direction: core.Row, Gap: 12, AlignItems: core.AlignStart},
		Children: []core.Node{
			core.Text{
				Content:   label,
				Style:     core.Style{Width: core.Pt(120), FlexShrink: core.NoShrink, FontSize: 12, FontWeight: core.FontWeightMedium, LineHeight: 20},
				StyleFunc: func() core.Style { return core.Style{Color: a.pal().Muted} },
			},
			core.Text{
				Content:    value,
				Selectable: core.SelectableOn,
				Style:      core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), FontSize: 13, LineHeight: 20},
				StyleFunc:  func() core.Style { return core.Style{Color: a.pal().Text} },
			},
		},
	}
}

func (a *App) detailHeading(text string) core.Node {
	return core.Text{
		Content:   text,
		Style:     core.Style{FontSize: 13, FontWeight: core.FontWeightSemibold, LineHeight: 20, Margin: core.Edges{Top: 8}},
		StyleFunc: func() core.Style { return core.Style{Color: a.pal().Accent} },
	}
}

func (a *App) detailsContent(d corelib.Details) core.Node {
	faint := func(p palette) core.Color { return p.Faint }
	rows := make([]core.Node, 0, 32)

	rows = append(rows, a.detailRow(a.tr("details.path"), d.Path))
	sizeText := d.SizeText
	if d.Size > 0 {
		sizeText += fmt.Sprintf("  (%d B)", int64(d.Size))
	}
	rows = append(rows, a.detailRow(a.tr("details.size"), sizeText))
	rows = append(rows, a.detailRow(a.tr("details.status"), a.tr(stateLabelKey(d.State))))
	if d.Error != "" {
		rows = append(rows, a.detailRow(a.tr("details.error"), d.Error))
	}
	verify := a.tr("details.notVerified")
	if d.Verified {
		if d.VerifyOK {
			verify = a.tr("sign.valid")
		} else {
			verify = a.tr("sign.invalid")
			if d.VerifyNote != "" {
				verify += " · " + d.VerifyNote
			}
		}
	}
	rows = append(rows, a.detailRow(a.tr("details.verify"), verify))

	digestNames := make([]string, 0, len(d.Digests))
	for _, item := range d.Digests {
		digestNames = append(digestNames, digestDisplay(item))
	}
	digestText := strings.Join(digestNames, " / ")
	if digestText == "" {
		digestText = a.tr("details.no")
	}
	rows = append(rows, a.detailRow(a.tr("details.digests"), digestText))
	cross := a.tr("details.no")
	if d.CrossSigned {
		cross = a.tr("details.yes")
	}
	rows = append(rows, a.detailRow(a.tr("details.cross"), cross))

	if len(d.Signatures) == 0 {
		if d.Verified && d.VerifyOK {
			rows = append(rows, a.detailHeading(a.tr("details.catalogSigned")))
		} else {
			rows = append(rows, a.detailHeading(a.tr("details.notSigned")))
		}
	}

	for i, h := range d.Hashes {
		label := ""
		if i == 0 {
			label = a.tr("details.hash")
		}
		rows = append(rows, a.detailRow(label, h.Display+"  "+groupHex(h.Hex, 16)))
	}

	for i, sig := range d.Signatures {
		heading := fmt.Sprintf("#%d  %s", i+1, digestDisplay(sig.Digest))
		if sig.Nested {
			heading += " · " + a.tr("details.nested")
		}
		rows = append(rows, a.detailHeading(heading))
		if sig.SignatureAlgorithm != "" {
			rows = append(rows, a.detailRow(a.tr("details.algorithm"), sig.SignatureAlgorithm))
		}
		rows = append(rows, a.detailRow(a.tr("details.subject"), sig.Subject))
		rows = append(rows, a.detailRow(a.tr("details.issuer"), sig.Issuer))
		rows = append(rows, a.detailRow(a.tr("details.serial"), sig.Serial))
		rows = append(rows, a.detailRow(a.tr("details.validity"), sig.NotBefore+" → "+sig.NotAfter))
		rows = append(rows, a.detailRow(a.tr("details.fingerprint"), sig.Fingerprint))
		timestamp := a.tr("details.no")
		if sig.Timestamped {
			timestamp = a.tr("details.yes")
		}
		rows = append(rows, a.detailRow(a.tr("details.timestamp"), timestamp))
	}

	rows = append(rows, a.text(func() string { return a.tr("details.hint") }, 12, core.FontWeightNormal, faint))

	return core.Scroll{
		Style: core.Style{MaxHeight: core.Pt(480), Padding: core.Edges{Right: 6}},
		Children: []core.Node{
			core.View{Style: core.Style{Gap: 6}, Children: rows},
		},
	}
}

func (a *App) detailsDialog() core.Node {
	return ui.Dialog{
		Open: func() bool { return a.detailsOpen.Get() && a.detailsData.Get() != nil },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				a.closeDetails()
			}
		},
		TitleFunc: func() string {
			if a.detailsCertFirst.Get() {
				return a.tr("details.certTitle")
			}
			return a.tr("details.title")
		},
		Style: core.Style{Width: core.Pt(720)},
		Children: []core.Node{
			core.Show{
				When: func() bool { return a.detailsData.Get() != nil },
				Then: func(cx *core.Scope) core.Node {
					d := *a.detailsData.Get()
					return a.detailsContent(d)
				},
			},
		},
		Footer: []core.Node{
			ui.Button{
				TextFunc: func() string { return a.tr("details.close") },
				Icon:     lucide.X,
				Variant:  ui.ButtonSecondary,
				OnPress:  a.closeDetails,
				TestID:   "details-close",
			},
		},
		TestID: "details-dialog",
	}
}

// keyDialog 新建密钥弹窗：填写名称、选择证书凭据并验证账号密码。
func (a *App) keyDialog() core.Node {
	nameInput := a.input("key-name", a.keyName.Get, a.keyName.Set, func() string { return a.tr("keys.namePlaceholder") }, false,
		nil, nil, nil, 0, 34)
	passInput := a.input("key-password", a.keyPassword.Get, a.keyPassword.Set, func() string { return a.tr("keys.password") }, true,
		nil, nil, nil, 0, 34)
	remember := ui.Checkbox{
		TestID:   "chk-key-remember",
		Checked:  func() bool { return a.keyRemember.Get() },
		OnChange: func(v bool) { a.keyRemember.Set(v) },
		TextFunc: func() string { return a.tr("keys.rememberPassword") },
		Style:    core.Style{FontSize: 12},
	}
	credSelect := a.credSelectNode(260)
	return ui.Dialog{
		Open: func() bool { return a.keyDialogOpen.Get() },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				a.keyDialogOpen.Set(false)
			}
		},
		TitleFunc: func() string { return a.tr("keys.newTitle") },
		Style:     core.Style{Width: core.Pt(460)},
		Children: []core.Node{
			core.View{Style: core.Style{Gap: 12}, Children: []core.Node{
				core.View{Style: core.Style{Gap: 5}, Children: []core.Node{
					a.i18n("keys.name", 12, core.FontWeightMedium, func(p palette) core.Color { return p.Muted }),
					nameInput,
				}},
				core.View{Style: core.Style{Gap: 5}, Children: []core.Node{
					a.text(a.credLabelText(), 12, core.FontWeightMedium, func(p palette) core.Color { return p.Muted }),
					core.View{Style: core.Style{Direction: core.Row, Gap: 8, AlignItems: core.AlignCenter}, Children: []core.Node{
						credSelect,
						withID(a.smallIconButton(lucide.RefreshCw, func() string { return a.tr("keys.refreshCreds") }, func() {
							a.cmd("keys.refresh_credentials", nil)
						}, func() bool { return a.st().Busy }, 94, 34), "key-refresh-creds"),
					}},
				}},
				core.View{Style: core.Style{Gap: 5}, Children: []core.Node{
					a.i18n("keys.password", 12, core.FontWeightMedium, func(p palette) core.Color { return p.Muted }),
					passInput,
				}},
				remember,
				a.i18n("keys.passwordBody", 12, core.FontWeightNormal, func(p palette) core.Color { return p.Faint }),
			}},
		},
		Footer: []core.Node{
			ui.Button{
				TextFunc: func() string { return a.tr("dialog.cancel") },
				Icon:     lucide.X,
				Variant:  ui.ButtonSecondary,
				OnPress:  func() { a.keyDialogOpen.Set(false) },
				TestID:   "key-cancel",
			},
			ui.Button{
				TextFunc: func() string { return a.tr("keys.create") },
				Icon:     lucide.Plus,
				Variant:  ui.ButtonPrimary,
				OnPress: func() {
					if a.keyPassword.Get() == "" {
						a.showToast(a.tr("err.passwordRequired"), false)
						return
					}
					a.keyDialogOpen.Set(false)
					a.createKey()
				},
				TestID: "key-create",
			},
		},
		TestID: "key-dialog",
	}
}

// passwordDialog 新建 / 换发 / 切换密钥前的账号密码确认弹窗。
func (a *App) passwordDialog() core.Node {
	passInput := a.input("pass-input", a.passValue.Get, a.passValue.Set, func() string { return a.tr("keys.password") }, true,
		func(string) { a.confirmPassword() }, nil, nil, 0, 34)
	remember := ui.Checkbox{
		TestID:   "chk-pass-remember",
		Checked:  func() bool { return a.passRemember.Get() },
		OnChange: func(v bool) { a.passRemember.Set(v) },
		TextFunc: func() string { return a.tr("keys.rememberPassword") },
		Style:    core.Style{FontSize: 12},
	}
	close := func() {
		a.passOpen.Set(false)
		a.passAction = nil
	}
	return ui.Dialog{
		Open: func() bool { return a.passOpen.Get() },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				close()
			}
		},
		TitleFunc: func() string { return a.passTitle.Get() },
		Style:     core.Style{Width: core.Pt(420)},
		Children: []core.Node{
			core.View{Style: core.Style{Gap: 12}, Children: []core.Node{
				core.Text{
					ContentFunc: func() string { return a.passBody.Get() },
					Style:       core.Style{FontSize: 13, LineHeight: 20},
					StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Muted} },
				},
				core.View{Style: core.Style{Gap: 5}, Children: []core.Node{
					a.i18n("keys.password", 12, core.FontWeightMedium, func(p palette) core.Color { return p.Muted }),
					passInput,
				}},
				remember,
			}},
		},
		Footer: []core.Node{
			ui.Button{
				TextFunc: func() string { return a.tr("dialog.cancel") },
				Icon:     lucide.X,
				Variant:  ui.ButtonSecondary,
				OnPress:  close,
				TestID:   "pass-cancel",
			},
			ui.Button{
				TextFunc: func() string { return a.tr("dialog.ok") },
				Icon:     lucide.Check,
				Variant:  ui.ButtonPrimary,
				OnPress:  a.confirmPassword,
				TestID:   "pass-ok",
			},
		},
		TestID: "pass-dialog",
	}
}

func (a *App) confirmPassword() {
	if a.passValue.Get() == "" {
		a.showToast(a.tr("err.passwordRequired"), false)
		return
	}
	action := a.passAction
	a.passAction = nil
	remember := a.passRemember.Get()
	pwd := a.passValue.Get()
	a.passOpen.Set(false)
	if action != nil {
		action(pwd, remember)
	}
}

// switchDialog 切换密钥前询问是否忘记之前保存的密钥（取消 / 保留并切换 / 忘记并切换）。
func (a *App) switchDialog() core.Node {
	close := func() { a.switchOpen.Set(false) }
	return ui.Dialog{
		Open: func() bool { return a.switchOpen.Get() },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				a.switchOpen.Set(false)
			}
		},
		TitleFunc: func() string { return a.tr("keys.switchTitle") },
		Style:     core.Style{Width: core.Pt(440)},
		Children: []core.Node{
			core.Text{
				ContentFunc: func() string { return a.tr("keys.switchAsk") },
				Style:       core.Style{FontSize: 13, LineHeight: 20},
				StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Muted} },
			},
		},
		Footer: []core.Node{
			ui.Button{
				TextFunc: func() string { return a.tr("keys.switchCancel") },
				Icon:     lucide.X,
				Variant:  ui.ButtonSecondary,
				OnPress:  close,
				TestID:   "switch-cancel",
			},
			ui.Button{
				TextFunc: func() string { return a.tr("keys.switchKeep") },
				Icon:     lucide.CircleCheck,
				Variant:  ui.ButtonOutline,
				OnPress: func() {
					target := a.switchTarget.Get()
					close()
					a.performUse(target, "")
				},
				TestID: "switch-keep",
			},
			ui.Button{
				TextFunc: func() string { return a.tr("keys.switchForget") },
				Icon:     lucide.Eraser,
				Variant:  ui.ButtonDanger,
				OnPress: func() {
					target := a.switchTarget.Get()
					old := a.activeLocalKeyID()
					close()
					a.performUse(target, old)
				},
				TestID: "switch-forget",
			},
		},
		TestID: "switch-dialog",
	}
}
