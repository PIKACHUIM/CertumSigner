package main

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"slices"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
)

// 非 Windows 平台不展示依赖系统个人证书库的入口。
var personal interface {
	List() ([]personalCert, error)
	Import() error
	View(id string) error
	Delete(id, typed string) error
}

type personalCert struct {
	ID, Name, Issuer, Algorithm, Subject, IssuerDN, Serial, Signature, Purposes string
	subjectDER, issuerDER                                                       string
	From, Until                                                                 time.Time
	Signing, HasKey, CanSign                                                    bool
}

func (a *App) certByID(id string) personalCert {
	for _, c := range a.personalCerts.Get() {
		if c.ID == id {
			return c
		}
	}
	return personalCert{}
}
func (a *App) certDisabled(id string) bool { return slices.Contains(a.st().Settings.DisabledCerts, id) }
func (a *App) certStatus(c personalCert) string {
	now := time.Now()
	switch {
	case c.Signing && c.ID != "" && a.certDisabled(c.ID):
		return "keys.disabled"
	case !c.Signing:
		return "local.other"
	case !c.HasKey:
		return "local.noKey"
	case !c.CanSign:
		return "local.readOnly"
	case c.From.IsZero() || c.Until.Before(c.From) || now.Before(c.From):
		return "local.invalid"
	case now.After(c.Until):
		return "local.expired"
	default:
		return "local.enabled"
	}
}
func (a *App) refreshPersonal() {
	if personal == nil || a.certBusy.Get() {
		return
	}
	items, err := personal.List()
	if err != nil {
		a.certError.Set(err.Error())
		a.personalCerts.Set(nil)
		a.selectedCert.Set("")
		return
	}
	a.certError.Set("")
	a.personalCerts.Set(items)
	if c := a.certByID(a.selectedCert.Get()); c.ID == "" || (!c.Signing && !a.showOtherCerts.Get()) {
		a.selectedCert.Set("")
	}
}
func (a *App) certOperation(fn func() error, success string) {
	if a.certBusy.Get() || a.st().Busy {
		return
	}
	a.certBusy.Set(true)
	go func() {
		err := fn()
		a.cx.Post(func() {
			a.certBusy.Set(false)
			if a.st().Page != "login" {
				a.refreshPersonal()
			}
			if err != nil {
				a.showToast(err.Error(), false)
			} else if success != "" {
				a.showToast(a.tr(success), true)
			}
		})
	}()
}
func (a *App) canSelectPersonal(c personalCert) bool {
	status := a.certStatus(c)
	return status == "local.enabled" || (status == "local.expired" && a.st().Settings.AllowExpiredSelection)
}

func (a *App) personalLabel(c personalCert) string {
	if a.certStatus(c) == "local.expired" {
		return "[" + a.tr("local.expired") + "] " + c.Name
	}
	return c.Name
}

func (a *App) usePersonal(id string) {
	if !a.canSelectPersonal(a.certByID(id)) {
		a.showToast(a.tr("local.missing"), false)
		return
	}
	a.cmd("local.use", map[string]any{"id": id})
}

// 轨道颜色和滑块位置直接绑定同一状态，不依赖平台动画是否生效。
func (a *App) localSwitch(id string, label func() string, checked, disabled func() bool, change func(bool)) core.Node {
	return base.Switch{TestID: id, LabelFunc: label, Checked: checked, Disabled: disabled, OnChange: change,
		HitSlop: core.All(6),
		TrackStyleFunc: func() core.Style {
			style := core.Style{Direction: core.Row, Width: core.Pt(40), Height: core.Pt(20), Padding: core.All(2), CornerRadius: 10, Background: rgb(0x788395)}
			if checked() {
				style.Background = rgb(0x098554)
				style.JustifyContent = core.JustifyEnd
			}
			if disabled != nil && disabled() {
				style.Opacity = core.Alpha(0.5)
			}
			return style
		},
		ThumbStyle: core.Style{Width: core.Pt(16), Height: core.Pt(16), CornerRadius: 8, Background: rgb(0xffffff)},
	}
}

func (a *App) localPage() core.Node {
	selected := func() personalCert { return a.certByID(a.selectedCert.Get()) }
	busy := func() bool { return a.st().Busy || a.certBusy.Get() }
	none := func() bool { return busy() || selected().ID == "" }
	muted := func(p palette) core.Color { return p.Muted }
	label := func(key string) func() string { return func() string { return a.tr(key) } }
	btn := func(id string, icon func() *core.SVG, text func() string, press func(), variant string, disabled func() bool) core.Node {
		return withID(a.btnWithIcon(icon, text, press, variant, disabled, 13, core.Style{Height: core.Pt(34), Padding: core.Symmetric(0, 14)}), "local-"+id)
	}
	visible := func() []personalCert {
		items := a.personalCerts.Get()
		if a.showOtherCerts.Get() {
			return items
		}
		return slices.DeleteFunc(slices.Clone(items), func(c personalCert) bool { return !c.Signing })
	}
	toggle := func(id string, enabled bool) {
		if busy() || enabled != a.certDisabled(id) {
			return
		}
		ids := append([]string{}, a.st().Settings.DisabledCerts...)
		if enabled {
			ids = slices.DeleteFunc(ids, func(v string) bool { return v == id })
		} else {
			ids = append(ids, id)
		}
		a.cmd("settings.save", map[string]any{"disabled_certs": ids})
	}
	line := func() core.Node { return a.hairline(func(p palette) core.Color { return p.Border }) }
	row := core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10, Padding: core.Symmetric(12, 16), FlexShrink: core.NoShrink}
	return a.card(core.Style{Height: core.Pct(100), MinHeight: core.Pt(0)},
		core.View{Style: row, Children: []core.Node{
			core.View{Style: core.Style{Gap: 5, FlexGrow: 1, MinWidth: core.Pt(0)}, Children: []core.Node{
				a.i18n("local.store", 14, core.FontWeightSemibold, func(p palette) core.Color { return p.Text }),
				a.i18n("local.hint", 12, core.FontWeightNormal, muted),
			}},
			btn("refresh", lucide.RefreshCw, label("keys.refreshCreds"), a.refreshPersonal, "outline", busy),
			btn("import", lucide.Plus, label("local.import"), func() { a.certOperation(personal.Import, "") }, "primary", busy),
		}}, line(),
		core.View{Style: core.Style{Direction: core.Row, FlexGrow: 1, MinHeight: core.Pt(0), AlignItems: core.AlignStretch}, Children: []core.Node{
			core.Scroll{TestID: "local-list", Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), MinHeight: core.Pt(0)}, Children: []core.Node{
				core.Show{When: func() bool { return len(visible()) == 0 }, Then: func(cx *core.Scope) core.Node {
					return core.View{Style: core.Style{Padding: core.All(36), AlignItems: core.AlignCenter}, Children: []core.Node{a.text(func() string {
						if e := a.certError.Get(); e != "" {
							return e
						}
						if len(a.personalCerts.Get()) > 0 {
							return a.tr("local.filtered")
						}
						return a.tr("local.empty")
					}, 13, core.FontWeightNormal, muted)}}
				}},
				core.Each(visible, func(c personalCert) string { return c.ID }, func(cx *core.Scope, item func() personalCert, index func() int) core.Node {
					id := item().ID
					area := row
					area.FlexGrow, area.FlexBasis, area.MinWidth = 1, core.Pt(0), core.Pt(0)
					return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Padding: core.Edges{Right: 18}, Gap: 4}, StyleFunc: func() core.Style {
						if a.selectedCert.Get() == id {
							return core.Style{Background: a.pal().AccentSoft}
						}
						return core.Style{}
					}, Children: []core.Node{
						core.View{TestID: "local-row-" + id, Role: core.RoleButton, OnPress: func(core.PressEvent) { a.selectedCert.Set(id) }, Style: area, Children: []core.Node{
							a.icon(lucide.ShieldCheck, 19, muted),
							core.View{Style: core.Style{Gap: 5, FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0)}, Children: []core.Node{
								a.text(func() string { return item().Name }, 14, core.FontWeightMedium, func(p palette) core.Color { return p.Text }),
								a.text(func() string {
									c := item()
									parts := []string{c.Algorithm, "SHA-256  " + c.ID[:16] + "…"}
									if c.Issuer != "" {
										parts = append([]string{c.Issuer}, parts...)
									}
									return strings.Join(parts, "   ·   ")
								}, 12, core.FontWeightNormal, muted),
							}},
							a.text(func() string {
								c := item()
								if c.Until.IsZero() {
									return "—"
								}
								if a.selectedCert.Get() != "" {
									return c.Until.Local().Format("2006-01-02")
								}
								return c.From.Local().Format("2006-01-02") + " — " + c.Until.Local().Format("2006-01-02")
							}, 12, core.FontWeightNormal, muted),
							a.badge(func() string {
								status := a.certStatus(item())
								if status == "local.enabled" && a.st().Settings.PersonalID == id {
									return a.tr("keys.current")
								}
								return a.tr(status)
							}, func(p palette) core.Color {
								if a.certStatus(item()) == "local.enabled" {
									return p.Ok
								}
								return p.Muted
							}, func(p palette) core.Color {
								if a.certStatus(item()) == "local.enabled" {
									return p.OkSoft
								}
								return p.Hover
							}, core.Style{Padding: core.Symmetric(3, 8)}),
						}},
						a.localSwitch("local-switch-"+id, func() string { return a.tr("local.enable") + " · " + item().Name },
							func() bool { return item().Signing && !a.certDisabled(id) },
							func() bool { return busy() || !item().Signing }, func(v bool) { toggle(id, v) }),
					}}
				}),
			}},
			core.Dynamic(func(cx *core.Scope) core.Node {
				c := selected()
				if c.ID == "" {
					return nil
				}
				return a.personalDetails(cx, c)
			}),
		}}, line(),
		core.View{Style: row, Children: []core.Node{
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6}, Children: []core.Node{
				a.localSwitch("local-show-other", label("local.showOther"), a.showOtherCerts.Get, nil, func(v bool) {
					if !v && !selected().Signing {
						a.selectedCert.Set("")
					}
					a.showOtherCerts.Set(v)
				}),
				a.i18n("local.showOther", 13, core.FontWeightNormal, func(p palette) core.Color { return p.Text }),
			}}, a.growSpacer(),
			btn("use", lucide.Check, label("keys.use"), func() { a.usePersonal(selected().ID) }, "primary", func() bool { return none() || !a.canSelectPersonal(selected()) }),
			btn("delete", lucide.Trash, label("keys.del"), func() { a.deleteName.Set(""); a.deleteTarget.Set(selected()) }, "danger", none),
		}},
	)
}

// 只解码名称本身，避免按逗号拆分破坏组织名、引号和多值 RDN。
func certIdentity(der, fallback string) map[string]string {
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal([]byte(der), &rdns); err != nil || len(rest) != 0 {
		return map[string]string{"name": fallback}
	}
	values := map[string][]string{}
	for _, set := range rdns {
		for _, attr := range set {
			v, _ := attr.Value.(string)
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			var key string
			switch attr.Type.String() {
			case "2.5.4.3":
				key = "name"
			case "2.5.4.10":
				key = "local.org"
			case "2.5.4.11":
				key = "local.unit"
			case "2.5.4.6":
				key = "local.country"
			case "2.5.4.13", "2.5.4.41":
				key = "local.description"
			case "2.5.4.15":
				key = "local.business"
			case "1.3.6.1.4.1.311.60.2.1.3":
				key = "local.jurisdiction"
			default:
				continue
			}
			if !slices.Contains(values[key], v) {
				values[key] = append(values[key], v)
			}
		}
	}
	if len(values["name"]) == 0 {
		values["name"] = []string{fallback}
	}
	values["local.description"] = slices.DeleteFunc(values["local.description"], func(v string) bool {
		return slices.Contains(values["name"], v)
	})
	fields := map[string]string{}
	for k, list := range values {
		fields[k] = strings.Join(list, "\n")
	}
	return fields
}

func (a *App) personalDetails(cx *core.Scope, c personalCert) core.Node {
	muted := func(p palette) core.Color { return p.Muted }
	line := func() core.Node { return a.hairline(func(p palette) core.Color { return p.Border }) }
	value := func(id, text string) core.Text {
		if text == "" {
			text = "—"
		}
		return core.Text{TestID: "local-field-" + id, Content: text, Selectable: core.SelectableOn,
			Style:     core.Style{FontSize: 13, LineHeight: 19, MinWidth: core.Pt(0)},
			StyleFunc: func() core.Style { return core.Style{Color: a.pal().Text} }}
	}
	row := func(prefix, key, text string) core.Node {
		label := a.i18n(key, 12, core.FontWeightMedium, muted)
		label.MaxLines = 0
		label.Style.Width, label.Style.LineHeight, label.Style.FlexShrink = core.Pt(96), 19, core.NoShrink
		v := value(prefix+key, text)
		v.Style.FlexGrow, v.Style.FlexBasis = 1, core.Pt(0)
		return core.View{Style: core.Style{Direction: core.Row, Gap: 8, AlignItems: core.AlignStart, FlexShrink: core.NoShrink}, Children: []core.Node{label, v}}
	}
	block := func(nodes ...core.Node) core.Node {
		return core.View{Style: core.Style{Gap: 5, FlexShrink: core.NoShrink}, Children: nodes}
	}
	field := func(key, text string) core.Node {
		return block(a.i18n(key, 12, core.FontWeightMedium, muted), value(key, text))
	}
	identity := func(key, der, fallback, raw string) core.Node {
		fields := certIdentity(der, fallback)
		open := core.NewSignal(cx, false)
		var extra []core.Node
		for _, k := range []string{"local.description", "local.business", "local.jurisdiction"} {
			if fields[k] != "" {
				extra = append(extra, row(key+"-", k, fields[k]))
			}
		}
		name := value(key, fields["name"])
		name.Style.FontSize, name.Style.LineHeight, name.Style.FontWeight = 14, 21, core.FontWeightSemibold
		toggle := func(id, label string, expanded *core.Signal[bool]) core.Node {
			return ui.Button{TestID: id + key, Variant: ui.ButtonGhost, TextStyle: core.Style{FontSize: 12}, IconSize: 14,
				Icon: func() *core.SVG {
					if expanded.Get() {
						return lucide.ChevronUp()
					}
					return lucide.ChevronDown()
				}, TextFunc: func() string {
					if expanded.Get() {
						return a.tr("local.less")
					}
					return a.tr(label)
				}, OnPress: func() { expanded.Set(!expanded.Get()) }}
		}
		more := "local.more"
		if len(extra) == 0 {
			more = "local.dn"
		}
		header := core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter}, Children: []core.Node{
			a.i18n(key, 13, core.FontWeightSemibold, func(p palette) core.Color { return p.Accent }), a.growSpacer(),
			toggle("local-more-", more, open),
		}}
		nodes := []core.Node{header, name}
		for _, k := range []string{"local.org", "local.unit", "local.country"} {
			if fields[k] != "" {
				nodes = append(nodes, row(key+"-", k, fields[k]))
			}
		}
		nodes = append(nodes, core.Show{When: open.Get, Then: func(cx *core.Scope) core.Node {
			dn := value(key+"-dn", raw)
			if len(extra) == 0 {
				return dn
			}
			showRaw := core.NewSignal(cx, false)
			return block(block(extra...), core.View{Style: core.Style{Direction: core.Row}, Children: []core.Node{
				toggle("local-raw-", "local.dn", showRaw),
			}}, core.Show{When: showRaw.Get, Then: func(*core.Scope) core.Node { return dn }})
		}})
		return block(nodes...)
	}
	date := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.Local().Format("2006-01-02 15:04:05")
	}
	return core.View{TestID: "local-details", Style: core.Style{Direction: core.Row, Width: core.Pt(364), FlexShrink: core.NoShrink, MinHeight: core.Pt(0)}, Children: []core.Node{
		core.View{Style: core.Style{Width: core.Pt(1)}, StyleFunc: func() core.Style { return core.Style{Background: a.pal().Border} }},
		core.View{Style: core.Style{FlexGrow: 1, MinWidth: core.Pt(0), MinHeight: core.Pt(0)}, Children: []core.Node{
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Padding: core.Symmetric(8, 16), Gap: 8}, Children: []core.Node{
				a.icon(lucide.ShieldCheck, 17, func(p palette) core.Color { return p.Accent }), a.i18n("local.details", 14, core.FontWeightSemibold, func(p palette) core.Color { return p.Text }), a.growSpacer(),
				a.ghostIconButton("local-details-close", "details.close", lucide.X, nil, func() { a.selectedCert.Set("") }),
			}}, a.hairline(func(p palette) core.Color { return p.Border }),
			core.Scroll{Style: core.Style{FlexGrow: 1, MinHeight: core.Pt(0)}, Children: []core.Node{
				core.View{Style: core.Style{Gap: 12, Padding: core.Symmetric(12, 18)}, Children: []core.Node{
					identity("details.subject", c.subjectDER, c.Name, c.Subject), line(),
					identity("details.issuer", c.issuerDER, c.Issuer, c.IssuerDN), line(),
					block(a.i18n("details.validity", 13, core.FontWeightSemibold, func(p palette) core.Color { return p.Accent }),
						row("", "local.from", date(c.From)), row("", "local.until", date(c.Until))), line(),
					core.Dynamic(func(*core.Scope) core.Node {
						parts := strings.Split(c.Purposes, "|")
						for i, key := range parts {
							parts[i] = a.tr(key)
						}
						key := "details.no"
						if c.HasKey {
							key = "details.yes"
						}
						return block(row("", "local.purposes", strings.Join(parts, " · ")), row("", "local.key", a.tr(key)),
							row("", "local.public", c.Algorithm), row("", "details.algorithm", c.Signature))
					}), line(),
					field("details.serial", groupHex(c.Serial, 8)), field("details.fingerprint", groupHex(c.ID, 8)),
				}},
			}},
		}},
	}}
}

func (a *App) deleteCertDialog() core.Node {
	closeDialog := func() { a.deleteTarget.Set(personalCert{}); a.deleteName.Set("") }
	blocked := func() bool {
		c := a.deleteTarget.Get()
		return c.ID == "" || c.Name == "" || c.Name != a.deleteName.Get() || a.certBusy.Get() || a.st().Busy
	}
	return ui.Dialog{TestID: "local-delete-dialog", Open: func() bool { return a.deleteTarget.Get().ID != "" }, OnOpenChange: func(open bool, _ base.Reason) {
		if !open {
			closeDialog()
		}
	}, TitleFunc: func() string { return a.tr("local.remove") }, Style: core.Style{Width: core.Pt(550)}, Children: []core.Node{
		core.Text{ContentFunc: func() string { return a.tr("local.warning") }, Style: core.Style{FontSize: 13, LineHeight: 20}, StyleFunc: func() core.Style { return core.Style{Color: a.pal().Bad} }},
		core.Text{ContentFunc: func() string {
			c := a.deleteTarget.Get()
			return c.Name + "\n" + c.Issuer + "\nSHA-256: " + groupHex(c.ID, 8)
		}, Selectable: core.SelectableOn, Style: core.Style{FontSize: 13, LineHeight: 20}, StyleFunc: func() core.Style { return core.Style{Color: a.pal().Text} }},
		a.input("local-delete-name", a.deleteName.Get, a.deleteName.Set, func() string { return a.tr("local.type") }, false, nil, nil, nil, 0, 36),
	}, Footer: []core.Node{
		ui.Button{TestID: "local-delete-cancel", TextFunc: func() string { return a.tr("dialog.cancel") }, OnPress: closeDialog},
		ui.Button{TestID: "local-delete-confirm", TextFunc: func() string { return a.tr("keys.del") }, Variant: ui.ButtonDanger, Disabled: blocked, OnPress: func() {
			if blocked() {
				return
			}
			id, typed := a.deleteTarget.Get().ID, a.deleteName.Get()
			closeDialog()
			a.certOperation(func() error { return personal.Delete(id, typed) }, "local.deleted")
		}},
	}}
}
