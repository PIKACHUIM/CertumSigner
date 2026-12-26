package main

import (
	"net/url"
	"strings"
	"time"

	"github.com/PIKACHUIM/CertumSigner/client-go/corelib"
	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
)

const pikaTSA = "https://timers.524228.xyz/"

const pickedTimeLayout = "2006-01-02 15:04:05"

// 选择器按 UTC 保存“用户看到的年月日时分秒”，展示和测试地址都使用这组字段。
func pickerNow() time.Time {
	n := time.Now()
	return time.Date(n.Year(), n.Month(), n.Day(), n.Hour(), n.Minute(), n.Second(), 0, time.UTC)
}

func parsePickedTime(raw string) (time.Time, bool) {
	t, err := time.Parse(pickedTimeLayout, raw)
	if err != nil {
		return time.Time{}, false
	}
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC), true
}

func samePickedTime(a, b time.Time) bool {
	if a.IsZero() || b.IsZero() {
		return a.IsZero() && b.IsZero()
	}
	return a.Year() == b.Year() && a.Month() == b.Month() && a.Day() == b.Day() &&
		a.Hour() == b.Hour() && a.Minute() == b.Minute() && a.Second() == b.Second()
}

func (a *App) syncPickedTime(raw string) {
	if t, ok := parsePickedTime(raw); ok && !samePickedTime(t, a.tsaPicked.Get()) {
		a.tsaPicked.Set(t)
	}
}

func (a *App) updatePickedTime(t time.Time) {
	if t.IsZero() {
		return
	}
	t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
	if samePickedTime(t, a.tsaPicked.Get()) {
		return
	}
	a.tsaPicked.Set(t)
	a.cmd("settings.save", map[string]any{"tsa_custom_time": t.Format(pickedTimeLayout)})
}

func (a *App) pickedTimeValue() string {
	t := a.tsaPicked.Get()
	if t.IsZero() {
		t = pickerNow()
		a.tsaPicked.Set(t)
	}
	return t.Format(pickedTimeLayout)
}

func (a *App) setPickedNow() {
	a.updatePickedTime(pickerNow())
}

func (a *App) timestampPicker(testID string) core.Node {
	return ui.DatePicker{
		TestID:        testID,
		Label:         a.tr("tsa.pickTime"),
		TimeLabel:     a.tr("tsa.pickTime"),
		TimePrecision: base.TimeSecond,
		HourCycle:     base.HourCycle23,
		DateFormat:    "%Y-%m-%d %H:%M:%S",
		Value: func() base.DateValue {
			t := a.tsaPicked.Get()
			if t.IsZero() {
				return base.DateValue{}
			}
			return base.DateValue{Start: base.NewDate(t.Year(), t.Month(), t.Day(), base.TimeOfDay{Hour: t.Hour(), Minute: t.Minute(), Second: t.Second()})}
		},
		OnChange: func(v base.DateValue) {
			if !v.IsSet() {
				return
			}
			t := v.Start
			a.updatePickedTime(time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC))
		},
		Style: core.Style{Width: core.Pct(100), Height: core.Pt(36), FontSize: 12},
	}
}

func (a *App) useSettingsTimePicker() bool {
	def := a.defaultService()
	if !def.AllowTime || !a.st().Settings.Timestamp {
		return false
	}
	choice := a.tsaChoice.Get()
	return choice == "" || choice == "tsa:"+def.Name
}

func (a *App) customTimePanel() core.Node {
	return core.View{
		TestID: "set-tsa-time-panel",
		Style:  core.Style{Width: core.Pt(232), Padding: core.All(10), Gap: 7, CornerRadius: 10, BorderWidth: 1},
		StyleFunc: func() core.Style {
			p := a.pal()
			return core.Style{Background: p.CardAlt, BorderColor: p.Border}
		},
		Children: []core.Node{
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 5}, Children: []core.Node{
				a.icon(lucide.Clock, 14, func(p palette) core.Color { return p.Bad }),
				a.i18n("tsa.untrusted", 12, core.FontWeightSemibold, func(p palette) core.Color { return p.Bad }),
				a.growSpacer(),
				ui.Button{TestID: "set-tsa-now", Variant: ui.ButtonGhost, TextStyle: core.Style{FontSize: 11},
					Icon: lucide.Clock, IconSize: 13, TextFunc: func() string { return a.tr("tsa.current") }, OnPress: a.setPickedNow},
			}},
			a.timestampPicker("set-tsa-time"),
		},
	}
}

func isPikaTest(address string) bool {
	u, err := url.Parse(address)
	return err == nil && strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), "timers.524228.xyz")
}

func (a *App) confirmTSA(service corelib.TSAEntry, apply func()) {
	if !isPikaTest(service.URL) {
		apply()
		return
	}
	a.acceptTSA = apply
	a.tsaWarning.Set(true)
}

func (a *App) tsaWarningDialog() core.Node {
	cancel := func() { a.acceptTSA = nil; a.tsaWarning.Set(false) }
	return ui.Dialog{TestID: "tsa-warning", Open: a.tsaWarning.Get,
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				cancel()
			}
		},
		TitleFunc: func() string { return "PikaTest · " + a.tr("tsa.untrusted") }, Style: core.Style{Width: core.Pt(460)},
		Children: []core.Node{
			core.Text{TestID: "tsa-warning-text", ContentFunc: func() string { return a.tr("tsa.warning") },
				Style: core.Style{FontSize: 14, FontWeight: core.FontWeightSemibold, LineHeight: 22}, StyleFunc: func() core.Style { return core.Style{Color: a.pal().Bad} }},
		}, Footer: []core.Node{
			ui.Button{TestID: "tsa-warning-cancel", AutoFocus: true, TextFunc: func() string { return a.tr("dialog.cancel") }, OnPress: cancel},
			ui.Button{TestID: "tsa-warning-accept", Variant: ui.ButtonDanger, TextFunc: func() string { return a.tr("tsa.accept") }, OnPress: func() {
				apply := a.acceptTSA
				cancel()
				if apply != nil {
					apply()
				}
			}},
		}}
}

func (a *App) tsaOption(t corelib.TSAEntry) ui.Option[string] {
	option := ui.Option[string]{Value: t.Name, Label: t.Name}
	if isPikaTest(t.URL) {
		option.Trailing = a.i18n("tsa.untrusted", 12, core.FontWeightSemibold, func(p palette) core.Color { return p.Bad })
	}
	return option
}

func (a *App) services() []corelib.TSAEntry {
	st := a.st()
	items := append([]corelib.TSAEntry{}, st.BuiltinTSA...)
	items = append(items, st.Settings.CustomTSA...)
	for i := range items {
		if isPikaTest(items[i].URL) {
			items[i].AllowTime = true
		}
	}
	return items
}

func (a *App) defaultService() corelib.TSAEntry {
	s := a.st().Settings
	for _, t := range a.services() {
		if (s.TSAURL != "" && t.URL == s.TSAURL) || (s.TSAURL == "" && t.Name == s.TSAName) {
			return t
		}
	}
	if s.TSAURL != "" {
		if isPikaTest(s.TSAURL) {
			return corelib.TSAEntry{Name: "PikaTest", URL: s.TSAURL, AllowTime: true}
		}
		return corelib.TSAEntry{Name: s.TSAURL, URL: s.TSAURL}
	}
	if len(a.st().BuiltinTSA) > 0 {
		return a.st().BuiltinTSA[0]
	}
	return corelib.TSAEntry{}
}

func (a *App) tsaOptions() []ui.Option[string] {
	var options []ui.Option[string]
	current := a.defaultService()
	found := false
	for _, t := range a.services() {
		options = append(options, a.tsaOption(t))
		if t.Name == current.Name {
			found = true
		}
	}
	if !found && current.Name != "" {
		options = append(options, ui.Option[string]{Value: current.Name, Label: current.Name})
	}
	return options
}

func (a *App) chooseDefault(name string) {
	for i, t := range a.services() {
		if t.Name == name {
			address := ""
			if i >= len(a.st().BuiltinTSA) {
				address = t.URL
			}
			a.confirmTSA(t, func() {
				a.cmd("settings.save", map[string]any{"tsa_name": name, "tsa_url": address, "tsa_proxy": false})
			})
			return
		}
	}
}

// 本页覆盖不写回设置；空值始终实时跟随默认项。
func (a *App) signTSA() corelib.TSAEntry {
	return a.resolveTSA(a.tsaChoice.Get())
}

func (a *App) resolveTSA(choice string) corelib.TSAEntry {
	s := a.st().Settings
	if choice == "off" || (choice == "" && !s.Timestamp) {
		return corelib.TSAEntry{Name: a.tr("tsa.off")}
	}
	for _, t := range a.services() {
		if choice == "tsa:"+t.Name {
			return t
		}
	}
	if s.TSAProxy && !s.LocalMode {
		return corelib.TSAEntry{Name: "Worker", URL: "worker"}
	}
	return a.defaultService()
}

func (a *App) signTSASelect() core.Node {
	return ui.Select[string]{TestID: "sign-tsa", LabelFunc: func() string { return a.tr("set.ts") },
		OptionsFunc: func() []ui.Option[string] {
			current := a.defaultService().Name
			if a.st().Settings.TSAProxy && !a.st().Settings.LocalMode {
				current = "Worker"
			}
			if !a.st().Settings.Timestamp {
				current = a.tr("tsa.off")
			}
			items := []ui.Option[string]{{Value: "", Label: current, Trailing: a.i18n("tsa.follow", 12, core.FontWeightNormal, func(p palette) core.Color { return p.Muted })}, {Value: "off", Label: a.tr("tsa.off")}}
			for _, t := range a.services() {
				option := a.tsaOption(t)
				option.Value = "tsa:" + t.Name
				items = append(items, option)
			}
			return items
		}, Value: a.tsaChoice.Get, OnChange: func(choice string) {
			a.confirmTSA(a.resolveTSA(choice), func() { a.tsaChoice.Set(choice) })
		}, Disabled: func() bool { return a.st().Busy },
		Style: core.Style{Width: core.Pct(100), Height: core.Pt(34), FontSize: 12}, PopupStyle: core.Style{MinWidth: core.Pt(300)},
	}
}

func validServiceURL(raw string, custom bool) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.Fragment == "" && !strings.ContainsAny(raw, " \r\n\t\\") && (!custom || (u.RawQuery == "" && !u.ForceQuery))
}

func (a *App) editService(name string) {
	a.tsaEdit.Set(name)
	a.tsaError.Set("")
	a.tsaName.Set(name)
	a.tsaURL.Set("")
	a.tsaAllow.Set(false)
	for _, t := range a.st().Settings.CustomTSA {
		if name == t.Name {
			a.tsaURL.Set(t.URL)
			a.tsaAllow.Set(t.AllowTime)
			break
		}
	}
}

func (a *App) saveService(remove bool) {
	old := a.tsaEdit.Get()
	entry := corelib.TSAEntry{Name: strings.TrimSpace(a.tsaName.Get()), URL: strings.TrimSpace(a.tsaURL.Get()), AllowTime: a.tsaAllow.Get()}
	if !remove {
		invalid := entry.Name == "" || len([]rune(entry.Name)) > 60 || !validServiceURL(entry.URL, entry.AllowTime)
		for _, t := range a.services() {
			if t.Name != old && (strings.EqualFold(t.Name, entry.Name) || strings.TrimRight(t.URL, "/") == strings.TrimRight(entry.URL, "/")) {
				invalid = true
			}
		}
		if invalid {
			a.tsaError.Set(a.tr("tsa.bad"))
			return
		}
	}
	items := []corelib.TSAEntry{}
	for _, t := range a.st().Settings.CustomTSA {
		if t.Name != old {
			items = append(items, t)
		}
	}
	if !remove {
		items = append(items, entry)
	}
	patch := map[string]any{"custom_tsa": items}
	if old != "" && old == a.defaultService().Name {
		if remove {
			patch["tsa_name"] = "DigiCert"
			patch["tsa_url"] = ""
		} else {
			patch["tsa_name"] = entry.Name
			patch["tsa_url"] = entry.URL
		}
	}
	if a.tsaChoice.Get() == "tsa:"+old {
		a.tsaChoice.Set("")
	}
	a.cmd("settings.save", patch)
	a.tsaOpen.Set(false)
}

func (a *App) tsaDialog() core.Node {
	return ui.Dialog{TestID: "tsa-manager", Open: a.tsaOpen.Get, OnOpenChange: func(v bool, _ base.Reason) { a.tsaOpen.Set(v) }, TitleFunc: func() string { return a.tr("tsa.title") }, Style: core.Style{Width: core.Pt(480)}, Children: []core.Node{
		ui.Select[string]{TestID: "tsa-edit", OptionsFunc: func() []ui.Option[string] {
			items := []ui.Option[string]{{Value: "", Label: a.tr("tsa.new")}}
			for _, t := range a.st().Settings.CustomTSA {
				items = append(items, ui.Option[string]{Value: t.Name, Label: t.Name})
			}
			return items
		}, Value: a.tsaEdit.Get, OnChange: a.editService, Style: core.Style{Width: core.Pct(100)}},
		a.input("tsa-name", a.tsaName.Get, a.tsaName.Set, func() string { return a.tr("keys.name") }, false, nil, nil, nil, 0, 36),
		a.input("tsa-url", a.tsaURL.Get, a.tsaURL.Set, func() string { return a.tr("tsa.url") + " · https://" }, false, nil, nil, nil, 0, 36),
		ui.Checkbox{TestID: "tsa-allow", Checked: a.tsaAllow.Get, OnChange: a.tsaAllow.Set, TextFunc: func() string { return a.tr("tsa.allow") }},
		a.text(a.tsaError.Get, 12, core.FontWeightNormal, func(p palette) core.Color { return p.Bad }),
	}, Footer: []core.Node{
		ui.Button{TestID: "tsa-delete", Variant: ui.ButtonDanger, TextFunc: func() string { return a.tr("keys.del") }, Disabled: func() bool { return a.tsaEdit.Get() == "" }, OnPress: func() { a.tsaOpen.Set(false); a.showConfirm(a.tr("tsa.remove"), func() { a.saveService(true) }) }},
		ui.Button{TextFunc: func() string { return a.tr("dialog.cancel") }, OnPress: func() { a.tsaOpen.Set(false) }},
		ui.Button{TestID: "tsa-save", Variant: ui.ButtonPrimary, TextFunc: func() string { return a.tr("dialog.ok") }, OnPress: func() { a.saveService(false) }},
	}}
}

func testTimestampURL(service corelib.TSAEntry, value string) (string, bool) {
	if !service.AllowTime || !validServiceURL(service.URL, true) {
		return "", false
	}
	const layout = "2006-01-02 15:04:05"
	t, err := time.Parse(layout, value)
	if err != nil || t.Year() == 0 || t.Format(layout) != value {
		return "", false
	}
	return strings.TrimRight(service.URL, "/") + "/" + t.Format("2006-01-02T15:04:05"), true
}

func (a *App) submitSigning(value string) {
	t := a.signTSA()
	if value != "" {
		address, ok := testTimestampURL(t, value)
		if !ok {
			a.tsaError.Set(a.tr("tsa.invalid"))
			return
		}
		t.URL = address
	}
	a.timeOpen.Set(false)
	a.cmd("sign.start", map[string]any{"timestamp": t.URL != "", "tsa_url": t.URL, "test_time": value != "" || isPikaTest(t.URL)})
}

func (a *App) timeDialog() core.Node {
	closeDialog := func() { a.timeOpen.Set(false) }
	return ui.Dialog{TestID: "tsa-time-dialog", Open: a.timeOpen.Get, OnOpenChange: func(v bool, _ base.Reason) {
		if !v {
			closeDialog()
		}
	}, TitleFunc: func() string { return a.tr("tsa.time") + " · " + a.signTSA().Name }, Style: core.Style{Width: core.Pt(480)}, Children: []core.Node{
		core.Text{ContentFunc: func() string {
			if isPikaTest(a.signTSA().URL) {
				return a.tr("tsa.untrusted") + " · " + a.tr("tsa.warning")
			}
			return a.tr("tsa.explain")
		}, Style: core.Style{FontSize: 13, LineHeight: 20}, StyleFunc: func() core.Style {
			if isPikaTest(a.signTSA().URL) {
				return core.Style{Color: a.pal().Bad}
			}
			return core.Style{Color: a.pal().Warn}
		}},
		a.timestampPicker("tsa-time"),
		a.text(a.tsaError.Get, 12, core.FontWeightNormal, func(p palette) core.Color { return p.Bad }),
	}, Footer: []core.Node{
		ui.Button{TestID: "tsa-time-cancel", TextFunc: func() string { return a.tr("dialog.cancel") }, OnPress: closeDialog},
		ui.Button{TestID: "tsa-current", TextFunc: func() string { return a.tr("tsa.current") }, OnPress: func() {
			a.setPickedNow()
			a.submitSigning(a.pickedTimeValue())
		}},
		ui.Button{TestID: "tsa-time-sign", TextFunc: func() string { return a.tr("sign.start") }, Variant: ui.ButtonPrimary, Disabled: func() bool { return a.tsaPicked.Get().IsZero() }, OnPress: func() { a.submitSigning(a.pickedTimeValue()) }},
	}}
}
