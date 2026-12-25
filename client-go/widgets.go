package main

import (
	"strings"

	"github.com/nsgo-dev/nsgo/core"
)

type colorFn func(p palette) core.Color

// text 单行正文。
func (a *App) text(content func() string, size core.Points, weight core.FontWeight, color colorFn) core.Text {
	return core.Text{
		ContentFunc: content,
		MaxLines:    1,
		Style:       core.Style{FontSize: size, FontWeight: weight},
		StyleFunc:   func() core.Style { return core.Style{Color: color(a.pal())} },
	}
}

// i18n 按当前语言翻译的单行文本。
func (a *App) i18n(key string, size core.Points, weight core.FontWeight, color colorFn) core.Text {
	return a.text(func() string { return a.tr(key) }, size, weight, color)
}

// mono 等宽数据文本（摘要、大小、日志、Key 前缀）。
func (a *App) mono(content func() string, size core.Points, weight core.FontWeight, color colorFn) core.Text {
	return core.Text{
		ContentFunc: content,
		MaxLines:    1,
		Style:       core.Style{FontFamily: core.FontMonospace, FontSize: size, FontWeight: weight},
		StyleFunc:   func() core.Style { return core.Style{Color: color(a.pal())} },
	}
}

// icon 绘制 lucide 图标。
func (a *App) icon(svg func() *core.SVG, size core.Points, color colorFn) core.Icon {
	node := core.Icon{Style: core.Style{Width: core.Pt(size), Height: core.Pt(size), FlexShrink: core.NoShrink},
		StyleFunc: func() core.Style { return core.Style{Color: color(a.pal())} }}
	if svg != nil {
		node.SVG = svg()
	}
	return node
}

// withID 给自绘节点补上 TestID。
func withID(node core.Node, id string) core.Node {
	if view, ok := node.(core.View); ok {
		view.TestID = id
		return view
	}
	return node
}

// btn 标准按钮：primary 蓝底白字，outline 白底描边，danger 红字描边，ghost 无描边。
func (a *App) btn(label func() string, onPress func(), variant string, disabled func() bool, labelSize core.Points, style core.Style) core.Node {
	return a.btnWithIcon(nil, label, onPress, variant, disabled, labelSize, style)
}

// btnWithIcon 带前置图标的按钮，其余外观与 btn 一致。
func (a *App) btnWithIcon(svg func() *core.SVG, label func() string, onPress func(), variant string, disabled func() bool,
	labelSize core.Points, style core.Style) core.Node {
	hovered := core.NewSignal(a.cx, false)
	pressed := core.NewSignal(a.cx, false)
	isDisabled := func() bool { return disabled != nil && disabled() }
	textStyle := func() core.Style {
		p := a.pal()
		switch variant {
		case "primary":
			return core.Style{Color: p.OnAccent}
		case "danger":
			if hovered.Get() && !isDisabled() {
				return core.Style{Color: p.Bad}
			}
			return core.Style{Color: p.Muted}
		default:
			return core.Style{Color: p.Text}
		}
	}
	content := make([]core.Node, 0, 2)
	if svg != nil {
		content = append(content, core.Icon{
			SVG:       svg(),
			Style:     core.Style{Width: core.Pt(labelSize), Height: core.Pt(labelSize), FlexShrink: core.NoShrink},
			StyleFunc: func() core.Style { return textStyle() },
		})
	}
	content = append(content, core.Text{
		ContentFunc: label,
		MaxLines:    1,
		Style:       core.Style{FontSize: labelSize, FontWeight: core.FontWeightMedium},
		StyleFunc:   func() core.Style { return textStyle() },
	})
	return core.View{
		Role: core.RoleButton,
		OnPress: func(core.PressEvent) {
			if !isDisabled() && onPress != nil {
				onPress()
			}
		},
		OnPressDown: func(core.PressEvent) {
			if !isDisabled() {
				pressed.Set(true)
			}
		},
		OnPressUp:    func(core.PressEvent) { pressed.Set(false) },
		OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
		OnMouseLeave: func(core.MouseEvent) { hovered.Set(false); pressed.Set(false) },
		Style:        style,
		StyleFunc: func() core.Style {
			p := a.pal()
			out := core.Style{AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, CornerRadius: 6}
			if isDisabled() {
				out.Opacity = core.Alpha(0.45)
			}
			switch variant {
			case "primary":
				bg := p.Accent
				if hovered.Get() && !isDisabled() {
					bg = p.AccentHover
				}
				if pressed.Get() && !isDisabled() {
					bg = p.AccentActive
				}
				out.Background = bg
			case "danger":
				bg := p.Card
				if hovered.Get() && !isDisabled() {
					bg = p.BadSoft
				}
				out.Background = bg
				out.BorderWidth = 1
				if hovered.Get() && !isDisabled() {
					out.BorderColor = p.Bad
				} else {
					out.BorderColor = p.BorderStrong
				}
			case "ghost":
				if hovered.Get() && !isDisabled() {
					out.Background = p.Hover
				}
			default: // outline
				bg := p.Card
				if hovered.Get() && !isDisabled() {
					bg = p.Hover
				}
				if pressed.Get() && !isDisabled() {
					bg = p.Border
				}
				out.Background = bg
				out.BorderWidth = 1
				out.BorderColor = p.BorderStrong
			}
			return out
		},
		Children: []core.Node{core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6}, Children: content}},
	}
}

// smallButton 工具条上的小按钮（添加 / 移除 / 清空 / 显示密码等）。
func (a *App) smallButton(label func() string, onPress func(), disabled func() bool, width, height core.Points) core.Node {
	return a.smallIconButton(nil, label, onPress, disabled, width, height)
}

// smallIconButton 带前置图标的小按钮。
func (a *App) smallIconButton(svg func() *core.SVG, label func() string, onPress func(), disabled func() bool,
	width, height core.Points) core.Node {
	hovered := core.NewSignal(a.cx, false)
	isDisabled := func() bool { return disabled != nil && disabled() }
	content := make([]core.Node, 0, 2)
	if svg != nil {
		content = append(content, core.Icon{
			SVG:       svg(),
			Style:     core.Style{Width: core.Pt(13), Height: core.Pt(13), FlexShrink: core.NoShrink},
			StyleFunc: func() core.Style { return core.Style{Color: a.pal().Text} },
		})
	}
	content = append(content, core.Text{
		ContentFunc: label,
		MaxLines:    1,
		Style:       core.Style{FontSize: 12, FontWeight: core.FontWeightMedium},
		StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Text} },
	})
	return core.View{
		Role: core.RoleButton,
		OnPress: func(core.PressEvent) {
			if !isDisabled() && onPress != nil {
				onPress()
			}
		},
		OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
		OnMouseLeave: func(core.MouseEvent) { hovered.Set(false) },
		Style:        core.Style{MinWidth: core.Pt(width), Height: core.Pt(height), Padding: core.Symmetric(0, 6), FlexShrink: core.NoShrink},
		StyleFunc: func() core.Style {
			p := a.pal()
			out := core.Style{AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
				CornerRadius: 6, BorderWidth: 1, BorderColor: p.BorderStrong, Background: p.Card}
			if hovered.Get() && !isDisabled() {
				out.Background = p.Hover
			}
			if isDisabled() {
				out.Opacity = core.Alpha(0.45)
			}
			return out
		},
		Children: []core.Node{core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 5}, Children: content}},
	}
}

// iconActionButton 工具栏图标按钮：仅图标 + 悬浮提示，节省横向空间并避免多语言换行。
func (a *App) iconActionButton(svg func() *core.SVG, label func() string, onPress func(), disabled func() bool,
	size core.Points) core.Node {
	hovered := core.NewSignal(a.cx, false)
	isDisabled := func() bool { return disabled != nil && disabled() }
	return core.View{
		Role:    core.RoleButton,
		Tooltip: a.tooltipBox(label),
		OnPress: func(core.PressEvent) {
			if !isDisabled() && onPress != nil {
				onPress()
			}
		},
		OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
		OnMouseLeave: func(core.MouseEvent) { hovered.Set(false) },
		Style:        core.Style{Width: core.Pt(size), Height: core.Pt(size), FlexShrink: core.NoShrink},
		StyleFunc: func() core.Style {
			p := a.pal()
			out := core.Style{AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
				CornerRadius: 6, BorderWidth: 1, BorderColor: p.BorderStrong, Background: p.Card}
			if hovered.Get() && !isDisabled() {
				out.Background = p.Hover
			}
			if isDisabled() {
				out.Opacity = core.Alpha(0.45)
			}
			return out
		},
		Children: []core.Node{a.icon(svg, size*0.5, func(p palette) core.Color { return p.Text })},
	}
}

// inputStyle 标准描边输入框。
func (a *App) inputStyle() (core.Style, func() core.Style) {
	style := core.Style{
		Padding: core.Symmetric(0, 10), CornerRadius: 6, BorderWidth: 1, FontSize: 13,
	}
	return style, func() core.Style {
		p := a.pal()
		return core.Style{
			Background:       p.InputBg,
			BorderColor:      p.BorderStrong,
			Color:            p.Text,
			PlaceholderColor: p.Faint,
		}
	}
}

// input 是标准输入框；width > 0 固定宽，< 0 弹性填充，0 占满父级。
func (a *App) input(testID string, value func() string, onChange func(string), placeholder func() string, masked bool,
	onSubmit func(string), onBlur func(), onFocus func(), width, height core.Points) core.Node {
	style, styleFunc := a.inputStyle()
	if width > 0 {
		style.Width = core.Pt(width)
	} else if width < 0 {
		style.Width = core.Length{}
		style.FlexGrow = 1
		style.MinWidth = core.Pt(0)
	} else {
		style.Width = core.Pct(100)
	}
	style.Height = core.Pt(height)
	return core.Input{
		TestID:          testID,
		Value:           value,
		OnChange:        onChange,
		PlaceholderFunc: placeholder,
		Masked:          masked,
		OnSubmit:        onSubmit,
		OnBlur:          onBlur,
		OnFocus:         onFocus,
		Style:           style,
		StyleFunc:       styleFunc,
	}
}

// card 标准卡片：8px 圆角 + 1px 描边。
func (a *App) card(style core.Style, children ...core.Node) core.View {
	style.CornerRadius = 8
	style.BorderWidth = 1
	return core.View{
		Style: style,
		StyleFunc: func() core.Style {
			p := a.pal()
			return core.Style{Background: p.Card, BorderColor: p.Border}
		},
		Children: children,
	}
}

// badge 柔和色底状态标签。
func (a *App) badge(content func() string, fg colorFn, bg colorFn, style core.Style) core.View {
	style.AlignItems = core.AlignCenter
	style.JustifyContent = core.JustifyCenter
	style.CornerRadius = 6
	return core.View{
		Style: style,
		StyleFunc: func() core.Style {
			p := a.pal()
			return core.Style{Background: bg(p)}
		},
		Children: []core.Node{core.Text{
			ContentFunc: content,
			MaxLines:    1,
			Style:       core.Style{FontSize: 12, FontWeight: core.FontWeightMedium},
			StyleFunc:   func() core.Style { return core.Style{Color: fg(a.pal())} },
		}},
	}
}

func (a *App) spacer(height core.Points) core.Node {
	return core.View{Style: core.Style{Height: core.Pt(height)}}
}

func (a *App) growSpacer() core.Node {
	return core.View{Style: core.Style{FlexGrow: 1}}
}

// tooltipBox 统一的悬浮提示外观：限制最大宽度并自动换行，避免长说明撑满整行。
func (a *App) tooltipBox(text func() string) core.Node {
	return core.View{
		Style: core.Style{MaxWidth: core.Pt(300), Padding: core.Symmetric(7, 11), CornerRadius: 6},
		StyleFunc: func() core.Style {
			return core.Style{Background: a.pal().Text}
		},
		Children: []core.Node{core.Text{
			ContentFunc: text,
			Style:       core.Style{FontSize: 12, LineHeight: 18, MaxWidth: core.Pt(278)},
			StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Bg} },
		}},
	}
}

// quotaProgress 配额进度条行：标签 + 进度轨道 + 已用/总计/可用文案。
// compact 用于凭据列表（10px 字、4px 轨道），否则用于设置页。
func (a *App) quotaProgress(labelKey string, used func() int, quota func() int, compact bool) core.Node {
	labelSize := core.Points(12)
	valueSize := core.Points(11)
	labelWidth := core.Pt(36)
	barHeight := core.Points(6)
	gap := core.Points(8)
	if compact {
		labelSize = 10
		valueSize = 10
		labelWidth = core.Pt(28)
		barHeight = 5
		gap = 6
	}
	return core.View{
		Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Direction: core.Row, AlignItems: core.AlignCenter, Gap: gap},
		Children: []core.Node{
			core.Text{
				ContentFunc: func() string { return a.tr(labelKey) },
				MaxLines:    1,
				Style:       core.Style{FontSize: labelSize, FontWeight: core.FontWeightMedium, Width: labelWidth, FlexShrink: core.NoShrink},
				StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Muted} },
			},
			core.View{
				Style:     core.Style{FlexGrow: 1, MinWidth: core.Pt(16), Height: core.Pt(barHeight), CornerRadius: barHeight / 2, Overflow: core.Hidden},
				StyleFunc: func() core.Style { return core.Style{Background: a.pal().Border} },
				Children: []core.Node{core.View{
					Style: core.Style{Height: core.Pct(100), CornerRadius: barHeight / 2},
					StyleFunc: func() core.Style {
						u, q := used(), quota()
						return core.Style{Width: core.Pct(quotaPercent(u, q)), Background: quotaFillColor(a.pal(), u, q)}
					},
				}},
			},
			core.Text{
				ContentFunc: func() string {
					if compact {
						return quotaCompactText(a.lang(), used(), quota())
					}
					return quotaText(a.lang(), used(), quota())
				},
				MaxLines: 1,
				Style: func() core.Style {
					st := core.Style{FontSize: valueSize, FontWeight: core.FontWeightNormal, FlexShrink: core.NoShrink}
					if compact {
						st.Width = core.Pt(104)
					}
					return st
				}(),
				StyleFunc: func() core.Style { return core.Style{Color: a.pal().Muted} },
			},
		},
	}
}

func (a *App) hairline(color colorFn) core.View {
	return core.View{
		Style:     core.Style{Height: core.Pt(1), Width: core.Pct(100), FlexShrink: core.NoShrink},
		StyleFunc: func() core.Style { return core.Style{Background: color(a.pal())} },
	}
}

func digestDisplay(name string) string {
	switch name {
	case "sha1":
		return "SHA-1"
	case "sha256":
		return "SHA-256"
	case "sha384":
		return "SHA-384"
	case "sha512":
		return "SHA-512"
	}
	return name
}

func upper(s string) string { return strings.ToUpper(s) }
