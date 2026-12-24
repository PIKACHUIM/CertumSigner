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
	hovered := core.NewSignal(a.cx, false)
	pressed := core.NewSignal(a.cx, false)
	isDisabled := func() bool { return disabled != nil && disabled() }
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
		Children: []core.Node{core.Text{
			ContentFunc: label,
			MaxLines:    1,
			Style:       core.Style{FontSize: labelSize, FontWeight: core.FontWeightMedium},
			StyleFunc: func() core.Style {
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
			},
		}},
	}
}

// smallButton 工具条上的小按钮（添加 / 移除 / 清空 / 显示密码等）。
func (a *App) smallButton(label func() string, onPress func(), disabled func() bool, width, height core.Points) core.Node {
	hovered := core.NewSignal(a.cx, false)
	isDisabled := func() bool { return disabled != nil && disabled() }
	return core.View{
		Role: core.RoleButton,
		OnPress: func(core.PressEvent) {
			if !isDisabled() && onPress != nil {
				onPress()
			}
		},
		OnMouseEnter: func(core.MouseEvent) { hovered.Set(true) },
		OnMouseLeave: func(core.MouseEvent) { hovered.Set(false) },
		Style:        core.Style{Width: core.Pt(width), Height: core.Pt(height), FlexShrink: core.NoShrink},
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
		Children: []core.Node{core.Text{
			ContentFunc: label,
			MaxLines:    1,
			Style:       core.Style{FontSize: 12, FontWeight: core.FontWeightMedium},
			StyleFunc:   func() core.Style { return core.Style{Color: a.pal().Text} },
		}},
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
