package main

import "github.com/nsgo-dev/nsgo/core"

// 主题配色参考 XiaoheiFS 的六套预设，并保留亮/暗两套色板。
type palette struct {
	Bg, Rail, Card, CardAlt       core.Color // 窗口底 / 侧栏轨道 / 卡片 / 次级卡片
	Border, BorderStrong, InputBg core.Color // 分隔线 / 控件描边 / 输入背景
	Hover                         core.Color // 悬停底
	Text, Muted, Faint            core.Color // 正文 / 次要文字 / 占位
	Accent, AccentHover           core.Color // 品牌主色 / 悬停
	AccentActive, AccentSoft      core.Color // 按下 / 浅色底
	OnAccent                      core.Color // 主色上的反白
	Ok, OkSoft                    core.Color // 成功
	Warn, WarnSoft                core.Color // 告警
	Bad, BadSoft                  core.Color // 错误
	LogBg, LogText, LogMuted      core.Color // 日志终端
}

func rgb(hex uint32) core.Color { return core.RGB(hex) }

type themeSpec struct {
	primary, bg, surface, muted, border, text, secondary uint32
}

type themeSpecPair struct {
	light themeSpec
	dark  themeSpec
}

var themeSpecs = map[string]themeSpecPair{
	"minimal": {
		light: themeSpec{0x1677ff, 0xf5f7fa, 0xffffff, 0xf0f2f5, 0xd9dfe8, 0x1f2937, 0x667085},
		dark:  themeSpec{0x69a9ff, 0x141a22, 0x1d2632, 0x263240, 0x394757, 0xedf2f7, 0xa4b1c1},
	},
	"executive": {
		light: themeSpec{0x147caf, 0xf0f5fa, 0xffffff, 0xeaf1f7, 0xd8e2ec, 0x10243a, 0x4c647b},
		dark:  themeSpec{0x42c5ec, 0x081422, 0x0f2031, 0x11263a, 0x21405a, 0xedf6fc, 0x8eabc5},
	},
	"tech": {
		light: themeSpec{0x0862d4, 0xedf5ff, 0xffffff, 0xe5f0ff, 0xb5cde9, 0x122b48, 0x526b87},
		dark:  themeSpec{0x54bcff, 0x081423, 0x102338, 0x163049, 0x285071, 0xe7f4ff, 0x9db9d0},
	},
	"gold": {
		light: themeSpec{0xe8a020, 0xf7f8fa, 0xffffff, 0xeef1f6, 0xe2e8f0, 0x172033, 0x5b6a82},
		dark:  themeSpec{0xffb020, 0x0b1220, 0x121a29, 0x182335, 0x24314a, 0xe8eef7, 0x93a3b8},
	},
	"cute": {
		light: themeSpec{0x187863, 0xedf9f3, 0xffffff, 0xddf4e9, 0xadd8c5, 0x20483c, 0x52756a},
		dark:  themeSpec{0x7bdfbc, 0x10231e, 0x1a352c, 0x24463b, 0x3f6b5a, 0xe5f7ed, 0xa1c9b8},
	},
	"glass": {
		light: themeSpec{0x435ac7, 0xeaf0fb, 0xf9fbff, 0xe3eafa, 0xb8c7e6, 0x243450, 0x586b8b},
		dark:  themeSpec{0xa5b7ff, 0x10182d, 0x202d47, 0x2a3855, 0x516384, 0xeef3ff, 0xb2c0da},
	},
}

func mixHex(a, b uint32, t float32) uint32 {
	ar, ag, ab := int32((a>>16)&0xff), int32((a>>8)&0xff), int32(a&0xff)
	br, bg, bb := int32((b>>16)&0xff), int32((b>>8)&0xff), int32(b&0xff)
	r := ar + int32(float32(br-ar)*t)
	g := ag + int32(float32(bg-ag)*t)
	bl := ab + int32(float32(bb-ab)*t)
	return (uint32(r) << 16) | (uint32(g) << 8) | uint32(bl)
}

func paletteForPreset(preset string, dark bool) palette {
	pair, ok := themeSpecs[preset]
	if !ok {
		pair = themeSpecs["minimal"]
	}
	c := pair.light
	if dark {
		c = pair.dark
	}
	primary := rgb(c.primary)
	bg := rgb(c.bg)
	surface := rgb(c.surface)
	muted := rgb(c.muted)
	border := rgb(c.border)
	text := rgb(c.text)
	secondary := rgb(c.secondary)

	hover := rgb(mixHex(c.bg, c.muted, 0.72))
	if dark {
		hover = rgb(mixHex(c.surface, 0xffffff, 0.08))
	}
	rail := rgb(mixHex(c.bg, c.muted, 0.45))
	accentSoftT := float32(0.88)
	onAccentHex := uint32(0xffffff)
	mixTarget := uint32(0x000000)
	okHex, warnHex, badHex := uint32(0x067647), uint32(0xb54708), uint32(0xb42318)
	if dark {
		accentSoftT = 0.78
		onAccentHex = 0x0b1220
		mixTarget = 0xffffff
		okHex, warnHex, badHex = 0x4ade80, 0xfbbf24, 0xf87171
	}
	return palette{
		Bg: bg, Rail: rail, Card: surface, CardAlt: muted,
		Border: border, BorderStrong: rgb(mixHex(c.border, c.text, 0.18)), InputBg: surface,
		Hover: hover,
		Text:  text, Muted: secondary, Faint: rgb(mixHex(c.secondary, c.bg, 0.35)),
		Accent: primary, AccentHover: rgb(mixHex(c.primary, mixTarget, 0.12)),
		AccentActive: rgb(mixHex(c.primary, mixTarget, 0.22)),
		AccentSoft:   rgb(mixHex(c.primary, c.surface, accentSoftT)),
		OnAccent:     rgb(onAccentHex),
		Ok:           rgb(okHex), OkSoft: rgb(mixHex(okHex, c.surface, 0.82)),
		Warn: rgb(warnHex), WarnSoft: rgb(mixHex(warnHex, c.surface, 0.84)),
		Bad: rgb(badHex), BadSoft: rgb(mixHex(badHex, c.surface, 0.84)),
		LogBg: rgb(mixHex(c.bg, c.muted, 0.6)), LogText: text, LogMuted: secondary,
	}
}

// translucent 返回透明模式使用的半透明配色：窗口底色交给毛玻璃/背景图片，
// 卡片、侧栏与输入框用不同透明度叠加，保证文字清晰又能透出背景。
func translucent(base palette, dark bool) palette {
	p := base
	p.Bg = core.Transparent
	if dark {
		p.Rail = core.RGBA(0x12151B, 0.58)
		p.Card = core.RGBA(0x161A20, 0.72)
		p.CardAlt = core.RGBA(0x1B2028, 0.52)
		p.InputBg = core.RGBA(0x12151B, 0.62)
		p.Hover = core.RGBA(0xFFFFFF, 0.08)
		p.Border = core.RGBA(0xFFFFFF, 0.14)
		p.BorderStrong = core.RGBA(0xFFFFFF, 0.24)
		p.AccentSoft = core.RGBA(0x172554, 0.78)
		p.OkSoft = core.RGBA(0x0E2A1E, 0.78)
		p.WarnSoft = core.RGBA(0x3A2A0F, 0.78)
		p.BadSoft = core.RGBA(0x3A1715, 0.78)
		p.LogBg = core.RGBA(0x0B0E13, 0.78)
	} else {
		p.Rail = core.RGBA(0xFFFFFF, 0.60)
		p.Card = core.RGBA(0xFFFFFF, 0.74)
		p.CardAlt = core.RGBA(0xF9FAFB, 0.55)
		p.InputBg = core.RGBA(0xFFFFFF, 0.66)
		p.Hover = core.RGBA(0x101828, 0.06)
		p.Border = core.RGBA(0x101828, 0.12)
		p.BorderStrong = core.RGBA(0x101828, 0.20)
		p.AccentSoft = core.RGBA(0xEFF4FF, 0.84)
		p.OkSoft = core.RGBA(0xECFDF3, 0.84)
		p.WarnSoft = core.RGBA(0xFFFAEB, 0.84)
		p.BadSoft = core.RGBA(0xFEF3F2, 0.84)
		p.LogBg = core.RGBA(0xF9FAFB, 0.76)
	}
	return p
}
