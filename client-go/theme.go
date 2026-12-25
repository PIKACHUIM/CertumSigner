package main

import "github.com/nsgo-dev/nsgo/core"

// 中性桌面工具配色：系统级浅灰底 + 白色卡片 + 蓝色主操作，亮暗两套语义一致。
type palette struct {
	Bg, Rail, Card, CardAlt       core.Color // 窗口底 / 侧栏轨道 / 卡片 / 次级卡片
	Border, BorderStrong, InputBg core.Color // 分隔线 / 控件描边 / 输入背景
	Hover                         core.Color // 悬停底
	Text, Muted, Faint            core.Color // 正文 / 次要文字 / 占位
	Accent, AccentHover           core.Color // 品牌蓝 / 悬停
	AccentActive, AccentSoft      core.Color // 按下 / 浅蓝底
	OnAccent                      core.Color // 蓝底上的反白
	Ok, OkSoft                    core.Color // 成功
	Warn, WarnSoft                core.Color // 告警
	Bad, BadSoft                  core.Color // 错误
	LogBg, LogText, LogMuted      core.Color // 日志终端
}

func rgb(hex uint32) core.Color { return core.RGB(hex) }

var lightPalette = palette{
	Bg: rgb(0xF5F6F8), Rail: rgb(0xFFFFFF), Card: rgb(0xFFFFFF), CardAlt: rgb(0xF9FAFB),
	Border: rgb(0xE4E7EC), BorderStrong: rgb(0xD0D5DD), InputBg: rgb(0xFFFFFF),
	Hover: rgb(0xF2F4F7),
	Text:  rgb(0x101828), Muted: rgb(0x667085), Faint: rgb(0x98A2B3),
	Accent: rgb(0x2563EB), AccentHover: rgb(0x1D4ED8), AccentActive: rgb(0x1E40AF), AccentSoft: rgb(0xEFF4FF),
	OnAccent: rgb(0xFFFFFF),
	Ok:       rgb(0x067647), OkSoft: rgb(0xECFDF3),
	Warn: rgb(0xB54708), WarnSoft: rgb(0xFFFAEB),
	Bad: rgb(0xB42318), BadSoft: rgb(0xFEF3F2),
	LogBg: rgb(0xF9FAFB), LogText: rgb(0x1F2937), LogMuted: rgb(0x667085),
}

var darkPalette = palette{
	Bg: rgb(0x0F1115), Rail: rgb(0x12151B), Card: rgb(0x161A20), CardAlt: rgb(0x1B2028),
	Border: rgb(0x262C36), BorderStrong: rgb(0x333B48), InputBg: rgb(0x12151B),
	Hover: rgb(0x1D232C),
	Text:  rgb(0xE6EAF0), Muted: rgb(0x9AA4B2), Faint: rgb(0x6B7480),
	Accent: rgb(0x3B82F6), AccentHover: rgb(0x60A5FA), AccentActive: rgb(0x2563EB), AccentSoft: rgb(0x172554),
	OnAccent: rgb(0xFFFFFF),
	Ok:       rgb(0x32D583), OkSoft: rgb(0x0E2A1E),
	Warn: rgb(0xFDB022), WarnSoft: rgb(0x3A2A0F),
	Bad: rgb(0xF97066), BadSoft: rgb(0x3A1715),
	LogBg: rgb(0x0B0E13), LogText: rgb(0xE2E8F0), LogMuted: rgb(0x94A3B8),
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
