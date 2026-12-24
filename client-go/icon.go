package main

import (
	_ "embed"

	"github.com/nsgo-dev/nsgo/core"
)

// 应用图标与窗口/侧栏 Logo 共用仓库里的 docs/assets/logo.svg 渲染结果。
//
//go:embed assets/Icon.png
var iconPNG []byte

func appIconView(size core.Points) core.View {
	return core.View{
		Style: core.Style{Width: core.Pt(size), Height: core.Pt(size), FlexShrink: core.NoShrink},
		Children: []core.Node{core.Image{
			Source: core.ImageSource{Data: iconPNG},
			Style:  core.Style{Width: core.Pct(100), Height: core.Pct(100)},
		}},
	}
}
