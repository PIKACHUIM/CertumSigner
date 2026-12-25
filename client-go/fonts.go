package main

import _ "embed"

// 界面可选字体：按客户端所有文案字符子集化后的 woff2，体积尽量小。
//
//go:embed assets/fonts/SarasaGothicSC-Regular.woff2
var sarasaFontData []byte

//go:embed assets/fonts/MapleMonoCN-Regular.woff2
var mapleFontData []byte
