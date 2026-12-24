//go:build linux && (amd64 || arm64) && !android

package corelib

import (
	"fmt"

	"github.com/ebitengine/purego"
)

func libraryName() string { return "libcertumcore.so" }

func openLibrary(path string) (uintptr, error) {
	lib, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return 0, fmt.Errorf("dlopen %s 失败：%w", path, err)
	}
	return lib, nil
}

func lookupSymbol(lib uintptr, name string) (uintptr, error) {
	sym, err := purego.Dlsym(lib, name)
	if err != nil {
		return 0, fmt.Errorf("找不到符号 %s：%w", name, err)
	}
	return sym, nil
}
