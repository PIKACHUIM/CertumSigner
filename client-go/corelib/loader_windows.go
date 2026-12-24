//go:build windows && (amd64 || arm64)

package corelib

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	loadLibrarySearchDLLLoadDir  = 0x00000100
	loadLibrarySearchDefaultDirs = 0x00001000
)

var (
	kernel32DLL        = syscall.NewLazyDLL("kernel32.dll")
	loadLibraryExWProc = kernel32DLL.NewProc("LoadLibraryExW")
)

func libraryName() string { return "certumcore.dll" }

func openLibrary(path string) (uintptr, error) {
	wide, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, fmt.Errorf("无效的库路径 %s：%w", path, err)
	}
	r, _, callErr := loadLibraryExWProc.Call(
		uintptr(unsafe.Pointer(wide)),
		0,
		loadLibrarySearchDLLLoadDir|loadLibrarySearchDefaultDirs,
	)
	if r == 0 {
		return 0, fmt.Errorf("LoadLibraryExW %s 失败：%w", path, callErr)
	}
	return r, nil
}

func lookupSymbol(lib uintptr, name string) (uintptr, error) {
	sym, err := syscall.GetProcAddress(syscall.Handle(lib), name)
	if err != nil {
		return 0, fmt.Errorf("找不到符号 %s：%w", name, err)
	}
	return uintptr(sym), nil
}
