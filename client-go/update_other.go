//go:build !windows

package main

import "errors"

func updateSupported() bool     { return false }
func updateInstalled() bool     { return false }
func cleanupOldUpdateBinaries() {}
func applyUpdate(string, bool) (bool, error) {
	return false, errors.New("仅 Windows x64 支持自动更新")
}
