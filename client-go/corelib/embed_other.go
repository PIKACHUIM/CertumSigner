//go:build !windows || !amd64

package corelib

func embeddedLibrary() string { return "" }
