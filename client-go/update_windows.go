//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"
)

// 与 client-go/installer/windows-x64.iss 的 AppId 保持一致。
const updateUninstallKey = `Software\Microsoft\Windows\CurrentVersion\Uninstall\{7A5F2A5E-6C43-4C57-9B6B-5A7D1D7A2B21}_is1`

func updateSupported() bool {
	return true
}

func updateInstalled() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, updateUninstallKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	location, _, err := key.GetStringValue("InstallLocation")
	if err != nil || strings.TrimSpace(location) == "" {
		location, _, err = key.GetStringValue("Inno Setup: App Path")
	}
	if err != nil || strings.TrimSpace(location) == "" {
		return false
	}
	return sameUpdateInstallDir(filepath.Dir(exe), location)
}

func sameUpdateInstallDir(exeDir, location string) bool {
	if strings.TrimSpace(exeDir) == "" || strings.TrimSpace(location) == "" {
		return false
	}
	return strings.EqualFold(filepath.Clean(exeDir), filepath.Clean(location))
}

func applyUpdate(downloaded string, installed bool) (bool, error) {
	if installed {
		exe, err := os.Executable()
		if err != nil {
			return false, err
		}
		installDir := filepath.Dir(exe)
		cmd := exec.Command(downloaded,
			"/VERYSILENT",
			"/SUPPRESSMSGBOXES",
			"/NORESTART",
			"/CLOSEAPPLICATIONS",
			"/FORCECLOSEAPPLICATIONS",
			"/LAUNCHAPP=1",
			"/DIR="+installDir,
		)
		cmd.Dir = filepath.Dir(downloaded)
		if err := cmd.Start(); err != nil {
			return false, fmt.Errorf("无法启动更新安装包：%w", err)
		}
		_ = cmd.Process.Release()
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if err := replacePortableExecutable(exe, downloaded); err != nil {
		return false, err
	}
	return true, nil
}

func replacePortableExecutable(current, downloaded string) error {
	if current == "" || downloaded == "" {
		return errors.New("更新文件路径为空")
	}
	backup := current + ".old"
	if err := os.Remove(backup); err != nil && !errors.Is(err, os.ErrNotExist) {
		backup = fmt.Sprintf("%s.old.%d", current, os.Getpid())
		_ = os.Remove(backup)
	}
	if err := os.Rename(current, backup); err != nil {
		return fmt.Errorf("无法替换正在运行的程序：%w", err)
	}
	restore := func() {
		_ = os.Remove(current)
		_ = os.Rename(backup, current)
	}
	src, err := os.Open(downloaded)
	if err != nil {
		restore()
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(current, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		restore()
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		restore()
		return err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		restore()
		return err
	}
	if err := dst.Close(); err != nil {
		restore()
		return err
	}
	return nil
}

func cleanupOldUpdateBinaries() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	dir, base := filepath.Dir(exe), filepath.Base(exe)
	for i := 0; i < 4; i++ {
		cleanupOldUpdateBinariesIn(dir, base)
		if i < 3 {
			time.Sleep(400 * time.Millisecond)
		}
	}
}

func cleanupOldUpdateBinariesIn(dir, base string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	oldPrefix := base + ".old"
	for _, entry := range entries {
		name := entry.Name()
		if name == oldPrefix || strings.HasPrefix(name, oldPrefix+".") {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}
