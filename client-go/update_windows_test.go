//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSameUpdateInstallDir(t *testing.T) {
	if !sameUpdateInstallDir(`C:\Users\Test\AppData\Local\Programs\CertumSigner`, `C:\Users\Test\AppData\Local\Programs\CertumSigner\`) {
		t.Fatal("带尾斜杠的安装目录应识别为安装版")
	}
	if sameUpdateInstallDir(`C:\Users\Test\Downloads`, `C:\Users\Test\AppData\Local\Programs\CertumSigner`) {
		t.Fatal("下载目录中的绿色版不应识别为安装版")
	}
}

func TestReplacePortableExecutable(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "CertumSigner.exe")
	downloaded := filepath.Join(dir, "download", "new.exe")
	if err := os.MkdirAll(filepath.Dir(downloaded), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte("old-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(downloaded, []byte("new-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := replacePortableExecutable(current, downloaded); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(current); string(got) != "new-version" {
		t.Fatalf("新版本未替换：%q", got)
	}
	if got, _ := os.ReadFile(current + ".old"); string(got) != "old-version" {
		t.Fatalf("旧版本备份不正确：%q", got)
	}

	if err := os.WriteFile(current+".old.1234", []byte("stale"), 0o755); err != nil {
		t.Fatal(err)
	}
	cleanupOldUpdateBinariesIn(dir, "CertumSigner.exe")
	if _, err := os.Stat(current + ".old"); !os.IsNotExist(err) {
		t.Fatal("旧版本备份未清理")
	}
	if _, err := os.Stat(current + ".old.1234"); !os.IsNotExist(err) {
		t.Fatal("残留旧备份未清理")
	}
	if _, err := os.Stat(current); err != nil {
		t.Fatalf("当前程序不应被清理：%v", err)
	}
}

func TestReplacePortableExecutableRollback(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "CertumSigner.exe")
	missing := filepath.Join(dir, "missing.exe")
	if err := os.WriteFile(current, []byte("old-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := replacePortableExecutable(current, missing); err == nil {
		t.Fatal("缺失的更新文件不应替换成功")
	}
	if got, err := os.ReadFile(current); err != nil || string(got) != "old-version" {
		t.Fatalf("替换失败后未恢复原程序：%q %v", got, err)
	}
}
