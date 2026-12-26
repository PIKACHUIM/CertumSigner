package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"

	"github.com/PIKACHUIM/CertumSigner/client-go/corelib"
)

func releaseDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func updateReleaseServer(t *testing.T, tag string, portable, setup []byte) *httptest.Server {
	t.Helper()
	payload := map[string]any{
		"tag_name":     tag,
		"name":         "CertumSigner " + tag,
		"html_url":     "https://example.test/releases/" + tag,
		"body":         "更新说明",
		"draft":        false,
		"prerelease":   false,
		"published_at": "2026-12-27T00:00:00Z",
		"assets": []map[string]any{
			{"name": "certumsigner-winnt-x64-gui.exe", "browser_download_url": "https://example.test/gui.exe", "digest": releaseDigest(portable), "size": len(portable)},
			{"name": "certumsigner-winnt-x64-setup.exe", "browser_download_url": "https://example.test/setup.exe", "digest": releaseDigest(setup), "size": len(setup)},
		},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(payload)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestUpdateVersionChecks(t *testing.T) {
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		t.Skip("Windows x64 更新器测试")
	}
	portable := []byte("portable-v2.2")
	setup := []byte("setup-v2.2")
	server := updateReleaseServer(t, "v2.2", portable, setup)
	candidate, err := fetchUpdateCandidate(context.Background(), server.Client(), server.URL, "2.1", strings.Repeat("a", 64), false)
	if err != nil {
		t.Fatal(err)
	}
	if candidate == nil || candidate.Version != "2.2" || candidate.AssetName != "certumsigner-winnt-x64-gui.exe" || candidate.SHA256 != strings.TrimPrefix(releaseDigest(portable), "sha256:") {
		t.Fatalf("未选择绿色单文件更新：%+v", candidate)
	}
	candidate, err = fetchUpdateCandidate(context.Background(), server.Client(), server.URL, "2.1", strings.Repeat("a", 64), true)
	if err != nil {
		t.Fatal(err)
	}
	if candidate == nil || candidate.AssetName != "certumsigner-winnt-x64-setup.exe" {
		t.Fatalf("安装版应选择安装包：%+v", candidate)
	}
	if candidate, err = fetchUpdateCandidate(context.Background(), server.Client(), server.URL, "2.2", strings.TrimPrefix(releaseDigest(portable), "sha256:"), false); err != nil || candidate != nil {
		t.Fatalf("新版本不应重复更新：%+v %v", candidate, err)
	}
	if candidate, err = fetchUpdateCandidate(context.Background(), server.Client(), server.URL, "2.3", strings.Repeat("a", 64), false); err != nil || candidate != nil {
		t.Fatalf("不应降级：%+v %v", candidate, err)
	}

	same := updateReleaseServer(t, "v2.1", portable, setup)
	portableHash := strings.TrimPrefix(releaseDigest(portable), "sha256:")
	if candidate, err = fetchUpdateCandidate(context.Background(), same.Client(), same.URL, "2.1", portableHash, false); err != nil || candidate != nil {
		t.Fatalf("相同版本相同文件不应更新：%+v %v", candidate, err)
	}
	if candidate, err = fetchUpdateCandidate(context.Background(), same.Client(), same.URL, "2.1", portableHash, true); err != nil || candidate != nil {
		t.Fatalf("安装版与内置单文件一致时不应重复更新：%+v %v", candidate, err)
	}
	if candidate, err = fetchUpdateCandidate(context.Background(), same.Client(), same.URL, "2.1", strings.Repeat("b", 64), false); err != nil || candidate == nil || !candidate.ReRelease {
		t.Fatalf("重新发布的相同版本应提示更新：%+v %v", candidate, err)
	}
	if candidate, err = fetchUpdateCandidate(context.Background(), same.Client(), same.URL, "2.1", strings.Repeat("b", 64), true); err != nil || candidate == nil || !candidate.ReRelease || candidate.AssetName != "certumsigner-winnt-x64-setup.exe" {
		t.Fatalf("安装版重新发布应下载安装包：%+v %v", candidate, err)
	}
}

type loginTestPersonal struct{}

func (loginTestPersonal) List() ([]personalCert, error) { return nil, nil }
func (loginTestPersonal) Delete(string, string) error   { return nil }
func (loginTestPersonal) Import() error                 { return nil }
func (loginTestPersonal) View(string) error             { return nil }

func TestLoginCardsUI(t *testing.T) {
	previousPersonal := personal
	personal = loginTestPersonal{}
	defer func() { personal = previousPersonal }()
	corelib.Command("relogin", nil)
	corelib.Command("settings.save", map[string]any{"lang": "zh"})
	corelib.Command("page.set", map[string]any{"page": "login"})
	defer corelib.Command("relogin", nil)
	app := nsgotest.Start(t, Root, nsgotest.Size(1280, 740), nsgotest.Idiom(core.IdiomDesktop))
	app.WaitFor("id:login-card-account", 2*time.Second)
	local := app.WaitFor("id:login-card-local", 2*time.Second)
	account := app.Find("id:login-card-account")
	if len(app.Query("text:/免登录并记住/")) != 0 {
		t.Fatal("登录页不应再出现括号说明")
	}
	af, lf := account.WindowFrame(), local.WindowFrame()
	if af.Origin.Y < 0 || lf.Origin.Y != af.Origin.Y || af.Size.Height != lf.Size.Height || lf.Origin.X <= af.Origin.X+af.Size.Width {
		t.Fatalf("登录双卡片布局异常：%+v / %+v", af, lf)
	}
	if len(app.Query("text:已选择")) != 1 {
		t.Fatal("默认应选中登录模式")
	}
	app.Screenshot("login-cards")
	app.Press("id:login-card-local")
	app.WaitFor("text:进入本地模式", time.Second)
	app.Screenshot("login-local-selected")
	app.Press("id:login-local")
	app.WaitFor("id:nav-sign", 2*time.Second)
	app.Press("id:nav-settings")
	app.WaitFor("id:set-card-conn", 2*time.Second)
	app.WaitFor("id:set-server", time.Second)
	app.WaitFor("id:set-key", time.Second)
	app.WaitFor("id:set-password", time.Second)
}

func TestUpdateDialogUI(t *testing.T) {
	if !updateSupportedPlatform() {
		t.Skip("当前平台不支持自动更新")
	}
	server := updateReleaseServer(t, "v2.2", []byte("portable-v2.2"), []byte("setup-v2.2"))
	oldURL, oldInstalled, oldHash, oldCache := updateAPIURL, updateInstalledFn, updateCurrentHashFn, updateCacheDirFn
	updateAPIURL = server.URL
	updateInstalledFn = func() bool { return false }
	updateCurrentHashFn = func() (string, error) { return strings.Repeat("a", 64), nil }
	updateCacheDirFn = func() string { return t.TempDir() }
	defer func() {
		updateAPIURL, updateInstalledFn, updateCurrentHashFn, updateCacheDirFn = oldURL, oldInstalled, oldHash, oldCache
	}()
	corelib.Command("relogin", nil)
	corelib.Command("settings.save", map[string]any{"lang": "zh"})
	corelib.Command("page.set", map[string]any{"page": "settings"})
	app := nsgotest.Start(t, Root, nsgotest.Size(1280, 740), nsgotest.Idiom(core.IdiomDesktop))
	app.WaitFor("id:btn-check-update", 2*time.Second)
	app.Press("id:btn-check-update")
	app.WaitFor("id:update-dialog", 3*time.Second)
	version := app.WaitFor("id:update-version", 2*time.Second)
	if version.Text != "v2.2" {
		t.Fatalf("更新版本显示错误：%q", version.Text)
	}
	app.WaitFor("text:更新说明", 2*time.Second)
	app.WaitFor("text:将替换当前单文件程序并自动重启", time.Second)
	if nsgotest.Target() != "" {
		app.Advance(220 * time.Millisecond)
	}
	app.Screenshot("settings-update-available")
	app.Press("id:update-cancel")
	app.WaitForGone("id:update-dialog", time.Second)
	app.WaitFor("text:/下载并更新 v2\\.2/", time.Second)
}

func TestDownloadUpdateVerification(t *testing.T) {
	payload := []byte("new-portable-executable-bytes")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	originalDir := updateCacheDirFn
	updateCacheDirFn = func() string { return t.TempDir() }
	defer func() { updateCacheDirFn = originalDir }()

	var last float64
	digest := strings.TrimPrefix(releaseDigest(payload), "sha256:")
	path, err := downloadUpdateAsset(context.Background(), server.Client(), server.URL, digest, "certumsigner-winnt-x64-gui.exe", int64(len(payload)), func(f float64) { last = f })
	if err != nil {
		t.Fatal(err)
	}
	if last != 1 {
		t.Fatalf("下载进度未完成：%v", last)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("下载内容不匹配：%v", err)
	}
	if filepath.Base(path) != "certumsigner-winnt-x64-gui.exe" {
		t.Fatalf("更新文件名错误：%s", path)
	}
	if _, err := downloadUpdateAsset(context.Background(), server.Client(), server.URL, strings.Repeat("0", 64), "bad.exe", int64(len(payload)), nil); err == nil {
		t.Fatal("SHA-256 错误时不应保留更新")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), "bad.exe")); !os.IsNotExist(err) {
		t.Fatal("校验失败的更新文件应被清理")
	}
}
