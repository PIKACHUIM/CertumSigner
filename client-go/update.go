package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/PIKACHUIM/CertumSigner/client-go/corelib"
)

var (
	updateAPIURL        = "https://api.github.com/repos/PIKACHUIM/CertumSigner/releases/latest"
	updateHTTP          = &http.Client{Timeout: 20 * time.Second}
	updateDownloadHTTP  = &http.Client{Timeout: 5 * time.Minute}
	updateSupportedFn   = updateSupported
	updateInstalledFn   = updateInstalled
	updateApplyFn       = applyUpdate
	updateCurrentHashFn = currentExecutableHash
	updateCacheDirFn    = updateCacheDir
)

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
	Size               int64  `json:"size"`
}

type githubRelease struct {
	TagName     string        `json:"tag_name"`
	HTMLURL     string        `json:"html_url"`
	Body        string        `json:"body"`
	Draft       bool          `json:"draft"`
	Prerelease  bool          `json:"prerelease"`
	PublishedAt time.Time     `json:"published_at"`
	Assets      []githubAsset `json:"assets"`
}

type updateCandidate struct {
	Version   string
	Notes     string
	Page      string
	AssetName string
	AssetURL  string
	SHA256    string
	Size      int64
	Installed bool
	ReRelease bool
}

type updatePhase string

const (
	updateIdle        updatePhase = "idle"
	updateChecking    updatePhase = "checking"
	updateAvailable   updatePhase = "available"
	updateDownloading updatePhase = "downloading"
	updateReady       updatePhase = "ready"
	updateError       updatePhase = "error"
)

type updateState struct {
	Phase     updatePhase
	Version   string
	Notes     string
	Page      string
	AssetName string
	AssetURL  string
	SHA256    string
	Size      int64
	Installed bool
	ReRelease bool
	Progress  float64
	Error     string
	Prepared  string
}

func parseAppVersion(raw string) ([3]int, bool) {
	var out [3]int
	text := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	parts := strings.Split(text, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return out, false
	}
	for i, p := range parts {
		if p == "" {
			return out, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func compareAppVersions(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func formatAppVersion(v [3]int) string {
	if v[2] == 0 {
		return fmt.Sprintf("%d.%d", v[0], v[1])
	}
	return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])
}

func normalizeSHA256(raw string) (string, bool) {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.TrimPrefix(value, "sha256:")
	if len(value) != sha256.Size*2 {
		return "", false
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", false
	}
	return value, true
}

func updateAssetName(installed bool) (string, error) {
	if runtime.GOOS == "windows" && runtime.GOARCH == "amd64" {
		if installed {
			return "certumsigner-winnt-x64-setup.exe", nil
		}
		return "certumsigner-winnt-x64-gui.exe", nil
	}
	return "", errors.New("automatic updates are not available on this platform")
}

func findReleaseAsset(assets []githubAsset, name string) (githubAsset, bool) {
	for _, asset := range assets {
		if asset.Name == name {
			return asset, true
		}
	}
	return githubAsset{}, false
}

func fetchUpdateCandidate(ctx context.Context, client *http.Client, apiURL, currentVersion, currentHash string, installed bool) (*updateCandidate, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "CertumSigner-Updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		text := strings.TrimSpace(string(body))
		if text != "" {
			return nil, fmt.Errorf("GitHub API %s：%s", resp.Status, text)
		}
		return nil, fmt.Errorf("GitHub API %s", resp.Status)
	}
	var release githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&release); err != nil {
		return nil, fmt.Errorf("解析发布信息失败：%w", err)
	}
	if release.Draft || release.Prerelease {
		return nil, errors.New("最新发布不是正式版")
	}
	remote, ok := parseAppVersion(release.TagName)
	if !ok {
		return nil, fmt.Errorf("无法识别发布版本：%s", release.TagName)
	}
	current, ok := parseAppVersion(currentVersion)
	if !ok {
		return nil, fmt.Errorf("无法识别当前版本：%s", currentVersion)
	}
	cmp := compareAppVersions(remote, current)
	if cmp < 0 {
		return nil, nil
	}
	assetName, err := updateAssetName(installed)
	if err != nil {
		return nil, err
	}
	asset, ok := findReleaseAsset(release.Assets, assetName)
	if !ok {
		return nil, fmt.Errorf("发布中缺少更新文件 %s", assetName)
	}
	digest, ok := normalizeSHA256(asset.Digest)
	if !ok {
		return nil, fmt.Errorf("更新文件 %s 缺少 SHA-256 校验信息", assetName)
	}
	rerelease := false
	if cmp == 0 {
		compareDigest := digest
		if runtime.GOOS == "windows" && installed {
			if portable, ok := findReleaseAsset(release.Assets, "certumsigner-winnt-x64-gui.exe"); ok {
				if portableDigest, ok := normalizeSHA256(portable.Digest); ok {
					compareDigest = portableDigest
				}
			}
		}
		if currentHash == "" || strings.EqualFold(currentHash, compareDigest) {
			return nil, nil
		}
		rerelease = true
	}
	return &updateCandidate{
		Version:   formatAppVersion(remote),
		Notes:     strings.TrimSpace(release.Body),
		Page:      release.HTMLURL,
		AssetName: assetName,
		AssetURL:  asset.BrowserDownloadURL,
		SHA256:    digest,
		Size:      asset.Size,
		Installed: installed,
		ReRelease: rerelease,
	}, nil
}

func currentExecutableHash() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func updateCacheDir() string {
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		return filepath.Join(os.TempDir(), "CertumSigner-updates")
	}
	return filepath.Join(base, "CertumSigner", "updates")
}

func downloadUpdateAsset(ctx context.Context, client *http.Client, assetURL, expectedSHA256, assetName string, expectedSize int64, progress func(float64)) (string, error) {
	expected, ok := normalizeSHA256(expectedSHA256)
	if !ok {
		return "", errors.New("更新文件缺少 SHA-256 校验信息")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "CertumSigner-Updater")
	req.Header.Set("Accept", "application/octet-stream")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("下载更新失败：HTTP %s", resp.Status)
	}
	dir := updateCacheDirFn()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	keepFile := false
	defer func() {
		_ = tmp.Close()
		if !keepFile {
			_ = os.Remove(tmpPath)
		}
	}()
	hasher := sha256.New()
	buf := make([]byte, 64*1024)
	var loaded int64
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, err := tmp.Write(buf[:n]); err != nil {
				return "", err
			}
			_, _ = hasher.Write(buf[:n])
			loaded += int64(n)
			if progress != nil {
				total := expectedSize
				if total <= 0 {
					total = resp.ContentLength
				}
				if total > 0 {
					fraction := float64(loaded) / float64(total)
					if fraction > 1 {
						fraction = 1
					}
					progress(fraction)
				} else {
					progress(0)
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return "", readErr
		}
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if expectedSize > 0 && loaded != expectedSize {
		return "", fmt.Errorf("更新文件大小不匹配：收到 %d 字节，应为 %d 字节", loaded, expectedSize)
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actual, expected) {
		return "", errors.New("更新文件 SHA-256 校验失败")
	}
	target := filepath.Join(dir, filepath.Base(assetName))
	_ = os.Remove(target)
	if err := os.Rename(tmpPath, target); err != nil {
		return "", err
	}
	keepFile = true
	return target, nil
}

func updateSupportedPlatform() bool {
	return updateSupportedFn()
}

func (a *App) updateButtonLabel() string {
	state := a.upd.Get()
	switch state.Phase {
	case updateChecking:
		return a.tr("update.checking")
	case updateAvailable:
		return fmt.Sprintf("%s v%s", a.tr("update.download"), state.Version)
	case updateDownloading:
		return fmt.Sprintf(a.tr("update.downloading"), int(state.Progress*100))
	case updateReady:
		return a.tr("update.preparing")
	case updateError:
		return a.tr("update.retry")
	default:
		return a.tr("update.check")
	}
}

func (a *App) updateButtonDisabled() bool {
	if a.st().Busy || a.certBusy.Get() {
		return true
	}
	phase := a.upd.Get().Phase
	return phase == updateChecking || phase == updateDownloading || phase == updateReady
}

func (a *App) onUpdateButton() {
	state := a.upd.Get()
	if state.AssetURL != "" && (state.Phase == updateAvailable || state.Phase == updateError) {
		a.updateOpen.Set(true)
		return
	}
	a.startUpdateCheck()
}

func (a *App) startUpdateCheck() {
	phase := a.upd.Get().Phase
	if phase == updateChecking || phase == updateDownloading || phase == updateReady {
		return
	}
	a.upd.Set(updateState{Phase: updateChecking})
	version := corelib.Version()
	go func() {
		installed := updateInstalledFn()
		hash, _ := updateCurrentHashFn()
		ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
		defer cancel()
		candidate, err := fetchUpdateCandidate(ctx, updateHTTP, updateAPIURL, version, hash, installed)
		a.cx.Post(func() {
			if err != nil {
				a.upd.Set(updateState{Phase: updateIdle})
				a.showToast(a.tr("update.failed")+"："+err.Error(), false)
				return
			}
			if candidate == nil {
				a.upd.Set(updateState{Phase: updateIdle})
				a.showToast(a.tr("update.latest"), true)
				return
			}
			a.upd.Set(updateState{
				Phase:     updateAvailable,
				Version:   candidate.Version,
				Notes:     candidate.Notes,
				Page:      candidate.Page,
				AssetName: candidate.AssetName,
				AssetURL:  candidate.AssetURL,
				SHA256:    candidate.SHA256,
				Size:      candidate.Size,
				Installed: candidate.Installed,
				ReRelease: candidate.ReRelease,
			})
			a.updateOpen.Set(true)
		})
	}()
}

func (a *App) closeUpdateDialog() {
	phase := a.upd.Get().Phase
	if phase == updateDownloading || phase == updateReady {
		return
	}
	a.updateOpen.Set(false)
}

func (a *App) beginUpdateInstall() {
	state := a.upd.Get()
	if state.AssetURL == "" || state.Phase == updateChecking || state.Phase == updateDownloading || state.Phase == updateReady {
		return
	}
	if a.st().Busy || a.certBusy.Get() {
		return
	}
	if state.Prepared != "" {
		if _, err := os.Stat(state.Prepared); err == nil {
			state.Phase = updateReady
			state.Error = ""
			a.upd.Set(state)
			go a.applyPreparedUpdate(state)
			return
		}
		state.Prepared = ""
	}
	state.Phase = updateDownloading
	state.Progress = 0
	state.Error = ""
	a.upd.Set(state)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		lastPost := time.Time{}
		path, err := downloadUpdateAsset(ctx, updateDownloadHTTP, state.AssetURL, state.SHA256, state.AssetName, state.Size, func(fraction float64) {
			now := time.Now()
			if fraction < 1 && now.Sub(lastPost) < 100*time.Millisecond {
				return
			}
			lastPost = now
			a.cx.Post(func() {
				current := a.upd.Get()
				if current.Phase == updateDownloading {
					current.Progress = fraction
					a.upd.Set(current)
				}
			})
		})
		if err != nil {
			a.cx.Post(func() {
				current := a.upd.Get()
				current.Phase = updateError
				current.Error = a.tr("update.failed") + "：" + err.Error()
				a.upd.Set(current)
			})
			return
		}
		a.cx.Post(func() {
			current := a.upd.Get()
			current.Phase = updateReady
			current.Progress = 1
			current.Prepared = path
			current.Error = ""
			a.upd.Set(current)
			go a.applyPreparedUpdate(current)
		})
	}()
}

func (a *App) applyPreparedUpdate(state updateState) {
	restart, err := updateApplyFn(state.Prepared, state.Installed)
	if err != nil {
		a.cx.Post(func() {
			current := a.upd.Get()
			current.Phase = updateError
			current.Error = a.tr("update.failed") + "：" + err.Error()
			a.upd.Set(current)
		})
		return
	}
	a.cx.Post(func() {
		a.updateOpen.Set(false)
		if restart {
			a.cx.RequestRestart()
		} else {
			a.cx.RequestQuit()
		}
	})
}

func (a *App) updateDialogNode() core.Node {
	return ui.Dialog{
		TestID: "update-dialog",
		Open:   a.updateOpen.Get,
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				a.closeUpdateDialog()
			}
		},
		TitleFunc: func() string { return a.tr("update.available") },
		Style:     core.Style{Width: core.Pt(540)},
		Children: []core.Node{
			core.View{Style: core.Style{Direction: core.Row, Gap: 12, AlignItems: core.AlignCenter}, Children: []core.Node{
				core.View{Style: core.Style{Width: core.Pt(42), Height: core.Pt(42), CornerRadius: 10, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, FlexShrink: core.NoShrink},
					StyleFunc: func() core.Style { return core.Style{Background: a.pal().AccentSoft} },
					Children:  []core.Node{a.icon(lucide.Download, 21, func(p palette) core.Color { return p.Accent })}},
				core.View{Style: core.Style{FlexGrow: 1, FlexBasis: core.Pt(0), MinWidth: core.Pt(0), Gap: 2}, Children: []core.Node{
					core.View{Style: core.Style{Direction: core.Row, Gap: 8, AlignItems: core.AlignCenter}, Children: []core.Node{
						core.Text{TestID: "update-version", ContentFunc: func() string { return "v" + a.upd.Get().Version }, Style: core.Style{FontSize: 20, FontWeight: core.FontWeightSemibold}, StyleFunc: func() core.Style { return core.Style{Color: a.pal().Text} }},
						core.Show{When: func() bool { return a.upd.Get().ReRelease }, Then: func(*core.Scope) core.Node {
							return a.badge(func() string { return a.tr("update.rebuild") }, func(p palette) core.Color { return p.Accent }, func(p palette) core.Color { return p.AccentSoft }, core.Style{Padding: core.Symmetric(3, 8)})
						}},
					}},
					core.Text{TestID: "update-hint", ContentFunc: func() string {
						if a.upd.Get().Installed {
							return a.tr("update.installerHint")
						}
						return a.tr("update.portableHint")
					}, Style: core.Style{FontSize: 12, LineHeight: 18}, StyleFunc: func() core.Style { return core.Style{Color: a.pal().Muted} }},
				}},
			}},
			core.Show{When: func() bool { return strings.TrimSpace(a.upd.Get().Notes) != "" }, Then: func(cx *core.Scope) core.Node {
				return core.View{Style: core.Style{Gap: 5}, Children: []core.Node{
					a.i18n("update.notes", 12, core.FontWeightMedium, func(p palette) core.Color { return p.Muted }),
					core.Scroll{Style: core.Style{Width: core.Pct(100), Height: core.Pt(150)}, Children: []core.Node{
						core.Text{TestID: "update-notes", ContentFunc: func() string { return a.upd.Get().Notes }, Selectable: core.SelectableOn,
							Style: core.Style{FontSize: 12, LineHeight: 19}, StyleFunc: func() core.Style { return core.Style{Color: a.pal().Text} }},
					}},
				}}
			}},
			core.Show{When: func() bool { return a.upd.Get().Phase == updateError && a.upd.Get().Error != "" }, Then: func(cx *core.Scope) core.Node {
				return core.Text{TestID: "update-error", ContentFunc: func() string { return a.upd.Get().Error }, Style: core.Style{FontSize: 12, LineHeight: 19}, StyleFunc: func() core.Style { return core.Style{Color: a.pal().Bad} }}
			}},
			core.Show{When: func() bool {
				phase := a.upd.Get().Phase
				return phase == updateDownloading || phase == updateReady
			}, Then: func(cx *core.Scope) core.Node {
				return core.View{Style: core.Style{Gap: 6}, Children: []core.Node{
					ui.Progress{TestID: "update-progress", Value: func() float32 { return float32(a.upd.Get().Progress * 100) }, Style: core.Style{Width: core.Pct(100), Height: core.Pt(6)}},
					core.Text{TestID: "update-progress-text", ContentFunc: func() string {
						state := a.upd.Get()
						if state.Phase == updateReady {
							return a.tr("update.preparing")
						}
						return fmt.Sprintf(a.tr("update.downloading"), int(state.Progress*100))
					}, Style: core.Style{FontSize: 12}, StyleFunc: func() core.Style { return core.Style{Color: a.pal().Muted} }},
				}}
			}},
		},
		Footer: []core.Node{
			ui.Button{TestID: "update-cancel", TextFunc: func() string { return a.tr("dialog.cancel") }, Disabled: func() bool {
				phase := a.upd.Get().Phase
				return phase == updateDownloading || phase == updateReady
			}, OnPress: a.closeUpdateDialog},
			ui.Button{TestID: "update-action", Variant: ui.ButtonPrimary, TextFunc: func() string {
				if a.upd.Get().Phase == updateError {
					return a.tr("update.retry")
				}
				return a.tr("update.download")
			}, Disabled: func() bool {
				phase := a.upd.Get().Phase
				return phase == updateDownloading || phase == updateReady || a.st().Busy || a.certBusy.Get()
			}, OnPress: a.beginUpdateInstall},
		},
	}
}
