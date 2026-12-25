//go:build windows && amd64

package corelib

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// certumcore.dll 同时嵌入可执行文件：找不到外部 DLL 时释放到用户缓存目录并加载，
// 这样只拷贝一个 exe 也能运行（单文件绿色版）。
//
//go:embed lib/windows-x64/certumcore.dll
var embeddedCore []byte

var (
	embeddedOnce sync.Once
	embeddedPath string
)

func embeddedLibrary() string {
	embeddedOnce.Do(func() {
		if len(embeddedCore) == 0 {
			return
		}
		sum := sha256.Sum256(embeddedCore)
		name := "certumcore-" + hex.EncodeToString(sum[:8]) + ".dll"

		base, err := os.UserCacheDir()
		if err != nil || base == "" {
			base = os.TempDir()
		}
		dir := filepath.Join(base, "CertumSigner", "native")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			dir = filepath.Join(os.TempDir(), "CertumSigner", "native")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return
			}
		}

		target := filepath.Join(dir, name)
		if st, err := os.Stat(target); err == nil && !st.IsDir() && st.Size() == int64(len(embeddedCore)) {
			embeddedPath = target
			return
		}

		tmp := fmt.Sprintf("%s.%d.tmp", target, os.Getpid())
		if err := os.WriteFile(tmp, embeddedCore, 0o600); err != nil {
			// 缓存目录不可写时退回系统临时目录
			dir = filepath.Join(os.TempDir(), "CertumSigner", "native")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return
			}
			target = filepath.Join(dir, name)
			tmp = fmt.Sprintf("%s.%d.tmp", target, os.Getpid())
			if err := os.WriteFile(tmp, embeddedCore, 0o600); err != nil {
				return
			}
		}
		if err := os.Rename(tmp, target); err != nil {
			_ = os.Remove(tmp)
			// 另一个实例可能刚好写完；目标已存在且大小一致即可复用
			if st, statErr := os.Stat(target); statErr != nil || st.IsDir() || st.Size() != int64(len(embeddedCore)) {
				// 目标被占用或无法覆盖时，使用带进程号的独立文件
				fallback := fmt.Sprintf("%s.%d.dll", filepath.Join(dir, "certumcore-"+hex.EncodeToString(sum[:8])), os.Getpid())
				if writeErr := os.WriteFile(fallback, embeddedCore, 0o600); writeErr != nil {
					return
				}
				target = fallback
			}
		}
		embeddedPath = target
	})
	return embeddedPath
}
