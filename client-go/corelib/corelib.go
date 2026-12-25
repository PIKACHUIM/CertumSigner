// Package corelib 通过 C ABI 动态库加载 CertumSigner 的 C++ 核心。
// Windows 用 LoadLibraryExW，Linux 用 purego.Dlopen，均不需要 cgo。
package corelib

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

type rawLib struct {
	handle         uintptr
	fnVersion      uintptr
	fnCall         uintptr
	fnSnapshot     uintptr
	fnFree         uintptr
	fnSetConfigDir uintptr
}

var (
	loadOnce sync.Once
	raw      *rawLib
	loadErr  error
	started  bool
)

func findLibrary() string {
	name := libraryName()
	var candidates []string
	if p := os.Getenv("CERTUMCORE_LIB"); p != "" {
		candidates = append(candidates, p)
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates, filepath.Join(dir, name))
		candidates = append(candidates, filepath.Join(dir, "lib", runtime.GOOS+"-"+runtime.GOARCH, name))
	}
	if _, file, _, ok := runtime.Caller(0); ok {
		dir := filepath.Dir(file)
		candidates = append(candidates, filepath.Join(dir, "lib", runtime.GOOS+"-"+runtime.GOARCH, name))
		// 开发时直接使用仓库里的构建产物
		candidates = append(candidates,
			filepath.Join(dir, "..", "..", "build-capi", "Release", name),
			filepath.Join(dir, "..", "..", "build-capi", name),
		)
	}
	for _, candidate := range candidates {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	// 没有外部 DLL 时使用嵌入在可执行文件里的版本（单文件绿色版）
	return embeddedLibrary()
}

func ensureLoaded() (*rawLib, error) {
	loadOnce.Do(func() {
		path := findLibrary()
		if path == "" {
			loadErr = fmt.Errorf("找不到 %s（可设置环境变量 CERTUMCORE_LIB 指定路径）", libraryName())
			return
		}
		handle, err := openLibrary(path)
		if err != nil {
			loadErr = err
			return
		}
		lib := &rawLib{handle: handle}
		if lib.fnCall, err = lookupSymbol(handle, "cs_call"); err != nil {
			loadErr = err
			return
		}
		if lib.fnSnapshot, err = lookupSymbol(handle, "cs_snapshot"); err != nil {
			loadErr = err
			return
		}
		if lib.fnFree, err = lookupSymbol(handle, "cs_free"); err != nil {
			loadErr = err
			return
		}
		lib.fnVersion, _ = lookupSymbol(handle, "cs_version")
		lib.fnSetConfigDir, _ = lookupSymbol(handle, "cs_set_config_dir")
		raw = lib
	})
	return raw, loadErr
}

func cStringPtr(s string) ([]byte, uintptr) {
	if s == "" {
		return nil, 0
	}
	buf := append([]byte(s), 0)
	return buf, uintptr(unsafe.Pointer(&buf[0]))
}

// foreignPtr 把 C 返回的地址（uintptr）还原为指针；内存属于 C 侧，不会被 Go GC 移动。
func foreignPtr(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

func goStringFromC(ptr uintptr) string {
	if ptr == 0 {
		return ""
	}
	base := foreignPtr(ptr)
	var out []byte
	for i := uintptr(0); ; i++ {
		c := *(*byte)(unsafe.Add(base, i))
		if c == 0 {
			break
		}
		out = append(out, c)
	}
	return string(out)
}

func callRaw(cmd, payload string) (string, error) {
	lib, err := ensureLoaded()
	if err != nil {
		return "", err
	}
	cmdBuf, cmdPtr := cStringPtr(cmd)
	payloadBuf, payloadPtr := cStringPtr(payload)
	result, _, _ := purego.SyscallN(lib.fnCall, cmdPtr, payloadPtr)
	runtime.KeepAlive(cmdBuf)
	runtime.KeepAlive(payloadBuf)
	if result == 0 {
		return "", errors.New("cs_call 返回空指针")
	}
	text := goStringFromC(result)
	_, _, _ = purego.SyscallN(lib.fnFree, result)
	return text, nil
}

func snapshotRaw() (string, error) {
	lib, err := ensureLoaded()
	if err != nil {
		return "", err
	}
	result, _, _ := purego.SyscallN(lib.fnSnapshot)
	if result == 0 {
		return "", errors.New("cs_snapshot 返回空指针")
	}
	text := goStringFromC(result)
	_, _, _ = purego.SyscallN(lib.fnFree, result)
	return text, nil
}

// Version 返回动态库版本号。
func Version() string {
	lib, err := ensureLoaded()
	if err != nil || lib.fnVersion == 0 {
		return ""
	}
	result, _, _ := purego.SyscallN(lib.fnVersion)
	if result == 0 {
		return ""
	}
	return goStringFromC(result)
}

// Start 加载核心并读取配置（对应原 Win32 GUI 的 WM_CREATE 初始化）。
func Start() error {
	if started {
		return nil
	}
	lib, err := ensureLoaded()
	if err != nil {
		return err
	}
	if dir := os.Getenv("CERTUM_SIGNER_CONFIG_DIR"); dir != "" && lib.fnSetConfigDir != 0 {
		buf, ptr := cStringPtr(dir)
		_, _, _ = purego.SyscallN(lib.fnSetConfigDir, ptr)
		runtime.KeepAlive(buf)
	}
	if _, err := callRaw("init", "{}"); err != nil {
		return err
	}
	started = true
	return nil
}

// Command 执行同步命令，返回原始 JSON 响应。
func CommandRaw(cmd string, payload map[string]any) (string, error) {
	body := "{}"
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return "", err
		}
		body = string(data)
	}
	return callRaw(cmd, body)
}

// Command 执行命令并解析 {"ok":bool,"error":string} 响应。
func Command(cmd string, payload map[string]any) (bool, string, error) {
	text, err := CommandRaw(cmd, payload)
	if err != nil {
		return false, "", err
	}
	var resp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(text), &resp); err != nil {
		return false, "", fmt.Errorf("解析 %s 响应失败：%w", cmd, err)
	}
	return resp.OK, resp.Error, nil
}
