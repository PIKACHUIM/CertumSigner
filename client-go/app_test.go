package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"

	"github.com/PIKACHUIM/CertumSigner/client-go/corelib"
)

func TestMain(m *testing.M) {
	// 自动化测试不得访问当前用户的真实个人证书库。
	personal = nil
	if dir, err := os.MkdirTemp("", "certumsigner-test-"); err == nil {
		os.Setenv("CERTUM_SIGNER_CONFIG_DIR", dir)
	}
	_ = corelib.Start()
	nsgotest.Main(m)
}

type mockKey struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Prefix             string   `json:"prefix"`
	CredentialID       string   `json:"credentialId"`
	CredentialLabel    string   `json:"credentialLabel"`
	CredentialAssigned bool     `json:"credentialAssigned"`
	Usage              string   `json:"usage"`
	Usages             []string `json:"usages"`
	Enabled            bool     `json:"enabled"`
	DailyQuota         int      `json:"dailyQuota"`
	TotalQuota         int      `json:"totalQuota"`
	UsedToday          int      `json:"usedToday"`
	TotalSigns         int      `json:"totalSigns"`
	CreatedAt          int64    `json:"createdAt"`
}

type mockWorker struct {
	mu          sync.Mutex
	keys        map[string]*mockKey
	order       []string
	loginCount  atomic.Int32
	sessionHits atomic.Int32
	createHits  atomic.Int32
	revealHits  atomic.Int32
	deleteHits  atomic.Int32
	whoamiHits  atomic.Int32
	signHits    atomic.Int32
	signKey     *rsa.PrivateKey
	certPEM     string
	nextID      int
	captchaOn   bool
	strict      bool
	scanChecks  []string
	uploadMetas []map[string]any
	uploadNames []string
}

const mockCaptchaSVG = `<svg xmlns="http://www.w3.org/2000/svg" width="120" height="40" viewBox="0 0 120 40"><rect width="120" height="40" fill="#f4f5f9"/><text x="28" y="28" font-size="24" fill="#1f2937">1234</text></svg>`

func newMockWorker() *mockWorker {
	m := &mockWorker{keys: map[string]*mockKey{}, nextID: 2}
	m.keys["key-1"] = &mockKey{ID: "key-1", Name: "laptop", Prefix: "csk_abc12345", CredentialID: "cred-1",
		CredentialLabel: "Code Signing", CredentialAssigned: true, Usage: "code", Usages: []string{"code", "kernel"},
		Enabled: true, DailyQuota: 100, TotalQuota: 500, UsedToday: 7, TotalSigns: 40, CreatedAt: 1760000000}
	m.order = []string{"key-1"}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(4242),
		Subject:               pkix.Name{CommonName: "CertumSigner Test Signer", Organization: []string{"Test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * 365 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	m.signKey = key
	m.certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return m
}

func (m *mockWorker) list() []*mockKey {
	out := make([]*mockKey, 0, len(m.order))
	for _, id := range m.order {
		if k, ok := m.keys[id]; ok {
			out = append(out, k)
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (m *mockWorker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/client/captcha":
		writeJSON(w, map[string]any{"ok": true, "id": "cap-refresh", "svg": mockCaptchaSVG, "digits": 4})
	case r.Method == "POST" && r.URL.Path == "/api/client/login":
		m.loginCount.Add(1)
		var body struct {
			Username  string `json:"username"`
			Password  string `json:"password"`
			CaptchaID string `json:"captchaId"`
			Captcha   string `json:"captcha"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		captchaOn := m.captchaOn
		m.mu.Unlock()
		if captchaOn {
			if body.CaptchaID == "" || body.Captcha == "" {
				w.WriteHeader(401)
				writeJSON(w, map[string]any{"ok": false,
					"error":   map[string]any{"code": "captcha_required", "message": "请先获取并输入验证码"},
					"captcha": map[string]any{"id": "cap-login", "svg": mockCaptchaSVG, "digits": 4}})
				return
			}
			if body.Captcha != "1234" {
				w.WriteHeader(401)
				writeJSON(w, map[string]any{"ok": false,
					"error":   map[string]any{"code": "captcha_invalid", "message": "验证码不正确或已过期"},
					"captcha": map[string]any{"id": "cap-retry", "svg": mockCaptchaSVG, "digits": 4}})
				return
			}
		}
		if body.Password != "secret123" {
			w.WriteHeader(401)
			writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"code": "bad_credentials", "message": "bad"}})
			return
		}
		m.mu.Lock()
		keys := m.list()
		m.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "token": "tok-123", "username": body.Username,
			"quota": map[string]any{"dailyQuota": 100, "dailyUsed": 5, "totalQuota": 1000, "totalUsed": 20},
			"credentials": []map[string]any{
				{"id": "cred-1", "label": "Code Signing", "email": "tester@example.com", "kind": "certum", "usage": "code",
					"usages": []string{"code", "kernel"}, "dailyQuota": 0, "totalQuota": 0, "usedToday": 0, "usedTotal": 0},
				{"id": "cred-2", "label": "Docs", "email": "docs@example.com", "kind": "certum", "usage": "document",
					"usages": []string{"document"}, "dailyQuota": 30, "totalQuota": 300, "usedToday": 2, "usedTotal": 10},
			}, "keys": keys})
	case r.Method == "GET" && r.URL.Path == "/api/client/session":
		m.sessionHits.Add(1)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.WriteHeader(401)
			return
		}
		m.mu.Lock()
		keys := m.list()
		m.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "expiresAt": 1900000000,
			"user":        map[string]any{"username": "tester@example.com"},
			"quota":       map[string]any{"dailyQuota": 100, "dailyUsed": 5, "totalQuota": 1000, "totalUsed": 20},
			"credentials": []map[string]any{{"id": "cred-1", "label": "Code Signing", "email": "tester@example.com", "kind": "certum", "usage": "code", "usages": []string{"code", "kernel"}}, {"id": "cred-2", "label": "Docs", "email": "docs@example.com", "kind": "certum", "usage": "document", "usages": []string{"document"}}},
			"keys":        keys})
	case r.Method == "POST" && r.URL.Path == "/api/client/keys":
		var body struct {
			Name         string `json:"name"`
			CredentialID string `json:"credentialId"`
			Prefix       string `json:"prefix"`
			Password     string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Password == "" {
			w.WriteHeader(400)
			writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"code": "password_required", "message": "password required"}})
			return
		}
		if body.Password != "secret123" {
			w.WriteHeader(403)
			writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"code": "bad_password", "message": "bad password"}})
			return
		}
		m.createHits.Add(1)
		m.mu.Lock()
		id := "key-" + itoa(m.nextID)
		m.nextID++
		label := "Code Signing"
		usage := "code"
		usages := []string{"code", "kernel"}
		if body.CredentialID == "cred-2" {
			label = "Docs"
			usage = "document"
			usages = []string{"document"}
		}
		key := &mockKey{ID: id, Name: body.Name, Prefix: body.Prefix, CredentialID: body.CredentialID,
			CredentialLabel: label, CredentialAssigned: true, Usage: usage, Usages: usages, Enabled: true, DailyQuota: 0, CreatedAt: 1760001000}
		m.keys[id] = key
		m.order = append(m.order, id)
		m.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "key": key})
	case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/client/keys/") && strings.HasSuffix(r.URL.Path, "/reveal"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/client/keys/"), "/reveal")
		var body struct {
			Prefix   string `json:"prefix"`
			Password string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Password == "" {
			w.WriteHeader(400)
			writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"code": "password_required", "message": "password required"}})
			return
		}
		if body.Password != "secret123" {
			w.WriteHeader(403)
			writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"code": "bad_password", "message": "bad password"}})
			return
		}
		m.revealHits.Add(1)
		m.mu.Lock()
		key, ok := m.keys[id]
		var copyKey *mockKey
		if ok {
			key.Prefix = body.Prefix
			cp := *key
			copyKey = &cp
		}
		m.mu.Unlock()
		if !ok {
			w.WriteHeader(404)
			writeJSON(w, map[string]any{"ok": false})
			return
		}
		writeJSON(w, map[string]any{"ok": true, "key": copyKey})
	case r.Method == "POST" && r.URL.Path == "/v1/timestamp":
		w.WriteHeader(400)
		writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"code": "bad_request", "message": "mock timestamp"}})
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/api/client/keys/"):
		m.deleteHits.Add(1)
		id := strings.TrimPrefix(r.URL.Path, "/api/client/keys/")
		m.mu.Lock()
		delete(m.keys, id)
		m.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true})
	case r.Method == "GET" && r.URL.Path == "/v1/whoami":
		m.whoamiHits.Add(1)
		writeJSON(w, map[string]any{"ok": true, "user": map[string]any{"username": "tester@example.com"},
			"key": map[string]any{"name": "laptop"}})
	case r.Method == "GET" && r.URL.Path == "/v1/certificate":
		writeJSON(w, map[string]any{"ok": true, "kind": "x509", "usage": "code",
			"certificate": map[string]any{"pem": m.certPEM, "chain": []string{}, "serial": "1092",
				"fingerprint256": "AA:BB:CC"}})
	case r.Method == "GET" && r.URL.Path == "/v1/scan/policy":
		m.mu.Lock()
		strict := m.strict
		m.mu.Unlock()
		if !strict {
			w.WriteHeader(404)
			writeJSON(w, map[string]any{"ok": false})
			return
		}
		writeJSON(w, map[string]any{"ok": true, "policy": map[string]any{"mode": "auto", "maxRisk": 0},
			"provider": "mock", "strictSigning": true, "directUpload": false, "maxUploadMb": 64, "manualUrl": ""})
	case r.Method == "GET" && r.URL.Path == "/v1/scan/check":
		sha := r.URL.Query().Get("sha256")
		m.mu.Lock()
		m.scanChecks = append(m.scanChecks, sha)
		m.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "found": true, "allowed": true, "risk": 0,
			"verdict": map[string]any{"risk": 0, "malicious": 0, "suspicious": 0, "total": 70}})
	case r.Method == "POST" && r.URL.Path == "/v1/sign/file":
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			w.WriteHeader(400)
			writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"message": err.Error()}})
			return
		}
		metaText := r.FormValue("meta")
		var meta map[string]any
		_ = json.Unmarshal([]byte(metaText), &meta)
		name := ""
		if file, header, err := r.FormFile("file"); err == nil {
			name = header.Filename
			buf := make([]byte, 16)
			_, _ = file.Read(buf)
			_ = file.Close()
		}
		m.mu.Lock()
		m.uploadMetas = append(m.uploadMetas, meta)
		m.uploadNames = append(m.uploadNames, name)
		m.mu.Unlock()
		signedAttrs, _ := meta["signedAttrs"].(string)
		raw, err := base64.StdEncoding.DecodeString(signedAttrs)
		if err != nil || len(raw) == 0 {
			w.WriteHeader(400)
			writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"message": "missing signedAttrs"}})
			return
		}
		digest := sha256.Sum256(raw)
		sig, err := rsa.SignPKCS1v15(rand.Reader, m.signKey, crypto.SHA256, digest[:])
		if err != nil {
			w.WriteHeader(500)
			writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"message": err.Error()}})
			return
		}
		m.signHits.Add(1)
		writeJSON(w, map[string]any{"ok": true, "signatures": []string{hex.EncodeToString(sig)}})
	case r.Method == "POST" && r.URL.Path == "/v1/sign":
		m.signHits.Add(1)
		var body struct {
			Hash string `json:"hash"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		digest, err := hex.DecodeString(body.Hash)
		if err != nil {
			w.WriteHeader(400)
			writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"message": "bad hash"}})
			return
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, m.signKey, crypto.SHA256, digest)
		if err != nil {
			w.WriteHeader(500)
			writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"message": err.Error()}})
			return
		}
		writeJSON(w, map[string]any{"ok": true, "signatures": []string{hex.EncodeToString(sig)}})
	default:
		w.WriteHeader(404)
		writeJSON(w, map[string]any{"ok": false, "error": map[string]any{"code": "not_found", "message": r.URL.Path}})
	}
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func waitSnapshot(t *testing.T, cond func(corelib.State) bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		st, _, err := corelib.Poll()
		if err == nil && cond(st) {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	st, _, _ := corelib.Poll()
	var files []string
	for _, f := range st.Files {
		files = append(files, f.Name+" state="+itoa(f.State)+" err="+f.Error+" sig="+itoa(boolInt(f.HasSignature)))
	}
	t.Fatalf("等待状态超时：%s（当前状态 page=%s busy=%v keys=%d error=%+v files=%v status=%+v logs=%v）", msg, st.Page, st.Busy, len(st.Keys), st.Error, files, st.Status, st.Logs)
}

func TestUIWorkflow(t *testing.T) {
	mock := newMockWorker()
	server := httptest.NewServer(mock)
	defer server.Close()

	app := nsgotest.Start(t, Root, nsgotest.Size(1280, 740), nsgotest.Idiom(core.IdiomDesktop))
	app.WaitFor("id:login-submit", 2*time.Second)
	app.Find("text:代码签名")

	// 1. 空表单提交显示错误
	app.Press("id:login-submit")
	app.WaitFor("text:请填写平台地址、邮箱和密码", 2*time.Second)

	// 2. 登录
	app.Type("id:login-server", server.URL)
	app.Type("id:login-user", "tester@example.com")
	app.Type("id:login-pass", "secret123")
	app.Press("id:login-submit")
	app.WaitFor("id:nav-sign", 5*time.Second)
	app.WaitFor("id:key-row-key-1", 5*time.Second)
	if mock.loginCount.Load() != 1 {
		t.Fatalf("login 请求次数 = %d，期望 1", mock.loginCount.Load())
	}
	// 未勾选「记住密码」时本机不保存密码；配额与证书用途从平台同步到客户端
	waitSnapshot(t, func(st corelib.State) bool {
		return !st.Settings.RememberPassword && st.Settings.SavedPassword == "" &&
			st.Quota.DailyQuota == 100 && st.Quota.DailyUsed == 5 && st.Quota.TotalQuota == 1000 && st.Quota.TotalUsed == 20 &&
			len(st.Keys) == 1 && st.Keys[0].Usage == "code" && st.Keys[0].UsedToday == 7 &&
			st.Keys[0].TotalQuota == 500 && st.Keys[0].TotalSigns == 40 &&
			len(st.Keys[0].Usages) == 2 && st.Keys[0].Usages[0] == "code" && st.Keys[0].Usages[1] == "kernel" &&
			len(st.Credentials) == 2 && st.Credentials[1].Usage == "document" && st.Credentials[1].TotalQuota == 300 &&
			len(st.Credentials[0].Usages) == 2 && st.Credentials[0].Usages[1] == "kernel"
	}, "登录后同步配额、证书多选用途与用量")
	app.Find("text:/已用 5\\/100 · 可用 95/")
	app.Find("text:/已用 40\\/500 · 可用 460/")
	// 凭据类型支持多选用途，界面展示全部类型
	app.WaitFor("id:keys-cert-usage >> text:代码签名", 2*time.Second)
	app.WaitFor("id:keys-cert-usage >> text:内核模块", 2*time.Second)
	app.WaitFor("id:keys-format-chips >> text:.exe", 2*time.Second)

	// 3. 新建 Key（列表右上角按钮打开弹窗，在证书下拉里选第二张证书 Docs；需要输入密码并勾选记住密码）
	app.Press("id:key-new")
	app.WaitFor("id:key-name", 2*time.Second)
	app.Type("id:key-name", "work")
	app.Press("id:key-cred")
	app.WaitFor("id:key-cred-1", 2*time.Second)
	app.Press("id:key-cred-1")
	// 未输入密码直接创建应被拦截
	app.Press("id:key-create")
	app.WaitFor("text:/请输入账号密码/", 2*time.Second)
	app.Type("id:key-password", "secret123")
	app.Press("id:chk-key-remember")
	app.Press("id:key-create")
	app.WaitFor("id:info-ok", 5*time.Second)
	app.Find("id:info-dialog >> text:csk_")
	app.Press("id:info-ok")
	app.WaitForGone("id:info-ok", 2*time.Second)
	app.WaitFor("id:key-row-key-2", 5*time.Second)
	waitSnapshot(t, func(st corelib.State) bool {
		return st.Settings.KeyName == "work" && len(st.Keys) == 2 && st.Keys[1].Active && st.Keys[1].Local &&
			st.Keys[1].CredentialLabel == "Docs" && st.Keys[1].Usage == "document" &&
			st.Settings.RememberPassword && st.Settings.SavedPassword == "secret123"
	}, "新建 Key 后成为当前 Key、本机已保存且绑定 Docs 证书")
	app.WaitFor("text:/work · Docs/", 2*time.Second)

	// 4. 使用一把仅平台存在的 Key：先询问是否忘记旧密钥，再输入密码换发
	app.Press("id:key-row-key-1")
	app.Press("id:key-use")
	app.WaitFor("id:switch-keep", 2*time.Second)
	app.Press("id:switch-forget")
	app.WaitFor("id:pass-ok", 2*time.Second)
	app.Press("id:pass-ok")
	app.WaitFor("id:info-ok", 5*time.Second)
	app.Press("id:info-ok")
	app.WaitForGone("id:info-ok", 2*time.Second)
	waitSnapshot(t, func(st corelib.State) bool {
		if len(st.Keys) < 2 || st.Keys[0].ID != "key-1" || !st.Keys[0].Active || !st.Keys[0].Local {
			return false
		}
		for _, k := range st.Keys {
			if k.ID == "key-2" && k.Local {
				return false
			}
		}
		return true
	}, "换发后 key-1 成为当前 Key，并忘记了旧密钥 key-2 的本机副本")
	if mock.revealHits.Load() != 1 {
		t.Fatalf("reveal 请求次数 = %d，期望 1", mock.revealHits.Load())
	}
	app.WaitFor("text:/laptop · Code Signing/", 2*time.Second)

	// 5. 换发 key-2（密码已记住，弹窗已预填）
	app.Press("id:key-row-key-2")
	app.Press("id:key-reissue")
	app.WaitFor("id:confirm-ok", 2*time.Second)
	app.Press("id:confirm-ok")
	app.WaitFor("id:pass-ok", 2*time.Second)
	app.Press("id:pass-ok")
	app.WaitFor("id:info-ok", 5*time.Second)
	app.Press("id:info-ok")
	app.WaitForGone("id:info-ok", 2*time.Second)
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.KeyName == "work" }, "换发 key-2 后仍为当前 Key")
	if mock.revealHits.Load() != 2 {
		t.Fatalf("reveal 请求次数 = %d，期望 2", mock.revealHits.Load())
	}

	// 5.5 签名页：切换签名证书（只有一个证书选择器）、备份原文件、驱动交叉选项
	waitSnapshot(t, func(st corelib.State) bool { return st.DriverCrossChecked && !st.DriverCrossSupported }, "探测到当前证书不支持驱动交叉签名")
	app.Press("id:nav-sign")
	app.WaitFor("id:sign-cert", 2*time.Second)
	app.WaitFor("id:chk-sign-backup", 2*time.Second)
	app.WaitFor("id:chk-driver-cross", 2*time.Second)
	if !app.Find("id:chk-driver-cross").Props.Disabled {
		t.Fatalf("非驱动交叉 CA 证书不应允许勾选驱动交叉签名")
	}
	// 证书与签名选项应排在同一行，文件按钮另起一行且互不重叠
	centerY := func(f core.Bounds) core.Points { return f.Origin.Y + f.Size.Height/2 }
	certFrame := app.WaitFor("id:sign-cert", 2*time.Second).WindowFrame()
	for _, id := range []string{"chk-detached", "chk-skip", "chk-sign-backup", "chk-driver-cross"} {
		frame := app.WaitFor("id:"+id, 2*time.Second).WindowFrame()
		diff := centerY(frame) - centerY(certFrame)
		if diff < 0 {
			diff = -diff
		}
		if diff > 2.5 {
			t.Fatalf("签名选项 %s 不应换行：选项中心 %.1f，证书中心 %.1f", id, centerY(frame), centerY(certFrame))
		}
	}
	prevRight := core.Points(-1)
	for _, id := range []string{"file-add", "file-add-dir", "file-cat", "file-remove", "file-clear"} {
		frame := app.WaitFor("id:"+id, 2*time.Second).WindowFrame()
		diff := centerY(frame) - centerY(certFrame)
		if diff < 0 {
			diff = -diff
		}
		if diff > 2.5 {
			t.Fatalf("文件按钮 %s 不应换行：按钮中心 %.1f，证书中心 %.1f", id, centerY(frame), centerY(certFrame))
		}
		if prevRight >= 0 && frame.Origin.X < prevRight-1 {
			t.Fatalf("文件按钮 %s 与上一个按钮重叠", id)
		}
		prevRight = frame.Origin.X + frame.Size.Width
	}
	// 备份原文件与设置页同步
	app.Press("id:chk-sign-backup")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Backup }, "签名页开启备份原文件")
	app.Press("id:chk-sign-backup")
	waitSnapshot(t, func(st corelib.State) bool { return !st.Settings.Backup }, "签名页关闭备份原文件")
	// 签名页证书下拉：从 key-2(Docs) 切到 key-1(Code Signing)
	app.Press("id:sign-cert")
	app.WaitFor("id:sign-cert-0", 2*time.Second)
	app.Press("id:sign-cert-0")
	app.WaitFor("id:switch-keep", 2*time.Second)
	app.Press("id:switch-keep")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.KeyName == "laptop" }, "签名页切换签名证书到 key-1")
	app.Press("id:sign-cert")
	app.WaitFor("id:sign-cert-1", 2*time.Second)
	app.Press("id:sign-cert-1")
	app.WaitFor("id:switch-keep", 2*time.Second)
	app.Press("id:switch-keep")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.KeyName == "work" }, "签名页切回 key-2")
	app.Press("id:nav-keys")
	app.WaitFor("id:key-row-key-2", 2*time.Second)

	// 6. 删除 key-2
	app.Press("id:key-row-key-2")
	app.Press("id:key-delete")
	app.WaitFor("id:confirm-ok", 2*time.Second)
	app.Press("id:confirm-ok")
	app.WaitForGone("id:key-row-key-2", 5*time.Second)
	waitSnapshot(t, func(st corelib.State) bool { return len(st.Keys) == 1 }, "删除 key-2 后只剩 1 把")
	if mock.deleteHits.Load() != 1 {
		t.Fatalf("delete 请求次数 = %d，期望 1", mock.deleteHits.Load())
	}

	// 6.5 删除当前的 key-2 后当前 Key 被清空，切回本机保存的 key-1
	app.Press("id:key-row-key-1")
	app.Press("id:key-use")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.APIKey != "" && st.Settings.KeyName == "laptop" }, "切回本机保存的 key-1")

	// 6.6 忘记本机保存的密钥，再重新输入密码换发回来
	app.Press("id:key-row-key-1")
	app.Press("id:key-forget")
	app.WaitFor("id:confirm-ok", 2*time.Second)
	app.Press("id:confirm-ok")
	waitSnapshot(t, func(st corelib.State) bool {
		return st.Settings.APIKey == "" && len(st.Keys) == 1 && !st.Keys[0].Local
	}, "忘记本机密钥后明文与本机副本被清除")
	app.Press("id:key-use")
	app.WaitFor("id:pass-ok", 2*time.Second)
	app.Press("id:pass-ok")
	app.WaitFor("id:info-ok", 5*time.Second)
	app.Press("id:info-ok")
	app.WaitForGone("id:info-ok", 2*time.Second)
	waitSnapshot(t, func(st corelib.State) bool {
		return len(st.Keys) == 1 && st.Keys[0].Active && st.Keys[0].Local
	}, "重新输入密码后 key-1 恢复使用")
	if mock.revealHits.Load() != 3 {
		t.Fatalf("reveal 请求次数 = %d，期望 3", mock.revealHits.Load())
	}

	// 7. 同步
	app.Press("id:key-sync")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && mock.sessionHits.Load() < 1 {
		time.Sleep(20 * time.Millisecond)
	}
	if mock.sessionHits.Load() < 1 {
		t.Fatalf("session 请求次数 = %d，期望 >= 1", mock.sessionHits.Load())
	}

	// 8. 签名页：添加文件、验证、日志
	app.Press("id:nav-sign")
	app.WaitFor("id:drop-zone", 2*time.Second)

	dir := t.TempDir()
	exePath := filepath.Join(dir, "sample.exe")
	pdfPath := filepath.Join(dir, "doc.pdf")
	signedPath := filepath.Join(dir, "signable.exe")
	if err := os.WriteFile(exePath, append([]byte("MZ"), make([]byte, 62)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pdfPath, []byte("%PDF-1.4\n%%EOF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 取一个真实 PE 来跑完整签名流程
	peSource := `C:\Windows\System32\where.exe`
	if data, err := os.ReadFile(peSource); err == nil {
		if err := os.WriteFile(signedPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
	} else if data, err := os.ReadFile(`..\build-capi\Release\certumcore.dll`); err == nil {
		if err := os.WriteFile(signedPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Fatalf("找不到可用于签名的 PE 文件：%v", err)
	}
	dropPath := func(p string) string {
		return "file:///" + strings.ReplaceAll(filepath.ToSlash(p), " ", "%20")
	}
	app.DropFiles("id:drop-zone", dropPath(exePath), dropPath(pdfPath), dropPath(signedPath))
	app.WaitFor("text:sample.exe", 5*time.Second)
	app.WaitFor("text:signable.exe", 5*time.Second)
	// 当前是代码签名证书：PDF 不属于支持后缀，应被忽略并提示
	waitSnapshot(t, func(st corelib.State) bool { return len(st.Files) == 2 }, "代码证书只允许 PE/JAR/APK，PDF 被过滤")
	if got := len(app.Query("text:doc.pdf")); got != 0 {
		t.Fatalf("PDF 不应进入队列，实际找到 %d 处", got)
	}
	app.WaitFor("text:/与当前证书类型不匹配/", 2*time.Second)

	// 勾选「无视证书签名类型限制」后可以添加 PDF
	app.Press("id:nav-settings")
	app.WaitFor("id:chk-ignore-usage", 2*time.Second)
	// 设置页左右两列最终高度一致并撑满页面，不强制同一行卡片等高
	conn := app.WaitFor("id:set-card-conn", 2*time.Second)
	uiCard := app.WaitFor("id:set-card-ui", 2*time.Second)
	about := app.WaitFor("id:set-card-about", 2*time.Second)
	cf, uf, af := conn.WindowFrame(), uiCard.WindowFrame(), about.WindowFrame()
	near := func(a, b core.Points) bool {
		d := a - b
		if d < 0 {
			d = -d
		}
		return d <= 1.5
	}
	leftBottom := uf.Origin.Y + uf.Size.Height
	rightBottom := af.Origin.Y + af.Size.Height
	if !near(leftBottom, rightBottom) {
		t.Fatalf("左右两列底部未对齐：左 %.1f / 右 %.1f", leftBottom, rightBottom)
	}
	if leftBottom < 660 {
		t.Fatalf("卡片未占满页面：底部 %.1f", leftBottom)
	}
	if uf.Origin.Y+uf.Size.Height < cf.Origin.Y+cf.Size.Height {
		t.Fatalf("左列卡片重叠")
	}
	versionFrame := app.WaitFor("id:set-about-version", 2*time.Second).WindowFrame()
	if versionFrame.Origin.X+versionFrame.Size.Width > af.Origin.X+af.Size.Width+1 {
		t.Fatalf("关于卡片的版本说明超出卡片右边界：%.1f > %.1f", versionFrame.Origin.X+versionFrame.Size.Width, af.Origin.X+af.Size.Width)
	}
	signingFrame := app.WaitFor("id:set-card-signing", 2*time.Second).WindowFrame()
	tsaBtnFrame := app.WaitFor("id:set-tsa-test", 2*time.Second).WindowFrame()
	if tsaBtnFrame.Origin.X+tsaBtnFrame.Size.Width > signingFrame.Origin.X+signingFrame.Size.Width+1 {
		t.Fatalf("时间戳测速按钮超出卡片右边界：%.1f > %.1f", tsaBtnFrame.Origin.X+tsaBtnFrame.Size.Width, signingFrame.Origin.X+signingFrame.Size.Width)
	}
	app.Press("id:chk-ignore-usage")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.IgnoreUsage }, "开启无视证书签名类型限制")
	app.Press("id:nav-sign")
	app.WaitFor("id:drop-zone", 2*time.Second)
	app.DropFiles("id:drop-zone", dropPath(pdfPath))
	app.WaitFor("text:doc.pdf", 5*time.Second)
	// 移除 PDF，再关闭无视类型限制
	app.Press("id:file-row-" + pdfPath)
	app.Press("id:file-remove")
	app.WaitForGone("text:doc.pdf", 2*time.Second)
	app.Press("id:nav-settings")
	app.WaitFor("id:chk-ignore-usage", 2*time.Second)
	app.Press("id:chk-ignore-usage")
	waitSnapshot(t, func(st corelib.State) bool { return !st.Settings.IgnoreUsage }, "关闭无视证书签名类型限制")
	app.Press("id:nav-sign")
	app.WaitFor("id:drop-zone", 2*time.Second)

	// 选择第一个文件并验证（无有效签名应给出无效提示并写日志）
	app.Press("id:file-row-" + exePath)
	app.Press("id:sign-verify")
	waitSnapshot(t, func(st corelib.State) bool { return len(st.Logs) > 0 }, "验证写入日志")

	// 跳过已有签名 / 分离式签名复选框
	app.Press("id:chk-skip")
	waitSnapshot(t, func(st corelib.State) bool { return !st.Settings.SkipSigned }, "取消勾选跳过已有签名")
	app.Press("id:chk-skip")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.SkipSigned }, "重新勾选跳过已有签名")
	app.Press("id:chk-detached")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Detached }, "勾选分离式签名")
	// 分离式签名下隐藏跳过已有 / 备份 / 驱动交叉，显示可多选的输出格式与信息图标
	app.WaitForGone("id:chk-skip", 2*time.Second)
	app.WaitForGone("id:chk-sign-backup", 2*time.Second)
	app.WaitForGone("id:chk-driver-cross", 2*time.Second)
	app.WaitFor("id:chk-detached-info", 2*time.Second)
	app.WaitFor("id:chk-detach-p7s", 2*time.Second)
	app.WaitFor("id:chk-detach-sig", 2*time.Second)
	app.WaitFor("id:chk-detach-cat", 2*time.Second)
	app.WaitFor("id:chk-detach-p7s-info", 2*time.Second)
	app.Press("id:chk-detach-cat")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.DetachCat }, "分离式签名可勾选 .cat 输出")
	app.Press("id:chk-detach-cat")
	waitSnapshot(t, func(st corelib.State) bool { return !st.Settings.DetachCat }, "取消 .cat 输出")
	// 分离式签名下允许添加任意类型文件
	notePath := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(notePath, []byte("hello detached"), 0o600); err != nil {
		t.Fatal(err)
	}
	app.DropFiles("id:drop-zone", dropPath(notePath))
	app.WaitFor("text:notes.txt", 5*time.Second)
	app.Press("id:file-row-" + notePath)
	app.Press("id:file-remove")
	app.WaitForGone("text:notes.txt", 2*time.Second)
	app.Press("id:chk-detached")
	waitSnapshot(t, func(st corelib.State) bool { return !st.Settings.Detached }, "取消勾选分离式签名")

	// 移除无效的 sample.exe，只留下可签名的真实 PE
	app.Press("id:file-row-" + exePath)
	app.Press("id:file-remove")
	app.WaitForGone("text:sample.exe", 2*time.Second)

	// 关闭时间戳，避免访问外网 TSA
	app.Press("id:nav-settings")
	app.WaitFor("id:chk-timestamp", 2*time.Second)
	app.Press("id:chk-timestamp")
	waitSnapshot(t, func(st corelib.State) bool { return !st.Settings.Timestamp }, "关闭时间戳")

	// 8.5 用模拟 Worker 完成一次真实 PE 签名
	app.Press("id:nav-sign")
	app.WaitFor("id:drop-zone", 2*time.Second)
	app.Press("id:sign-start")
	waitSnapshot(t, func(st corelib.State) bool {
		for _, f := range st.Files {
			if f.Path == signedPath && f.State == 2 && f.HasSignature {
				return true
			}
		}
		return false
	}, "PE 签名成功并读到签名信息")
	if mock.signHits.Load() != 1 {
		t.Fatalf("/v1/sign 请求次数 = %d，期望 1", mock.signHits.Load())
	}

	// 文件详情对话框：证书信息与签名哈希
	app.Press("id:file-info-" + signedPath)
	app.WaitFor("id:details-close", 5*time.Second)
	app.Find("text:文件详情")
	app.Find("id:details-dialog >> text:/#1/")
	if got := len(app.Query("text:CertumSigner Test Signer")); got != 2 {
		t.Fatalf("证书主题/颁发者文本数量 = %d，期望 2", got)
	}
	app.Press("id:details-close")
	app.WaitForGone("id:details-close", 2*time.Second)

	// 签名历史：一个签名请求一个条目，可点击展开详情，并持久化到 history.json
	var historyID string
	waitSnapshot(t, func(st corelib.State) bool {
		return len(st.History) > 0 && len(st.History[0].Lines) > 0 && !st.History[0].Running
	}, "签名完成后生成一条签名历史")
	{
		st, _, _ := corelib.Poll()
		historyID = st.History[0].ID
		data, err := os.ReadFile(filepath.Join(os.Getenv("CERTUM_SIGNER_CONFIG_DIR"), "history.json"))
		if err != nil || !strings.Contains(string(data), historyID) {
			t.Fatalf("签名历史未持久化：err=%v id=%s", err, historyID)
		}
	}
	// 日志页与清空
	app.Press("id:nav-log")
	app.WaitFor("id:log-clear", 2*time.Second)
	app.WaitFor("id:history-row-"+historyID, 2*time.Second)
	app.Press("id:history-row-" + historyID)
	app.WaitFor("id:history-lines-"+historyID, 2*time.Second)
	app.Find("text:/签名完成/")
	app.Press("id:log-clear")
	app.WaitFor("text:还没有日志", 2*time.Second)
	waitSnapshot(t, func(st corelib.State) bool { return len(st.History) == 0 }, "清空签名历史")

	// 回到签名页清空队列
	app.Press("id:nav-sign")
	app.WaitFor("id:drop-zone", 2*time.Second)
	app.Press("id:file-clear")
	app.WaitFor("text:拖拽文件到这里，或点击上传", 2*time.Second)

	// 9. 设置页
	app.Press("id:nav-settings")
	app.WaitFor("id:algo-sha1", 2*time.Second)
	// 软件信息卡片：logo、版本、介绍与项目地址
	app.WaitFor("text:/云端代码签名客户端/", 2*time.Second)
	app.WaitFor("text:/驱动交叉签名/", 2*time.Second)
	app.WaitFor(`text:/^v[0-9]+\.[0-9]+$/`, 2*time.Second)

	// 六套主题预设与字体切换
	app.Press("id:set-theme-preset")
	app.WaitFor("id:set-theme-preset-5", 2*time.Second)
	app.Press("id:set-theme-preset-5")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.ThemePreset == "glass" }, "切换玻璃主题")
	app.Press("id:set-theme-preset")
	app.WaitFor("id:set-theme-preset-1", 2*time.Second)
	app.Press("id:set-theme-preset-1")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.ThemePreset == "executive" }, "切换商务主题")
	app.Press("id:set-font")
	app.WaitFor("id:set-font-1", 2*time.Second)
	app.Press("id:set-font-1")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.FontFamily == "maple" }, "切换 Maple Mono CN 字体")
	app.Press("id:set-font")
	app.WaitFor("id:set-font-2", 2*time.Second)
	app.Press("id:set-font-2")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.FontFamily == "system" }, "切换到系统默认字体")
	app.Press("id:set-font")
	app.WaitFor("id:set-font-0", 2*time.Second)
	app.Press("id:set-font-0")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.FontFamily == "sarasa" }, "切回更纱黑体")
	app.WaitFor("text:/github\\.com\\/PIKACHUIM\\/CertumSigner/", 2*time.Second)

	app.Press("id:algo-sha1")
	waitSnapshot(t, func(st corelib.State) bool {
		for _, a := range st.Settings.Algorithms {
			if a == "sha1" {
				return true
			}
		}
		return false
	}, "摘要算法加入 SHA-1")
	app.Press("id:algo-sha1")
	waitSnapshot(t, func(st corelib.State) bool {
		return len(st.Settings.Algorithms) == 1 && st.Settings.Algorithms[0] == "sha256"
	}, "SHA-1 被取消")

	app.Press("id:chk-backup")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Backup }, "开启备份原文件")
	app.Press("id:chk-backup")
	waitSnapshot(t, func(st corelib.State) bool { return !st.Settings.Backup }, "关闭备份原文件")

	// 时间戳关闭时，时间戳相关选项应禁用
	if !app.Find("id:set-tsa").Props.Disabled {
		t.Fatalf("未勾选时间戳时 TSA 下拉应处于禁用状态")
	}
	// 重新打开时间戳后恢复可用
	app.Press("id:chk-timestamp")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Timestamp }, "开启时间戳")
	if app.Find("id:set-tsa").Props.Disabled {
		t.Fatalf("勾选时间戳后 TSA 下拉应可用")
	}

	// Worker 时间戳代理复选框 + 测速按钮（模拟 Worker 返回错误，测速应结束并显示失败）
	app.Press("id:chk-tsa-proxy")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.TSAProxy }, "勾选 Worker 时间戳代理")
	if !app.Find("id:set-tsa").Props.Disabled {
		t.Fatalf("勾选 Worker 代理后 TSA 下拉应禁用")
	}
	app.Press("id:set-tsa-test")
	waitSnapshot(t, func(st corelib.State) bool {
		p := st.TSAProbe
		return p.URL == "worker" && !p.Active && p.Error != ""
	}, "Worker 时间戳代理测速完成")
	app.WaitFor("text:测速失败", 2*time.Second)
	app.Press("id:chk-tsa-proxy")
	waitSnapshot(t, func(st corelib.State) bool { return !st.Settings.TSAProxy }, "取消 Worker 时间戳代理")

	// 下拉选择：TSA
	app.Press("id:set-tsa")
	app.WaitFor("id:set-tsa-8", 2*time.Second)
	app.Press("id:set-tsa-8")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.TSAName == "Certum" }, "时间戳服务选择 Certum")

	// 显示/隐藏 API Key
	app.Press("id:set-show-key")
	app.WaitFor("text:隐藏", 2*time.Second)
	app.Press("id:set-show-key")

	// 记住密码：取消后本机不再保存密码；重新输入密码并勾选后再次保存
	app.Press("id:chk-remember-password")
	waitSnapshot(t, func(st corelib.State) bool { return !st.Settings.RememberPassword && st.Settings.SavedPassword == "" }, "取消记住密码后清除本机密码")
	app.Type("id:set-password", "secret123")
	app.Press("id:chk-remember-password")
	waitSnapshot(t, func(st corelib.State) bool {
		return st.Settings.RememberPassword && st.Settings.SavedPassword == "secret123"
	}, "设置页输入密码并勾选记住密码")

	// 编辑设置里的服务器地址并失焦保存
	app.Clear("id:set-server")
	app.Type("id:set-server", "https://sign.example.com")
	app.Focus("id:set-key") // 让服务器输入框失焦触发保存
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Server == "https://sign.example.com" }, "设置页保存服务器地址")
	app.Find("text:已保存")

	// 下拉选择：主题
	app.Press("id:set-theme")
	app.WaitFor("id:set-theme-1", 2*time.Second)
	app.Press("id:set-theme-1")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Theme == "dark" }, "主题下拉选择暗色")
	app.Press("id:set-theme")
	app.WaitFor("id:set-theme-2", 2*time.Second)
	app.Press("id:set-theme-2")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Theme == "light" }, "主题下拉选择亮色")
	app.Press("id:set-theme")
	app.WaitFor("id:set-theme-0", 2*time.Second)
	app.Press("id:set-theme-0")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Theme == "auto" }, "主题下拉选择跟随系统")

	// 界面：透明模式开关与自定义背景图片入口
	app.WaitFor("id:chk-transparent", 2*time.Second)
	app.WaitFor("id:btn-bg-image", 2*time.Second)
	app.WaitFor("id:btn-bg-clear", 2*time.Second)
	app.Press("id:chk-transparent")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.TransparentMode }, "开启透明模式")
	bgPath, _ := filepath.Abs(filepath.Join("assets", "Icon.png"))
	if ok, msg, err := corelib.Command("settings.save", map[string]any{"background_image": bgPath}); err != nil || !ok {
		t.Fatalf("设置背景图片失败：%v %s", err, msg)
	}
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.BackgroundImage == bgPath }, "保存背景图片路径")
	app.WaitFor("id:app-bg-image", 3*time.Second)
	app.Press("id:btn-bg-clear")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.BackgroundImage == "" }, "清除背景图片")
	app.Press("id:chk-transparent")
	waitSnapshot(t, func(st corelib.State) bool { return !st.Settings.TransparentMode }, "关闭透明模式")

	// 12 种语言：切到日本語，许可页文案也随之切换，再切回简体中文
	app.Press("id:set-lang")
	app.WaitFor("id:set-lang-3", 2*time.Second)
	app.Press("id:set-lang-3")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Lang == "ja" }, "语言下拉选择日本語")
	app.WaitFor("text:システム設定", 2*time.Second)
	app.Press("id:btn-license")
	app.WaitFor("text:/ライセンス全文/", 2*time.Second)
	app.Press("id:lic-back")
	app.WaitFor("id:algo-sha1", 2*time.Second)
	// 俄语长文案：设置页卡片内容不越界，签名页选项不换行、按钮不重叠
	app.Press("id:set-lang")
	app.WaitFor("id:set-lang-10", 2*time.Second)
	app.Press("id:set-lang-10")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Lang == "ru" }, "语言下拉选择俄语")
	ruAbout := app.WaitFor("id:set-card-about", 2*time.Second).WindowFrame()
	ruVersion := app.WaitFor("id:set-about-version", 2*time.Second).WindowFrame()
	if ruVersion.Origin.X+ruVersion.Size.Width > ruAbout.Origin.X+ruAbout.Size.Width+1 {
		t.Fatalf("俄语关于说明超出卡片右边界")
	}
	ruSigning := app.WaitFor("id:set-card-signing", 2*time.Second).WindowFrame()
	ruTsa := app.WaitFor("id:set-tsa-test", 2*time.Second).WindowFrame()
	if ruTsa.Origin.X+ruTsa.Size.Width > ruSigning.Origin.X+ruSigning.Size.Width+1 {
		t.Fatalf("俄语时间戳按钮超出卡片右边界")
	}
	app.Press("id:nav-sign")
	ruCert := app.WaitFor("id:sign-cert", 2*time.Second).WindowFrame()
	for _, id := range []string{"chk-detached", "chk-skip", "chk-sign-backup", "chk-driver-cross"} {
		frame := app.WaitFor("id:"+id, 2*time.Second).WindowFrame()
		diff := centerY(frame) - centerY(ruCert)
		if diff < 0 {
			diff = -diff
		}
		if diff > 2.5 {
			t.Fatalf("俄语签名选项 %s 换行了", id)
		}
	}
	ruPrevRight := core.Points(-1)
	var ruLastRight core.Points
	for _, id := range []string{"file-add", "file-add-dir", "file-cat", "file-remove", "file-clear"} {
		frame := app.WaitFor("id:"+id, 2*time.Second).WindowFrame()
		diff := centerY(frame) - centerY(ruCert)
		if diff < 0 {
			diff = -diff
		}
		if diff > 2.5 {
			t.Fatalf("俄语文件按钮 %s 换行了", id)
		}
		if ruPrevRight >= 0 && frame.Origin.X < ruPrevRight-1 {
			t.Fatalf("俄语文件按钮 %s 与上一个按钮重叠", id)
		}
		ruPrevRight = frame.Origin.X + frame.Size.Width
		ruLastRight = ruPrevRight
	}
	ruDrop := app.WaitFor("id:drop-zone", 2*time.Second).WindowFrame()
	if ruLastRight > ruDrop.Origin.X+ruDrop.Size.Width+1 {
		t.Fatalf("俄语文件按钮超出内容区右边界")
	}
	app.Press("id:nav-settings")
	app.WaitFor("id:set-lang", 2*time.Second)
	app.Press("id:set-lang")
	app.WaitFor("id:set-lang-0", 2*time.Second)
	app.Press("id:set-lang-0")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Lang == "zh" }, "语言下拉选择简体中文")

	// 顶栏地球图标菜单切换 12 种语言
	app.Press("id:btn-lang")
	app.WaitFor("id:lang-menu-en", 2*time.Second)
	app.Press("id:lang-menu-en")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Lang == "en" }, "顶栏语言菜单切换为英文")
	app.WaitFor("text:Appearance", 2*time.Second)
	app.Press("id:btn-lang")
	app.WaitFor("id:lang-menu-zh", 2*time.Second)
	app.Press("id:lang-menu-zh")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Lang == "zh" }, "顶栏语言菜单切换回中文")

	before := ""
	if st, _, err := corelib.Poll(); err == nil {
		before = st.Settings.Theme
	}
	app.Press("id:btn-theme")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.Theme != before }, "切换主题")
	app.Press("id:btn-theme")

	// 许可页
	app.Press("id:btn-license")
	app.WaitFor("text:AGPL-3.0 许可证", 2*time.Second)
	app.Press("id:lic-back")
	app.WaitFor("id:algo-sha1", 2*time.Second)

	// 侧边栏默认收起，折叠状态写入设置；点击展开 / 收起
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.SidebarCollapsed }, "默认侧边栏收起")
	app.Press("id:btn-sidebar-toggle")
	waitSnapshot(t, func(st corelib.State) bool { return !st.Settings.SidebarCollapsed }, "展开侧边栏并持久化")
	app.WaitFor("id:nav-sign", 2*time.Second)
	// 展开后的侧边栏与页面标题都使用四字名称
	app.WaitFor("id:nav-sign >> text:文件签名", 2*time.Second)
	app.WaitFor("id:nav-settings >> text:系统设置", 2*time.Second)
	app.Press("id:btn-sidebar-toggle")
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.SidebarCollapsed }, "收起侧边栏并持久化")
	app.WaitFor("id:nav-settings", 2*time.Second)

	// 10. 重新登录先确认，再清空状态
	app.Press("id:btn-relogin")
	app.WaitFor("id:confirm-ok", 2*time.Second)
	app.Press("id:confirm-ok")
	app.WaitFor("id:login-submit", 2*time.Second)
	waitSnapshot(t, func(st corelib.State) bool { return st.Settings.APIKey == "" && st.Page == "login" }, "重新登录清空 Key")

	// 11. 开启登录验证码：首次提交返回图形码，可刷新并输入正确验证码登录
	mock.mu.Lock()
	mock.captchaOn = true
	mock.mu.Unlock()
	app.Clear("id:login-server")
	app.Type("id:login-server", server.URL)
	app.Clear("id:login-user")
	app.Type("id:login-user", "tester@example.com")
	app.Clear("id:login-pass")
	app.Type("id:login-pass", "secret123")
	app.Press("id:login-submit")
	app.WaitFor("id:login-captcha", 4*time.Second)
	app.WaitFor("id:login-captcha-image", 2*time.Second)
	app.Find("id:login-captcha-refresh")
	waitSnapshot(t, func(st corelib.State) bool { return st.CaptchaID == "cap-login" }, "登录失败后拿到验证码")
	app.Type("id:login-captcha", "1234")
	app.Press("id:login-submit")
	app.WaitFor("id:nav-sign", 5*time.Second)
	waitSnapshot(t, func(st corelib.State) bool { return st.CaptchaID == "" && st.Page != "login" }, "验证码登录成功并清空验证码")
}

// newCrossMockWorker 生成一个模拟 Worker：叶子证书由「Certum Trusted Network CA」签发（命中内置驱动交叉证书），
// 用于验证驱动交叉签名会写入 Microsoft 交叉证书与根证书标记；chain 返回空（只有叶子证书）。
func newCrossMockWorker() *mockWorker {
	m := newMockWorker()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject: pkix.Name{
			Country:            []string{"PL"},
			Organization:       []string{"Unizeto Technologies S.A."},
			OrganizationalUnit: []string{"Certum Certification Authority"},
			CommonName:         "Certum Trusted Network CA",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		panic(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		panic(err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2002),
		Subject:               pkix.Name{CommonName: "Certum Cross Test Signer", Organization: []string{"Test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		panic(err)
	}
	m.signKey = leafKey
	m.certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	return m
}

func TestDriverCrossSigning(t *testing.T) {
	mock := newCrossMockWorker()
	server := httptest.NewServer(mock)
	defer server.Close()

	ok, msg, err := corelib.Command("settings.save", map[string]any{
		"server": server.URL, "api_key": "csk_cross_test", "algorithms": []string{"sha256"},
		"timestamp": false, "backup": false, "skip_signed": false, "detached": false,
		"ignore_usage": false, "driver_cross": false, "tsa_proxy": false,
	})
	if err != nil || !ok {
		t.Fatalf("保存测试设置失败：%v %s", err, msg)
	}
	if _, _, err := corelib.Command("cert.probe", nil); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool {
		return st.DriverCrossChecked && st.DriverCrossSupported && strings.Contains(st.DriverCrossCA, "Certum")
	}, "驱动交叉 CA 证书探测成功")

	if _, _, err := corelib.Command("settings.save", map[string]any{"driver_cross": true}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	sysPath := filepath.Join(dir, "cross-driver.sys")
	data, err := os.ReadFile(`C:\Windows\System32\where.exe`)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sysPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _ = corelib.Command("files.clear", nil)
	if _, _, err := corelib.Command("files.add", map[string]any{"paths": []string{sysPath}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := corelib.Command("sign.start", nil); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool {
		return !st.Busy && len(st.Files) == 1 && st.Files[0].State == 2
	}, "驱动交叉签名成功")
	st, _, err := corelib.Poll()
	if err != nil {
		t.Fatal(err)
	}
	if !st.Files[0].CrossSigned {
		t.Fatalf("签名证书链应包含 Microsoft 驱动交叉证书（cross_signed=true），实际 details/logs=%v", st.Logs)
	}

	// 非驱动交叉证书即使直接写入 driver_cross=true，签名前检查也会拒绝
	plain := newMockWorker()
	plainServer := httptest.NewServer(plain)
	defer plainServer.Close()
	if _, _, err := corelib.Command("settings.save", map[string]any{
		"server": plainServer.URL, "api_key": "csk_plain_test", "driver_cross": true,
	}); err != nil {
		t.Fatal(err)
	}
	_, _, _ = corelib.Command("files.clear", nil)
	if _, _, err := corelib.Command("files.add", map[string]any{"paths": []string{sysPath}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := corelib.Command("sign.start", nil); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool {
		return !st.Busy && len(st.Files) == 1 && st.Files[0].State == 3
	}, "非驱动交叉证书被拒绝")
	st, _, _ = corelib.Poll()
	if !strings.Contains(st.Files[0].Error, "驱动交叉") {
		t.Fatalf("失败原因应提示不是驱动交叉证书：%s", st.Files[0].Error)
	}
}

func TestAllLanguagesTranslated(t *testing.T) {
	missing := map[string][]string{}
	for _, l := range supportedLangs {
		table, ok := langTables[l.code]
		if !ok {
			t.Fatalf("缺少语言表：%s", l.code)
		}
		for key := range zhTexts {
			if _, ok := table[key]; !ok {
				missing[l.code] = append(missing[l.code], key)
			}
		}
	}
	for code, keys := range missing {
		t.Errorf("%s 缺少 %d 条文案：%v", code, len(keys), keys)
	}
	for _, l := range supportedLangs {
		text, ok := licenseTexts[l.code]
		if !ok || len(text) < 200 || !strings.Contains(text, "AGPL-3.0") {
			t.Errorf("语言 %s 缺少软件许可文案", l.code)
		}
	}
}

func typeDialogField(app *nsgotest.App, id, text string) {
	if nsgotest.Target() != "" {
		// 等待原生弹窗的入场动画结束后再聚焦输入框。
		app.Advance(220 * time.Millisecond)
		app.Focus(id)
	}
	app.Type(id, text)
	app.WaitUntil(2*time.Second, func() bool { return app.Find(id).Text == text })
}

func TestPikaTestSelection(t *testing.T) {
	server := httptest.NewServer(newMockWorker())
	defer server.Close()
	corelib.Command("settings.save", map[string]any{"server": server.URL, "api_key": "csk_test_mock", "lang": "zh", "timestamp": true, "tsa_proxy": false, "tsa_name": "DigiCert", "tsa_url": "", "detached": false})
	corelib.Command("files.clear", nil)
	corelib.Command("page.set", map[string]any{"page": "sign"})
	defer corelib.Command("files.clear", nil)
	defer corelib.Command("settings.save", map[string]any{"tsa_name": "DigiCert", "tsa_custom_time": ""})
	app := nsgotest.Start(t, Root, nsgotest.Size(1280, 740), nsgotest.Idiom(core.IdiomDesktop))
	app.WaitFor("id:sign-tsa", 2*time.Second)
	choose := func(id string) {
		t.Helper()
		app.Press("id:" + id)
		app.WaitFor("text:PikaTest", time.Second)
		app.Press("text:PikaTest")
		app.WaitFor("id:tsa-warning-accept", time.Second)
		app.WaitFor("text:PikaTest · 不受信任", time.Second)
	}
	choose("sign-tsa")
	app.Screenshot("pikatest-warning")
	settle := func() {
		if nsgotest.Target() != "" {
			app.Advance(220 * time.Millisecond)
		}
	}
	app.Press("id:tsa-warning-cancel")
	app.WaitForGone("id:tsa-warning-accept", time.Second)
	settle()
	app.WaitFor("text:DigiCert", time.Second)
	choose("sign-tsa")
	app.Press("id:tsa-warning-accept")
	settle()
	app.WaitFor("text:PikaTest", time.Second)
	app.Screenshot("toolbar-v21")
	path := filepath.Join(t.TempDir(), "test.exe")
	if err := os.WriteFile(path, []byte("MZ"), 0600); err != nil {
		t.Fatal(err)
	}
	app.Post(func() { gApp.cmd("files.add", map[string]any{"paths": []string{path}}) })
	app.WaitFor("text:test.exe", 3*time.Second)
	app.Press("id:sign-start")
	app.WaitFor("id:tsa-time-dialog", time.Second)
	app.WaitFor("id:tsa-time", time.Second)
	if picker := app.Find("id:tsa-time"); picker.Kind == nsgotest.KindInput || picker.Props.Role != core.RoleCombobox {
		t.Fatalf("测试时间应为日期时间选择器而不是文本输入：%+v", picker.Props)
	}
	if nsgotest.Target() != "" {
		app.Advance(220 * time.Millisecond)
	}
	app.Press("id:tsa-time-cancel")
	app.WaitForGone("id:tsa-time-dialog", time.Second)
	app.Press("id:nav-settings")
	app.WaitFor("id:set-tsa", time.Second)
	choose("set-tsa")
	app.Press("id:tsa-warning-cancel")
	settle()
	app.WaitFor("text:DigiCert", time.Second)
	choose("set-tsa")
	app.Press("id:tsa-warning-accept")
	settle()
	waitSnapshot(t, func(s corelib.State) bool { return s.Settings.TSAName == "PikaTest" && s.Settings.TSAURL == "" }, "确认后保存 PikaTest")
	app.WaitFor("id:set-tsa-time-panel", 2*time.Second)
	app.WaitFor("id:set-tsa-time", time.Second)
	app.WaitFor("id:set-tsa-now", time.Second)
	if btn := app.WaitFor("id:btn-check-update", time.Second).WindowFrame(); btn.Origin.Y+btn.Size.Height > 740 {
		t.Fatalf("时间面板导致关于卡片操作按钮超出窗口：底边 %.1f", btn.Origin.Y+btn.Size.Height)
	}
	app.Screenshot("settings-pikatest-time")
}

func TestTimestampPickerSettingPersists(t *testing.T) {
	corelib.Command("relogin", nil)
	corelib.Command("settings.save", map[string]any{"lang": "zh", "timestamp": true, "tsa_proxy": false, "tsa_name": "PikaTest", "tsa_url": "", "tsa_custom_time": "2024-02-29 08:09:10"})
	corelib.Command("page.set", map[string]any{"page": "settings"})
	defer corelib.Command("settings.save", map[string]any{"tsa_name": "DigiCert", "tsa_custom_time": ""})
	app := nsgotest.Start(t, Root, nsgotest.Size(1280, 740), nsgotest.Idiom(core.IdiomDesktop))
	app.WaitFor("id:set-tsa-time", 2*time.Second)
	app.WaitFor("text:2024-02-29 08:09:10", time.Second)
	app.Post(func() { gApp.updatePickedTime(time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)) })
	app.Advance(50 * time.Millisecond)
	waitSnapshot(t, func(s corelib.State) bool { return s.Settings.TSACustomTime == "2025-03-04 05:06:07" }, "保存测试时间")
	corelib.Command("init", nil)
	st, _, err := corelib.Poll()
	if err != nil || st.Settings.TSACustomTime != "2025-03-04 05:06:07" {
		t.Fatalf("重启未恢复测试时间：%q %v", st.Settings.TSACustomTime, err)
	}
	corelib.Command("page.set", map[string]any{"page": "settings"})
	app2 := nsgotest.Start(t, Root, nsgotest.Size(1280, 740), nsgotest.Idiom(core.IdiomDesktop))
	app2.WaitFor("id:set-tsa-time", 2*time.Second)
	app2.WaitFor("text:2025-03-04 05:06:07", time.Second)
	if got := gApp.pickedTimeValue(); got != "2025-03-04 05:06:07" {
		t.Fatalf("重启后选择器时间未恢复：%q", got)
	}
}

func TestToolbarSingleRowAllLanguages(t *testing.T) {
	mock := newMockWorker()
	server := httptest.NewServer(mock)
	defer server.Close()
	centerY := func(f core.Bounds) core.Points { return f.Origin.Y + f.Size.Height/2 }
	for _, l := range supportedLangs {
		_, _, _ = corelib.Command("settings.save", map[string]any{
			"server": server.URL, "api_key": "csk_test_mock", "lang": l.code, "timestamp": false,
			"detached": false, "skip_signed": true, "sidebar_collapsed": false,
		})
		_, _, _ = corelib.Command("page.set", map[string]any{"page": "sign"})
		app := nsgotest.Start(t, Root, nsgotest.Size(1280, 740), nsgotest.Idiom(core.IdiomDesktop))
		cert := app.WaitFor("id:sign-cert", 3*time.Second).WindowFrame()
		ids := []string{"sign-cert", "sign-tsa", "chk-detached", "chk-skip", "chk-sign-backup", "chk-driver-cross", "file-add", "file-add-dir", "file-cat", "file-remove", "file-clear"}
		lastRight := cert.Origin.X + cert.Size.Width
		for n, id := range ids {
			f := app.WaitFor("id:"+id, 2*time.Second).WindowFrame()
			if n > 0 && (f.Origin.X < lastRight-0.5 || f.Size.Width <= 0) {
				t.Fatalf("%s: %s 重叠或不可见，左边缘 %.1f，前一控件右侧 %.1f", l.code, id, f.Origin.X, lastRight)
			}
			if (id == "sign-tsa" || id == "chk-detached") && f.Origin.X-lastRight > 9 {
				t.Fatalf("%s：%s 前多出空白，间距 %.1f", l.code, id, f.Origin.X-lastRight)
			}
			if id == "sign-tsa" && (cert.Size.Width < 180 || cert.Size.Width < f.Size.Width+80 || f.Size.Width < 90 || f.Size.Width > 108) {
				t.Fatalf("%s：选择器宽度异常 %.1f / %.1f", l.code, cert.Size.Width, f.Size.Width)
			}
			diff := centerY(f) - centerY(cert)
			if diff < 0 {
				diff = -diff
			}
			if diff > 2.5 {
				t.Fatalf("语言 %s：%s 换行了（中心 y=%.1f，证书 y=%.1f）", l.code, id, centerY(f), centerY(cert))
			}
			if f.Origin.X+f.Size.Width > lastRight {
				lastRight = f.Origin.X + f.Size.Width
			}
		}
		drop := app.WaitFor("id:drop-zone", 2*time.Second).WindowFrame()
		dropRight := drop.Origin.X + drop.Size.Width
		if lastRight > dropRight+1 {
			t.Fatalf("语言 %s：工具栏超出内容区（%.1f > %.1f）", l.code, lastRight, dropRight)
		}
		if dropRight-lastRight > 1.5 {
			t.Fatalf("语言 %s：工具栏右侧未对齐（按钮右边缘 %.1f，面板右边缘 %.1f）", l.code, lastRight, dropRight)
		}
	}
	_, _, _ = corelib.Command("settings.save", map[string]any{"lang": "zh", "sidebar_collapsed": true})
}
