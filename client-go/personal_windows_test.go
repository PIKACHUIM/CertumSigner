package main

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/PIKACHUIM/CertumSigner/client-go/corelib"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"golang.org/x/sys/windows"
)

// 仅在独立的 Windows 内存证书库里测试，绝不写入当前用户的 MY。
type testPersonal struct{ store windows.Handle }

func (s testPersonal) List() ([]personalCert, error) { return readPersonal(s.store) }
func (s testPersonal) Delete(id, name string) error  { return deletePersonal(s.store, id, name) }
func (s testPersonal) Import() error                 { return nil }
func (s testPersonal) View(string) error             { return nil }

// 仅用于测试选择器逻辑，模拟个人证书库，不写入系统。
type staticPersonal []personalCert

func (s staticPersonal) List() ([]personalCert, error) { return s, nil }
func (s staticPersonal) Delete(string, string) error   { return nil }
func (s staticPersonal) Import() error                 { return nil }
func (s staticPersonal) View(string) error             { return nil }

func TestExpiredCertificateSelectionSetting(t *testing.T) {
	now := time.Now()
	valid := personalCert{ID: strings.Repeat("11", 32), Name: "Valid Local Signer", From: now.Add(-time.Hour), Until: now.Add(time.Hour),
		Signing: true, HasKey: true, CanSign: true, Algorithm: "RSA", Serial: "1001", Purposes: "usage.code", Subject: "CN=Valid Local Signer"}
	expired := personalCert{ID: strings.Repeat("22", 32), Name: "Expired Local Signer", From: now.Add(-48 * time.Hour), Until: now.Add(-24 * time.Hour),
		Signing: true, HasKey: true, CanSign: true, Algorithm: "RSA", Serial: "1002", Purposes: "usage.code", Subject: "CN=Expired Local Signer"}
	future := personalCert{ID: strings.Repeat("33", 32), Name: "Future Local Signer", From: now.Add(24 * time.Hour), Until: now.Add(48 * time.Hour),
		Signing: true, HasKey: true, CanSign: true, Algorithm: "RSA", Serial: "1003", Purposes: "usage.code", Subject: "CN=Future Local Signer"}
	noKey := personalCert{ID: strings.Repeat("44", 32), Name: "No Key Local Signer", From: now.Add(-time.Hour), Until: now.Add(time.Hour),
		Signing: true, HasKey: false, CanSign: true, Algorithm: "RSA", Serial: "1004", Purposes: "usage.code", Subject: "CN=No Key Local Signer"}
	personal = staticPersonal{valid, expired, future, noKey}
	corelib.Command("relogin", nil)
	corelib.Command("settings.save", map[string]any{"lang": "zh", "allow_expired_selection": false, "disabled_certs": []string{}, "timestamp": false})
	defer func() {
		personal = nil
		corelib.Command("relogin", nil)
		corelib.Command("settings.save", map[string]any{"allow_expired_selection": false, "disabled_certs": []string{}, "lang": "zh"})
	}()
	app := nsgotest.Start(t, Root, nsgotest.Size(1280, 740), nsgotest.Idiom(core.IdiomDesktop))
	app.WaitFor("id:login-local", time.Second)
	app.Press("id:login-local")
	app.WaitFor("id:sign-cert", 2*time.Second)
	app.WaitUntil(2*time.Second, func() bool { return !app.Find("id:sign-cert").Props.Disabled })
	checkOptions := func(wantExpired bool) {
		t.Helper()
		if nsgotest.Target() != "" {
			app.Advance(220 * time.Millisecond)
		}
		app.Press("id:sign-cert")
		app.WaitFor("text:/Valid Local Signer/", time.Second)
		app.WaitUntil(time.Second, func() bool {
			return (len(app.Query("text:/Expired Local Signer/")) > 0) == wantExpired
		})
		if len(app.Query("text:/Future Local Signer|No Key Local Signer/")) != 0 {
			t.Fatal("未生效或无私钥的证书不应进入签名列表")
		}
		if wantExpired {
			if app.Find("text:/已过期.*Expired Local Signer/").Text == "" {
				t.Fatal("过期证书选项未显示已过期标记")
			}
			app.Screenshot("expired-certificate-options")
		}
		app.Press("id:nav-settings")
		app.WaitFor("id:set-allow-expired", time.Second)
	}
	checkOptions(false)
	app.Press("id:set-allow-expired")
	waitSnapshot(t, func(s corelib.State) bool { return s.Settings.AllowExpiredSelection }, "开启允许选择过期证书")
	app.Screenshot("settings-expired-certificates")
	app.Press("id:nav-sign")
	app.WaitFor("id:sign-cert", time.Second)
	checkOptions(true)
	corelib.Command("init", nil)
	st, _, err := corelib.Poll()
	if err != nil || !st.Settings.AllowExpiredSelection || !st.Settings.LocalMode {
		t.Fatalf("重启未恢复过期证书选项：%v %+v", err, st.Settings)
	}
	app.Post(func() { gApp.refreshNow() })
	app.Press("id:nav-settings")
	app.WaitFor("id:set-allow-expired", 2*time.Second)
	app.Press("id:set-allow-expired")
	waitSnapshot(t, func(s corelib.State) bool { return !s.Settings.AllowExpiredSelection }, "关闭允许选择过期证书")
	app.Press("id:nav-sign")
	app.WaitFor("id:sign-cert", time.Second)
	checkOptions(false)
}

func TestPersonalDetailFormatting(t *testing.T) {
	const name = "Example Kernel Code Sign SHA256 V02"
	const org = "Example, Systems + Trust"
	const description = "内核代码签名 SHA256 V02"
	der, err := asn1.Marshal(pkix.RDNSequence{
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 6}, Value: "CN"}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: org}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: "Identity Authentication"}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: name}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 41}, Value: name}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 41}, Value: description}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 13}, Value: description}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 15}, Value: "Private"}},
		{{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 3}, Value: "CN"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := certIdentity("invalid", name)["name"]; got != name {
		t.Fatal("名称回退失败", got)
	}
	issuer := pkix.Name{CommonName: "Example Code Signing CA RSA V0", Organization: []string{"Example Trust Network CA"}, OrganizationalUnit: []string{"Certification Authority"}, Country: []string{"CN"}}
	issuerDER, err := asn1.Marshal(issuer.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	cert := personalCert{ID: strings.Repeat("a1b2c3d4", 8), Name: name, Subject: "OID.2.5.4.15=Private, CN=" + name,
		subjectDER: string(der), issuerDER: string(issuerDER), Issuer: issuer.CommonName, IssuerDN: issuer.String(),
		From: time.Date(2020, 1, 1, 8, 0, 0, 0, time.Local), Until: time.Date(2030, 1, 1, 7, 59, 59, 0, time.Local),
		HasKey: true, Signing: true, CanSign: true, Algorithm: "RSA", Signature: "SHA-256 / RSA", Serial: "1092", Purposes: "usage.code|usage.kernel"}
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		st := &corelib.State{}
		st.Settings.Lang, st.Settings.Theme = "zh", "light"
		a := &App{cx: cx, state: core.NewSignal(cx, st), selectedCert: core.NewSignal(cx, cert.ID)}
		return core.View{Style: core.Style{Direction: core.Row, Background: a.pal().Card, Height: core.Pct(100)}, Children: []core.Node{a.personalDetails(cx, cert)}}
	}, nsgotest.Size(364, 541), nsgotest.Idiom(core.IdiomDesktop))
	check := func(key, want string) {
		t.Helper()
		if got := app.Find("id:local-field-" + key).Text; got != want {
			t.Fatalf("%s: %q，预期 %q", key, got, want)
		}
	}
	check("details.subject", name)
	check("details.subject-local.org", org)
	check("details.issuer", issuer.CommonName)
	check("local.from", "2020-01-01 08:00:00")
	check("local.until", "2030-01-01 07:59:59")
	app.WaitForGone("id:local-field-details.subject-dn", time.Second)
	app.Screenshot("certificate-summary")
	app.Press("id:local-more-details.subject")
	check("details.subject-local.description", description)
	check("details.subject-local.business", "Private")
	check("details.subject-local.jurisdiction", "CN")
	app.WaitForGone("id:local-field-details.subject-dn", time.Second)
	app.Screenshot("certificate-expanded")
	app.Press("id:local-raw-details.subject")
	check("details.subject-dn", cert.Subject)
	app.WaitForGone("id:local-field-details.issuer-dn", time.Second)
	app.Press("id:local-more-details.subject")
	app.WaitForGone("id:local-field-details.subject-dn", time.Second)
	app.Press("id:local-more-details.issuer")
	check("details.issuer-dn", cert.IssuerDN)
}

func TestPersonalStoreAndLocalMode(t *testing.T) {
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CertCloseStore(store, 0)
	for i := 0; i < 2; i++ {
		cert, _ := pem.Decode([]byte(newMockWorker().certPEM))
		ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &cert.Bytes[0], uint32(len(cert.Bytes)))
		if err != nil {
			t.Fatal(err)
		}
		err = windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_ALWAYS, nil)
		windows.CertFreeCertificateContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
	}
	personal = testPersonal{store}
	defer func() {
		personal = nil
		corelib.Command("relogin", nil)
		corelib.Command("settings.save", map[string]any{"disabled_certs": []string{}, "custom_tsa": []corelib.TSAEntry{}, "tsa_name": "DigiCert", "tsa_url": "", "tsa_proxy": false})
	}()
	items, err := personal.List()
	if err != nil || len(items) != 2 || items[0].Name != items[1].Name || items[0].ID == items[1].ID || items[0].HasKey || !items[0].Signing || items[0].Algorithm != "RSA" || items[0].Serial == "" || !strings.Contains(items[0].Subject, "CN=CertumSigner Test Signer") || items[0].IssuerDN != items[0].Subject || items[0].From.IsZero() || items[0].Until.Before(items[0].From) {
		t.Fatalf("内存库: %v %v", items, err)
	}
	c := items[0]
	for _, name := range []string{"", strings.ToLower(c.Name), c.Name + " "} {
		if personal.Delete(c.ID, name) == nil {
			t.Fatal("不应接受名称", name)
		}
	}
	if personal.Delete(strings.Repeat("0", 64), c.Name) == nil {
		t.Fatal("不存在的指纹不能删除")
	}
	corelib.Command("relogin", nil)
	corelib.Command("settings.save", map[string]any{"lang": "zh", "timestamp": true, "tsa_proxy": true})
	app := nsgotest.Start(t, Root, nsgotest.Size(1280, 740), nsgotest.Idiom(core.IdiomDesktop))
	app.WaitFor("id:login-local", time.Second)
	app.Press("id:login-local")
	app.WaitFor("id:sign-cert", time.Second)
	if !app.Find("id:sign-cert").Props.Disabled {
		t.Fatal("无私钥证书不应进入签名列表")
	}
	if ok, _, _ := corelib.Command("sign.start", nil); ok {
		t.Fatal("无本地证书不能启动签名")
	}
	if ok, _, _ := corelib.Command("keys.sync", nil); ok {
		t.Fatal("本地模式不能访问云端")
	}
	app.Press("id:nav-local")
	app.WaitFor("id:local-row-"+c.ID, time.Second)
	app.Press("id:local-row-" + c.ID)
	app.WaitFor("id:local-details", time.Second)
	app.WaitFor("id:local-field-details.subject", time.Second)
	if app.Find("id:local-field-details.subject").Text != "CertumSigner Test Signer" || app.Find("id:local-field-details.subject-local.org").Text != "Test" {
		t.Fatal("内存库证书主题和组织未分行显示")
	}
	app.Press("id:local-more-details.subject")
	app.WaitFor("id:local-field-details.subject-dn", time.Second)
	app.Press("id:local-row-" + items[1].ID)
	app.WaitForGone("id:local-field-details.subject-dn", time.Second)
	app.WaitFor("id:local-switch-"+c.ID, time.Second)
	app.Press("id:local-show-other")
	app.WaitFor("id:local-row-"+c.ID, time.Second)
	app.Press("id:local-row-" + c.ID)
	app.Press("id:local-switch-" + c.ID)
	app.WaitFor("text:已停用", time.Second)
	app.Screenshot("certificate-switches")
	corelib.Command("init", nil)
	st, _, err := corelib.Poll()
	if err != nil || !st.Settings.LocalMode || st.Settings.TSAProxy || st.Page != "sign" || len(st.Settings.DisabledCerts) != 1 || st.Settings.DisabledCerts[0] != c.ID {
		t.Fatalf("重启未恢复本地模式和禁用状态: %s %v", st.Page, err)
	}
	app.Post(func() { gApp.refreshNow() })
	app.WaitFor("id:sign-cert", 2*time.Second)
	app.Press("id:nav-local")
	app.WaitFor("id:local-row-"+c.ID, time.Second)
	app.Press("id:local-row-" + c.ID)
	app.WaitFor("id:local-details", 2*time.Second)
	app.Press("id:local-delete")
	app.WaitFor("id:local-delete-name", time.Second)
	typeDialogField(app, "id:local-delete-name", "wrong")
	if !app.Find("id:local-delete-confirm").Props.Disabled {
		t.Fatal("名称错误时允许删除")
	}
	app.Press("id:local-delete-cancel")
	app.WaitForGone("id:local-delete-name", time.Second)
	app.Press("id:local-delete")
	app.WaitFor("id:local-delete-name", time.Second)
	typeDialogField(app, "id:local-delete-name", c.Name)
	app.Press("id:local-delete-confirm")
	app.WaitForGone("id:local-row-"+c.ID, 2*time.Second)
	left, err := personal.List()
	if err != nil || len(left) != 1 || left[0].ID != items[1].ID {
		t.Fatalf("同名证书误删：%v %v", left, err)
	}
	app.Press("id:nav-settings")
	app.WaitFor("id:set-tsa-manage", time.Second)
	app.Press("id:set-tsa-manage")
	app.WaitFor("id:tsa-name", time.Second)
	typeDialogField(app, "id:tsa-name", "Test TSA")
	typeDialogField(app, "id:tsa-url", "https://tsa.example.test/")
	app.Press("id:tsa-allow")
	app.Press("id:tsa-save")
	app.WaitForGone("id:tsa-name", time.Second)
	app.Press("id:set-tsa")
	app.WaitFor("text:Test TSA", time.Second)
	app.Press("text:Test TSA")
	waitSnapshot(t, func(s corelib.State) bool {
		return len(s.Settings.CustomTSA) == 1 && s.Settings.CustomTSA[0].AllowTime && s.Settings.TSAName == "Test TSA" && s.Settings.TSAURL == "https://tsa.example.test/"
	}, "添加并选中时间戳")
	app.Press("id:nav-sign")
	app.WaitFor("id:sign-tsa", time.Second)
	app.WaitFor("text:Test TSA", time.Second)
	app.Press("id:sign-tsa")
	app.WaitFor("id:sign-tsa-1", time.Second)
	app.Press("id:sign-tsa-1")
	app.WaitFor("text:无时间戳", time.Second)
	corelib.Command("init", nil)
	st, _, _ = corelib.Poll()
	if st.Settings.TSAName != "Test TSA" || len(st.Settings.CustomTSA) != 1 || !st.Settings.CustomTSA[0].AllowTime {
		t.Fatal("签名页覆盖不应改写默认服务")
	}
	app.Press("id:nav-settings")
	app.WaitFor("id:set-tsa-manage", time.Second)
	app.Press("id:set-tsa-manage")
	app.WaitFor("id:tsa-edit", time.Second)
	app.Advance(220 * time.Millisecond)
	app.Press("id:tsa-edit")
	app.WaitFor("id:tsa-edit-1", time.Second)
	app.Press("id:tsa-edit-1")
	app.Press("id:tsa-delete")
	app.WaitFor("id:confirm-ok", time.Second)
	app.Press("id:confirm-ok")
	waitSnapshot(t, func(s corelib.State) bool {
		return len(s.Settings.CustomTSA) == 0 && s.Settings.TSAName == "DigiCert" && s.Settings.TSAURL == ""
	}, "删除默认服务后恢复 DigiCert")
	app.Press("id:btn-logout")
	app.WaitFor("id:login-local", time.Second)
}

func TestTimestampServiceRules(t *testing.T) {
	for _, raw := range []string{"file:///tmp/x", "https://user:password@host/", "https://", "https://example.test/?x=y"} {
		if validServiceURL(raw, true) {
			t.Fatal(raw)
		}
	}
	entry := corelib.TSAEntry{URL: pikaTSA}
	if _, ok := testTimestampURL(entry, "2024-02-29 08:09:10"); ok {
		t.Fatal("未授权的时间参数")
	}
	entry.AllowTime = true
	if _, ok := testTimestampURL(entry, "2025-02-29 08:09:10"); ok {
		t.Fatal("错误日期")
	}
	if v, ok := testTimestampURL(entry, "2024-02-29 08:09:10"); !ok || v != pikaTSA+"2024-02-29T08:09:10" {
		t.Fatal(v)
	}
}
