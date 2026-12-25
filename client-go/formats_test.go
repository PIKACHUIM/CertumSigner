package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PIKACHUIM/CertumSigner/client-go/corelib"
)

func writeZipFixture(t *testing.T, path string, entries [][2]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		w, err := zw.Create(e[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func minimalPDFFixture() []byte {
	var b bytes.Buffer
	offs := map[int]int{}
	b.WriteString("%PDF-1.4\n")
	obj := func(n int, body string) {
		offs[n] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", n, body)
	}
	obj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	obj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Contents 4 0 R /Resources << >> >>")
	obj(4, "<< /Length 0 >>\nstream\n\nendstream")
	xref := b.Len()
	b.WriteString("xref\n0 5\n0000000000 65535 f \n")
	for i := 1; i <= 4; i++ {
		fmt.Fprintf(&b, "%010d 00000 n \n", offs[i])
	}
	fmt.Fprintf(&b, "trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xref)
	return b.Bytes()
}

func writeOOXMLFixture(t *testing.T, path, mainPart, mainCT, rootXML string) {
	t.Helper()
	ct := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/` + mainPart + `" ContentType="` + mainCT + `"/></Types>`
	rels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="` + mainPart + `"/></Relationships>`
	writeZipFixture(t, path, [][2]string{{"[Content_Types].xml", ct}, {"_rels/.rels", rels}, {mainPart, rootXML}})
}

// TestAllFormatsWithMock 用本地模拟 Worker + 自签 RSA 证书验证客户端对各类格式的签名与本地校验逻辑。
func TestAllFormatsWithMock(t *testing.T) {
	mock := newMockWorker()
	server := httptest.NewServer(mock)
	defer server.Close()

	ok, msg, err := corelib.Command("settings.save", map[string]any{
		"server": server.URL, "api_key": "csk_test_mock", "algorithms": []string{"sha256"},
		"timestamp": false, "backup": false, "skip_signed": false, "detached": false,
		"ignore_usage": false, "driver_cross": false, "tsa_proxy": false,
	})
	if err != nil || !ok {
		t.Fatalf("保存测试设置失败：%v %s", err, msg)
	}
	_, _, _ = corelib.Command("files.clear", nil)

	dir := t.TempDir()
	exeSrc, err := os.ReadFile(`C:\Windows\System32\where.exe`)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, name := range []string{"app.exe", "lib.dll", "driver.sys", "boot.efi"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, exeSrc, 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	jar := filepath.Join(dir, "sample.jar")
	writeZipFixture(t, jar, [][2]string{{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n"}, {"hello.txt", "hello\n"}})
	apk := filepath.Join(dir, "sample.apk")
	writeZipFixture(t, apk, [][2]string{{"AndroidManifest.xml", "<manifest package=\"com.example.test\"/>"}, {"classes.dex", "dex\n035\x00payload"}})
	pdf := filepath.Join(dir, "sample.pdf")
	if err := os.WriteFile(pdf, minimalPDFFixture(), 0o600); err != nil {
		t.Fatal(err)
	}
	docx := filepath.Join(dir, "word.docx")
	writeOOXMLFixture(t, docx, "word/document.xml",
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
		`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>`)
	xlsx := filepath.Join(dir, "sheet.xlsx")
	writeOOXMLFixture(t, xlsx, "xl/workbook.xml",
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
		`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets/></workbook>`)
	pptx := filepath.Join(dir, "slides.pptx")
	writeOOXMLFixture(t, pptx, "ppt/presentation.xml",
		"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
		`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>`)
	catSrc := `C:\Windows\servicing\Packages\HyperV-Compute-System-VirtualMachine-Package~31bf3856ad364e35~amd64~zh-CN~10.0.26100.1.cat`
	catData, err := os.ReadFile(catSrc)
	if err != nil {
		t.Fatal(err)
	}
	cat := filepath.Join(dir, "sample.cat")
	if err := os.WriteFile(cat, catData, 0o600); err != nil {
		t.Fatal(err)
	}
	ko := filepath.Join(dir, "module.ko")
	if err := os.WriteFile(ko, append([]byte("\x7fELF\x02\x01\x01\x00"), bytes.Repeat([]byte{0x42}, 256)...), 0o600); err != nil {
		t.Fatal(err)
	}
	paths = append(paths, jar, apk, pdf, docx, xlsx, pptx, cat, ko)

	if _, _, err := corelib.Command("files.add", map[string]any{"paths": paths}); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool { return len(st.Files) == len(paths) }, "全部格式加入队列")
	if _, _, err := corelib.Command("sign.start", nil); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool {
		if st.Busy || len(st.Files) != len(paths) {
			return false
		}
		for _, f := range st.Files {
			if f.State != 2 && f.State != 3 && f.State != 4 {
				return false
			}
		}
		return true
	}, "全部格式签名完成")
	st, _, err := corelib.Poll()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range st.Files {
		if f.State != 2 {
			t.Errorf("格式 %s 签名失败：state=%d err=%s", f.Name, f.State, f.Error)
		}
	}
	if mock.signHits.Load() == 0 {
		t.Error("没有向模拟 Worker 请求签名")
	}

	// 本地可验的格式逐一调用 verify，要求全部通过
	verifyIdx := map[string]int{}
	for i, f := range st.Files {
		verifyIdx[f.Name] = i
	}
	for _, name := range []string{"sample.pdf", "word.docx", "sheet.xlsx", "slides.pptx", "sample.cat", "module.ko"} {
		idx := verifyIdx[name]
		if _, _, err := corelib.Command("files.verify", map[string]any{"index": idx}); err != nil {
			t.Fatal(err)
		}
	}
	waitSnapshot(t, func(st corelib.State) bool {
		for _, name := range []string{"sample.pdf", "word.docx", "sheet.xlsx", "slides.pptx", "sample.cat", "module.ko"} {
			f := st.Files[verifyIdx[name]]
			if !f.Verified || !f.VerifyOK {
				return false
			}
		}
		return true
	}, "PDF / Office / CAT / KO 本地校验通过")

	// 分离式签名：任意文件输出 .p7s 并本地校验
	if _, _, err := corelib.Command("settings.save", map[string]any{"detached": true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := corelib.Command("files.clear", nil); err != nil {
		t.Fatal(err)
	}
	txt := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(txt, []byte("arbitrary text for detached signature\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := corelib.Command("files.add", map[string]any{"paths": []string{txt}}); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool { return len(st.Files) == 1 }, "分离式文件入队")
	if _, _, err := corelib.Command("sign.start", nil); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool { return !st.Busy && len(st.Files) == 1 && st.Files[0].State == 2 }, "分离式签名完成")
	if _, err := os.Stat(txt + ".p7s"); err != nil {
		t.Fatalf("未生成 .p7s：%v", err)
	}
	if _, _, err := corelib.Command("files.verify", map[string]any{"index": 0}); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool { return len(st.Files) == 1 && st.Files[0].Verified && st.Files[0].VerifyOK }, "分离式签名本地校验通过")
	time.Sleep(50 * time.Millisecond)
}

func fileSha256Hex(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestCatalogAndDetachedFormatsStrict(t *testing.T) {
	mock := newMockWorker()
	mock.strict = true
	server := httptest.NewServer(mock)
	defer server.Close()

	ok, msg, err := corelib.Command("settings.save", map[string]any{
		"server": server.URL, "api_key": "csk_test_mock", "algorithms": []string{"sha256"},
		"timestamp": false, "backup": false, "skip_signed": false, "detached": false,
		"detach_p7s": true, "detach_sig": false, "detach_cat": false,
		"ignore_usage": false, "driver_cross": false, "tsa_proxy": false,
	})
	if err != nil || !ok {
		t.Fatalf("保存测试设置失败：%v %s", err, msg)
	}
	_, _, _ = corelib.Command("files.clear", nil)

	dir := t.TempDir()
	first := filepath.Join(dir, "first.txt")
	second := filepath.Join(dir, "second.txt")
	if err := os.WriteFile(first, []byte("catalog source one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("catalog source two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	firstSha := fileSha256Hex(t, first)
	secondSha := fileSha256Hex(t, second)

	// 生成 CAT：多个文件生成一个 .cat 并自动加入签名队列
	ok, msg, err = corelib.Command("files.cat", map[string]any{"paths": []string{first, second}})
	if err != nil || !ok {
		t.Fatalf("生成 CAT 失败：%v %s", err, msg)
	}
	waitSnapshot(t, func(st corelib.State) bool {
		return len(st.Files) == 1 && strings.HasSuffix(strings.ToLower(st.Files[0].Name), ".cat")
	}, "生成的 CAT 自动加入队列")
	st, _, _ := corelib.Poll()
	catPath := st.Files[0].Path
	if _, err := os.Stat(catPath); err != nil {
		t.Fatalf("CAT 文件不存在：%v", err)
	}
	catSha := fileSha256Hex(t, catPath)

	// 严格模式签 CAT：查杀对象是两个原始文件，不是 .cat 本身
	mock.mu.Lock()
	mock.scanChecks = nil
	mock.uploadMetas = nil
	mock.uploadNames = nil
	mock.mu.Unlock()
	if _, _, err := corelib.Command("sign.start", nil); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool {
		return !st.Busy && len(st.Files) == 1 && st.Files[0].State == 2
	}, "严格模式签名 CAT 完成")
	st, _, _ = corelib.Poll()
	if st.Files[0].Error != "" {
		t.Fatalf("CAT 签名失败：%s", st.Files[0].Error)
	}
	mock.mu.Lock()
	checks := append([]string(nil), mock.scanChecks...)
	metas := append([]map[string]any(nil), mock.uploadMetas...)
	uploadNames := append([]string(nil), mock.uploadNames...)
	mock.mu.Unlock()
	checked := map[string]bool{}
	for _, sha := range checks {
		checked[sha] = true
		if sha == catSha {
			t.Fatalf("严格模式不应查杀 .cat 本身：%s", sha)
		}
	}
	if !checked[firstSha] || !checked[secondSha] {
		t.Fatalf("查杀应覆盖原始文件：%v", checks)
	}
	if len(metas) == 0 || metas[len(metas)-1]["format"] != "cat" {
		t.Fatalf("严格模式应上传 CAT 校验签名属性：%v", metas)
	}
	rawSources, _ := metas[len(metas)-1]["sourceSha256"].([]any)
	sources := map[string]bool{}
	for _, item := range rawSources {
		sources[fmt.Sprint(item)] = true
	}
	if len(sources) != 2 || !sources[firstSha] || !sources[secondSha] {
		t.Fatalf("meta.sourceSha256 应包含全部原始文件摘要：%v", rawSources)
	}
	if len(uploadNames) == 0 || uploadNames[len(uploadNames)-1] != filepath.Base(catPath) {
		t.Fatalf("上传文件名应为 .cat：%v", uploadNames)
	}
	if _, _, err := corelib.Command("files.verify", map[string]any{"index": 0}); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool {
		return len(st.Files) == 1 && st.Files[0].Verified && st.Files[0].VerifyOK
	}, "生成的 CAT 签名校验通过")

	// 分离式签名多选 .p7s + .cat：严格模式查杀原文件，输出另两个文件
	_, _, _ = corelib.Command("files.clear", nil)
	if _, _, err := corelib.Command("settings.save", map[string]any{
		"detached": true, "detach_p7s": true, "detach_sig": false, "detach_cat": true,
	}); err != nil {
		t.Fatal(err)
	}
	origin := filepath.Join(dir, "origin.txt")
	if err := os.WriteFile(origin, []byte("detached source file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	originSha := fileSha256Hex(t, origin)
	mock.mu.Lock()
	mock.scanChecks = nil
	mock.uploadMetas = nil
	mock.uploadNames = nil
	mock.mu.Unlock()
	if _, _, err := corelib.Command("files.add", map[string]any{"paths": []string{origin}}); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool { return len(st.Files) == 1 }, "分离式源文件入队")
	if _, _, err := corelib.Command("sign.start", nil); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, func(st corelib.State) bool {
		return !st.Busy && len(st.Files) == 1 && st.Files[0].State == 2
	}, "分离式多输出（.p7s + .cat）签名完成")
	for _, suffix := range []string{".p7s", ".cat"} {
		if _, err := os.Stat(origin + suffix); err != nil {
			t.Fatalf("未生成 %s：%v", suffix, err)
		}
	}
	mock.mu.Lock()
	checks = append([]string(nil), mock.scanChecks...)
	metas = append([]map[string]any(nil), mock.uploadMetas...)
	mock.mu.Unlock()
	for _, sha := range checks {
		if sha != originSha {
			t.Fatalf("分离式签名严格模式应只查杀原文件，实际查杀 %s", sha)
		}
	}
	if len(checks) == 0 {
		t.Fatal("分离式签名未查询原文件查杀结果")
	}
	foundCatSource := false
	for _, meta := range metas {
		if meta["format"] == "cat" {
			rawSources, _ := meta["sourceSha256"].([]any)
			if len(rawSources) == 1 && fmt.Sprint(rawSources[0]) == originSha {
				foundCatSource = true
			}
		}
	}
	if !foundCatSource {
		t.Fatalf("分离式 .cat 的严格模式 meta 应携带原文件 SHA-256：%v", metas)
	}
}
