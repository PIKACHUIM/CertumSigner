package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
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
