package main

import (
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	cryptUI      = windows.NewLazySystemDLL("cryptui.dll")
	certProperty = windows.NewLazySystemDLL("crypt32.dll").NewProc("CertGetCertificateContextProperty")
)

type windowsPersonal struct{}

func init() { personal = windowsPersonal{} }

func openPersonal(write bool) (windows.Handle, error) {
	flags := uint32(windows.CERT_SYSTEM_STORE_CURRENT_USER | windows.CERT_STORE_OPEN_EXISTING_FLAG | windows.CERT_STORE_SET_LOCALIZED_NAME_FLAG)
	if !write {
		flags |= windows.CERT_STORE_READONLY_FLAG
	}
	name, _ := windows.UTF16PtrFromString("MY")
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, uintptr(unsafe.Pointer(name)))
	runtime.KeepAlive(name)
	return store, err
}

// 密码和私钥由系统向导处理，目标锁定在当前用户的个人库。
func (windowsPersonal) Import() error {
	store, err := openPersonal(true)
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	const fixedDest, allowCert, currentUser = 0x10000, 0x20000, 0x200000
	ok, _, e := cryptUI.NewProc("CryptUIWizImport").Call(fixedDest|allowCert|currentUser, 0, 0, 0, uintptr(store))
	if ok == 0 && !errors.Is(e, windows.ERROR_CANCELLED) {
		return e
	}
	return nil
}

func (windowsPersonal) List() ([]personalCert, error) {
	store, err := openPersonal(false)
	if err != nil {
		return nil, err
	}
	defer windows.CertCloseStore(store, 0)
	return readPersonal(store)
}

func readPersonal(store windows.Handle) ([]personalCert, error) {
	var result []personalCert
	var ctx *windows.CertContext
	for {
		var err error
		ctx, err = windows.CertEnumCertificatesInStore(store, ctx)
		if errors.Is(err, syscall.Errno(0x80092004)) { // CRYPT_E_NOT_FOUND
			return result, nil
		}
		if err != nil {
			return nil, err
		}
		result = append(result, describePersonal(ctx))
	}
}

func certName(ctx *windows.CertContext, kind, flags uint32) string {
	var param unsafe.Pointer
	if kind == windows.CERT_NAME_RDN_TYPE {
		format := uint32(3 | 0x02000000) // X.500，按 CN、O、C 顺序显示
		param = unsafe.Pointer(&format)
	}
	n := windows.CertGetNameString(ctx, kind, flags, param, nil, 0)
	if n <= 1 {
		return ""
	}
	buf := make([]uint16, n)
	if windows.CertGetNameString(ctx, kind, flags, param, &buf[0], n) <= 1 {
		return ""
	}
	return strings.TrimSpace(windows.UTF16ToString(buf))
}

func certDate(ft windows.Filetime) time.Time {
	// 不将整个 FILETIME 转成纳秒，避免 9999 年到期的证书溢出。
	ticks := uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
	return time.Unix(int64(ticks/10000000)-11644473600, 0).UTC()
}

func certAlgorithm(oid string) string {
	switch oid {
	case "1.2.840.113549.1.1.1":
		return "RSA"
	case "1.2.840.113549.1.1.5":
		return "SHA-1 / RSA"
	case "1.2.840.113549.1.1.10":
		return "RSA-PSS"
	case "1.2.840.113549.1.1.11":
		return "SHA-256 / RSA"
	case "1.2.840.113549.1.1.12":
		return "SHA-384 / RSA"
	case "1.2.840.113549.1.1.13":
		return "SHA-512 / RSA"
	case "1.2.840.10045.2.1":
		return "EC"
	case "1.2.840.10045.4.3.2":
		return "SHA-256 / ECDSA"
	case "1.2.840.10045.4.3.3":
		return "SHA-384 / ECDSA"
	case "1.2.840.10045.4.3.4":
		return "SHA-512 / ECDSA"
	case "1.3.101.112":
		return "Ed25519"
	case "1.2.840.10040.4.1":
		return "DSA"
	case "":
		return "—"
	}
	return oid
}

// 仅解码与用途有关的扩展，不让其他不兼容字段影响名称、日期或私钥状态。
func certPurposes(info *windows.CertInfo) (string, bool) {
	var purposes []string
	allowed, signing := true, true
	for _, ext := range unsafe.Slice(info.Extensions, info.CountExtensions) {
		data := unsafe.Slice(ext.Value.Data, ext.Value.Size)
		switch windows.BytePtrToString(ext.ObjId) {
		case "2.5.29.19":
			var constraints struct {
				CA      bool `asn1:"optional"`
				PathLen int  `asn1:"optional"`
			}
			if _, err := asn1.Unmarshal(data, &constraints); err != nil || constraints.CA {
				allowed = false
			}
		case "2.5.29.15":
			var bits asn1.BitString
			if _, err := asn1.Unmarshal(data, &bits); err != nil {
				allowed = false
			} else {
				digital := bits.At(0) != 0
				content := bits.At(1) != 0
				if !digital && !content {
					allowed = false
				}
			}
		case "2.5.29.37":
			var oids []asn1.ObjectIdentifier
			signing = false
			if _, err := asn1.Unmarshal(data, &oids); err != nil {
				return "usage.unknown", false
			}
			for _, oid := range oids {
				label := oid.String()
				switch label {
				case "2.5.29.37.0":
					label = "local.any"
					signing = true
				case "1.3.6.1.5.5.7.3.3", "1.3.6.1.4.1.311.2.1.21", "1.3.6.1.4.1.311.2.1.22":
					label = "usage.code"
					signing = true
				case "1.3.6.1.4.1.311.10.3.12", "1.3.6.1.5.5.7.3.36", "1.2.840.113583.1.1.5":
					label = "usage.document"
					signing = true
				case "1.3.6.1.4.1.311.61.1.1", "1.3.6.1.4.1.311.10.3.5", "1.3.6.1.4.1.311.10.3.5.1", "1.3.6.1.4.1.311.10.3.7":
					label = "usage.kernel"
					signing = true
				case "1.3.6.1.5.5.7.3.1":
					label = "TLS Server"
				case "1.3.6.1.5.5.7.3.2":
					label = "TLS Client"
				case "1.3.6.1.5.5.7.3.4":
					label = "S/MIME"
				case "1.3.6.1.5.5.7.3.8":
					label = "details.timestamp"
				}
				if !slices.Contains(purposes, label) {
					purposes = append(purposes, label)
				}
			}
		}
	}
	if len(purposes) == 0 {
		if allowed && signing {
			return "local.any", true
		}
		return "local.other", false
	}
	return strings.Join(purposes, "|"), allowed && signing
}

func describePersonal(ctx *windows.CertContext) personalCert {
	info := ctx.CertInfo
	item := personalCert{ID: fmt.Sprintf("%x", sha256.Sum256(unsafe.Slice(ctx.EncodedCert, ctx.Length)))}
	serial := slices.Clone(unsafe.Slice(info.SerialNumber.Data, info.SerialNumber.Size))
	slices.Reverse(serial)
	item.Serial = fmt.Sprintf("%X", serial)
	item.Name = certName(ctx, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0)
	item.Subject = certName(ctx, windows.CERT_NAME_RDN_TYPE, 0)
	// 复制名称的 DER，证书枚举继续后 Windows 会释放当前上下文。
	item.subjectDER = string(unsafe.Slice(info.Subject.Data, info.Subject.Size))
	item.issuerDER = string(unsafe.Slice(info.Issuer.Data, info.Issuer.Size))
	if item.Name == "" {
		item.Name = certName(ctx, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, windows.CERT_NAME_ISSUER_FLAG)
	}
	item.Issuer = certName(ctx, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, windows.CERT_NAME_ISSUER_FLAG)
	item.IssuerDN = certName(ctx, windows.CERT_NAME_RDN_TYPE, windows.CERT_NAME_ISSUER_FLAG)
	if item.Name == "" {
		item.Name = certName(ctx, windows.CERT_NAME_FRIENDLY_DISPLAY_TYPE, 0)
	}
	if item.Name == "" {
		item.Name = item.Subject
	}
	if item.Name == "" {
		item.Name = "X.509 · SN " + item.Serial
	}
	if item.Subject == "" {
		item.Subject = item.Name
	}
	if item.Issuer == "" {
		item.Issuer = item.IssuerDN
	}
	if item.IssuerDN == "" {
		item.IssuerDN = item.Issuer
	}
	item.From, item.Until = certDate(info.NotBefore), certDate(info.NotAfter)
	item.Algorithm = certAlgorithm(windows.BytePtrToString(info.SubjectPublicKeyInfo.Algorithm.ObjId))
	item.Signature = certAlgorithm(windows.BytePtrToString(info.SignatureAlgorithm.ObjId))
	item.Purposes, item.Signing = certPurposes(info)
	var size uint32
	const keyProviderInfo = 2
	ok, _, _ := certProperty.Call(uintptr(unsafe.Pointer(ctx)), keyProviderInfo, 0, uintptr(unsafe.Pointer(&size)))
	item.HasKey = ok != 0 && size > 0
	item.CanSign = item.Signing && item.Algorithm == "RSA"
	return item
}

func (windowsPersonal) View(id string) error {
	store, err := openPersonal(false)
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	ctx, err := findPersonal(store, id)
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(ctx)
	const certificateContext = 1
	ok, _, e := cryptUI.NewProc("CryptUIDlgViewContext").Call(certificateContext, uintptr(unsafe.Pointer(ctx)), 0, 0, 0, 0)
	if ok == 0 {
		return e
	}
	return nil
}

func findPersonal(store windows.Handle, id string) (*windows.CertContext, error) {
	var ctx *windows.CertContext
	for {
		var err error
		ctx, err = windows.CertEnumCertificatesInStore(store, ctx)
		if err != nil {
			return nil, err
		}
		if fmt.Sprintf("%x", sha256.Sum256(unsafe.Slice(ctx.EncodedCert, ctx.Length))) == id {
			return ctx, nil
		}
	}
}

func (windowsPersonal) Delete(id, typed string) error {
	store, err := openPersonal(true)
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	return deletePersonal(store, id, typed)
}

func deletePersonal(store windows.Handle, id, typed string) error {
	ctx, err := findPersonal(store, id)
	if err != nil {
		return err
	}
	// 再次校验当前库中的同一张证书。删除接口会自行释放上下文，不删除关联的密钥容器。
	if typed == "" || describePersonal(ctx).Name != typed {
		windows.CertFreeCertificateContext(ctx)
		return errors.New("证书名称不匹配")
	}
	return windows.CertDeleteCertificateFromStore(ctx)
}
