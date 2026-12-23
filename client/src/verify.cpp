#include "verify.h"

#include "catalog.h"
#include "ko.h"
#include "ooxml.h"
#include "pdf.h"
#include "pkcs7.h"
#include "util.h"

#if defined(_WIN32)
#include <windows.h>
#include <softpub.h>
#include <wintrust.h>
#endif

namespace cs {

namespace {

#if defined(_WIN32)
std::wstring widen_utf8(const std::string &text) {
    if (text.empty()) return std::wstring();
    int length = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (length <= 0) return std::wstring();
    std::wstring out(static_cast<size_t>(length), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), length);
    return out;
}

const char *wintrust_hint(LONG status) {
    switch (status) {
    case TRUST_E_NOSIGNATURE: return "文件没有 Authenticode 签名";
    case TRUST_E_BAD_DIGEST: return "摘要与签名不符（签名后文件被改过）";
    case TRUST_E_CERT_SIGNATURE: return "证书自身的签名校验失败";
    case TRUST_E_EXPLICIT_DISTRUST: return "证书被管理员显式不信任";
    case TRUST_E_SUBJECT_NOT_TRUSTED: return "签名主体不受信任";
    case CERT_E_UNTRUSTEDROOT: return "签名结构有效，但根证书不在受信任列表（自签或测试证书常见）";
    case CERT_E_CHAINING: return "证书链构建失败（缺中间证书）";
    case CERT_E_EXPIRED: return "签名证书已过期";
    case CERT_E_REVOKED: return "签名证书已被吊销";
    case CRYPT_E_SECURITY_SETTINGS: return "本机安全策略禁止验证该签名";
    default: return nullptr;
    }
}
#endif

VerifyResult invalid(const std::string &detail) {
    return VerifyResult{false, 1, "校验未通过：" + detail};
}

VerifyResult valid(const std::string &summary) {
    return VerifyResult{true, 0, "签名有效" + (summary.empty() ? std::string() : "（" + summary + "）")};
}

} // namespace

VerifyResult verify_file(const std::string &path, const std::string &sig_path_arg) {
    if (path.empty() || !file_exists(path)) return invalid("文件不存在：" + path);
    const std::string lower = to_lower(path);

    if (ends_with(lower, ".pdf")) {
        std::string data;
        std::string err;
        if (!read_file(path, data, err)) return invalid(err);
        std::string summary;
        if (!pdf::verify_last_signature(data, summary, err)) return invalid(err);
        return valid(summary);
    }

    if (ends_with(lower, ".ko")) {
        std::string data;
        std::string err;
        if (!read_file(path, data, err)) return invalid(err);
        std::string content;
        std::string signature;
        if (!ko::split_signed(data, content, signature, err)) return invalid(err);
        return VerifyResult{true, 0,
                            "签名结构有效（内核模块 PKCS#7 签名 " + std::to_string(signature.size()) +
                                " 字节；实际信任校验由内核按信任密钥环完成，可用 modinfo -F signer / insmod 验证）"};
    }

    if (ends_with(lower, ".docx") || ends_with(lower, ".xlsx") || ends_with(lower, ".pptx")) {
        std::string summary;
        std::string err;
        if (!ooxml::verify(path, summary, err)) return invalid(err);
        return valid(summary);
    }

    if (ends_with(lower, ".cat")) {
        std::string data;
        std::string err;
        if (!read_file(path, data, err)) return invalid(err);
        std::string summary;
        if (!catalog::verify(data, summary, err)) return invalid(err);
        return valid(summary);
    }

    const bool is_sig_file = ends_with(lower, ".p7s") || ends_with(lower, ".sig");
    if (is_sig_file || !sig_path_arg.empty() || file_exists(path + ".p7s") || file_exists(path + ".sig")) {
        std::string sig_path = sig_path_arg;
        std::string target = path;
        if (sig_path.empty()) {
            if (is_sig_file) {
                sig_path = path;
                target = path.substr(0, path.size() - 4);
            } else if (file_exists(path + ".p7s")) {
                sig_path = path + ".p7s";
            } else {
                sig_path = path + ".sig";
            }
        }
        std::string sig;
        std::string content;
        std::string err;
        if (!read_file(sig_path, sig, err)) return invalid(err);
        if (!read_file(target, content, err)) return invalid("找不到被签名的原始文件：" + target);
        bool openpgp_signature = sig.find("-----BEGIN PGP SIGNATURE-----") != std::string::npos;
        if (!openpgp_signature && !sig.empty()) {
            // OpenPGP 二进制签名包：新式包头 0xC2，或旧式包头 tag=2
            const unsigned char first = static_cast<unsigned char>(sig[0]);
            openpgp_signature = first == 0xc2 || ((first & 0x80) != 0 && (first & 0x40) == 0 && ((first >> 2) & 0x0f) == 2);
        }
        if (openpgp_signature) {
            return VerifyResult{false, 2,
                                "暂不支持在客户端直接校验 OpenPGP 签名，请使用 gpg --verify " + sig_path + " " +
                                    target};
        }
        std::string summary;
        if (!verify_cms_detached(sig, content, "sha256", summary, err)) return invalid(err);
        return valid(summary);
    }

#if defined(_WIN32)
    std::wstring wide = widen_utf8(path);
    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = wide.c_str();

    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policy, &data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &data);

    if (status == ERROR_SUCCESS) return VerifyResult{true, 0, "签名有效"};

    std::string message = "校验未通过（0x";
    char hex[16] = {0};
    snprintf(hex, sizeof(hex), "%lx", static_cast<unsigned long>(status));
    message += hex;
    message += "）";
    if (const char *hint = wintrust_hint(status)) {
        message += "：";
        message += hint;
    }
    return VerifyResult{false, 1, message};
#else
    return VerifyResult{false, 2,
                        "Linux 上没有 WinVerifyTrust；请用 osslsigncode verify 或 Windows 的 signtool 校验。"};
#endif
}

} // namespace cs
