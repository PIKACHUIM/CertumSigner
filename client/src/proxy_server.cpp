#include "proxy_server.h"
#include "api.h"

#include "json.h"
#include "util.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <bcrypt.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

namespace cs {

namespace {

const char kProxyContext[] = "CertumSigner-Proxy-v1";
const long long kTimestampWindowMs = 5 * 60 * 1000;

long long now_ms() {
    using namespace std::chrono;
    return static_cast<long long>(
        duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count());
}

std::string base64url_encode(const std::string &bytes) {
    std::string out = base64_encode(bytes);
    for (char &c : out) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!out.empty() && out.back() == '=') out.pop_back();
    return out;
}

bool base64url_decode(const std::string &text, std::string &out) {
    if (text.empty() || text.size() > 512) return false;
    std::string normalized = text;
    for (char &c : normalized) {
        if (c == '-') c = '+';
        else if (c == '_') c = '/';
    }
    while (normalized.size() % 4 != 0) normalized.push_back('=');
    std::vector<uint8_t> bytes = base64_decode(normalized);
    if (bytes.empty()) return false;
    out.assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    return true;
}

bool hex_decode(const std::string &hex, std::string &out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return true;
}

bool constant_time_equals(const std::string &a, const std::string &b) {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

bool x25519_public_from_private(const std::string &priv, std::string &pub) {
    if (priv.size() != 32) return false;
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, nullptr, reinterpret_cast<const unsigned char *>(priv.data()), priv.size());
    if (!key) return false;
    size_t len = 32;
    pub.assign(32, '\0');
    const bool ok = EVP_PKEY_get_raw_public_key(
                        key, reinterpret_cast<unsigned char *>(&pub[0]), &len) == 1 &&
                    len == 32;
    EVP_PKEY_free(key);
    return ok;
}

bool x25519_derive_key(const std::string &priv, const std::string &peer_public, std::string &key) {
    if (priv.size() != 32 || peer_public.size() != 32) return false;
    EVP_PKEY *mine = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, nullptr, reinterpret_cast<const unsigned char *>(priv.data()), priv.size());
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, nullptr, reinterpret_cast<const unsigned char *>(peer_public.data()),
        peer_public.size());
    EVP_PKEY_CTX *ctx = mine ? EVP_PKEY_CTX_new(mine, nullptr) : nullptr;
    bool ok = false;
    std::string shared;
    if (ctx && peer && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1) {
        size_t len = 0;
        if (EVP_PKEY_derive(ctx, nullptr, &len) == 1 && len == 32) {
            shared.assign(len, '\0');
            if (EVP_PKEY_derive(ctx, reinterpret_cast<unsigned char *>(&shared[0]), &len) == 1) {
                const bool all_zero = std::all_of(shared.begin(), shared.end(),
                                                  [](char c) { return c == '\0'; });
                if (!all_zero) {
                    std::string material(kProxyContext, sizeof(kProxyContext));
                    material += shared;
                    unsigned char digest[32];
                    SHA256(reinterpret_cast<const unsigned char *>(material.data()), material.size(), digest);
                    key.assign(reinterpret_cast<char *>(digest), sizeof(digest));
                    ok = true;
                }
            }
        }
    }
    if (ctx) EVP_PKEY_CTX_free(ctx);
    if (peer) EVP_PKEY_free(peer);
    if (mine) EVP_PKEY_free(mine);
    return ok;
}

std::string hmac_hex(const std::string &key, const std::string &text) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char *>(text.data()), text.size(), out, &len);
    return to_hex(out, len);
}

std::string identity_path() { return join_path(config_dir(), "proxy_x25519.key"); }

bool write_private_file(const std::string &path, const std::string &data, std::string &err) {
    if (!write_file(path, data, err)) return false;
#if !defined(_WIN32)
    chmod(path.c_str(), 0600);
#endif
    return true;
}

// ---------------- JSON 辅助 ----------------

Json j_string(const std::string &value) {
    Json node;
    node.type = Json::Type::String;
    node.text = value;
    return node;
}

Json j_bool(bool value) {
    Json node;
    node.type = Json::Type::Bool;
    node.boolean = value;
    return node;
}

std::string error_json(const std::string &message) {
    Json root;
    root.type = Json::Type::Object;
    root.members.push_back({"ok", j_bool(false)});
    Json error;
    error.type = Json::Type::Object;
    error.members.push_back({"message", j_string(message)});
    root.members.push_back({"error", error});
    return root.dump();
}

// ---------------- TLS 自签证书 ----------------

bool ensure_tls_certificate(const std::string &cert_path, const std::string &key_path, std::string &err) {
    if (file_exists(cert_path) && file_exists(key_path)) return true;
    EVP_PKEY *pkey = EVP_RSA_gen(2048);
    if (!pkey) {
        err = "生成 TLS 密钥失败";
        return false;
    }
    X509 *cert = X509_new();
    bool ok = false;
    if (cert) {
        char serial_bytes[16];
        if (RAND_bytes(reinterpret_cast<unsigned char *>(serial_bytes), sizeof(serial_bytes)) != 1) {
            serial_bytes[0] = 1;
        }
        serial_bytes[0] = static_cast<char>(static_cast<unsigned char>(serial_bytes[0]) & 0x7f);
        serial_bytes[15] = static_cast<char>(static_cast<unsigned char>(serial_bytes[15]) | 1);
        BIGNUM *bn = BN_bin2bn(reinterpret_cast<const unsigned char *>(serial_bytes),
                               static_cast<int>(sizeof(serial_bytes)), nullptr);
        ASN1_INTEGER *serial = bn ? BN_to_ASN1_INTEGER(bn, nullptr) : nullptr;
        if (bn) BN_free(bn);
        if (serial) {
            X509_set_serialNumber(cert, serial);
            ASN1_INTEGER_free(serial);
        }
        X509_set_version(cert, 2);
        X509_gmtime_adj(X509_getm_notBefore(cert), -24 * 60 * 60);
        X509_gmtime_adj(X509_getm_notAfter(cert), 3650LL * 24 * 60 * 60);
        X509_set_pubkey(cert, pkey);
        X509_NAME *name = X509_get_subject_name(cert);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
                                   reinterpret_cast<const unsigned char *>("CertumSigner Proxy"), -1, -1, 0);
        X509_set_issuer_name(cert, name);
        X509V3_CTX v3;
        X509V3_set_ctx_nodb(&v3);
        X509V3_set_ctx(&v3, cert, cert, nullptr, nullptr, 0);
        X509_EXTENSION *san = X509V3_EXT_conf_nid(nullptr, &v3, NID_subject_alt_name,
                                                  const_cast<char *>("DNS:localhost,IP:127.0.0.1"));
        if (san) {
            X509_add_ext(cert, san, -1);
            X509_EXTENSION_free(san);
        }
        if (X509_sign(cert, pkey, EVP_sha256()) > 0) {
            BIO *cert_bio = BIO_new(BIO_s_mem());
            BIO *key_bio = BIO_new(BIO_s_mem());
            if (cert_bio && key_bio && PEM_write_bio_X509(cert_bio, cert) &&
                PEM_write_bio_PrivateKey(key_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr)) {
                char *cert_data = nullptr;
                char *key_data = nullptr;
                const long cert_len = BIO_get_mem_data(cert_bio, &cert_data);
                const long key_len = BIO_get_mem_data(key_bio, &key_data);
                if (cert_len > 0 && key_len > 0) {
                    if (!make_dirs(dir_name(cert_path))) {
                        err = "无法创建配置目录：" + dir_name(cert_path);
                    } else if (write_file(cert_path, std::string(cert_data, static_cast<size_t>(cert_len)), err)) {
                        if (!write_private_file(key_path,
                                                std::string(key_data, static_cast<size_t>(key_len)), err)) {
                            ok = false;
                        } else {
                            ok = true;
                        }
                    }
                }
            }
            if (cert_bio) BIO_free(cert_bio);
            if (key_bio) BIO_free(key_bio);
        }
    }
    if (cert) X509_free(cert);
    EVP_PKEY_free(pkey);
    if (!ok && err.empty()) err = "生成 TLS 自签证书失败";
    return ok;
}

// ---------------- 智能卡证书与签名 ----------------

#if defined(_WIN32)

std::string upper_hex(const std::string &lower) {
    std::string out = lower;
    for (char &c : out) {
        if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
    }
    return out;
}

std::string wide_to_utf8(const wchar_t *text) {
    if (!text || !*text) return std::string();
    const int len = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 0) return std::string();
    std::string out(static_cast<size_t>(len - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, &out[0], len, nullptr, nullptr);
    return out;
}

std::string cert_pem(PCCERT_CONTEXT cert) {
    const std::string der(reinterpret_cast<const char *>(cert->pbCertEncoded), cert->cbCertEncoded);
    const std::string b64 = base64_encode(der);
    std::string pem = "-----BEGIN CERTIFICATE-----\n";
    for (size_t i = 0; i < b64.size(); i += 64) pem += b64.substr(i, 64) + "\n";
    pem += "-----END CERTIFICATE-----\n";
    return pem;
}

std::string cert_serial_hex(PCCERT_CONTEXT cert) {
    const CRYPT_INTEGER_BLOB &serial = cert->pCertInfo->SerialNumber;
    return upper_hex(to_hex(serial.pbData, serial.cbData));
}

std::string cert_sha256(PCCERT_CONTEXT cert) {
    unsigned char digest[32];
    SHA256(cert->pbCertEncoded, cert->cbCertEncoded, digest);
    return to_hex(digest, sizeof(digest));
}

std::string cert_subject(PCCERT_CONTEXT cert) {
    wchar_t buffer[512];
    const DWORD len = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, buffer, 512);
    if (len <= 1) return std::string();
    return wide_to_utf8(buffer);
}

std::string win_error_hex(unsigned long code) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%08lX", code);
    return buffer;
}

struct Candidate {
    PCCERT_CONTEXT cert = nullptr;
    std::string sha256;
    std::string serial;
    std::string subject;
};

#ifndef CALG_SHA_256
#define CALG_SHA_256 0x0000800c
#endif
#ifndef CALG_SHA_384
#define CALG_SHA_384 0x0000800d
#endif
#ifndef CALG_SHA_512
#define CALG_SHA_512 0x0000800e
#endif

bool resolve_algorithm(const std::string &algorithm, size_t &hash_len, ALG_ID &capi_calg,
                       const wchar_t *&ncrypt_alg) {
    const std::string lower = to_lower(algorithm);
    if (lower == "sha1") {
        hash_len = 20;
        capi_calg = CALG_SHA1;
        ncrypt_alg = NCRYPT_SHA1_ALGORITHM;
    } else if (lower == "sha256") {
        hash_len = 32;
        capi_calg = CALG_SHA_256;
        ncrypt_alg = NCRYPT_SHA256_ALGORITHM;
    } else if (lower == "sha384") {
        hash_len = 48;
        capi_calg = CALG_SHA_384;
        ncrypt_alg = NCRYPT_SHA384_ALGORITHM;
    } else if (lower == "sha512") {
        hash_len = 64;
        capi_calg = CALG_SHA_512;
        ncrypt_alg = NCRYPT_SHA512_ALGORITHM;
    } else {
        return false;
    }
    return true;
}

class CardSigner {
public:
    explicit CardSigner(std::string filter) : filter_(std::move(filter)) {
        std::string normalized;
        for (char c : filter_) {
            if (c == ':' || c == ' ' || c == '\t' || c == '-') continue;
            normalized.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        filter_ = normalized;
    }

    ~CardSigner() { reset(); }

    bool select_personal(std::string &err, bool allow_expired = false) {
        personal_ = true;
        if (!ensure(err)) return false;
        if (cert_sha256(cert_) != filter_) {
            err = "当前个人证书不匹配";
            return false;
        }
        const LONG validity = CertVerifyTimeValidity(nullptr, cert_->pCertInfo);
        if (validity < 0) {
            err = "个人证书尚未生效";
            return false;
        }
        if (validity > 0 && !allow_expired) {
            err = "个人证书已过期，可在设置中允许使用过期证书";
            return false;
        }
        const auto &pub = cert_->pCertInfo->SubjectPublicKeyInfo;
        BYTE usage[2] = {};
        if (std::strcmp(pub.Algorithm.pszObjId, szOID_RSA_RSA) != 0 ||
            (CertGetIntendedKeyUsage(X509_ASN_ENCODING, cert_->pCertInfo, usage, sizeof(usage)) &&
             !(usage[0] & (CERT_DIGITAL_SIGNATURE_KEY_USAGE | CERT_NON_REPUDIATION_KEY_USAGE)))) {
            err = "请选择允许签名且带有私钥的 RSA 证书";
            return false;
        }
        return true;
    }

    bool certificate(std::string &pem, std::vector<std::string> &chain, std::string &serial, std::string &err) {
        if (!ensure(err)) return false;
        pem = cert_pem(cert_);
        serial = cert_serial_hex(cert_);
        chain.clear();
        CERT_CHAIN_PARA params;
        std::memset(&params, 0, sizeof(params));
        params.cbSize = sizeof(params);
        PCCERT_CHAIN_CONTEXT chain_ctx = nullptr;
        if (CertGetCertificateChain(nullptr, cert_, nullptr, nullptr, &params,
                                    CERT_CHAIN_CACHE_END_CERT | (personal_ ? CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL : 0),
                                    nullptr, &chain_ctx)) {
            for (DWORD i = 0; chain_ctx && i < chain_ctx->cChain; i++) {
                CERT_SIMPLE_CHAIN *simple = chain_ctx->rgpChain[i];
                for (DWORD j = 1; simple && j < simple->cElement; j++) {
                    PCCERT_CONTEXT elem = simple->rgpElement[j]->pCertContext;
                    if (!elem) continue;
                    const bool self_signed = CertCompareCertificateName(
                                                 X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                 &elem->pCertInfo->Subject, &elem->pCertInfo->Issuer) != FALSE;
                    if (!self_signed) chain.push_back(cert_pem(elem));
                }
            }
            if (chain_ctx) CertFreeCertificateChain(chain_ctx);
        }
        return true;
    }

    bool sign(const std::string &algorithm, const std::string &hash, std::string &signature,
              std::string &err) {
        size_t hash_len = 0;
        ALG_ID capi_calg = 0;
        const wchar_t *ncrypt_alg = nullptr;
        if (!resolve_algorithm(algorithm, hash_len, capi_calg, ncrypt_alg)) {
            err = "不支持的签名算法：" + algorithm;
            return false;
        }
        if (hash.size() != hash_len) {
            err = "摘要长度与算法不匹配";
            return false;
        }
        if (!ensure(err)) return false;

        DWORD prop_size = 0;
        if (!CertGetCertificateContextProperty(cert_, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &prop_size) ||
            prop_size == 0) {
            err = "证书没有关联的私钥容器";
            return false;
        }
        std::vector<unsigned char> prop_buffer(prop_size);
        if (!CertGetCertificateContextProperty(cert_, CERT_KEY_PROV_INFO_PROP_ID, prop_buffer.data(),
                                               &prop_size)) {
            err = "读取私钥容器信息失败：" + win_error_hex(GetLastError());
            return false;
        }
        const CRYPT_KEY_PROV_INFO *info = reinterpret_cast<const CRYPT_KEY_PROV_INFO *>(prop_buffer.data());

        // 先尝试 CNG 存储提供程序（智能卡 KSP / 软件 KSP），失败再回退传统 CAPI CSP
        NCRYPT_PROV_HANDLE ncrypt_prov = 0;
        SECURITY_STATUS status = NCryptOpenStorageProvider(&ncrypt_prov, info->pwszProvName, 0);
        if (status == ERROR_SUCCESS) {
            NCRYPT_KEY_HANDLE key = 0;
            status = NCryptOpenKey(ncrypt_prov, &key, info->pwszContainerName, info->dwKeySpec, 0);
            if (status != ERROR_SUCCESS && info->dwKeySpec != 0) {
                status = NCryptOpenKey(ncrypt_prov, &key, info->pwszContainerName, 0, 0);
            }
            if (status != ERROR_SUCCESS) {
                NCryptFreeObject(ncrypt_prov);
                err = "打开智能卡私钥失败（" + win_error_hex(static_cast<unsigned long>(status)) +
                      "），请确认卡片已插入并已安装驱动";
                return false;
            }
            BCRYPT_PKCS1_PADDING_INFO padding;
            std::memset(&padding, 0, sizeof(padding));
            padding.pszAlgId = ncrypt_alg;
            DWORD sig_len = 0;
            status = NCryptSignHash(key, &padding, reinterpret_cast<PBYTE>(const_cast<char *>(hash.data())),
                                    static_cast<DWORD>(hash.size()), nullptr, 0, &sig_len,
                                    NCRYPT_PAD_PKCS1_FLAG);
            if (status == ERROR_SUCCESS && sig_len > 0) {
                signature.assign(sig_len, '\0');
                status = NCryptSignHash(key, &padding,
                                        reinterpret_cast<PBYTE>(const_cast<char *>(hash.data())),
                                        static_cast<DWORD>(hash.size()),
                                        reinterpret_cast<PBYTE>(&signature[0]), sig_len, &sig_len,
                                        NCRYPT_PAD_PKCS1_FLAG);
                if (status == ERROR_SUCCESS) signature.resize(sig_len);
            }
            NCryptFreeObject(key);
            NCryptFreeObject(ncrypt_prov);
            if (status != ERROR_SUCCESS) {
                err = "智能卡签名失败（" + win_error_hex(static_cast<unsigned long>(status)) + "）";
                return false;
            }
            return true;
        }

        HCRYPTPROV prov = 0;
        if (!CryptAcquireContextW(&prov, info->pwszContainerName, info->pwszProvName, info->dwProvType, 0)) {
            err = "打开私钥容器失败（" + win_error_hex(GetLastError()) + "），请确认卡片已插入";
            return false;
        }
        HCRYPTKEY key = 0;
        HCRYPTHASH hash_obj = 0;
        bool ok = false;
        if (!CryptGetUserKey(prov, info->dwKeySpec, &key)) {
            err = "读取私钥失败（" + win_error_hex(GetLastError()) + "）";
        } else if (!CryptCreateHash(prov, capi_calg, 0, 0, &hash_obj)) {
            err = "初始化摘要失败（" + win_error_hex(GetLastError()) + "）";
        } else if (!CryptSetHashParam(hash_obj, HP_HASHVAL,
                                      reinterpret_cast<const BYTE *>(hash.data()), 0)) {
            err = "设置摘要失败（" + win_error_hex(GetLastError()) + "）";
        } else {
            DWORD sig_len = 0;
            if (!CryptSignHashW(hash_obj, info->dwKeySpec, nullptr, 0, nullptr, &sig_len) || sig_len == 0) {
                err = "智能卡签名失败（" + win_error_hex(GetLastError()) + "）";
            } else {
                signature.assign(sig_len, '\0');
                if (CryptSignHashW(hash_obj, info->dwKeySpec, nullptr, 0,
                                   reinterpret_cast<BYTE *>(&signature[0]), &sig_len)) {
                    signature.resize(sig_len);
                    // 传统 CryptoAPI 输出小端 RSA 签名，CMS 和自检均使用大端序。
                    if (personal_) std::reverse(signature.begin(), signature.end());
                    ok = true;
                } else {
                    err = "智能卡签名失败（" + win_error_hex(GetLastError()) + "）";
                }
            }
        }
        if (hash_obj) CryptDestroyHash(hash_obj);
        if (key) CryptDestroyKey(key);
        if (prov) CryptReleaseContext(prov, 0);
        return ok;
    }

private:
    bool ensure(std::string &err) {
        if (cert_ && store_) return true;
        reset();
        return initialize(err);
    }

    void reset() {
        if (cert_) {
            CertFreeCertificateContext(cert_);
            cert_ = nullptr;
        }
        if (store_) {
            CertCloseStore(store_, 0);
            store_ = nullptr;
        }
    }

    bool initialize(std::string &err) {
        store_ = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                               CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG, L"MY");
        if (!store_) {
            err = "无法打开当前用户证书存储：" + win_error_hex(GetLastError());
            return false;
        }
        std::vector<Candidate> candidates;
        for (PCCERT_CONTEXT current = CertEnumCertificatesInStore(store_, nullptr); current;
             current = CertEnumCertificatesInStore(store_, current)) {
            DWORD prop_size = 0;
            if (!CertGetCertificateContextProperty(current, CERT_KEY_PROV_INFO_PROP_ID, nullptr,
                                                   &prop_size) ||
                prop_size == 0) {
                continue;
            }
            Candidate item;
            item.cert = CertDuplicateCertificateContext(current);
            item.sha256 = cert_sha256(current);
            item.serial = cert_serial_hex(current);
            item.subject = cert_subject(current);
            candidates.push_back(std::move(item));
        }
        if (candidates.empty()) {
            err = "当前用户证书存储（个人）中没有带私钥的证书，请先安装智能卡驱动并导入证书";
            reset();
            return false;
        }
        int selected = -1;
        if (!filter_.empty()) {
            for (size_t i = 0; i < candidates.size(); i++) {
                if (to_lower(candidates[i].sha256) == filter_ ||
                    (!personal_ && to_lower(candidates[i].serial) == filter_)) {
                    selected = static_cast<int>(i);
                    break;
                }
            }
            if (selected < 0) {
                err = "未找到与 --cert 匹配的智能卡证书（SHA-256 / 序列号：" + filter_ + "）";
            }
        } else if (candidates.size() == 1) {
            selected = 0;
        } else {
            err = "找到多张带私钥的证书，请用 --cert <SHA-256 或序列号> 指定：\n";
            for (const auto &item : candidates) {
                err += "  " + item.subject + "  SHA-256=" + item.sha256 + "  序列号=" + item.serial + "\n";
            }
        }
        for (size_t i = 0; i < candidates.size(); i++) {
            if (static_cast<int>(i) == selected) {
                cert_ = candidates[i].cert;
            } else if (candidates[i].cert) {
                CertFreeCertificateContext(candidates[i].cert);
            }
        }
        if (!cert_) {
            reset();
            return false;
        }
        return true;
    }

    bool personal_ = false;
    std::string filter_;
    HCERTSTORE store_ = nullptr;
    PCCERT_CONTEXT cert_ = nullptr;
};

#else // !_WIN32

class CardSigner {
public:
    explicit CardSigner(std::string filter) : filter_(std::move(filter)) {}

    bool certificate(std::string &pem, std::vector<std::string> &chain, std::string &serial,
                     std::string &err) {
        (void)pem;
        (void)chain;
        (void)serial;
        err = "Linux 版暂不支持代理智能卡签名（需要 Windows 证书存储 / CNG）";
        return false;
    }

    bool sign(const std::string &algorithm, const std::string &hash, std::string &signature,
              std::string &err) {
        (void)algorithm;
        (void)hash;
        (void)signature;
        err = "Linux 版暂不支持代理智能卡签名（需要 Windows 证书存储 / CNG）";
        return false;
    }

private:
    std::string filter_;
};

#endif

// ---------------- HTTP / TLS ----------------

struct HttpRequest {
    std::string method;
    std::string path;
    std::map<std::string, std::string> headers;
    std::string body;
};

bool read_http_request(SSL *ssl, HttpRequest &request) {
    const size_t max_header = 32 * 1024;
    const size_t max_body = 4 * 1024 * 1024;
    std::string raw;
    char buffer[4096];
    size_t header_end = std::string::npos;
    while ((header_end = raw.find("\r\n\r\n")) == std::string::npos) {
        if (raw.size() > max_header) return false;
        const int n = SSL_read(ssl, buffer, static_cast<int>(sizeof(buffer)));
        if (n <= 0) return false;
        raw.append(buffer, static_cast<size_t>(n));
    }

    const std::string header_text = raw.substr(0, header_end);
    const size_t line_end = header_text.find("\r\n");
    const std::string first_line = line_end == std::string::npos ? header_text : header_text.substr(0, line_end);
    const size_t sp1 = first_line.find(' ');
    const size_t sp2 = sp1 == std::string::npos ? std::string::npos : first_line.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos) return false;
    request.method = first_line.substr(0, sp1);
    request.path = first_line.substr(sp1 + 1, sp2 - sp1 - 1);

    size_t pos = line_end == std::string::npos ? header_text.size() : line_end + 2;
    while (pos < header_text.size()) {
        const size_t next = header_text.find("\r\n", pos);
        const std::string line = next == std::string::npos ? header_text.substr(pos)
                                                           : header_text.substr(pos, next - pos);
        const size_t colon = line.find(':');
        if (colon != std::string::npos) {
            request.headers[to_lower(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
        }
        if (next == std::string::npos) break;
        pos = next + 2;
    }

    size_t content_length = 0;
    auto length_it = request.headers.find("content-length");
    if (length_it != request.headers.end() && !length_it->second.empty()) {
        char *tail = nullptr;
        const unsigned long long parsed = std::strtoull(length_it->second.c_str(), &tail, 10);
        if (!tail || *tail != '\0' || parsed > max_body) return false;
        content_length = static_cast<size_t>(parsed);
    }
    auto transfer_it = request.headers.find("transfer-encoding");
    const bool chunked = transfer_it != request.headers.end() &&
                         to_lower(transfer_it->second).find("chunked") != std::string::npos;
    if (chunked && content_length == 0) {
        std::string body;
        size_t chunk_pos = header_end + 4;
        for (;;) {
            size_t chunk_line_end = raw.find("\r\n", chunk_pos);
            while (chunk_line_end == std::string::npos) {
                if (raw.size() > max_body + max_header) return false;
                const int n = SSL_read(ssl, buffer, static_cast<int>(sizeof(buffer)));
                if (n <= 0) return false;
                raw.append(buffer, static_cast<size_t>(n));
                chunk_line_end = raw.find("\r\n", chunk_pos);
            }
            const std::string size_text = trim(raw.substr(chunk_pos, chunk_line_end - chunk_pos));
            char *tail = nullptr;
            const unsigned long long chunk_size = std::strtoull(size_text.c_str(), &tail, 16);
            if (size_text.empty() || !tail || *tail != '\0') return false;
            chunk_pos = chunk_line_end + 2;
            if (chunk_size == 0) break;
            if (body.size() + chunk_size > max_body) return false;
            while (raw.size() < chunk_pos + static_cast<size_t>(chunk_size) + 2) {
                const int n = SSL_read(ssl, buffer, static_cast<int>(sizeof(buffer)));
                if (n <= 0) return false;
                raw.append(buffer, static_cast<size_t>(n));
            }
            body.append(raw, chunk_pos, static_cast<size_t>(chunk_size));
            chunk_pos += static_cast<size_t>(chunk_size) + 2;
        }
        request.body = std::move(body);
        return true;
    }
    request.body = raw.substr(header_end + 4);
    while (request.body.size() < content_length) {
        const int n = SSL_read(ssl, buffer, static_cast<int>(sizeof(buffer)));
        if (n <= 0) return false;
        request.body.append(buffer, static_cast<size_t>(n));
    }
    if (request.body.size() > content_length) request.body.resize(content_length);
    return true;
}

bool ssl_write_all(SSL *ssl, const std::string &data) {
    size_t sent = 0;
    while (sent < data.size()) {
        const int n = SSL_write(ssl, data.data() + sent, static_cast<int>(data.size() - sent));
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

const char *status_text(int status) {
    switch (status) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 404: return "Not Found";
    case 500: return "Internal Server Error";
    default: return "Error";
    }
}

void send_json_response(SSL *ssl, int status, const std::string &body, const std::string &session_key,
                        bool sign_response) {
    std::string response = "HTTP/1.1 " + std::to_string(status) + " " + status_text(status) + "\r\n";
    response += "Content-Type: application/json; charset=utf-8\r\n";
    response += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    response += "Connection: close\r\n";
    if (sign_response && !session_key.empty()) {
        response += "x-cs-signature: " + hmac_hex(session_key, body) + "\r\n";
    }
    response += "\r\n";
    response += body;
    ssl_write_all(ssl, response);
}

struct ServerState {
    std::string private_key;
    std::string public_key_b64u;
    CardSigner card;
    std::map<std::string, long long> nonces;

    explicit ServerState(const ProxyIdentity &identity, const std::string &cert_filter)
        : private_key(identity.private_key), public_key_b64u(identity.public_key_base64url), card(cert_filter) {}
};

bool authenticate(const HttpRequest &request, ServerState &state, std::string &session_key,
                  std::string &err) {
    auto header = [&](const char *name) -> std::string {
        auto it = request.headers.find(name);
        return it == request.headers.end() ? std::string() : it->second;
    };
    const std::string peer_text = header("x-cs-public");
    const std::string timestamp = header("x-cs-timestamp");
    const std::string nonce = header("x-cs-nonce");
    const std::string signature = to_lower(header("x-cs-signature"));
    if (peer_text.empty() || timestamp.empty() || nonce.empty() || signature.empty()) {
        err = "缺少代理鉴权请求头";
        return false;
    }
    if (nonce.size() > 128) {
        err = "随机数格式不正确";
        return false;
    }
    std::string peer_public;
    if (!base64url_decode(peer_text, peer_public) || peer_public.size() != 32) {
        err = "X25519 公钥格式不正确";
        return false;
    }
    if (timestamp.empty() || timestamp.size() > 16 ||
        !std::all_of(timestamp.begin(), timestamp.end(),
                     [](unsigned char c) { return c >= '0' && c <= '9'; })) {
        err = "时间戳格式不正确";
        return false;
    }
    const long long ts = std::strtoll(timestamp.c_str(), nullptr, 10);
    const long long now = now_ms();
    if (ts > now + kTimestampWindowMs || now - ts > kTimestampWindowMs) {
        err = "请求时间戳超出允许范围";
        return false;
    }
    if (!x25519_derive_key(state.private_key, peer_public, session_key)) {
        err = "X25519 密钥协商失败";
        return false;
    }
    const std::string text =
        request.method + "\n" + request.path + "\n" + timestamp + "\n" + nonce + "\n" + request.body;
    const std::string expected = hmac_hex(session_key, text);
    if (!constant_time_equals(expected, signature)) {
        err = "请求签名校验失败";
        return false;
    }
    for (auto it = state.nonces.begin(); it != state.nonces.end();) {
        if (now - it->second > kTimestampWindowMs) it = state.nonces.erase(it);
        else ++it;
    }
    if (state.nonces.find(nonce) != state.nonces.end()) {
        err = "检测到重放请求";
        return false;
    }
    state.nonces[nonce] = now;
    return true;
}

std::string build_certificate_json(const std::string &pem, const std::vector<std::string> &chain,
                                   const std::string &serial) {
    Json root;
    root.type = Json::Type::Object;
    root.members.push_back({"ok", j_bool(true)});
    Json cert;
    cert.type = Json::Type::Object;
    cert.members.push_back({"pem", j_string(pem)});
    Json chain_json;
    chain_json.type = Json::Type::Array;
    for (const auto &item : chain) chain_json.items.push_back(j_string(item));
    cert.members.push_back({"chain", std::move(chain_json)});
    cert.members.push_back({"serial", j_string(serial)});
    root.members.push_back({"certificate", std::move(cert)});
    return root.dump();
}

bool handle_sign(const std::string &body, CardSigner &card, std::string &response, int &status) {
    Json request;
    std::string parse_error;
    if (!Json::parse(body, request, parse_error) || request.type != Json::Type::Object) {
        status = 400;
        response = error_json("请求不是合法 JSON");
        return false;
    }
    const std::string algorithm = request.get_string("algorithm");
    if (algorithm.empty()) {
        status = 400;
        response = error_json("缺少 algorithm");
        return false;
    }
    const Json *hashes = request.find("hashes");
    if (!hashes || hashes->type != Json::Type::Array || hashes->items.empty() || hashes->items.size() > 256) {
        status = 400;
        response = error_json("hashes 必须是非空数组");
        return false;
    }
    Json signatures;
    signatures.type = Json::Type::Array;
    for (const auto &item : hashes->items) {
        if (item.type != Json::Type::String) {
            status = 400;
            response = error_json("hashes 元素必须是十六进制字符串");
            return false;
        }
        std::string digest;
        if (!hex_decode(item.text, digest)) {
            status = 400;
            response = error_json("摘要不是合法十六进制");
            return false;
        }
        std::string signature;
        std::string err;
        if (!card.sign(algorithm, digest, signature, err)) {
            status = 500;
            response = error_json(err);
            return false;
        }
        signatures.items.push_back(j_string(to_hex(signature)));
    }
    Json root;
    root.type = Json::Type::Object;
    root.members.push_back({"ok", j_bool(true)});
    root.members.push_back({"signatures", std::move(signatures)});
    response = root.dump();
    status = 200;
    return true;
}

void handle_connection(SSL *ssl, ServerState &state) {
    HttpRequest request;
    if (!read_http_request(ssl, request)) {
        send_json_response(ssl, 400, error_json("请求格式不正确"), std::string(), false);
        return;
    }
    std::string session_key;
    std::string auth_error;
    if (!authenticate(request, state, session_key, auth_error)) {
        send_json_response(ssl, 401, error_json(auth_error), std::string(), false);
        return;
    }

    int status = 200;
    std::string body;
    if (request.method == "GET" && request.path == "/certificate") {
        std::string pem;
        std::vector<std::string> chain;
        std::string serial;
        std::string err;
        if (state.card.certificate(pem, chain, serial, err)) {
            body = build_certificate_json(pem, chain, serial);
        } else {
            status = 500;
            body = error_json(err);
        }
    } else if (request.method == "POST" && request.path == "/sign") {
        handle_sign(request.body, state.card, body, status);
    } else {
        status = 404;
        body = error_json("未知接口：" + request.method + " " + request.path);
    }
    send_json_response(ssl, status, body, session_key, true);
}

} // namespace

bool personal_certificate(const std::string &fingerprint, RemoteCertificate &out, std::string &err,
                          const std::string &algorithm, const std::string &digest_hex, std::string *signature_hex,
                          bool allow_expired) {
#ifdef _WIN32
    if (!looks_like_hex(fingerprint, 64)) {
        err = "请选择有效的个人证书";
        return false;
    }
    CardSigner signer(fingerprint);
    if (!signer.select_personal(err, allow_expired)) return false;
    out.kind = "x509";
    out.fingerprint256 = fingerprint;
    if (!signature_hex) return signer.certificate(out.pem, out.chain, out.serial, err);
    const auto bytes = from_hex(digest_hex);
    std::string signature;
    if (!signer.sign(algorithm, std::string(bytes.begin(), bytes.end()), signature, err)) return false;
    *signature_hex = to_hex(signature);
    return true;
#else
    err = "仅 Windows 支持个人证书库";
    return false;
#endif
}

bool proxy_load_or_create_identity(ProxyIdentity &out, std::string &err) {
    err.clear();
    const std::string path = identity_path();
    std::string encoded;
    if (file_exists(path)) {
        if (!read_file(path, encoded, err)) return false;
        encoded = trim(encoded);
    }
    std::string priv;
    if (encoded.empty() || !base64url_decode(encoded, priv) || priv.size() != 32) {
        unsigned char random[32];
        if (RAND_bytes(random, sizeof(random)) != 1) {
            err = "生成 X25519 私钥失败";
            return false;
        }
        priv.assign(reinterpret_cast<char *>(random), sizeof(random));
        if (!make_dirs(dir_name(path))) {
            err = "无法创建配置目录：" + dir_name(path);
            return false;
        }
        if (!write_private_file(path, base64url_encode(priv) + "\n", err)) return false;
    }
    std::string pub;
    if (!x25519_public_from_private(priv, pub)) {
        err = "推导 X25519 公钥失败";
        return false;
    }
    out.private_key = priv;
    out.public_key = pub;
    out.public_key_base64url = base64url_encode(pub);
    return true;
}

int run_proxy_server(const ProxyServerOptions &options, std::string &err) {
    err.clear();
    if (options.port <= 0 || options.port > 65535) {
        err = "端口号必须在 1-65535 之间";
        return 1;
    }
    ProxyIdentity identity;
    if (!proxy_load_or_create_identity(identity, err)) return 1;

    const std::string cert_path =
        options.tls_cert_path.empty() ? join_path(config_dir(), "proxy_tls_cert.pem") : options.tls_cert_path;
    const std::string key_path =
        options.tls_key_path.empty() ? join_path(config_dir(), "proxy_tls_key.pem") : options.tls_key_path;
    if (!ensure_tls_certificate(cert_path, key_path, err)) return 1;

#if defined(_WIN32)
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        err = "Winsock 初始化失败";
        return 1;
    }
#endif

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        err = "创建 TLS 上下文失败";
        return 1;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_path.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        err = "加载 TLS 证书或私钥失败：" + cert_path;
        SSL_CTX_free(ctx);
        return 1;
    }

    sockaddr_in address;
    std::memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<unsigned short>(options.port));
    bool bind_address_ok = true;
    if (options.bind == "localhost") {
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else if (options.bind.empty() || options.bind == "*") {
        address.sin_addr.s_addr = htonl(INADDR_ANY);
    } else {
#if defined(_WIN32)
        bind_address_ok = InetPtonA(AF_INET, options.bind.c_str(), &address.sin_addr) == 1;
#else
        bind_address_ok = inet_pton(AF_INET, options.bind.c_str(), &address.sin_addr) == 1;
#endif
    }
    if (!bind_address_ok) {
        err = "监听地址不合法：" + options.bind;
        SSL_CTX_free(ctx);
        return 1;
    }
#if defined(_WIN32)
    using socket_handle = SOCKET;
    const socket_handle invalid_socket = INVALID_SOCKET;
#else
    using socket_handle = int;
    const socket_handle invalid_socket = -1;
#endif
    socket_handle listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener == invalid_socket) {
        err = "创建监听套接字失败";
        SSL_CTX_free(ctx);
        return 1;
    }
    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&reuse),
               static_cast<int>(sizeof(reuse)));
    if (bind(listener, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0 || listen(listener, 8) != 0) {
        err = "监听 " + options.bind + ":" + std::to_string(options.port) + " 失败（端口可能被占用）";
        SSL_CTX_free(ctx);
#if defined(_WIN32)
        closesocket(listener);
#else
        close(listener);
#endif
        return 1;
    }

    ServerState state(identity, options.cert_filter);
    std::printf("CertumSigner 代理签名服务已启动\n");
    std::printf("监听地址   : https://%s:%d\n", options.bind.c_str(), options.port);
    std::printf("X25519 公钥: %s\n", identity.public_key_base64url.c_str());
    std::printf("TLS 证书   : %s\n", cert_path.c_str());
    std::printf("证书筛选   : %s\n", options.cert_filter.empty() ? "自动（仅一张可用证书时）" : options.cert_filter.c_str());
    std::printf("后台“API 公钥”请填写上面的 43 位 X25519 公钥；按 Ctrl+C 停止服务。\n");
    std::fflush(stdout);

    for (;;) {
        sockaddr_in peer;
        std::memset(&peer, 0, sizeof(peer));
#if defined(_WIN32)
        int peer_len = static_cast<int>(sizeof(peer));
#else
        socklen_t peer_len = sizeof(peer);
#endif
        socket_handle client = accept(listener, reinterpret_cast<sockaddr *>(&peer), &peer_len);
        if (client == invalid_socket) break;
        SSL *ssl = SSL_new(ctx);
        if (ssl) {
            SSL_set_fd(ssl, static_cast<int>(client));
            if (SSL_accept(ssl) == 1) {
                handle_connection(ssl, state);
                SSL_shutdown(ssl);
            }
            SSL_free(ssl);
        }
#if defined(_WIN32)
        closesocket(client);
#else
        close(client);
#endif
        std::fflush(stdout);
    }
    err = "监听套接字已关闭";
#if defined(_WIN32)
    closesocket(listener);
    WSACleanup();
#else
    close(listener);
#endif
    SSL_CTX_free(ctx);
    return 1;
}

} // namespace cs
