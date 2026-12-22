#include "pkcs7.h"

#include "der.h"
#include "digest.h"
#include "util.h"

#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>

namespace cs {

namespace {

const char *kSignedDataOid = "1.2.840.113549.1.7.2";
const char *kDataOid = "1.2.840.113549.1.7.1";
const char *kSpcIndirectDataOid = "1.3.6.1.4.1.311.2.1.4";
const char *kContentTypeOid = "1.2.840.113549.1.9.3";
const char *kMessageDigestOid = "1.2.840.113549.1.9.4";
const char *kRsaEncryptionOid = "1.2.840.113549.1.1.1";
const char *kTimestampOid = "1.3.6.1.4.1.311.3.3.1";
const char *kNestedSignatureOid = "1.3.6.1.4.1.311.2.4.1";
const char *kCmsTimestampOid = "1.2.840.113549.1.9.16.2.14";

std::string bio_to_string(BIO *bio) {
    char *data = nullptr;
    long length = BIO_get_mem_data(bio, &data);
    if (!data || length <= 0) return {};
    return std::string(data, static_cast<size_t>(length));
}

std::string attribute(const char *oid, const std::string &value) {
    return der::sequence(der::oid(oid) + der::set(value));
}

const EVP_MD *md_for(const std::string &algorithm) {
    const std::string name = digest::normalize(algorithm);
    if (name == "sha1") return EVP_sha1();
    if (name == "sha256") return EVP_sha256();
    if (name == "sha384") return EVP_sha384();
    if (name == "sha512") return EVP_sha512();
    return nullptr;
}

/** 接受 DER 或 PEM（OpenSSL 3.5 不再提供 PEM_read_bio_CMS，这里自己剥掉 armor） */
std::string decode_cms_input(const std::string &input) {
    const size_t begin = input.find("-----BEGIN");
    if (begin == std::string::npos) return input;
    const size_t head_end = input.find('\n', begin);
    if (head_end == std::string::npos) return {};
    const size_t end = input.find("-----END", head_end);
    if (end == std::string::npos) return {};
    std::string body;
    for (size_t i = head_end + 1; i < end; i++) {
        const char c = input[i];
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        body.push_back(c);
    }
    std::vector<uint8_t> bytes = base64_decode(body);
    if (bytes.empty()) return {};
    return std::string(reinterpret_cast<const char *>(bytes.data()), bytes.size());
}

} // namespace

std::string hash_bytes(const std::string &data, const std::string &algorithm) {
    const EVP_MD *md = md_for(algorithm);
    if (!md) return {};
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    if (EVP_Digest(data.data(), data.size(), digest, &length, md, nullptr) != 1) return {};
    return std::string(reinterpret_cast<char *>(digest), length);
}

bool load_certificate(const std::string &pem, CertificateBlob &out, std::string &err) {
    out = CertificateBlob();

    BIO *bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    if (!bio) {
        err = "无法读取证书 PEM";
        return false;
    }
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!cert) {
        err = "PEM 解析失败：不是合法的 X.509 证书";
        return false;
    }

    bool ok = true;
    unsigned char *buffer = nullptr;

    int length = i2d_X509(cert, &buffer);
    if (length > 0) {
        out.der.assign(reinterpret_cast<char *>(buffer), static_cast<size_t>(length));
    } else {
        ok = false;
    }
    OPENSSL_free(buffer);
    buffer = nullptr;

    length = i2d_X509_NAME(X509_get_issuer_name(cert), &buffer);
    if (length > 0) {
        out.issuer_der.assign(reinterpret_cast<char *>(buffer), static_cast<size_t>(length));
    } else {
        ok = false;
    }
    OPENSSL_free(buffer);
    buffer = nullptr;

    length = i2d_ASN1_INTEGER(X509_get_serialNumber(cert), &buffer);
    if (length > 0) {
        out.serial_der.assign(reinterpret_cast<char *>(buffer), static_cast<size_t>(length));
    } else {
        ok = false;
    }
    OPENSSL_free(buffer);
    buffer = nullptr;

    BIO *text = BIO_new(BIO_s_mem());
    if (text) {
        X509_NAME_print_ex(text, X509_get_subject_name(cert), 0, XN_FLAG_ONELINE);
        out.subject = bio_to_string(text);
        BIO_free(text);
    }

    text = BIO_new(BIO_s_mem());
    if (text) {
        ASN1_TIME_print(text, X509_get0_notAfter(cert));
        out.not_after = bio_to_string(text);
        BIO_free(text);
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_length = 0;
    if (X509_digest(cert, EVP_sha256(), digest, &digest_length) == 1) {
        out.fingerprint_sha256 = to_hex(digest, digest_length);
    }

    X509_free(cert);
    if (!ok) {
        err = "证书字段提取失败";
        return false;
    }
    return true;
}

std::vector<std::string> load_certificate_chain(const std::vector<std::string> &pems) {
    std::vector<std::string> out;
    for (const auto &pem : pems) {
        CertificateBlob blob;
        std::string err;
        if (load_certificate(pem, blob, err) && !blob.der.empty()) {
            out.push_back(blob.der);
        }
    }
    return out;
}

std::string build_signed_attributes(const std::string &content, const std::string &algorithm) {
    // messageDigest 是对 SpcIndirectDataContent 的内容字节求摘要（不含外层 SEQUENCE 头）
    std::string content_body;
    if (!der::content_octets(content, content_body)) {
        // 结构自检会在 build_pkcs7 里再做一次；这里失败说明调用方传错了
        content_body = content;
    }
    const std::string content_digest = hash_bytes(content_body, algorithm);

    std::string content_type = attribute(kContentTypeOid, der::oid(kSpcIndirectDataOid));
    std::string message_digest = attribute(kMessageDigestOid, der::octet_string(content_digest));

    // SET OF 必须按 DER 字节序排序；这里只有两个属性，比较后交换即可
    if (content_type > message_digest) std::swap(content_type, message_digest);

    return der::set(content_type + message_digest);
}

std::string build_pkcs7(const Pkcs7Request &request, std::string &err) {
    err.clear();
    if (request.certificate.der.empty()) {
        err = "缺少签名证书";
        return {};
    }
    if (request.signature.empty()) {
        err = "缺少云端签名";
        return {};
    }
    if (request.certificate.issuer_der.empty() || request.certificate.serial_der.empty()) {
        err = "证书缺少 issuer / serial";
        return {};
    }

    const char *digest_oid = digest::oid(request.algorithm);
    if (!digest_oid) {
        err = "不支持的摘要算法：" + request.algorithm;
        return {};
    }

    const std::string attrs = build_signed_attributes(request.content, request.algorithm);
    std::string attrs_implicit = attrs;
    // 在 SignerInfo 里 authenticatedAttributes 是 [0] IMPLICIT，内容与 SET 完全一致
    attrs_implicit[0] = static_cast<char>(0xA0);

    // 未认证属性：[1] IMPLICIT SET OF Attribute —— 时间戳 + 嵌套签名
    std::vector<std::string> unsigned_items;
    if (!request.timestamp_token.empty()) {
        unsigned_items.push_back(attribute(kTimestampOid, request.timestamp_token));
    }
    if (!request.nested.empty()) {
        std::string nested;
        for (const auto &item : request.nested) nested += item;
        // 属性值本身是 SET OF ContentInfo
        unsigned_items.push_back(attribute(kNestedSignatureOid, nested));
    }
    if (unsigned_items.size() == 2 && unsigned_items[0] > unsigned_items[1]) {
        std::swap(unsigned_items[0], unsigned_items[1]);
    }
    std::string unsigned_attrs;
    if (!unsigned_items.empty()) {
        std::string body;
        for (const auto &item : unsigned_items) body += item;
        unsigned_attrs = der::context(1, body);
    }

    // IssuerAndSerialNumber
    std::string issuer_and_serial = der::sequence(request.certificate.issuer_der + request.certificate.serial_der);

    std::string signer_info = der::sequence(
        der::integer(1) + issuer_and_serial + der::algorithm_identifier(digest_oid) +
        attrs_implicit + der::algorithm_identifier(kRsaEncryptionOid) +
        der::octet_string(request.signature) + unsigned_attrs);

    // 证书集合：[0] IMPLICIT SET OF Certificate
    std::string certificates = request.certificate.der;
    for (const auto &chain : request.chain_der) {
        if (!chain.empty() && chain != request.certificate.der) certificates += chain;
    }
    std::string certificate_set = der::context(0, certificates);

    // eContentType 是 SPC_INDIRECT_DATA，eContent 是 SpcIndirectDataContent 本身（不是 OCTET STRING）
    std::string encapsulated = der::sequence(der::oid(kSpcIndirectDataOid) + der::context(0, request.content));

    std::string signed_data = der::sequence(
        der::integer(1) + der::set(der::algorithm_identifier(digest_oid)) + encapsulated +
        certificate_set + der::set(signer_info));

    std::string content_info = der::sequence(der::oid(kSignedDataOid) + der::context(0, signed_data));

    if (!der::is_complete_element(content_info)) {
        err = "生成的 PKCS#7 结构长度不一致";
        return {};
    }
    return content_info;
}

std::string build_data_signed_attributes(const std::string &content, const std::string &algorithm) {
    const std::string content_digest = hash_bytes(content, algorithm);
    if (content_digest.empty()) return {};
    return build_data_signed_attributes_from_digest(content_digest, algorithm);
}

std::string build_data_signed_attributes_from_digest(const std::string &digest, const std::string &algorithm) {
    if (digest.empty() || digest.size() != digest::byte_length(algorithm)) return {};
    std::string content_type = attribute(kContentTypeOid, der::oid(kDataOid));
    std::string message_digest = attribute(kMessageDigestOid, der::octet_string(digest));

    // SET OF 必须按 DER 字节序排序（与 Worker 端 buildJarSignedAttrsDigest 一致）
    if (content_type > message_digest) std::swap(content_type, message_digest);
    return der::set(content_type + message_digest);
}

std::string build_cms_pkcs7(const CmsRequest &request, std::string &err) {
    err.clear();
    if (request.certificate.der.empty()) {
        err = "缺少签名证书";
        return {};
    }
    if (request.signature.empty()) {
        err = "缺少云端签名";
        return {};
    }
    if (request.certificate.issuer_der.empty() || request.certificate.serial_der.empty()) {
        err = "证书缺少 issuer / serial";
        return {};
    }
    const char *digest_oid = digest::oid(request.algorithm);
    if (!digest_oid) {
        err = "不支持的摘要算法：" + request.algorithm;
        return {};
    }
    if (!request.omit_signed_attrs && request.signed_attrs.empty()) {
        err = "缺少 authenticatedAttributes";
        return {};
    }

    std::string attrs_implicit;
    if (!request.omit_signed_attrs) {
        attrs_implicit = request.signed_attrs;
        // SignerInfo 里的 authenticatedAttributes 是 [0] IMPLICIT，内容与 SET 完全一致
        attrs_implicit[0] = static_cast<char>(0xA0);
    }

    std::string unsigned_attrs;
    if (!request.timestamp_token.empty()) {
        unsigned_attrs = der::context(1, attribute(kCmsTimestampOid, request.timestamp_token));
    }

    std::string issuer_and_serial = der::sequence(request.certificate.issuer_der + request.certificate.serial_der);

    std::string signer_info = der::sequence(
        der::integer(1) + issuer_and_serial + der::algorithm_identifier(digest_oid) + attrs_implicit +
        der::algorithm_identifier(kRsaEncryptionOid) + der::octet_string(request.signature) + unsigned_attrs);

    std::string certificate_set;
    if (request.include_certs) {
        std::string certificates = request.certificate.der;
        for (const auto &chain : request.chain_der) {
            if (!chain.empty() && chain != request.certificate.der) certificates += chain;
        }
        certificate_set = der::context(0, certificates);
    }

    std::string encapsulated;
    if (request.detached) {
        encapsulated = der::sequence(der::oid(kDataOid));
    } else {
        // 通用 CMS：eContentType 是 id-data，eContent 是 OCTET STRING 包装的 .SF 内容
        encapsulated =
            der::sequence(der::oid(kDataOid) + der::context(0, der::octet_string(request.content)));
    }

    std::string signed_data = der::sequence(
        der::integer(1) + der::set(der::algorithm_identifier(digest_oid)) + encapsulated + certificate_set +
        der::set(signer_info));

    std::string content_info = der::sequence(der::oid(kSignedDataOid) + der::context(0, signed_data));
    if (!der::is_complete_element(content_info)) {
        err = "生成的 PKCS#7 结构长度不一致";
        return {};
    }
    return content_info;
}

bool verify_cms_detached(const std::string &p7s, const std::string &content, const std::string &algorithm,
                         std::string &summary, std::string &err) {
    err.clear();
    summary.clear();
    if (p7s.empty()) {
        err = "签名数据为空";
        return false;
    }
    const std::string raw = decode_cms_input(p7s);
    if (raw.empty()) {
        err = "无法解析 CMS/PKCS#7 签名";
        return false;
    }
    const unsigned char *cursor = reinterpret_cast<const unsigned char *>(raw.data());
    CMS_ContentInfo *cms = d2i_CMS_ContentInfo(nullptr, &cursor, static_cast<long>(raw.size()));
    if (!cms) {
        err = "无法解析 CMS/PKCS#7 签名";
        return false;
    }
    const EVP_MD *md = md_for(algorithm);
    if (!md) {
        CMS_ContentInfo_free(cms);
        err = "不支持的摘要算法：" + algorithm;
        return false;
    }
    BIO *data = BIO_new_mem_buf(content.data(), static_cast<int>(content.size()));
    if (!data) {
        CMS_ContentInfo_free(cms);
        err = "无法读取被签内容";
        return false;
    }
    STACK_OF(X509) *signers = nullptr;
    unsigned int flags = CMS_BINARY | CMS_NO_SIGNER_CERT_VERIFY;
    int ok = CMS_verify(cms, nullptr, nullptr, data, nullptr, flags);
    BIO_free(data);
    if (ok != 1) {
        CMS_ContentInfo_free(cms);
        err = "CMS 签名校验失败（摘要或签名不匹配）";
        return false;
    }
    signers = CMS_get0_signers(cms);
    if (signers && sk_X509_num(signers) > 0) {
        X509 *cert = sk_X509_value(signers, 0);
        BIO *out = BIO_new(BIO_s_mem());
        if (out) {
            X509_NAME_print_ex(out, X509_get_subject_name(cert), 0, XN_FLAG_ONELINE);
            char *text_data = nullptr;
            long length = BIO_get_mem_data(out, &text_data);
            if (text_data && length > 0) summary = "签名者：" + std::string(text_data, static_cast<size_t>(length));
            BIO_free(out);
        }
        sk_X509_free(signers);
    }
    CMS_ContentInfo_free(cms);
    return true;
}

std::string certificate_spki_der(const std::string &cert_der, std::string &err) {
    err.clear();
    const unsigned char *cursor = reinterpret_cast<const unsigned char *>(cert_der.data());
    X509 *cert = d2i_X509(nullptr, &cursor, static_cast<long>(cert_der.size()));
    if (!cert) {
        err = "无法解析证书 DER";
        return {};
    }
    EVP_PKEY *key = X509_get0_pubkey(cert);
    if (!key) {
        err = "证书没有可用的公钥";
        X509_free(cert);
        return {};
    }
    unsigned char *buffer = nullptr;
    const int length = i2d_PUBKEY(key, &buffer);
    std::string out;
    if (length > 0) {
        out.assign(reinterpret_cast<char *>(buffer), static_cast<size_t>(length));
    } else {
        err = "提取公钥 SubjectPublicKeyInfo 失败";
    }
    OPENSSL_free(buffer);
    X509_free(cert);
    return out;
}

bool verify_signature(const std::string &cert_der, const std::string &signed_attributes,
                      const std::string &algorithm, const std::string &signature, std::string &err) {
    const unsigned char *cursor = reinterpret_cast<const unsigned char *>(cert_der.data());
    X509 *cert = d2i_X509(nullptr, &cursor, static_cast<long>(cert_der.size()));
    if (!cert) {
        err = "自检失败：无法解析证书 DER";
        return false;
    }

    bool ok = false;
    EVP_PKEY *key = X509_get0_pubkey(cert);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    const EVP_MD *md = md_for(algorithm);
    if (key && ctx && md) {
        if (EVP_DigestVerifyInit(ctx, nullptr, md, nullptr, key) == 1) {
            int rc = EVP_DigestVerify(ctx, reinterpret_cast<const unsigned char *>(signature.data()),
                                      signature.size(),
                                      reinterpret_cast<const unsigned char *>(signed_attributes.data()),
                                      signed_attributes.size());
            ok = rc == 1;
            if (!ok) err = "自检失败：云端签名与证书/摘要不匹配";
        } else {
            err = "自检失败：无法初始化验签";
        }
    } else {
        err = md ? "自检失败：证书没有可用的公钥" : "自检失败：不支持的摘要算法 " + algorithm;
    }

    if (ctx) EVP_MD_CTX_free(ctx);
    X509_free(cert);
    return ok;
}

} // namespace cs
