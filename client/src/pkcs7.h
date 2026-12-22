#pragma once
// 组装 Authenticode 的 PKCS#7 SignedData（签名由云端返回，私钥不在本机）。
#include <string>
#include <vector>

namespace cs {

struct CertificateBlob {
    std::string der;
    std::string issuer_der;  // Name（RDNSequence）的 DER
    std::string serial_der;  // INTEGER 的 DER
    std::string subject;
    std::string not_after;
    std::string fingerprint_sha256;
};

bool load_certificate(const std::string &pem, CertificateBlob &out, std::string &err);

/** 把多张 PEM 证书解析成 DER 列表（失败的直接跳过） */
std::vector<std::string> load_certificate_chain(const std::vector<std::string> &pems);

/** 需要签名的 authenticatedAttributes（0x31 SET OF 编码，签名输入就是它） */
std::string build_signed_attributes(const std::string &content, const std::string &algorithm);

std::string hash_bytes(const std::string &data, const std::string &algorithm);

struct Pkcs7Request {
    std::string content;   // SpcIndirectDataContent
    CertificateBlob certificate;
    std::vector<std::string> chain_der;
    std::string algorithm = "sha256"; // sha1 | sha256 | sha384 | sha512
    std::string signature;        // RSA PKCS#1 v1.5 原始签名
    std::string timestamp_token;  // 可选的 RFC3161 TimeStampToken（DER）
    /**
     * 嵌套签名（SPC_NESTED_SIGNATURE）：每种额外摘要算法各是一整个 ContentInfo，
     * 放进本签名 SignerInfo 的未认证属性里。Windows 只认证书表里的第一条记录，
     * 多算法必须这么放，不能在同一张证书表里并排写多条 WIN_CERTIFICATE。
     */
    std::vector<std::string> nested;
};

std::string build_pkcs7(const Pkcs7Request &request, std::string &err);

/** 通用 CMS SignedData（RFC 5652，id-data 内容）参数：用于 JAR 的 .RSA 签名块 */
struct CmsRequest {
    std::string content;        // eContent（JAR 的 .SF 字节；detached 时可为空）
    std::string signed_attrs;   // 由 build_data_signed_attributes 生成的 SET OF DER（签名输入）
    CertificateBlob certificate;
    std::vector<std::string> chain_der;
    std::string algorithm = "sha256";
    std::string signature;
    std::string timestamp_token;  // 可选 CMS 时间戳（RFC3161 TimeStampToken DER）
    /** detached=true 时不含 eContent（PDF / .p7s / .ko 用） */
    bool detached = false;
    /** omit_signed_attrs=true 时不带 authenticatedAttributes（内核模块签名 / OpenSSL CMS_NOATTR） */
    bool omit_signed_attrs = false;
    /** include_certs=false 时不写入证书（内核模块签名 / OpenSSL CMS_NOCERTS） */
    bool include_certs = true;
};

/** 生成 id-data 的 authenticatedAttributes（contentType=id-data + messageDigest），与 Worker 端编码一致 */
std::string build_data_signed_attributes(const std::string &content, const std::string &algorithm);

/** 用已算好的摘要生成 id-data 的 authenticatedAttributes（PDF 分片摘要 / 大文件避免二次拷贝） */
std::string build_data_signed_attributes_from_digest(const std::string &digest, const std::string &algorithm);

/** 组装通用 CMS PKCS#7 SignedData（eContent 内嵌 content，如 JAR 的 .SF；detached 时省略 eContent） */
std::string build_cms_pkcs7(const CmsRequest &request, std::string &err);

/** 验证 CMS 签名：p7s 可为 DER 或 PEM；content 是 detached 模式的被签内容 */
bool verify_cms_detached(const std::string &p7s, const std::string &content, const std::string &algorithm,
                         std::string &summary, std::string &err);

/** 从 X.509 证书 DER 提取 SubjectPublicKeyInfo DER（APK v2/v3 签名块用） */
std::string certificate_spki_der(const std::string &cert_der, std::string &err);

/** 自检：用证书公钥验证签名确实对应这段 authenticatedAttributes */
bool verify_signature(const std::string &cert_der, const std::string &signed_attributes,
                      const std::string &algorithm, const std::string &signature, std::string &err);

} // namespace cs
