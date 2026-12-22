#pragma once
// Windows 目录文件（.cat）：解析现有目录的 CTL 内容，按 Authenticode 目录签名规则
// 生成签名属性并组装 PKCS#7 SignedData。
#include <string>
#include <vector>

namespace cs {
namespace catalog {

const char *kCatalogListOid();
const char *kCatalogListLegacyOid();

struct Catalog {
    /** 原目录 ContentInfo 里的 eContentType（通常是 1.3.6.1.4.1.311.10.1） */
    std::string content_type_oid;
    /** 完整 CTL SEQUENCE 的 DER 字节 */
    std::string ctl;
    /** 原目录是否已带签名者 */
    bool has_signers = false;
};

/** 解析 .cat 文件（PKCS#7 SignedData，eContent 直接是 CTL） */
bool parse(const std::string &data, Catalog &out, std::string &err);

/** 文件是否已有目录签名者 */
bool has_signature(const std::string &data);

/**
 * 目录签名 authenticatedAttributes（SET OF）：
 * contentType + messageDigest + SpcSpOpusInfo；messageDigest 对 CTL 的内容字节求摘要
 * （与 Authenticode 的 SpcIndirectDataContent 相同，不含外层 SEQUENCE 头）。
 */
std::string build_signed_attributes(const std::string &ctl_der, const std::string &content_type_oid,
                                    const std::string &algorithm);

/** 用云端返回的 RSA 签名组装带签名的 .cat（DER） */
std::string build_signed(const Catalog &catalog, const std::string &signed_attrs, const std::string &cert_der,
                         const std::string &issuer_der, const std::string &serial_der,
                         const std::vector<std::string> &chain_der, const std::string &algorithm,
                         const std::string &signature, const std::string &timestamp_token, std::string &err);

/** 校验 .cat 目录签名（核对 CTL 摘要与签名，返回签名者摘要） */
bool verify(const std::string &data, std::string &summary, std::string &err);

} // namespace catalog
} // namespace cs
