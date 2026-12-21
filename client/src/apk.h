#pragma once
// APK Signature Scheme v2 / v3 签名（不含 v1 JAR 签名）。
// 流程：计算 1 MB 分块内容摘要 → 构造 signedData → 云端签 SHA-256(signedData) → 组装 APK Signing Block。
#include <string>
#include <vector>

namespace cs {
namespace apk {

struct SchemePlan {
    std::string scheme;      // "v2" / "v3"
    std::string signed_data; // signedData 原始字节（同时是签名输入内容）
    std::string digest_hex;  // SHA-256(signed_data) 十六进制
};

struct Prepared {
    /** 固定顺序：v2、v3 */
    std::vector<SchemePlan> plans;
    std::string public_key_spki;  // 签名证书公钥的 SubjectPublicKeyInfo DER
};

/** 读取 APK，计算分块内容摘要并构造 v2、v3 的 signedData（固定 RSA PKCS#1 v1.5 + SHA-256） */
bool prepare(const std::string &path, const std::string &cert_der, Prepared &out, std::string &err);

/** 用云端返回的签名（与 plans 顺序对应）组装 APK Signing Block 并写回 APK */
bool write_signed(const std::string &path, const Prepared &prepared, const std::vector<std::string> &signatures,
                  std::string &err);

/** 文件里是否已有 APK Signing Block */
bool has_signature(const std::string &path);

} // namespace apk
} // namespace cs
