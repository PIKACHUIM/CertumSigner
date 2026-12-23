#pragma once
// JAR 签名（JAR Signing and Verification Schema，v1）：
// 生成 MANIFEST.MF / CERT.SF，交给云端签 signedAttributes，再组装 CERT.RSA 并重写归档。
#include <string>

namespace cs {
namespace jar {

struct Prepared {
    std::string manifest;      // 新的 META-INF/MANIFEST.MF 字节
    std::string sf;            // 新的 META-INF/CERT.SF 字节
    std::string signed_attrs;  // 待签的 authenticatedAttributes（DER SET OF，含 tag 0x31）
    std::string digest_hex;    // 所选算法(signed_attrs) 十六进制，提交服务端核对
};

/**
 * 读取原始 JAR，按条目解压内容生成 MANIFEST.MF 与 CERT.SF。
 * algorithm 为 sha1 / sha256 / sha384 / sha512；旧的 META-INF 签名相关条目会被忽略并替换。
 */
bool prepare(const std::string &path, Prepared &out, std::string &err, const std::string &algorithm = "sha256");

/**
 * 用云端返回的 PKCS#7（CMS SignedData，eContent 为 .SF）重写 JAR：
 * 写入 META-INF/MANIFEST.MF、META-INF/CERT.SF、META-INF/CERT.RSA。
 */
bool write_signed(const std::string &path, const Prepared &prepared, const std::string &pkcs7_der,
                  std::string &err);

/** 文件里是否已有 META-INF 签名条目（MANIFEST.MF 单独存在不算） */
bool has_signature(const std::string &path);

} // namespace jar
} // namespace cs
