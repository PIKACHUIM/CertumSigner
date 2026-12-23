#pragma once
// Office Open XML（DOCX / XLSX / PPTX）OPC 数字签名：
// 生成符合 ECMA-376 / OPC 的 XML-DSig 签名部件与关系，并支持本地校验。
#include <string>
#include <vector>

namespace cs {
namespace ooxml {

struct Prepared {
    /** 规范化后的 SignedInfo XML（UTF-8），SHA-256 摘要被 Worker 签名 */
    std::string signed_info;
    /** SHA-256(signed_info) 十六进制，提交云端签名 */
    std::string digest_hex;
    /** 以下为打包所需的中间结果 */
    std::string signed_info_xml;
    std::string object_xml;
    std::string content_types_xml;
    std::string root_rels_xml;
    std::string origin_rels_xml;
};

/** 解析 OPC 包，准备签名清单与 SignedInfo（使用当前时间作为签名时间） */
bool prepare(const std::string &path, Prepared &out, std::string &err, const std::string &algorithm = "sha256");

/** 写入签名部件并重写 ZIP 包；signature 是 SHA-256(signed_info) 的 RSA PKCS#1 原始签名 */
bool write_signed(const std::string &path, const Prepared &prepared, const std::string &signature,
                  const std::string &cert_der, const std::vector<std::string> &chain_der, std::string &err);

/** 文件里是否已有 Office 数字签名 */
bool has_signature(const std::string &path);

/** 校验包内签名（支持 OPC XML 签名与关系变换），返回摘要信息 */
bool verify(const std::string &path, std::string &summary, std::string &err);

} // namespace ooxml
} // namespace cs
