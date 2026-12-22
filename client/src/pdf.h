#pragma once
// PDF 原生签名：增量更新追加签名域与 /ByteRange，签名值用 CMS detached 填入 /Contents。
#include <cstddef>
#include <string>

namespace cs {
namespace pdf {

struct Plan {
    std::string original;
    /** 已追加签名域/占位签名/新 xref 的完整 PDF 字节（/Contents 为全 0 占位） */
    std::string prepared;
    /** /ByteRange 第一段结束偏移 = '<' 的位置 */
    size_t content_open = 0;
    /** '>' 的位置（签名覆盖的区间为 [0, content_open) + [content_close + 1, end)） */
    size_t content_close = 0;
    /** <> 内十六进制字符数（偶数，对应占位字节数） */
    size_t content_hex_len = 0;
};

/** 准备待签 PDF；失败时给出明确原因（例如加密 PDF / Catalog 在对象流中） */
bool prepare(const std::string &original, Plan &out, std::string &err);

/** 把 CMS/PKCS#7 DER 以十六进制填入占位 /Contents（尾部补 0），返回最终 PDF 字节 */
bool embed(const Plan &plan, const std::string &cms_der, std::string &out, std::string &err);

bool has_signature(const std::string &data);

/** 校验最后一个 /ByteRange 对应的 CMS 签名（不校验证书链） */
bool verify_last_signature(const std::string &data, std::string &summary, std::string &err);

} // namespace pdf
} // namespace cs
