#pragma once
// Linux 内核模块 (.ko) 原生签名：按 scripts/sign-file.c 追加 detached PKCS#7 + module_signature + 标记
#include <string>

namespace cs {
namespace ko {

/** 文件末尾是否已有 ~Module signature appended~ 标记 */
bool has_signature(const std::string &path);

/**
 * 在模块文件末尾追加 CMS/PKCS#7 DER、struct module_signature（id_type=PKCS7）与
 * "~Module signature appended~\n" 标记。签名本身按内核要求不带签名属性/证书（与 sign-file 一致）。
 */
bool append_signature(const std::string &path, const std::string &cms_der, std::string &err);

/** 拆出模块内容与附加的 PKCS#7 签名 */
bool split_signed(const std::string &file_bytes, std::string &content, std::string &signature, std::string &err);

} // namespace ko
} // namespace cs
