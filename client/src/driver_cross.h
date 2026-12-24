#pragma once
// 驱动交叉签名：内置 Microsoft 驱动交叉证书（CA 根 -> Microsoft Code Verification Root）。
#include <string>
#include <vector>

namespace cs {

/**
 * 签名证书（叶子 + 中间/根链）是否由带驱动交叉证书的 CA 签发。
 * 只有这些 CA 下签发的证书才能启用「驱动交叉签名」。
 */
bool driver_cross_supported(const std::string &leaf_pem, const std::vector<std::string> &chain_pems,
                            std::string *matched_subject = nullptr);

/**
 * 匹配到的驱动交叉证书 + Microsoft Code Verification Root（PEM）。
 * 未匹配到返回空列表。
 */
std::vector<std::string> driver_cross_chain_pems(const std::string &leaf_pem,
                                                 const std::vector<std::string> &chain_pems);

} // namespace cs
