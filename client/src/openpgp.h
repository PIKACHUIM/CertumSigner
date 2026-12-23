#pragma once
// 最小 OpenPGP v4 RSA 签名包组装（RFC 4880）：用于 .sig、DEB、RPM、AppImage 等分离/内嵌签名
#include "api.h"

#include <cstdint>
#include <string>

namespace cs {
namespace pgp {

/** 生成哈希子包：签名创建时间（子包类型 2） */
std::string hashed_creation_time(uint32_t created);

/** 生成未哈希子包：issuer key ID（子包类型 16），从指纹最后 8 字节或 key_id 十六进制取 */
std::string unhashed_issuer_key_id(const OpenPgpIdentity &identity);

/**
 * 签名哈希尾部（含版本 4、签名类型、公钥/哈希算法和哈希子包）。
 * 被签名数据 = 数据原文 + 本尾部；摘要按 hash_algo 对应的算法计算。
 * hash_algo 为 OpenPGP 算法 id：2=SHA-1，8=SHA-256，9=SHA-384，10=SHA-512。
 */
std::string signature_trailer(uint8_t sig_type, const std::string &hashed_subpackets, uint8_t hash_algo = 8);

/** 把 digest::normalize() 后的算法名映射成 OpenPGP 哈希算法 id；未知返回 0 */
uint8_t hash_algo_id(const std::string &algorithm);

/** 组装 v4 RSA 签名包（二进制，新式包头），digest 是所选哈希算法(原文+尾部) 的摘要 */
std::string build_signature_packet(uint8_t sig_type, const std::string &hashed_subpackets,
                                   const std::string &unhashed_subpackets, const std::string &digest,
                                   const std::string &rsa_signature, uint8_t hash_algo = 8);

/** 把二进制签名包装成 ASCII Armor（PGP SIGNATURE） */
std::string armor_signature(const std::string &packet);

} // namespace pgp
} // namespace cs
