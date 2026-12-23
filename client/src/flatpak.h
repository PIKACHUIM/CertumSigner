#pragma once
// Flatpak 单文件 bundle（OSTree static-delta superblock）读写：
// 解析 GVariant 提取 commit 原始字节，并向 detached metadata 写入 OpenPGP 签名。
#include <string>
#include <vector>

namespace cs {
namespace flatpak {

/** 解析 .flatpak superblock，提取 commit 原始序列化字节与 to checksum（32 字节） */
bool inspect(const std::string &file, std::string &commit, std::string &to_checksum, std::string &err);

/** detached metadata 的 commitmeta 键：deltas/<b64[0..2]>/<b64[2..]>/commitmeta */
std::string commitmeta_key(const std::string &to_checksum);

/**
 * 向 Flatpak bundle 的 superblock metadata 写入 OpenPGP 签名：
 * 在 commitmeta 的 ostree.gpgsigs (aay) 末尾追加所有二进制签名包；
 * public_key_armor 非空时写入或追加顶层 gpg-keys (ay)。其余键与字节原样保留。
 */
bool embed_signatures(const std::string &file, const std::vector<std::string> &signature_packets,
                      const std::string &public_key_armor, std::string &out, std::string &err);

} // namespace flatpak
} // namespace cs
