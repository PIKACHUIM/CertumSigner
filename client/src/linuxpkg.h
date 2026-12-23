#pragma once
// Linux 包格式（DEB / RPM / AppImage）的解析与签名写入
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cs {
namespace linuxpkg {

struct ArMember {
    std::string name;
    std::string header;  // 60 字节 ar 成员头
    std::string data;
};

/** 解析 ar 归档（.deb）；保留成员头与顺序 */
bool ar_parse(const std::string &file, std::vector<ArMember> &members, std::string &err);

/** .deb 被签名数据：除 _gpg* 成员外所有成员数据按归档顺序拼接 */
std::string deb_signed_data(const std::vector<ArMember> &members);

/** 重新打包 .deb：把 _gpgorigin 放在首位，其余成员保持原顺序 */
bool deb_rebuild(const std::vector<ArMember> &members, const std::string &signature_armor, std::string &out,
                 std::string &err);

struct RpmEntry {
    uint32_t tag = 0;
    uint32_t type = 0;
    uint32_t count = 0;
    std::string data;
};

struct RpmPackage {
    std::string lead;
    std::vector<RpmEntry> signature_entries;
    std::string main_header;  // 含 8 字节 magic
    std::string payload;
};

/** 解析 RPM：lead、签名头里的标签、主头原始字节、payload */
bool rpm_parse(const std::string &file, RpmPackage &rpm, std::string &err);

/** 重新生成 RPM：更新签名头，主头与 payload 原样保留 */
bool rpm_rebuild(const RpmPackage &rpm, const std::string &header_signature, const std::string &package_signature,
                 std::string &out, std::string &err);

struct ElfSections {
    size_t signature_offset = 0;
    size_t signature_size = 0;
    size_t key_offset = 0;
    size_t key_size = 0;
    bool has_key = false;
};

/** 定位 AppImage Type 2 的 .sha256_sig / .sig_key 段 */
bool appimage_locate(const std::string &file, ElfSections &sections, std::string &err);

/** 计算 AppImage 的文件摘要（.sha256_sig 与 .sig_key 段按全 0 参与），返回小写十六进制 */
std::string appimage_digest_hex(const std::string &file, const ElfSections &sections,
                                const std::string &algorithm = "sha256");

/** 把 ASCII Armor 签名写入 .sha256_sig，把公钥写入 .sig_key（可选），其余字节补 0 */
bool appimage_embed(const std::string &file, const ElfSections &sections, const std::string &signature_armor,
                    const std::string &public_key_armor, std::string &out, std::string &err);

} // namespace linuxpkg
} // namespace cs
