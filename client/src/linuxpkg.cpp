#include "linuxpkg.h"

#include "pkcs7.h"
#include "util.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <ctime>

namespace cs {
namespace linuxpkg {

namespace {

uint16_t read_u16_le(const std::string &s, size_t offset) {
    if (offset + 2 > s.size()) return 0;
    return static_cast<uint16_t>(static_cast<unsigned char>(s[offset]) |
                                 (static_cast<unsigned char>(s[offset + 1]) << 8));
}

uint32_t read_u32_le(const std::string &s, size_t offset) {
    if (offset + 4 > s.size()) return 0;
    return static_cast<uint32_t>(static_cast<unsigned char>(s[offset])) |
           (static_cast<uint32_t>(static_cast<unsigned char>(s[offset + 1])) << 8) |
           (static_cast<uint32_t>(static_cast<unsigned char>(s[offset + 2])) << 16) |
           (static_cast<uint32_t>(static_cast<unsigned char>(s[offset + 3])) << 24);
}

uint64_t read_u64_le(const std::string &s, size_t offset) {
    if (offset + 8 > s.size()) return 0;
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) {
        value |= static_cast<uint64_t>(static_cast<unsigned char>(s[offset + i])) << (8 * i);
    }
    return value;
}

uint32_t read_u32_be(const std::string &s, size_t offset) {
    if (offset + 4 > s.size()) return 0;
    return (static_cast<uint32_t>(static_cast<unsigned char>(s[offset])) << 24) |
           (static_cast<uint32_t>(static_cast<unsigned char>(s[offset + 1])) << 16) |
           (static_cast<uint32_t>(static_cast<unsigned char>(s[offset + 2])) << 8) |
           static_cast<uint32_t>(static_cast<unsigned char>(s[offset + 3]));
}

void append_u32_be(std::string &out, uint32_t value) {
    out.push_back(static_cast<char>((value >> 24) & 0xff));
    out.push_back(static_cast<char>((value >> 16) & 0xff));
    out.push_back(static_cast<char>((value >> 8) & 0xff));
    out.push_back(static_cast<char>(value & 0xff));
}

void append_u32_le(std::string &out, uint32_t value) {
    out.push_back(static_cast<char>(value & 0xff));
    out.push_back(static_cast<char>((value >> 8) & 0xff));
    out.push_back(static_cast<char>((value >> 16) & 0xff));
    out.push_back(static_cast<char>((value >> 24) & 0xff));
}

std::string pad_field(const std::string &text, size_t width) {
    std::string out = text;
    if (out.size() > width) out.resize(width);
    if (out.size() < width) out.append(width - out.size(), ' ');
    return out;
}

std::string ar_header(const std::string &name, size_t size) {
    const time_t now = std::time(nullptr);
    std::string header;
    header += pad_field(name, 16);
    header += pad_field(std::to_string(static_cast<long long>(now)), 12);
    header += pad_field("0", 6);
    header += pad_field("0", 6);
    header += pad_field("100644", 8);
    header += pad_field(std::to_string(size), 10);
    header += "`\n";
    return header;
}

std::string trim_ar_name(const std::string &raw) {
    std::string name = raw;
    while (!name.empty() && name.back() == ' ') name.pop_back();
    if (name.size() > 1 && name.back() == '/' && name != "//") name.pop_back();
    return name;
}

bool is_gpg_member(const std::string &name) {
    return name.compare(0, 4, "_gpg") == 0;
}

// ---------------- ELF ----------------

struct ElfSectionInfo {
    std::string name;
    uint64_t offset = 0;
    uint64_t size = 0;
};

bool elf_sections(const std::string &file, std::vector<ElfSectionInfo> &out, std::string &err) {
    out.clear();
    if (file.size() < 64 || file.compare(0, 4, "\x7f" "ELF") != 0) {
        err = "不是 ELF 文件";
        return false;
    }
    const int elf_class = static_cast<unsigned char>(file[4]);
    if (static_cast<unsigned char>(file[5]) != 1) {
        err = "只支持小端 ELF 的 AppImage";
        return false;
    }
    uint64_t shoff = 0;
    uint16_t shentsize = 0, shnum = 0, shstrndx = 0;
    if (elf_class == 2) {
        shoff = read_u64_le(file, 0x28);
        shentsize = read_u16_le(file, 0x3a);
        shnum = read_u16_le(file, 0x3c);
        shstrndx = read_u16_le(file, 0x3e);
    } else if (elf_class == 1) {
        shoff = read_u32_le(file, 0x20);
        shentsize = read_u16_le(file, 0x2e);
        shnum = read_u16_le(file, 0x30);
        shstrndx = read_u16_le(file, 0x32);
    } else {
        err = "不支持的 ELF 类型";
        return false;
    }
    if (shnum == 0 || shentsize < (elf_class == 2 ? 64u : 40u) || shstrndx >= shnum) {
        err = "ELF 节表无效（AppImage 可能已 strip）";
        return false;
    }
    if (shoff + static_cast<uint64_t>(shentsize) * shnum > file.size()) {
        err = "ELF 节表越界";
        return false;
    }
    auto section_header = [&](uint16_t index) -> size_t {
        return static_cast<size_t>(shoff + static_cast<uint64_t>(shentsize) * index);
    };
    const size_t str_header = section_header(shstrndx);
    const uint64_t str_off = elf_class == 2 ? read_u64_le(file, str_header + 24) : read_u32_le(file, str_header + 16);
    const uint64_t str_size = elf_class == 2 ? read_u64_le(file, str_header + 32) : read_u32_le(file, str_header + 20);
    if (str_off + str_size > file.size()) {
        err = "ELF 字符串表越界";
        return false;
    }
    for (uint16_t i = 0; i < shnum; i++) {
        const size_t p = section_header(i);
        const uint32_t name_off = read_u32_le(file, p);
        if (name_off >= str_size) continue;
        const size_t start = static_cast<size_t>(str_off + name_off);
        size_t end = start;
        while (end < str_off + str_size && file[end] != '\0') end++;
        ElfSectionInfo info;
        info.name = file.substr(start, end - start);
        if (elf_class == 2) {
            info.offset = read_u64_le(file, p + 24);
            info.size = read_u64_le(file, p + 32);
        } else {
            info.offset = read_u32_le(file, p + 16);
            info.size = read_u32_le(file, p + 20);
        }
        out.push_back(std::move(info));
    }
    return true;
}

// ---------------- RPM ----------------

struct RawRpmHeader {
    uint32_t nindex = 0;
    uint32_t hsize = 0;
    std::vector<RpmEntry> entries;
    size_t size_with_magic = 0;
};

bool parse_rpm_header(const std::string &file, size_t offset, RawRpmHeader &out, std::string &err) {
    out = RawRpmHeader();
    static const unsigned char magic[8] = {0x8e, 0xad, 0xe8, 0x01, 0x00, 0x00, 0x00, 0x00};
    if (offset + 16 > file.size() || file.compare(offset, 8, reinterpret_cast<const char *>(magic), 8) != 0) {
        err = "RPM 头魔数不正确";
        return false;
    }
    out.nindex = read_u32_be(file, offset + 8);
    out.hsize = read_u32_be(file, offset + 12);
    const size_t index_start = offset + 16;
    const size_t data_start = index_start + static_cast<size_t>(out.nindex) * 16;
    const size_t header_end = data_start + out.hsize;
    if (out.nindex == 0 || out.nindex > 10000 || header_end > file.size()) {
        err = "RPM 头长度不合法";
        return false;
    }
    out.size_with_magic = header_end - offset;

    struct Index {
        uint32_t tag, type, count;
        int32_t data_off;
    };
    std::vector<Index> index;
    index.reserve(out.nindex);
    int32_t trailer_off = -1;
    for (uint32_t i = 0; i < out.nindex; i++) {
        const size_t p = index_start + static_cast<size_t>(i) * 16;
        Index item;
        item.tag = read_u32_be(file, p);
        item.type = read_u32_be(file, p + 4);
        item.data_off = static_cast<int32_t>(read_u32_be(file, p + 8));
        item.count = read_u32_be(file, p + 12);
        if (i == 0 && item.tag == 62 && item.type == 7 && item.count == 16) {
            trailer_off = item.data_off;
            continue;
        }
        if (item.type < 1 || item.type > 9 || item.data_off < 0 ||
            static_cast<size_t>(item.data_off) > out.hsize) {
            err = "RPM 索引项不合法";
            return false;
        }
        index.push_back(item);
    }
    const int32_t region_end = trailer_off >= 0 ? trailer_off : static_cast<int32_t>(out.hsize);
    if (region_end < 0 || static_cast<size_t>(region_end) > out.hsize) {
        err = "RPM 区域尾部不合法";
        return false;
    }
    std::sort(index.begin(), index.end(),
              [](const Index &a, const Index &b) { return a.data_off < b.data_off; });
    for (size_t i = 0; i < index.size(); i++) {
        const int32_t start = index[i].data_off;
        const int32_t end = i + 1 < index.size() ? index[i + 1].data_off : region_end;
        if (end < start || static_cast<size_t>(end) > out.hsize) {
            err = "RPM 标签数据范围不合法";
            return false;
        }
        const size_t base = data_start + static_cast<size_t>(start);
        const size_t avail = static_cast<size_t>(end - start);
        size_t len = avail;
        switch (index[i].type) {
        case 1:
        case 2:
        case 7:
            len = std::min<size_t>(index[i].count, avail);
            break;
        case 3:
            len = std::min<size_t>(static_cast<size_t>(index[i].count) * 2, avail);
            break;
        case 4:
            len = std::min<size_t>(static_cast<size_t>(index[i].count) * 4, avail);
            break;
        case 5:
            len = std::min<size_t>(static_cast<size_t>(index[i].count) * 8, avail);
            break;
        case 6: {
            size_t n = 0;
            while (n < avail && file[base + n] != '\0') n++;
            len = std::min<size_t>(n + 1, avail);
            break;
        }
        case 8:
        case 9: {
            size_t n = 0;
            uint32_t seen = 0;
            while (n < avail && seen < index[i].count) {
                if (file[base + n] == '\0') seen++;
                n++;
            }
            len = n;
            break;
        }
        default:
            break;
        }
        RpmEntry e;
        e.tag = index[i].tag;
        e.type = index[i].type;
        e.count = index[i].count;
        e.data.assign(file, base, len);
        out.entries.push_back(std::move(e));
    }
    return true;
}

size_t rpm_type_align(uint32_t type) {
    switch (type) {
    case 3: return 2;
    case 4: return 4;
    case 5: return 8;
    default: return 1;
    }
}

} // namespace

bool ar_parse(const std::string &file, std::vector<ArMember> &members, std::string &err) {
    err.clear();
    members.clear();
    if (file.size() < 8 || file.compare(0, 8, "!<arch>\n") != 0) {
        err = "不是合法的 .deb（缺少 ar 魔数）";
        return false;
    }
    size_t pos = 8;
    while (pos < file.size()) {
        if (pos + 60 > file.size()) {
            err = "ar 成员头不完整";
            return false;
        }
        const std::string header = file.substr(pos, 60);
        if (header[58] != '`' || header[59] != '\n') {
            err = "ar 成员头格式不正确";
            return false;
        }
        const std::string size_text = trim(header.substr(48, 10));
        char *tail = nullptr;
        const long long size = std::strtoll(size_text.c_str(), &tail, 10);
        if (size_text.empty() || !tail || *tail != '\0' || size < 0) {
            err = "ar 成员长度不合法";
            return false;
        }
        const size_t data_start = pos + 60;
        if (data_start + static_cast<size_t>(size) > file.size()) {
            err = "ar 成员数据越界";
            return false;
        }
        ArMember member;
        member.name = trim_ar_name(header.substr(0, 16));
        member.header = header;
        member.data = file.substr(data_start, static_cast<size_t>(size));
        members.push_back(std::move(member));
        pos = data_start + static_cast<size_t>(size);
        if ((size % 2) != 0 && pos < file.size()) pos++;
    }
    if (members.empty()) {
        err = "ar 归档为空";
        return false;
    }
    return true;
}

std::string deb_signed_data(const std::vector<ArMember> &members) {
    std::string out;
    for (const auto &member : members) {
        if (is_gpg_member(member.name)) continue;
        out += member.data;
    }
    return out;
}

bool deb_rebuild(const std::vector<ArMember> &members, const std::string &signature_armor, std::string &out,
                 std::string &err) {
    err.clear();
    if (signature_armor.empty()) {
        err = "DEB 签名内容为空";
        return false;
    }
    std::string result = "!<arch>\n";
    result += ar_header("_gpgorigin", signature_armor.size());
    result += signature_armor;
    if (signature_armor.size() % 2 != 0) result.push_back('\n');
    bool has_debian_binary = false;
    for (const auto &member : members) {
        if (is_gpg_member(member.name)) continue;
        if (member.name == "debian-binary") has_debian_binary = true;
        result += member.header;
        result += member.data;
        if (member.data.size() % 2 != 0) result.push_back('\n');
    }
    if (!has_debian_binary) {
        err = "不是合法的 .deb（缺少 debian-binary 成员）";
        return false;
    }
    out = std::move(result);
    return true;
}

bool rpm_parse(const std::string &file, RpmPackage &rpm, std::string &err) {
    err.clear();
    rpm = RpmPackage();
    static const unsigned char lead_magic[4] = {0xed, 0xab, 0xee, 0xdb};
    if (file.size() < 96 + 16 || file.compare(0, 4, reinterpret_cast<const char *>(lead_magic), 4) != 0) {
        err = "不是合法的 RPM（缺少 lead 魔数）";
        return false;
    }
    rpm.lead = file.substr(0, 96);
    RawRpmHeader sig;
    if (!parse_rpm_header(file, 96, sig, err)) return false;
    const size_t pad = (8 - (sig.size_with_magic % 8)) % 8;
    const size_t main_off = 96 + sig.size_with_magic + pad;
    RawRpmHeader main_header;
    if (!parse_rpm_header(file, main_off, main_header, err)) return false;
    rpm.signature_entries = std::move(sig.entries);
    rpm.main_header = file.substr(main_off, main_header.size_with_magic);
    rpm.payload = file.substr(main_off + main_header.size_with_magic);
    return true;
}

bool rpm_rebuild(const RpmPackage &rpm, const std::string &header_signature, const std::string &package_signature,
                 std::string &out, std::string &err) {
    err.clear();
    if (header_signature.empty() || package_signature.empty()) {
        err = "RPM 签名内容为空";
        return false;
    }
    // 保留摘要/大小类标签，移除旧的签名标签和占位空间
    std::vector<RpmEntry> entries;
    for (const auto &entry : rpm.signature_entries) {
        switch (entry.tag) {
        case 267:  // DSAHEADER
        case 268:  // RSAHEADER
        case 1002: // PGP (legacy)
        case 1005: // GPG (legacy)
        case 1006: // PGP5
        case 278:  // OPENPGP (v6)
        case 1008: // RESERVEDSPACE
            continue;
        default:
            entries.push_back(entry);
            break;
        }
    }
    RpmEntry rsa;
    rsa.tag = 268;
    rsa.type = 7;
    rsa.data = header_signature;
    entries.push_back(rsa);
    RpmEntry legacy;
    legacy.tag = 1002;
    legacy.type = 7;
    legacy.data = package_signature;
    entries.push_back(legacy);
    std::sort(entries.begin(), entries.end(),
              [](const RpmEntry &a, const RpmEntry &b) { return a.tag < b.tag; });

    std::string data;
    struct Placed {
        uint32_t tag, type, offset, count;
    };
    std::vector<Placed> placed;
    for (const auto &entry : entries) {
        const size_t align = rpm_type_align(entry.type);
        if (align > 1) {
            while (data.size() % align != 0) data.push_back('\0');
        }
        const uint32_t offset = static_cast<uint32_t>(data.size());
        data += entry.data;
        uint32_t count = entry.count;
        if (entry.type == 7 || entry.type == 1 || entry.type == 2) {
            count = static_cast<uint32_t>(entry.data.size());
        } else if (entry.type == 4) {
            count = static_cast<uint32_t>(entry.data.size() / 4);
        } else if (entry.type == 5) {
            count = static_cast<uint32_t>(entry.data.size() / 8);
        } else if (entry.type == 3) {
            count = static_cast<uint32_t>(entry.data.size() / 2);
        } else if (entry.type == 6) {
            count = 1;
        } else if (entry.type == 8 || entry.type == 9) {
            count = static_cast<uint32_t>(std::count(entry.data.begin(), entry.data.end(), '\0'));
        }
        placed.push_back({entry.tag, entry.type, offset, count});
    }
    const uint32_t trailer_offset = static_cast<uint32_t>(data.size());
    const uint32_t nindex = static_cast<uint32_t>(placed.size() + 1);
    std::string blob;
    blob.append("\x8e\xad\xe8\x01\x00\x00\x00\x00", 8);
    append_u32_be(blob, nindex);
    append_u32_be(blob, trailer_offset + 16);
    // 区域索引项必须在第一位
    append_u32_be(blob, 62);
    append_u32_be(blob, 7);
    append_u32_be(blob, trailer_offset);
    append_u32_be(blob, 16);
    for (const auto &p : placed) {
        append_u32_be(blob, p.tag);
        append_u32_be(blob, p.type);
        append_u32_be(blob, p.offset);
        append_u32_be(blob, p.count);
    }
    blob += data;
    // 区域 trailer：offset 为负的索引区字节数
    append_u32_be(blob, 62);
    append_u32_be(blob, 7);
    append_u32_be(blob, static_cast<uint32_t>(-(static_cast<int32_t>(nindex * 16))));
    append_u32_be(blob, 16);
    const size_t pad = (8 - (blob.size() % 8)) % 8;
    blob.append(pad, '\0');

    std::string result = rpm.lead;
    result += blob;
    result += rpm.main_header;
    result += rpm.payload;
    out = std::move(result);
    return true;
}

bool appimage_locate(const std::string &file, ElfSections &sections, std::string &err) {
    err.clear();
    sections = ElfSections();
    if (file.size() < 12 || file.compare(0, 4, "\x7f" "ELF") != 0) {
        err = "不是 ELF 可执行文件";
        return false;
    }
    if (static_cast<unsigned char>(file[8]) != 'A' || static_cast<unsigned char>(file[9]) != 'I' ||
        static_cast<unsigned char>(file[10]) != 2) {
        err = "只支持 AppImage Type 2（偏移 8 处缺少 AI\\x02 魔数）";
        return false;
    }
    std::vector<ElfSectionInfo> list;
    if (!elf_sections(file, list, err)) return false;
    for (const auto &section : list) {
        if (section.name == ".sha256_sig") {
            if (section.offset + section.size > file.size() || section.size == 0) {
                err = ".sha256_sig 段范围不合法";
                return false;
            }
            sections.signature_offset = static_cast<size_t>(section.offset);
            sections.signature_size = static_cast<size_t>(section.size);
        } else if (section.name == ".sig_key") {
            if (section.offset + section.size <= file.size() && section.size > 0) {
                sections.key_offset = static_cast<size_t>(section.offset);
                sections.key_size = static_cast<size_t>(section.size);
                sections.has_key = true;
            }
        }
    }
    if (sections.signature_size == 0) {
        err = "AppImage 缺少 .sha256_sig 段（runtime 不支持内嵌签名）";
        return false;
    }
    return true;
}

std::string appimage_digest_hex(const std::string &file, const ElfSections &sections) {
    std::string copy = file;
    if (sections.signature_offset + sections.signature_size <= copy.size()) {
        std::fill(copy.begin() + static_cast<std::ptrdiff_t>(sections.signature_offset),
                  copy.begin() + static_cast<std::ptrdiff_t>(sections.signature_offset + sections.signature_size), '\0');
    }
    if (sections.has_key && sections.key_offset + sections.key_size <= copy.size()) {
        std::fill(copy.begin() + static_cast<std::ptrdiff_t>(sections.key_offset),
                  copy.begin() + static_cast<std::ptrdiff_t>(sections.key_offset + sections.key_size), '\0');
    }
    return to_hex(hash_bytes(copy, "sha256"));
}

bool appimage_embed(const std::string &file, const ElfSections &sections, const std::string &signature_armor,
                    const std::string &public_key_armor, std::string &out, std::string &err) {
    err.clear();
    if (signature_armor.size() > sections.signature_size) {
        err = "AppImage 签名超过 .sha256_sig 段容量";
        return false;
    }
    if (sections.has_key && !public_key_armor.empty() && public_key_armor.size() > sections.key_size) {
        err = "OpenPGP 公钥超过 AppImage .sig_key 段容量";
        return false;
    }
    std::string result = file;
    std::fill(result.begin() + static_cast<std::ptrdiff_t>(sections.signature_offset),
              result.begin() + static_cast<std::ptrdiff_t>(sections.signature_offset + sections.signature_size), '\0');
    result.replace(sections.signature_offset, signature_armor.size(), signature_armor);
    if (sections.has_key) {
        std::fill(result.begin() + static_cast<std::ptrdiff_t>(sections.key_offset),
                  result.begin() + static_cast<std::ptrdiff_t>(sections.key_offset + sections.key_size), '\0');
        if (!public_key_armor.empty()) {
            result.replace(sections.key_offset, public_key_armor.size(), public_key_armor);
        }
    }
    out = std::move(result);
    return true;
}

} // namespace linuxpkg
} // namespace cs
