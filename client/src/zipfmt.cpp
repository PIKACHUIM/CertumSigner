#include "zipfmt.h"

#include <zlib.h>

#include <algorithm>
#include <cstddef>
#include <utility>

namespace cs {
namespace zipfmt {

namespace {

constexpr uint64_t kMaxUncompressedSize = 512ull * 1024ull * 1024ull;

uint16_t rd16(const std::string &data, size_t offset) {
    return static_cast<uint16_t>(static_cast<unsigned char>(data[offset]) |
                                 (static_cast<unsigned char>(data[offset + 1]) << 8));
}

uint32_t rd32(const std::string &data, size_t offset) {
    return static_cast<uint32_t>(static_cast<unsigned char>(data[offset])) |
           (static_cast<uint32_t>(static_cast<unsigned char>(data[offset + 1])) << 8) |
           (static_cast<uint32_t>(static_cast<unsigned char>(data[offset + 2])) << 16) |
           (static_cast<uint32_t>(static_cast<unsigned char>(data[offset + 3])) << 24);
}

std::string ascii_lower(std::string text) {
    for (char &ch : text) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    return text;
}

bool ends_with_ascii(const std::string &text, const char *suffix) {
    const std::string tail(suffix);
    return text.size() >= tail.size() && text.compare(text.size() - tail.size(), tail.size(), tail) == 0;
}

} // namespace

bool parse(const std::string &data, Archive &out, std::string &err) {
    out = Archive();
    err.clear();
    const size_t size = data.size();
    if (size < 22) {
        err = "不是有效的 ZIP 文件（文件过短）";
        return false;
    }
    if (size > 0xFFFFFFFFull) {
        err = "ZIP 文件超过 4 GB，暂不支持";
        return false;
    }

    const size_t min_pos = size > 22 + 0xFFFF ? size - 22 - 0xFFFF : 0;
    size_t eocd = size;
    for (size_t pos = size - 22;; pos--) {
        if (data[pos] == 'P' && data[pos + 1] == 'K' && data[pos + 2] == 5 && data[pos + 3] == 6) {
            const uint16_t comment_len = rd16(data, pos + 20);
            if (pos + 22 + comment_len == size) {
                eocd = pos;
                break;
            }
        }
        if (pos == min_pos) break;
    }
    if (eocd == size) {
        err = "不是有效的 ZIP 文件（找不到 EOCD）";
        return false;
    }

    const uint16_t disk = rd16(data, eocd + 4);
    const uint16_t cd_disk = rd16(data, eocd + 6);
    const uint16_t on_disk = rd16(data, eocd + 8);
    const uint16_t total = rd16(data, eocd + 10);
    const uint32_t cd_size = rd32(data, eocd + 12);
    const uint32_t cd_offset = rd32(data, eocd + 16);
    const uint16_t comment_len = rd16(data, eocd + 20);

    if (disk != 0 || cd_disk != 0 || on_disk != total) {
        err = "不支持分卷 ZIP";
        return false;
    }
    const bool zip64_eocd = eocd >= 20 && rd32(data, eocd - 20) == 0x07064b50;
    if (total == 0xFFFF || cd_size == 0xFFFFFFFFu || cd_offset == 0xFFFFFFFFu || zip64_eocd) {
        err = "暂不支持 ZIP64 归档";
        return false;
    }
    if (static_cast<uint64_t>(cd_offset) + cd_size > data.size() || cd_offset > eocd) {
        err = "ZIP 中央目录越界";
        return false;
    }
    if (static_cast<uint64_t>(cd_offset) + cd_size > eocd) {
        err = "ZIP 中央目录与 EOCD 之间有多余数据";
        return false;
    }

    std::vector<Entry> entries;
    entries.reserve(total);
    size_t cursor = cd_offset;
    const size_t cd_end = static_cast<size_t>(cd_offset) + cd_size;
    for (uint32_t i = 0; i < total; i++) {
        if (cursor + 46 > cd_end || rd32(data, cursor) != 0x02014b50) {
            err = "ZIP 中央目录记录损坏";
            return false;
        }
        Entry entry;
        entry.flags = rd16(data, cursor + 8);
        entry.method = rd16(data, cursor + 10);
        entry.mod_time = rd16(data, cursor + 12);
        entry.mod_date = rd16(data, cursor + 14);
        entry.crc32 = rd32(data, cursor + 16);
        entry.compressed_size = rd32(data, cursor + 20);
        entry.uncompressed_size = rd32(data, cursor + 24);
        const uint16_t name_len = rd16(data, cursor + 28);
        const uint16_t extra_len = rd16(data, cursor + 30);
        const uint16_t entry_comment_len = rd16(data, cursor + 32);
        entry.local_header_offset = rd32(data, cursor + 42);
        const size_t record_len = 46ull + name_len + extra_len + entry_comment_len;
        if (cursor + record_len > cd_end) {
            err = "ZIP 中央目录记录越界";
            return false;
        }
        if (entry.compressed_size == 0xFFFFFFFFu || entry.uncompressed_size == 0xFFFFFFFFu ||
            entry.local_header_offset == 0xFFFFFFFFu) {
            err = "暂不支持 ZIP64 归档";
            return false;
        }
        entry.name.assign(data, cursor + 46, name_len);
        entry.central_record.assign(data, cursor, record_len);

        const size_t local = entry.local_header_offset;
        if (local + 30 > data.size() || rd32(data, local) != 0x04034b50) {
            err = "ZIP 本地文件头损坏：" + entry.name;
            return false;
        }
        const uint16_t local_name_len = rd16(data, local + 26);
        const uint16_t local_extra_len = rd16(data, local + 28);
        if (local + 30 + local_name_len + local_extra_len > data.size()) {
            err = "ZIP 本地文件头越界：" + entry.name;
            return false;
        }
        if (data.compare(local + 30, local_name_len, entry.name) != 0) {
            err = "ZIP 本地文件名与中央目录不一致：" + entry.name;
            return false;
        }
        const uint64_t data_offset = static_cast<uint64_t>(local) + 30 + local_name_len + local_extra_len;
        if (data_offset + entry.compressed_size > data.size()) {
            err = "ZIP 条目数据越界：" + entry.name;
            return false;
        }
        entry.data_offset = static_cast<uint32_t>(data_offset);
        entries.push_back(std::move(entry));
        cursor += record_len;
    }
    if (cursor != cd_end) {
        err = "ZIP 中央目录长度与记录不符";
        return false;
    }

    out.entries = std::move(entries);
    out.eocd_offset = static_cast<uint32_t>(eocd);
    out.cd_offset = cd_offset;
    out.cd_size = cd_size;
    out.comment.assign(data, eocd + 22, comment_len);
    return true;
}

bool extract(const std::string &data, const Entry &entry, std::string &out, std::string &err) {
    out.clear();
    err.clear();
    if ((entry.flags & 0x0001) != 0) {
        err = "不支持加密的 ZIP 条目：" + entry.name;
        return false;
    }
    const size_t offset = entry.data_offset;
    const size_t compressed = entry.compressed_size;
    if (offset + compressed > data.size()) {
        err = "ZIP 条目数据越界：" + entry.name;
        return false;
    }
    if (entry.method == 0) {
        if (compressed != entry.uncompressed_size) {
            err = "ZIP 条目大小不一致：" + entry.name;
            return false;
        }
        out.assign(data, offset, compressed);
        return true;
    }
    if (entry.method != 8) {
        err = "不支持的 ZIP 压缩方式 " + std::to_string(entry.method) + "：" + entry.name;
        return false;
    }
    if (entry.uncompressed_size > kMaxUncompressedSize) {
        err = "ZIP 条目解压后过大：" + entry.name;
        return false;
    }

    std::string content(static_cast<size_t>(entry.uncompressed_size) + 1, '\0');
    z_stream stream{};
    if (inflateInit2(&stream, -MAX_WBITS) != Z_OK) {
        err = "初始化解压器失败";
        return false;
    }
    stream.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(data.data() + offset));
    stream.avail_in = static_cast<uInt>(compressed);
    stream.next_out = reinterpret_cast<Bytef *>(content.data());
    stream.avail_out = static_cast<uInt>(content.size());
    const int rc = inflate(&stream, Z_FINISH);
    const size_t produced = content.size() - stream.avail_out;
    inflateEnd(&stream);
    if (rc != Z_STREAM_END || produced != entry.uncompressed_size) {
        err = "ZIP 条目解压失败或与声明大小不符：" + entry.name;
        return false;
    }
    content.resize(produced);
    out = std::move(content);
    return true;
}

bool is_jar_signature_entry(const std::string &name) {
    const std::string upper = ascii_lower(name);
    if (upper == "meta-inf/manifest.mf") return true;
    const std::string prefix = "meta-inf/";
    if (upper.compare(0, prefix.size(), prefix) != 0) return false;
    const std::string rest = upper.substr(prefix.size());
    if (rest.find('/') != std::string::npos) return false;
    if (rest.compare(0, 4, "sig-") == 0) return true;
    return ends_with_ascii(rest, ".sf") || ends_with_ascii(rest, ".rsa") || ends_with_ascii(rest, ".dsa") ||
           ends_with_ascii(rest, ".ec");
}

} // namespace zipfmt
} // namespace cs
