#pragma once
// 最小 ZIP 读取：JAR 签名需要解压条目并重写归档；APK 签名需要定位中央目录。
// 只支持单卷、非 ZIP64 的普通 ZIP（常见 JAR / APK 都满足）。
#include <cstdint>
#include <string>
#include <vector>

namespace cs {
namespace zipfmt {

struct Entry {
    std::string name;  // 原始文件名字节（通常为 UTF-8）
    uint16_t flags = 0;
    uint16_t method = 0;
    uint16_t mod_time = 0;
    uint16_t mod_date = 0;
    uint32_t crc32 = 0;
    uint32_t compressed_size = 0;
    uint32_t uncompressed_size = 0;
    uint32_t local_header_offset = 0;
    uint32_t data_offset = 0;
    std::string central_record;  // 原始中央目录记录（含文件名/extra/comment）
};

struct Archive {
    std::vector<Entry> entries;
    uint32_t eocd_offset = 0;
    uint32_t cd_offset = 0;
    uint32_t cd_size = 0;
    std::string comment;
};

bool parse(const std::string &data, Archive &out, std::string &err);

/** 取出条目的解压后内容（支持 stored 与 deflate） */
bool extract(const std::string &data, const Entry &entry, std::string &out, std::string &err);

inline bool is_directory(const Entry &entry) {
    return !entry.name.empty() && entry.name.back() == '/';
}

/** 与 Worker 端 isJarSignatureEntry 保持一致 */
bool is_jar_signature_entry(const std::string &name);

} // namespace zipfmt
} // namespace cs
