#include "jar.h"

#include "digest.h"
#include "pkcs7.h"
#include "util.h"
#include "zipfmt.h"

#include <zlib.h>

#include <algorithm>
#include <cstdint>
#include <utility>
#include <vector>

namespace cs {
namespace jar {

namespace {

const char *kManifestName = "META-INF/MANIFEST.MF";
const char *kSfName = "META-INF/CERT.SF";
const char *kBlockName = "META-INF/CERT.RSA";

void push16(std::string &out, uint16_t value) {
    out.push_back(static_cast<char>(value & 0xFF));
    out.push_back(static_cast<char>((value >> 8) & 0xFF));
}

void push32(std::string &out, uint32_t value) {
    out.push_back(static_cast<char>(value & 0xFF));
    out.push_back(static_cast<char>((value >> 8) & 0xFF));
    out.push_back(static_cast<char>((value >> 16) & 0xFF));
    out.push_back(static_cast<char>((value >> 24) & 0xFF));
}

void put16(std::string &out, size_t offset, uint16_t value) {
    out[offset] = static_cast<char>(value & 0xFF);
    out[offset + 1] = static_cast<char>((value >> 8) & 0xFF);
}

void put32(std::string &out, size_t offset, uint32_t value) {
    out[offset] = static_cast<char>(value & 0xFF);
    out[offset + 1] = static_cast<char>((value >> 8) & 0xFF);
    out[offset + 2] = static_cast<char>((value >> 16) & 0xFF);
    out[offset + 3] = static_cast<char>((value >> 24) & 0xFF);
}

/** 按 JAR Manifest 规范折行：每行（含 CRLF）不超过 72 字节，续行以单个空格开头 */
void append_header(std::string &out, const std::string &name, const std::string &value) {
    const std::string line = name + ": " + value;
    size_t pos = 0;
    bool first = true;
    while (pos < line.size()) {
        // 首行可用 70 字节；续行前面还有 1 个空格，所以正文最多 69 字节
        const size_t limit = first ? 70 : 69;
        size_t take = std::min(limit, line.size() - pos);
        // 不把 UTF-8 多字节字符拆到两行
        while (take > 1 && pos + take < line.size() &&
               (static_cast<unsigned char>(line[pos + take]) & 0xC0) == 0x80) {
            take--;
        }
        if (!first) out.push_back(' ');
        out.append(line, pos, take);
        out += "\r\n";
        pos += take;
        first = false;
    }
    if (line.empty()) out += "\r\n";
}

/** JAR 规范里的算法名：SHA-1 写作 SHA1，其余写作 SHA-256 / SHA-384 / SHA-512 */
std::string jar_algorithm_name(const std::string &algorithm) {
    const std::string name = digest::normalize(algorithm);
    if (name == "sha1") return "SHA1";
    const char *display = digest::display_name(name);
    return display ? std::string(display) : std::string();
}

uint32_t crc_of(const std::string &content) {
    uLong crc = crc32(0L, Z_NULL, 0);
    size_t offset = 0;
    while (offset < content.size()) {
        const size_t chunk = std::min<size_t>(content.size() - offset, 1u << 20);
        crc = crc32(crc, reinterpret_cast<const Bytef *>(content.data() + offset), static_cast<uInt>(chunk));
        offset += chunk;
    }
    return static_cast<uint32_t>(crc);
}

/** 追加一个 stored 条目（本地文件头 + 数据），并返回对应的中央目录记录 */
std::string append_stored_entry(std::string &output, const std::string &name, const std::string &content) {
    if (name.size() > 0xFFFF) return {};
    if (content.size() > 0xFFFFFFFFull) return {};
    if (output.size() > 0xFFFFFFFFull) return {};
    const uint32_t offset = static_cast<uint32_t>(output.size());
    const uint32_t size = static_cast<uint32_t>(content.size());
    const uint32_t crc = crc_of(content);
    const uint16_t flags = 0x0800;  // UTF-8 文件名

    push32(output, 0x04034b50);
    push16(output, 20);
    push16(output, flags);
    push16(output, 0);  // stored
    push16(output, 0);  // time
    push16(output, 0);  // date
    push32(output, crc);
    push32(output, size);
    push32(output, size);
    push16(output, static_cast<uint16_t>(name.size()));
    push16(output, 0);
    output += name;
    output += content;

    std::string central;
    central.reserve(46 + name.size());
    push32(central, 0x02014b50);
    push16(central, 20);  // version made by
    push16(central, 20);  // version needed
    push16(central, flags);
    push16(central, 0);
    push16(central, 0);
    push16(central, 0);
    push32(central, crc);
    push32(central, size);
    push32(central, size);
    push16(central, static_cast<uint16_t>(name.size()));
    push16(central, 0);  // extra len
    push16(central, 0);  // comment len
    push16(central, 0);  // disk start
    push16(central, 0);  // internal attrs
    push32(central, 0);  // external attrs
    push32(central, offset);
    central += name;
    return central;
}

} // namespace

bool prepare(const std::string &path, Prepared &out, std::string &err, const std::string &algorithm) {
    out = Prepared();
    err.clear();
    const std::string alg = digest::normalize(algorithm);
    const std::string alg_name = jar_algorithm_name(alg);
    if (alg_name.empty()) {
        err = "不支持的摘要算法：" + algorithm;
        return false;
    }

    std::string data;
    if (!read_file(path, data, err)) return false;
    zipfmt::Archive archive;
    if (!zipfmt::parse(data, archive, err)) return false;

    std::string main_attrs;
    append_header(main_attrs, "Manifest-Version", "1.0");
    append_header(main_attrs, "Created-By", "CertumSigner");
    main_attrs += "\r\n";

    std::string manifest = main_attrs;
    // 保存每个清单段的 (name, 摘要(manifest section))，稍后写进 .SF
    std::vector<std::pair<std::string, std::string>> section_digests;

    for (const zipfmt::Entry &entry : archive.entries) {
        if (zipfmt::is_directory(entry) || zipfmt::is_jar_signature_entry(entry.name)) continue;
        if (entry.name.find('\r') != std::string::npos || entry.name.find('\n') != std::string::npos) {
            err = "JAR 条目名包含非法换行符";
            return false;
        }
        std::string content;
        if (!zipfmt::extract(data, entry, content, err)) return false;
        const std::string digest = hash_bytes(content, alg);
        if (digest.size() != digest::byte_length(alg)) {
            err = "计算条目 " + alg_name + " 摘要失败：" + entry.name;
            return false;
        }

        std::string section;
        append_header(section, "Name", entry.name);
        append_header(section, alg_name + "-Digest", base64_encode(digest));
        section += "\r\n";

        manifest += section;
        section_digests.emplace_back(entry.name, hash_bytes(section, alg));
    }

    if (section_digests.empty()) {
        err = "JAR 中没有可签名的条目";
        return false;
    }

    const std::string manifest_digest = hash_bytes(manifest, alg);
    const std::string main_attrs_digest = hash_bytes(main_attrs, alg);
    if (manifest_digest.size() != digest::byte_length(alg) ||
        main_attrs_digest.size() != digest::byte_length(alg)) {
        err = "计算 MANIFEST.MF 摘要失败";
        return false;
    }

    std::string sf;
    append_header(sf, "Signature-Version", "1.0");
    append_header(sf, "Created-By", "CertumSigner");
    append_header(sf, alg_name + "-Digest-Manifest", base64_encode(manifest_digest));
    append_header(sf, alg_name + "-Digest-Manifest-Main-Attributes", base64_encode(main_attrs_digest));
    sf += "\r\n";
    for (const auto &item : section_digests) {
        std::string section;
        append_header(section, "Name", item.first);
        append_header(section, alg_name + "-Digest", base64_encode(item.second));
        section += "\r\n";
        sf += section;
    }

    const std::string signed_attrs = build_data_signed_attributes(sf, alg);
    if (signed_attrs.empty()) {
        err = "生成 JAR signedAttributes 失败";
        return false;
    }
    const std::string attrs_digest = hash_bytes(signed_attrs, alg);
    if (attrs_digest.size() != digest::byte_length(alg)) {
        err = "计算 JAR 签名输入摘要失败";
        return false;
    }

    out.manifest = std::move(manifest);
    out.sf = std::move(sf);
    out.signed_attrs = signed_attrs;
    out.digest_hex = to_hex(attrs_digest);
    return true;
}

bool write_signed(const std::string &path, const Prepared &prepared, const std::string &pkcs7_der,
                  std::string &err) {
    err.clear();
    if (prepared.manifest.empty() || prepared.sf.empty() || pkcs7_der.empty()) {
        err = "JAR 签名数据不完整";
        return false;
    }

    std::string data;
    if (!read_file(path, data, err)) return false;
    zipfmt::Archive archive;
    if (!zipfmt::parse(data, archive, err)) return false;

    std::string output;
    output.reserve(data.size() + prepared.manifest.size() + prepared.sf.size() + pkcs7_der.size() + 512);
    std::vector<std::string> central_records;

    // MANIFEST.MF 必须放在最前面：JarInputStream 只从开头读取清单，否则条目会被视为未签名
    struct NewEntry {
        const char *name;
        const std::string *content;
    };
    const NewEntry additions[] = {
        {kManifestName, &prepared.manifest},
        {kSfName, &prepared.sf},
        {kBlockName, &pkcs7_der},
    };
    for (const NewEntry &item : additions) {
        std::string central = append_stored_entry(output, item.name, *item.content);
        if (central.empty()) {
            err = "写入 JAR 签名文件失败";
            return false;
        }
        central_records.push_back(std::move(central));
    }

    for (const zipfmt::Entry &entry : archive.entries) {
        if (zipfmt::is_jar_signature_entry(entry.name)) continue;
        if ((entry.flags & 0x0001) != 0) {
            err = "不支持加密的 ZIP 条目：" + entry.name;
            return false;
        }
        if (entry.name.size() > 0xFFFF || output.size() > 0xFFFFFFFFull) {
            err = "JAR 过大，无法重写";
            return false;
        }
        const uint32_t new_offset = static_cast<uint32_t>(output.size());
        const std::string compressed(data, entry.data_offset, entry.compressed_size);
        const uint16_t flags = static_cast<uint16_t>(entry.flags & ~0x0008u);

        // 重新写一个不带 data descriptor 的本地文件头：尺寸/crc 以中央目录为准
        push32(output, 0x04034b50);
        push16(output, 20);
        push16(output, flags);
        push16(output, entry.method);
        push16(output, entry.mod_time);
        push16(output, entry.mod_date);
        push32(output, entry.crc32);
        push32(output, entry.compressed_size);
        push32(output, entry.uncompressed_size);
        push16(output, static_cast<uint16_t>(entry.name.size()));
        push16(output, 0);
        output += entry.name;
        output += compressed;

        std::string central = entry.central_record;
        put16(central, 8, flags);
        put32(central, 42, new_offset);
        central_records.push_back(std::move(central));
    }

    if (central_records.size() > 0xFFFF || output.size() > 0xFFFFFFFFull) {
        err = "JAR 条目过多或过大";
        return false;
    }
    const uint32_t cd_offset = static_cast<uint32_t>(output.size());
    for (const std::string &record : central_records) output += record;
    if (output.size() > 0xFFFFFFFFull) {
        err = "JAR 过大，无法写入";
        return false;
    }
    const uint32_t cd_size = static_cast<uint32_t>(output.size() - cd_offset);
    const uint16_t count = static_cast<uint16_t>(central_records.size());

    push32(output, 0x06054b50);
    push16(output, 0);
    push16(output, 0);
    push16(output, count);
    push16(output, count);
    push32(output, cd_size);
    push32(output, cd_offset);
    push16(output, static_cast<uint16_t>(archive.comment.size()));
    output += archive.comment;

    return write_file(path, output, err);
}

bool has_signature(const std::string &path) {
    std::string data;
    std::string err;
    if (!read_file(path, data, err)) return false;
    zipfmt::Archive archive;
    if (!zipfmt::parse(data, archive, err)) return false;
    for (const zipfmt::Entry &entry : archive.entries) {
        if (!zipfmt::is_jar_signature_entry(entry.name)) continue;
        if (to_lower(entry.name) == "meta-inf/manifest.mf") continue;
        return true;
    }
    return false;
}

} // namespace jar
} // namespace cs
