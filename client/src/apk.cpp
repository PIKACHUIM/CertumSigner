#include "apk.h"

#include "digest.h"
#include "pkcs7.h"
#include "util.h"
#include "zipfmt.h"

#include <algorithm>
#include <cstdint>
#include <utility>

namespace cs {
namespace apk {

namespace {

constexpr uint32_t kAlgRsaPkcs1Sha256 = 0x0103;
constexpr uint32_t kAlgRsaPkcs1Sha512 = 0x0104;
constexpr uint32_t kSdkV3Min = 28;  // v3 从 Android 9（API 28）开始支持
constexpr uint32_t kSdkV3Max = 0x7FFFFFFFu;
constexpr uint32_t kV2BlockId = 0x7109871Au;
constexpr uint32_t kV3BlockId = 0xF05368C0u;
constexpr size_t kChunkSize = 1024 * 1024;

void push32(std::string &out, uint32_t value) {
    out.push_back(static_cast<char>(value & 0xFF));
    out.push_back(static_cast<char>((value >> 8) & 0xFF));
    out.push_back(static_cast<char>((value >> 16) & 0xFF));
    out.push_back(static_cast<char>((value >> 24) & 0xFF));
}

void push64(std::string &out, uint64_t value) {
    for (int i = 0; i < 8; i++) out.push_back(static_cast<char>((value >> (8 * i)) & 0xFF));
}

void put32(std::string &out, size_t offset, uint32_t value) {
    out[offset] = static_cast<char>(value & 0xFF);
    out[offset + 1] = static_cast<char>((value >> 8) & 0xFF);
    out[offset + 2] = static_cast<char>((value >> 16) & 0xFF);
    out[offset + 3] = static_cast<char>((value >> 24) & 0xFF);
}

uint64_t rd64(const std::string &data, size_t offset) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) {
        value |= static_cast<uint64_t>(static_cast<unsigned char>(data[offset + i])) << (8 * i);
    }
    return value;
}

/** uint32 长度前缀 + 内容 */
std::string length_prefixed(const std::string &content) {
    std::string out;
    out.reserve(4 + content.size());
    push32(out, static_cast<uint32_t>(content.size()));
    out += content;
    return out;
}

struct Layout {
    uint32_t eocd_offset = 0;
    uint32_t cd_offset = 0;
    uint32_t cd_size = 0;
    /** 去掉旧签名块后，新签名块应插入的位置（等于条目数据末尾） */
    uint32_t block_start = 0;
};

bool locate(const std::string &data, Layout &layout, std::string &err) {
    // parse() 已经拒绝 ZIP64 / 分卷并校验中央目录
    zipfmt::Archive archive;
    if (!zipfmt::parse(data, archive, err)) return false;
    if (archive.entries.empty()) {
        err = "APK 为空";
        return false;
    }
    bool has_manifest = false;
    for (const zipfmt::Entry &entry : archive.entries) {
        if (entry.name == "AndroidManifest.xml") {
            has_manifest = true;
            break;
        }
    }
    if (!has_manifest) {
        err = "文件里没有 AndroidManifest.xml，不是有效的 APK";
        return false;
    }
    if (static_cast<uint64_t>(archive.cd_offset) + archive.cd_size != archive.eocd_offset) {
        err = "APK 中央目录与 EOCD 之间有多余数据";
        return false;
    }

    layout = Layout();
    layout.eocd_offset = archive.eocd_offset;
    layout.cd_offset = archive.cd_offset;
    layout.cd_size = archive.cd_size;
    layout.block_start = archive.cd_offset;

    static const char kMagic[] = "APK Sig Block 42";
    if (archive.cd_offset >= 32 && data.compare(archive.cd_offset - 16, 16, kMagic) == 0) {
        const uint64_t size_bottom = rd64(data, archive.cd_offset - 24);
        if (size_bottom < 24 || size_bottom + 8 > archive.cd_offset) {
            err = "已有 APK Signing Block 大小字段异常";
            return false;
        }
        const uint64_t start = archive.cd_offset - size_bottom - 8;
        if (rd64(data, static_cast<size_t>(start)) != size_bottom) {
            err = "已有 APK Signing Block 的大小字段不一致";
            return false;
        }
        layout.block_start = static_cast<uint32_t>(start);
    }
    return true;
}

/** 按 Android 规范计算 sections 1/3/4 的 1 MB 分块内容摘要 */
bool chunked_content_digest(const std::string &data, const Layout &layout, const std::string &algorithm,
                            std::string &digest, std::string &err) {
    const size_t digest_len = digest::byte_length(algorithm);
    if (digest_len == 0) {
        err = "不支持的摘要算法：" + algorithm;
        return false;
    }
    std::string eocd(data, layout.eocd_offset, data.size() - layout.eocd_offset);
    if (eocd.size() < 22) {
        err = "APK 的 EOCD 不完整";
        return false;
    }
    // 计算摘要时，EOCD 中的中央目录偏移指向 APK Signing Block 的起始位置
    put32(eocd, 16, layout.block_start);

    const std::string section1(data, 0, layout.block_start);
    const std::string section3(data, layout.cd_offset, layout.cd_size);

    std::string chunk_digests;
    const std::string *sections[] = {&section1, &section3, &eocd};
    for (const std::string *section : sections) {
        for (size_t offset = 0; offset < section->size(); offset += kChunkSize) {
            const size_t length = std::min(kChunkSize, section->size() - offset);
            std::string prefixed;
            prefixed.reserve(5 + length);
            prefixed.push_back(static_cast<char>(0xA5));
            push32(prefixed, static_cast<uint32_t>(length));
            prefixed.append(*section, offset, length);
            const std::string chunk_digest = hash_bytes(prefixed, algorithm);
            if (chunk_digest.size() != digest_len) {
                err = "计算 APK 分块摘要失败";
                return false;
            }
            chunk_digests += chunk_digest;
        }
    }

    const size_t chunk_count = chunk_digests.size() / digest_len;
    if (chunk_count > 0xFFFFFFFFull) {
        err = "APK 分块数量超出上限";
        return false;
    }
    std::string top;
    top.reserve(5 + chunk_digests.size());
    top.push_back(static_cast<char>(0x5A));
    push32(top, static_cast<uint32_t>(chunk_count));
    top += chunk_digests;
    digest = hash_bytes(top, algorithm);
    if (digest.size() != digest_len) {
        err = "计算 APK 内容摘要失败";
        return false;
    }
    return true;
}

/** 构造 signedData 前缀（digests + certificates + 可选 SDK 范围 + empty attrs） */
std::string build_signed_data(const std::string &content_digest, const std::string &cert_der, bool v3,
                              uint32_t algorithm_id) {
    // digests：长度前缀序列，每项本身也是长度前缀：LP(算法 ID + LP(摘要))
    std::string digest_entry;
    push32(digest_entry, algorithm_id);
    digest_entry += length_prefixed(content_digest);
    std::string digests = length_prefixed(length_prefixed(digest_entry));
    std::string certificates = length_prefixed(length_prefixed(cert_der));

    std::string signed_data = digests + certificates;
    if (v3) {
        push32(signed_data, kSdkV3Min);
        push32(signed_data, kSdkV3Max);
    }
    signed_data += length_prefixed(std::string());
    return signed_data;
}

/** 单个签名方案的 signer block 主体（不含 signer 与 signers 自身的长度前缀） */
std::string build_signer_body(const SchemePlan &plan, bool v3, const std::string &signature,
                              const std::string &public_key_spki, uint32_t algorithm_id) {
    std::string signature_entry;
    push32(signature_entry, algorithm_id);
    signature_entry += length_prefixed(signature);
    std::string signatures = length_prefixed(length_prefixed(signature_entry));

    std::string signer = length_prefixed(plan.signed_data);
    if (v3) {
        push32(signer, kSdkV3Min);
        push32(signer, kSdkV3Max);
    }
    signer += signatures;
    signer += length_prefixed(public_key_spki);
    return signer;
}

std::string build_pair(uint32_t id, const std::string &scheme_value) {
    std::string pair;
    push64(pair, static_cast<uint64_t>(4 + scheme_value.size()));
    push32(pair, id);
    pair += scheme_value;
    return pair;
}

std::string build_signing_block(const Prepared &prepared, const std::vector<std::string> &signatures) {
    std::string pairs;
    for (size_t i = 0; i < prepared.plans.size(); i++) {
        const SchemePlan &plan = prepared.plans[i];
        const bool v3 = plan.scheme == "v3";
        const std::string signer =
            build_signer_body(plan, v3, signatures[i], prepared.public_key_spki, prepared.signature_algorithm_id);
        // 方案块 = 长度前缀的 signers 序列（内含单个长度前缀 signer）
        const std::string scheme_value = length_prefixed(length_prefixed(signer));
        pairs += build_pair(v3 ? kV3BlockId : kV2BlockId, scheme_value);
    }
    const uint64_t block_size = pairs.size() + 8 + 16;
    std::string block;
    block.reserve(static_cast<size_t>(block_size) + 8);
    push64(block, block_size);
    block += pairs;
    push64(block, block_size);
    block += "APK Sig Block 42";
    return block;
}

} // namespace

bool prepare(const std::string &path, const std::string &cert_der, Prepared &out, std::string &err,
             const std::string &algorithm) {
    out = Prepared();
    err.clear();
    if (cert_der.empty()) {
        err = "缺少签名证书";
        return false;
    }
    const std::string alg = digest::normalize(algorithm);
    uint32_t algorithm_id = 0;
    if (alg == "sha256") {
        algorithm_id = kAlgRsaPkcs1Sha256;
    } else if (alg == "sha512") {
        algorithm_id = kAlgRsaPkcs1Sha512;
    } else {
        err = "APK v2/v3 签名仅支持 SHA-256 / SHA-512";
        return false;
    }
    std::string data;
    if (!read_file(path, data, err)) return false;
    Layout layout;
    if (!locate(data, layout, err)) return false;

    std::string content_digest;
    if (!chunked_content_digest(data, layout, alg, content_digest, err)) return false;

    const std::string signed_v2 = build_signed_data(content_digest, cert_der, false, algorithm_id);
    const std::string signed_v3 = build_signed_data(content_digest, cert_der, true, algorithm_id);

    std::string spki = certificate_spki_der(cert_der, err);
    if (spki.empty()) return false;

    for (int i = 0; i < 2; i++) {
        SchemePlan plan;
        plan.scheme = i == 0 ? "v2" : "v3";
        plan.signed_data = i == 0 ? signed_v2 : signed_v3;
        const std::string digest = hash_bytes(plan.signed_data, alg);
        if (digest.size() != digest::byte_length(alg)) {
            err = "计算 APK signedData 摘要失败";
            return false;
        }
        plan.digest_hex = to_hex(digest);
        out.plans.push_back(std::move(plan));
    }
    out.public_key_spki = std::move(spki);
    out.signature_algorithm_id = algorithm_id;
    return true;
}

bool write_signed(const std::string &path, const Prepared &prepared, const std::vector<std::string> &signatures,
                  std::string &err) {
    err.clear();
    if (prepared.plans.size() != 2 || signatures.size() != prepared.plans.size()) {
        err = "APK 签名数据不完整";
        return false;
    }
    if (prepared.public_key_spki.empty()) {
        err = "缺少公钥 SubjectPublicKeyInfo";
        return false;
    }

    std::string data;
    if (!read_file(path, data, err)) return false;
    Layout layout;
    if (!locate(data, layout, err)) return false;

    const std::string block = build_signing_block(prepared, signatures);
    if (block.empty()) {
        err = "组装 APK Signing Block 失败";
        return false;
    }

    const uint64_t new_cd_offset = static_cast<uint64_t>(layout.block_start) + block.size();
    if (new_cd_offset > 0xFFFFFFFFull) {
        err = "APK 过大，无法写入签名块";
        return false;
    }

    std::string eocd(data, layout.eocd_offset, data.size() - layout.eocd_offset);
    put32(eocd, 16, static_cast<uint32_t>(new_cd_offset));

    std::string output;
    output.reserve(static_cast<size_t>(new_cd_offset) + layout.cd_size + eocd.size());
    output.append(data, 0, layout.block_start);
    output += block;
    output.append(data, layout.cd_offset, layout.cd_size);
    output += eocd;
    return write_file(path, output, err);
}

bool has_signature(const std::string &path) {
    std::string data;
    std::string err;
    if (!read_file(path, data, err)) return false;
    zipfmt::Archive archive;
    if (!zipfmt::parse(data, archive, err)) return false;
    static const char kMagic[] = "APK Sig Block 42";
    return archive.cd_offset >= 32 && data.compare(archive.cd_offset - 16, 16, kMagic) == 0;
}

} // namespace apk
} // namespace cs
