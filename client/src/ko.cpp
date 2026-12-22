#include "ko.h"

#include "util.h"

#include <cstdint>

namespace cs {
namespace ko {

namespace {

const char kMagic[] = "~Module signature appended~\n";
constexpr size_t kMagicLen = sizeof(kMagic) - 1;
constexpr size_t kInfoLen = 12;

struct ModuleSignatureInfo {
    uint8_t algo = 0;
    uint8_t hash = 0;
    uint8_t id_type = 2;  // MODULE_SIGNATURE_TYPE_PKCS7
    uint8_t signer_len = 0;
    uint8_t key_id_len = 0;
    uint8_t pad[3] = {0, 0, 0};
    uint32_t sig_len = 0;  // big endian on disk
};

} // namespace

bool has_signature(const std::string &path) {
    std::string data;
    std::string err;
    if (!read_file(path, data, err)) return false;
    return data.size() >= kMagicLen && data.compare(data.size() - kMagicLen, kMagicLen, kMagic) == 0;
}

bool append_signature(const std::string &path, const std::string &cms_der, std::string &err) {
    err.clear();
    if (cms_der.empty()) {
        err = "内核模块签名数据为空";
        return false;
    }
    std::string module;
    if (!read_file(path, module, err)) return false;

    // 重复签名时先剥离旧签名，避免旧签名留在模块正文里导致内核拒绝加载
    if (module.size() >= kMagicLen && module.compare(module.size() - kMagicLen, kMagicLen, kMagic) == 0) {
        std::string content;
        std::string old_signature;
        if (!split_signed(module, content, old_signature, err)) return false;
        module = content;
    }

    ModuleSignatureInfo info;
    info.id_type = 2;
    const uint32_t length = static_cast<uint32_t>(cms_der.size());
    info.sig_len = ((length & 0xff) << 24) | (((length >> 8) & 0xff) << 16) | (((length >> 16) & 0xff) << 8) |
                   ((length >> 24) & 0xff);

    std::string out = module;
    out += cms_der;
    out.append(reinterpret_cast<const char *>(&info), sizeof(info));
    out.append(kMagic, kMagicLen);
    return write_file(path, out, err);
}

bool split_signed(const std::string &file_bytes, std::string &content, std::string &signature, std::string &err) {
    err.clear();
    content.clear();
    signature.clear();
    if (file_bytes.size() <= kMagicLen + kInfoLen) {
        err = "不是已签名的内核模块（缺少签名尾部）";
        return false;
    }
    if (file_bytes.compare(file_bytes.size() - kMagicLen, kMagicLen, kMagic) != 0) {
        err = "不是已签名的内核模块（缺少 ~Module signature appended~ 标记）";
        return false;
    }
    const size_t info_offset = file_bytes.size() - kMagicLen - kInfoLen;
    ModuleSignatureInfo info{};
    for (size_t i = 0; i < kInfoLen; i++) reinterpret_cast<uint8_t *>(&info)[i] = static_cast<uint8_t>(file_bytes[info_offset + i]);
    const uint32_t sig_len = ((static_cast<uint32_t>(info.sig_len) & 0xff) << 24) |
                             ((static_cast<uint32_t>(info.sig_len) >> 8) & 0xff) << 16 |
                             ((static_cast<uint32_t>(info.sig_len) >> 16) & 0xff) << 8 |
                             ((static_cast<uint32_t>(info.sig_len) >> 24) & 0xff);
    if (info.id_type != 2) {
        err = "不支持的模块签名类型（仅支持 PKCS#7）";
        return false;
    }
    if (sig_len == 0 || sig_len > info_offset) {
        err = "模块签名长度不合法";
        return false;
    }
    content = file_bytes.substr(0, info_offset - sig_len);
    signature = file_bytes.substr(info_offset - sig_len, sig_len);
    return true;
}

} // namespace ko
} // namespace cs
