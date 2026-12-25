#include "catalog.h"

#include "der.h"
#include "digest.h"
#include "pkcs7.h"
#include "util.h"

#include <openssl/bio.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <random>
#include <vector>

namespace cs {
namespace catalog {

namespace {

const char *kSignedDataOid = "1.2.840.113549.1.7.2";
const char *kContentTypeOid = "1.2.840.113549.1.9.3";
const char *kMessageDigestOid = "1.2.840.113549.1.9.4";
const char *kSpcSpOpusInfoOid = "1.3.6.1.4.1.311.2.1.12";
const char *kRsaEncryptionOid = "1.2.840.113549.1.1.1";
const char *kTimestampOid = "1.3.6.1.4.1.311.3.3.1";
const char *kCatalogList = "1.3.6.1.4.1.311.10.1";
const char *kCatalogListLegacy = "1.3.6.1.4.1.311.12.1.2";

struct Tlv {
    unsigned char tag = 0;
    size_t start = 0;        // 标签起始位置
    size_t content = 0;      // 内容起始位置
    size_t end = 0;          // 元素结束位置（不含）
};

bool read_tlv(const std::string &data, size_t offset, size_t limit, Tlv &out) {
    out = Tlv();
    if (offset >= limit || limit > data.size()) return false;
    const unsigned char tag = static_cast<unsigned char>(data[offset]);
    if ((tag & 0x1F) == 0x1F) return false;  // 不支持多字节标签
    size_t pos = offset + 1;
    if (pos >= limit) return false;
    unsigned char first = static_cast<unsigned char>(data[pos++]);
    size_t length = 0;
    if (first < 0x80) {
        length = first;
    } else {
        const size_t count = first & 0x7F;
        if (count == 0 || count > 4 || pos + count > limit) return false;
        for (size_t i = 0; i < count; i++) {
            length = (length << 8) | static_cast<unsigned char>(data[pos++]);
        }
    }
    if (length > limit - pos) return false;
    out.tag = tag;
    out.start = offset;
    out.content = pos;
    out.end = pos + length;
    return true;
}

std::vector<Tlv> children(const std::string &data, const Tlv &parent) {
    std::vector<Tlv> out;
    size_t pos = parent.content;
    while (pos < parent.end) {
        Tlv child;
        if (!read_tlv(data, pos, parent.end, child)) return {};
        out.push_back(child);
        pos = child.end;
    }
    return out;
}

std::string decode_oid(const std::string &data, const Tlv &tlv) {
    if (tlv.tag != 0x06 || tlv.content >= tlv.end) return {};
    std::string out;
    size_t pos = tlv.content;
    unsigned long first = 0;
    const unsigned char initial = static_cast<unsigned char>(data[pos++]);
    first = initial / 40;
    if (first > 2) first = 2;
    out = std::to_string(first) + "." + std::to_string(initial - static_cast<unsigned char>(first * 40));
    unsigned long value = 0;
    bool open = false;
    while (pos < tlv.end) {
        const unsigned char byte = static_cast<unsigned char>(data[pos++]);
        value = (value << 7) | (byte & 0x7F);
        open = true;
        if ((byte & 0x80) == 0) {
            out += "." + std::to_string(value);
            value = 0;
            open = false;
        } else if (value > 0x1FFFFFFFUL) {
            return {};
        }
    }
    if (open) return {};
    return out;
}

std::string attribute(const char *oid, const std::string &value) {
    return der::sequence(der::oid(oid) + der::set(value));
}

} // namespace

const char *kCatalogListOid() { return kCatalogList; }
const char *kCatalogListLegacyOid() { return kCatalogListLegacy; }

namespace {

const char *kGenericFileGuid = "{DE351A42-8E59-11D0-8C47-00C04FC295EE}";
const char *kPeImageGuid = "{C689AAB8-8E78-11D0-8C47-00C04FC295EE}";
const char *kSpcAttributeOid = "1.3.6.1.4.1.311.2.1.4";
const char *kMemberInfoOid = "1.3.6.1.4.1.311.12.2.2";
const char *kGenericFileTypeOid = "1.3.6.1.4.1.311.2.1.25";
const char *kPeImageTypeOid = "1.3.6.1.4.1.311.2.1.15";

std::string upper_ascii(std::string value) {
    for (char &ch : value) {
        if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 'a' + 'A');
    }
    return value;
}

/** makecat 把文件哈希写成 UTF-16LE 的十六进制字符串，末尾带 NUL */
std::string utf16le_hex(const std::string &hex) {
    std::string out;
    out.reserve(hex.size() * 2 + 2);
    for (char ch : hex) {
        out.push_back(ch);
        out.push_back('\0');
    }
    out.push_back('\0');
    out.push_back('\0');
    return out;
}

std::string decode_utf16le_hex(const std::string &data) {
    std::string out;
    for (size_t i = 0; i + 1 < data.size(); i += 2) {
        const unsigned char low = static_cast<unsigned char>(data[i]);
        const unsigned char high = static_cast<unsigned char>(data[i + 1]);
        if (low == 0 && high == 0) break;
        if (high != 0) return {};
        out.push_back(static_cast<char>(low));
    }
    return out;
}

std::string utc_time_now() {
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%02d%02d%02d%02d%02d%02dZ", (tm.tm_year + 1900) % 100, tm.tm_mon + 1,
                  tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return der::tlv(0x17, buffer);
}

std::string random_guid_bytes() {
    std::random_device rd;
    std::mt19937_64 gen((static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd()) ^
                        static_cast<uint64_t>(std::time(nullptr)));
    std::string out(16, '\0');
    for (size_t i = 0; i < 16; i++) out[i] = static_cast<char>(gen() & 0xFF);
    return out;
}

std::string catalog_attribute(const char *oid, const std::string &value) {
    return der::sequence(der::oid(oid) + der::set(value));
}

} // namespace

bool parse(const std::string &data, Catalog &out, std::string &err) {
    out = Catalog();
    err.clear();
    Tlv outer;
    if (!read_tlv(data, 0, data.size(), outer) || outer.tag != 0x30 || outer.end != data.size()) {
        err = "不是合法的目录文件（PKCS#7 结构不完整）";
        return false;
    }
    const auto ci = children(data, outer);
    if (ci.size() < 2 || ci[0].tag != 0x06 || ci[1].tag != 0xA0) {
        err = "目录文件不是 PKCS#7 ContentInfo";
        return false;
    }
    if (decode_oid(data, ci[0]) != kSignedDataOid) {
        err = "目录文件不是 PKCS#7 SignedData";
        return false;
    }
    Tlv signed_data;
    if (!read_tlv(data, ci[1].content, ci[1].end, signed_data) || signed_data.tag != 0x30 ||
        signed_data.end != ci[1].end) {
        err = "目录文件的 SignedData 结构无效";
        return false;
    }
    const auto sd = children(data, signed_data);
    if (sd.size() < 4 || sd[0].tag != 0x02 || sd[1].tag != 0x31 || sd[2].tag != 0x30) {
        err = "目录文件的 SignedData 缺少必需字段";
        return false;
    }
    const auto content_info = children(data, sd[2]);
    if (content_info.size() < 2 || content_info[0].tag != 0x06 || content_info[1].tag != 0xA0) {
        err = "目录文件缺少 eContent";
        return false;
    }
    out.content_type_oid = decode_oid(data, content_info[0]);
    if (out.content_type_oid.empty()) {
        err = "目录文件的 eContentType 无效";
        return false;
    }
    // eContent 可能是裸 CTL SEQUENCE（Windows 目录的常规编码），也可能是标准 OCTET STRING
    const size_t start = content_info[1].content;
    const size_t end = content_info[1].end;
    if (start >= end) {
        err = "目录文件内容为空";
        return false;
    }
    const unsigned char first = static_cast<unsigned char>(data[start]);
    if (first == 0x04) {
        Tlv octets;
        if (!read_tlv(data, start, end, octets) || octets.end != end) {
            err = "目录文件的 eContent 编码无效";
            return false;
        }
        out.ctl = data.substr(octets.content, octets.end - octets.content);
    } else {
        out.ctl = data.substr(start, end - start);
    }
    Tlv ctl;
    if (!read_tlv(out.ctl, 0, out.ctl.size(), ctl) || ctl.tag != 0x30 || ctl.end != out.ctl.size()) {
        err = "目录文件的 CTL 不是完整的 SEQUENCE";
        return false;
    }
    // 最后一个字段是 signerInfos（SET）
    out.has_signers = sd.back().tag == 0x31 && sd.back().end > sd.back().content;
    return true;
}

bool has_signature(const std::string &data) {
    Catalog parsed;
    std::string err;
    return parse(data, parsed, err) && parsed.has_signers;
}

std::string build_signed_attributes(const std::string &ctl_der, const std::string &content_type_oid,
                                    const std::string &algorithm) {
    if (!digest::valid(algorithm) || content_type_oid.empty()) return {};
    std::string ctl_body;
    if (!der::content_octets(ctl_der, ctl_body)) return {};
    const std::string content_digest = hash_bytes(ctl_body, algorithm);
    if (content_digest.empty()) return {};

    std::string content_type = attribute(kContentTypeOid, der::oid(content_type_oid));
    std::string message_digest = attribute(kMessageDigestOid, der::octet_string(content_digest));
    // SpcSpOpusInfo：signtool 签目录时带一个空 SEQUENCE{}
    std::string opus = attribute(kSpcSpOpusInfoOid, der::sequence(std::string()));

    std::vector<std::string> attributes = {content_type, message_digest, opus};
    std::sort(attributes.begin(), attributes.end());
    std::string body;
    for (const auto &item : attributes) body += item;
    return der::set(body);
}

std::string build_signed(const Catalog &catalog, const std::string &signed_attrs, const std::string &cert_der,
                         const std::string &issuer_der, const std::string &serial_der,
                         const std::vector<std::string> &chain_der, const std::string &algorithm,
                         const std::string &signature, const std::string &timestamp_token, std::string &err) {
    err.clear();
    if (catalog.content_type_oid.empty() || catalog.ctl.empty()) {
        err = "目录数据不完整";
        return {};
    }
    if (cert_der.empty() || issuer_der.empty() || serial_der.empty() || signature.empty() || signed_attrs.empty()) {
        err = "目录签名数据不完整";
        return {};
    }
    const char *digest_oid = digest::oid(algorithm);
    if (!digest_oid) {
        err = "不支持的摘要算法：" + algorithm;
        return {};
    }

    std::string attrs_implicit = signed_attrs;
    attrs_implicit[0] = static_cast<char>(0xA0);

    std::string unsigned_attrs;
    if (!timestamp_token.empty()) {
        unsigned_attrs = der::context(1, attribute(kTimestampOid, timestamp_token));
    }

    const std::string issuer_and_serial = der::sequence(issuer_der + serial_der);
    const std::string signer_info = der::sequence(
        der::integer(1) + issuer_and_serial + der::algorithm_identifier(digest_oid) + attrs_implicit +
        der::algorithm_identifier(kRsaEncryptionOid) + der::octet_string(signature) + unsigned_attrs);

    std::vector<std::string> cert_list;
    cert_list.push_back(cert_der);
    for (const auto &chain : chain_der) {
        if (chain.empty()) continue;
        if (std::find(cert_list.begin(), cert_list.end(), chain) == cert_list.end()) cert_list.push_back(chain);
    }
    std::string certificates;
    for (const auto &item : cert_list) certificates += item;
    const std::string certificate_set = der::context(0, certificates);

    // eContentType 使用原目录的类型，eContent 直接放 CTL SEQUENCE（与 Authenticode 相同写法）
    const std::string encapsulated =
        der::sequence(der::oid(catalog.content_type_oid) + der::context(0, catalog.ctl));

    const std::string signed_data = der::sequence(
        der::integer(1) + der::set(der::algorithm_identifier(digest_oid)) + encapsulated + certificate_set +
        der::set(signer_info));
    const std::string content_info = der::sequence(der::oid(kSignedDataOid) + der::context(0, signed_data));
    if (!der::is_complete_element(content_info)) {
        err = "生成的目录 PKCS#7 结构长度不一致";
        return {};
    }
    return content_info;
}

bool verify(const std::string &data, std::string &summary, std::string &err) {
    summary.clear();
    err.clear();
    Catalog parsed;
    if (!parse(data, parsed, err)) return false;
    if (!parsed.has_signers) {
        err = "目录文件没有签名";
        return false;
    }

    Tlv outer;
    if (!read_tlv(data, 0, data.size(), outer)) return false;
    const auto ci = children(data, outer);
    Tlv signed_data;
    if (ci.size() < 2 || !read_tlv(data, ci[1].content, ci[1].end, signed_data) || signed_data.tag != 0x30) {
        err = "目录结构无效";
        return false;
    }
    const auto sd = children(data, signed_data);
    if (sd.size() < 4) {
        err = "目录 SignedData 结构无效";
        return false;
    }
    const Tlv *cert_set = nullptr;
    for (size_t i = 3; i + 1 < sd.size(); i++) {
        if (sd[i].tag == 0xA0) cert_set = &sd[i];
    }
    const Tlv &signer_infos = sd.back();
    const auto signers = children(data, signer_infos);
    if (signers.empty() || signers[0].tag != 0x30) {
        err = "目录文件没有签名者信息";
        return false;
    }
    const auto signer = children(data, signers[0]);
    if (signer.size() < 6 || signer[2].tag != 0x30 || signer[3].tag != 0xA0 || signer[5].tag != 0x04) {
        err = "目录签名者信息不完整";
        return false;
    }
    const auto digest_alg = children(data, signer[2]);
    if (digest_alg.empty() || digest_alg[0].tag != 0x06) {
        err = "目录签名缺少摘要算法";
        return false;
    }
    const std::string digest_oid = decode_oid(data, digest_alg[0]);
    std::string algorithm;
    for (const char *name : {"sha1", "sha256", "sha384", "sha512"}) {
        const char *oid = digest::oid(name);
        if (oid && digest_oid == oid) {
            algorithm = name;
            break;
        }
    }
    if (algorithm.empty()) {
        err = "目录签名使用了不支持的摘要算法";
        return false;
    }

    // authenticatedAttributes 在 SignerInfo 里是 [0] IMPLICIT，验签时还原为 SET OF
    std::string signed_attrs = data.substr(signer[3].start, signer[3].end - signer[3].start);
    if (signed_attrs.empty()) {
        err = "目录签名缺少签名属性";
        return false;
    }
    signed_attrs[0] = static_cast<char>(0x31);
    Tlv attrs_tlv;
    if (!read_tlv(signed_attrs, 0, signed_attrs.size(), attrs_tlv) || attrs_tlv.end != signed_attrs.size()) {
        err = "目录签名属性编码无效";
        return false;
    }

    std::string message_digest;
    bool content_type_ok = false;
    for (const Tlv &attr : children(signed_attrs, attrs_tlv)) {
        if (attr.tag != 0x30) continue;
        const auto parts = children(signed_attrs, attr);
        if (parts.size() != 2 || parts[0].tag != 0x06 || parts[1].tag != 0x31) continue;
        const std::string oid = decode_oid(signed_attrs, parts[0]);
        const auto values = children(signed_attrs, parts[1]);
        if (values.empty()) continue;
        if (oid == kMessageDigestOid && values[0].tag == 0x04) {
            message_digest = signed_attrs.substr(values[0].content, values[0].end - values[0].content);
        } else if (oid == kContentTypeOid && values[0].tag == 0x06) {
            content_type_ok = decode_oid(signed_attrs, values[0]) == parsed.content_type_oid;
        }
    }
    if (message_digest.empty()) {
        err = "目录签名缺少消息摘要属性";
        return false;
    }
    if (!content_type_ok) {
        err = "目录签名内容类型与原目录不一致";
        return false;
    }
    std::string ctl_body;
    if (!der::content_octets(parsed.ctl, ctl_body)) {
        err = "目录 CTL 编码无效";
        return false;
    }
    if (hash_bytes(ctl_body, algorithm) != message_digest) {
        err = "目录内容摘要与签名不一致（目录被修改）";
        return false;
    }

    const std::string signature = data.substr(signer[5].content, signer[5].end - signer[5].content);
    if (!cert_set) {
        err = "目录签名缺少证书";
        return false;
    }
    for (const Tlv &cert : children(data, *cert_set)) {
        if (cert.tag != 0x30) continue;
        const std::string cert_der = data.substr(cert.start, cert.end - cert.start);
        std::string verify_error;
        if (!verify_signature(cert_der, signed_attrs, algorithm, signature, verify_error)) continue;
        // 证书签名匹配，提取签名者名称
        const unsigned char *cursor = reinterpret_cast<const unsigned char *>(cert_der.data());
        X509 *x509 = d2i_X509(nullptr, &cursor, static_cast<long>(cert_der.size()));
        if (x509) {
            BIO *bio = BIO_new(BIO_s_mem());
            if (bio) {
                X509_NAME_print_ex(bio, X509_get_subject_name(x509), 0, XN_FLAG_ONELINE);
                char *text = nullptr;
                const long length = BIO_get_mem_data(bio, &text);
                if (text && length > 0) {
                    summary = "签名者：" + std::string(text, static_cast<size_t>(length));
                    if (!summary.empty() && summary.back() == '\r') summary.pop_back();
                }
                BIO_free(bio);
            }
            X509_free(x509);
        }
        return true;
    }
    err = "目录签名与证书不匹配";
    return false;
}

std::string build_unsigned(const std::vector<CatalogEntry> &entries, const std::string &algorithm, std::string &err) {
    err.clear();
    const std::string alg = digest::normalize(algorithm);
    const char *digest_oid = digest::oid(alg);
    if (!digest_oid) {
        err = "不支持的摘要算法：" + algorithm;
        return {};
    }
    if (entries.empty()) {
        err = "目录至少需要一个文件";
        return {};
    }
    const size_t expected_length = digest::hex_length(alg);
    std::string entry_list;
    for (const CatalogEntry &entry : entries) {
        const std::string hex = to_lower(entry.digest_hex);
        if (!looks_like_hex(hex, expected_length)) {
            err = "文件摘要格式无效：" + entry.digest_hex;
            return {};
        }
        const std::string hash_octet = der::octet_string(utf16le_hex(upper_ascii(hex)));

        // SpcAttributeTypeAndOptionalValue：通用文件带 [2]{[0]空}，PE 镜像带 BIT STRING 0x05A0 与同样的空值
        const char *type_oid = entry.pe_image ? kPeImageTypeOid : kGenericFileTypeOid;
        std::string optional;
        if (entry.pe_image) {
            optional = der::sequence(der::bit_string(std::string(1, static_cast<char>(0xA0)), 5) +
                                     der::context(0, der::context(2, der::context_primitive(0, std::string()))));
        } else {
            optional = der::context(2, der::context_primitive(0, std::string()));
        }
        const std::string spc_value = der::sequence(der::oid(type_oid) + optional);
        const std::vector<uint8_t> digest_bytes = from_hex(hex);
        const std::string digest_raw(reinterpret_cast<const char *>(digest_bytes.data()), digest_bytes.size());
        const std::string digest_info =
            der::sequence(der::algorithm_identifier(digest_oid) + der::octet_string(digest_raw));
        const std::string spc_attribute =
            catalog_attribute(kSpcAttributeOid, der::sequence(spc_value + digest_info));

        const std::string guid = entry.pe_image ? kPeImageGuid : kGenericFileGuid;
        const std::string member_info = der::sequence(der::tlv(0x1E, der::bmp_string(guid)) + der::integer(512));
        const std::string member_attribute = catalog_attribute(kMemberInfoOid, member_info);

        std::vector<std::string> attributes = {spc_attribute, member_attribute};
        std::sort(attributes.begin(), attributes.end());
        std::string attr_body;
        for (const auto &item : attributes) attr_body += item;
        entry_list += der::sequence(hash_octet + der::set(attr_body));
    }

    const std::string ctl = der::sequence(
        der::sequence(der::oid("1.3.6.1.4.1.311.12.1.1")) + der::octet_string(random_guid_bytes()) +
        utc_time_now() + der::sequence(der::oid("1.3.6.1.4.1.311.12.1.2") + der::null_value()) +
        der::sequence(entry_list));
    const std::string content_info =
        der::sequence(der::oid(kCatalogList) + der::context(0, ctl));
    const std::string signed_data = der::sequence(der::integer(1) + der::set(std::string()) + content_info +
                                                  der::set(std::string()));
    const std::string out = der::sequence(der::oid(kSignedDataOid) + der::context(0, signed_data));
    if (!der::is_complete_element(out)) {
        err = "生成的未签名目录结构长度不一致";
        return {};
    }
    return out;
}

bool member_digests(const std::string &data, std::vector<MemberDigest> &out, std::string &err) {
    out.clear();
    err.clear();
    Catalog parsed;
    if (!parse(data, parsed, err)) return false;
    Tlv ctl;
    if (!read_tlv(parsed.ctl, 0, parsed.ctl.size(), ctl) || ctl.tag != 0x30) {
        err = "目录 CTL 编码无效";
        return false;
    }
    const auto parts = children(parsed.ctl, ctl);
    // CTL：版本 SEQUENCE、subjectGuid OCTET、thisUpdate、目录列表标识 SEQUENCE、成员 SEQUENCE OF
    const Tlv *entries = nullptr;
    for (size_t i = 3; i < parts.size(); i++) {
        if (parts[i].tag != 0x30) continue;
        const auto maybe = children(parsed.ctl, parts[i]);
        if (!maybe.empty() && maybe[0].tag == 0x30) {
            const auto first = children(parsed.ctl, maybe[0]);
            if (!first.empty() && first[0].tag == 0x04) {
                entries = &parts[i];
                break;
            }
        }
    }
    if (!entries) return true;
    for (const Tlv &entry : children(parsed.ctl, *entries)) {
        if (entry.tag != 0x30) continue;
        const auto fields = children(parsed.ctl, entry);
        if (fields.size() < 2 || fields[0].tag != 0x04 || fields[1].tag != 0x31) continue;
        // 目录成员有两种写法：makecat/客户端生成的 UTF-16LE 十六进制字符串，
        // 以及系统新目录直接放的原始摘要字节；两种都识别。
        const std::string raw_hash = parsed.ctl.substr(fields[0].content, fields[0].end - fields[0].content);
        auto algorithm_for_hex_length = [](size_t length) -> std::string {
            if (length == 40) return "sha1";
            if (length == 64) return "sha256";
            if (length == 96) return "sha384";
            if (length == 128) return "sha512";
            return {};
        };
        auto algorithm_for_byte_length = [](size_t length) -> std::string {
            if (length == 20) return "sha1";
            if (length == 32) return "sha256";
            if (length == 48) return "sha384";
            if (length == 64) return "sha512";
            return {};
        };
        MemberDigest found;
        const std::string hash_text = decode_utf16le_hex(raw_hash);
        const std::string text_algorithm =
            hash_text.empty() ? std::string() : algorithm_for_hex_length(hash_text.size());
        if (!text_algorithm.empty() && looks_like_hex(hash_text, hash_text.size())) {
            found.algorithm = text_algorithm;
            found.digest_hex = to_lower(hash_text);
        } else {
            const std::string raw_algorithm = algorithm_for_byte_length(raw_hash.size());
            if (!raw_algorithm.empty()) {
                found.algorithm = raw_algorithm;
                found.digest_hex = to_lower(to_hex(raw_hash));
            }
        }
        bool attr_found = false;
        for (const Tlv &attr : children(parsed.ctl, fields[1])) {
            if (attr_found || attr.tag != 0x30) continue;
            const auto parts_attr = children(parsed.ctl, attr);
            if (parts_attr.size() != 2 || parts_attr[0].tag != 0x06 || parts_attr[1].tag != 0x31) continue;
            if (decode_oid(parsed.ctl, parts_attr[0]) != kSpcAttributeOid) continue;
            for (const Tlv &value : children(parsed.ctl, parts_attr[1])) {
                if (attr_found || value.tag != 0x30) continue;
                const auto value_parts = children(parsed.ctl, value);
                if (value_parts.size() < 2 || value_parts[0].tag != 0x30 || value_parts[1].tag != 0x30) continue;
                const auto digest_parts = children(parsed.ctl, value_parts[1]);
                if (digest_parts.size() < 2 || digest_parts[0].tag != 0x30 || digest_parts[1].tag != 0x04) continue;
                const auto alg_parts = children(parsed.ctl, digest_parts[0]);
                if (alg_parts.empty() || alg_parts[0].tag != 0x06) continue;
                const std::string oid = decode_oid(parsed.ctl, alg_parts[0]);
                std::string algorithm;
                for (const char *name : {"sha1", "sha256", "sha384", "sha512"}) {
                    const char *candidate = digest::oid(name);
                    if (candidate && oid == candidate) {
                        algorithm = name;
                        break;
                    }
                }
                if (algorithm.empty()) continue;
                const std::string attr_digest = to_lower(to_hex(parsed.ctl.substr(
                    digest_parts[1].content, digest_parts[1].end - digest_parts[1].content)));
                if (!found.digest_hex.empty() && found.digest_hex != attr_digest) {
                    err = "目录成员的哈希字符串与摘要属性不一致";
                    return false;
                }
                found.algorithm = algorithm;
                found.digest_hex = attr_digest;
                attr_found = true;
            }
        }
        if (found.algorithm.empty() || found.digest_hex.empty()) {
            err = "目录成员缺少摘要属性";
            return false;
        }
        out.push_back(std::move(found));
    }
    return true;
}

} // namespace catalog
} // namespace cs
