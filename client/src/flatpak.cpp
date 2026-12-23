#include "flatpak.h"

#include "util.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <utility>

namespace cs {
namespace flatpak {

namespace {

// ---- 最小 GVariant 解析/编码（小端主机序），与 Worker 端 gvariant.ts 一致 ----

struct GvError : std::runtime_error {
    explicit GvError(const std::string &message) : std::runtime_error(message) {}
};

const char *kCommitType = "(a{sv}aya(say)sstayay)";
const std::string kSuperblockType =
    std::string("(a{sv}tayay") + kCommitType + "aya(uayttay)a(yaytt))";
const char *kSignedDeltaMagic = "OSTSGNDT";
const uint64_t kFlatpakMagic = 0xe5890001ull;

struct Type {
    enum class Kind { Basic, Array, Tuple };
    Kind kind = Kind::Basic;
    char code = 0;
    std::shared_ptr<Type> element;
    std::vector<Type> members;
    bool dict = false;
};

struct Value {
    Type t;
    bool has_raw = false;
    std::string raw;
    uint64_t uvalue = 0;
    bool bvalue = false;
    std::string svalue;
    std::string dbytes;
    std::string bytes;
    std::vector<Value> items;
    std::vector<Value> members;
    std::shared_ptr<Value> child;
};

bool is_basic_char(char c) {
    static const char *kBasic = "bynqiuxthdsogv";
    for (const char *p = kBasic; *p; p++) {
        if (*p == c) return true;
    }
    return false;
}

Type parse_type(const std::string &text, size_t &pos) {
    if (pos >= text.size()) throw GvError("GVariant 类型字符串不完整");
    const char c = text[pos];
    if (is_basic_char(c)) {
        Type t;
        t.kind = Type::Kind::Basic;
        t.code = c;
        pos++;
        return t;
    }
    if (c == 'a') {
        pos++;
        Type t;
        t.kind = Type::Kind::Array;
        t.element = std::make_shared<Type>(parse_type(text, pos));
        return t;
    }
    if (c == '(' || c == '{') {
        const char close = c == '(' ? ')' : '}';
        pos++;
        Type t;
        t.kind = Type::Kind::Tuple;
        t.dict = c == '{';
        while (pos < text.size() && text[pos] != close) {
            t.members.push_back(parse_type(text, pos));
        }
        if (pos >= text.size()) throw GvError("GVariant 类型字符串缺少闭合括号");
        pos++;
        return t;
    }
    throw GvError(std::string("GVariant 不支持的类型：") + c);
}

std::string type_to_string(const Type &t) {
    if (t.kind == Type::Kind::Basic) return std::string(1, t.code);
    if (t.kind == Type::Kind::Array) return "a" + type_to_string(*t.element);
    std::string out = t.dict ? "{" : "(";
    for (const Type &m : t.members) out += type_to_string(m);
    out += t.dict ? "}" : ")";
    return out;
}

size_t align_up(size_t pos, size_t align) {
    if (align <= 1) return pos;
    const size_t rem = pos % align;
    return rem == 0 ? pos : pos + (align - rem);
}

size_t alignment(const Type &t);

size_t fixed_size_impl(const Type &t) {
    if (t.kind == Type::Kind::Basic) {
        switch (t.code) {
            case 'b':
            case 'y':
                return 1;
            case 'n':
            case 'q':
                return 2;
            case 'i':
            case 'u':
            case 'h':
                return 4;
            case 'x':
            case 't':
            case 'd':
                return 8;
            default:
                return 0;
        }
    }
    if (t.kind == Type::Kind::Array) return 0;
    if (t.members.empty()) return 1;
    size_t pos = 0;
    const size_t align = alignment(t);
    for (const Type &member : t.members) {
        pos = align_up(pos, alignment(member));
        const size_t fs = fixed_size_impl(member);
        if (!fs) return 0;
        pos += fs;
    }
    pos = align_up(pos, align);
    return pos;
}

size_t alignment(const Type &t) {
    if (t.kind == Type::Kind::Basic) {
        switch (t.code) {
            case 'b':
            case 'y':
            case 's':
            case 'o':
            case 'g':
                return 1;
            case 'n':
            case 'q':
                return 2;
            case 'i':
            case 'u':
            case 'h':
                return 4;
            case 'x':
            case 't':
            case 'd':
            case 'v':
                return 8;
            default:
                throw GvError(std::string("GVariant 不支持的类型：") + t.code);
        }
    }
    if (t.kind == Type::Kind::Array) return alignment(*t.element);
    size_t max = 1;
    for (const Type &member : t.members) max = std::max(max, alignment(member));
    return max;
}

size_t fixed_size(const Type &t) {
    return fixed_size_impl(t);
}

size_t get_offset_size(size_t size) {
    if (size > 0xffffffffull) return 8;
    if (size > 0xffffull) return 4;
    if (size > 0xffull) return 2;
    if (size > 0) return 1;
    return 0;
}

size_t calc_total_size(size_t body, size_t offsets) {
    if (body + offsets <= 0xff) return body + offsets;
    if (body + 2 * offsets <= 0xffff) return body + 2 * offsets;
    if (body + 4 * offsets <= 0xffffffffull) return body + 4 * offsets;
    return body + 8 * offsets;
}

uint64_t read_le(const std::string &data, size_t pos, size_t size) {
    if (pos + size > data.size()) throw GvError("GVariant 偏移越界");
    uint64_t value = 0;
    uint64_t factor = 1;
    for (size_t i = 0; i < size; i++) {
        value += static_cast<uint64_t>(static_cast<unsigned char>(data[pos + i])) * factor;
        factor *= 256;
    }
    return value;
}

void write_le(std::string &data, size_t pos, size_t size, uint64_t value) {
    uint64_t v = value;
    for (size_t i = 0; i < size; i++) {
        data[pos + i] = static_cast<char>(v & 0xff);
        v >>= 8;
    }
}

Value parse_value(const Type &t, const std::string &data) {
    Value v;
    v.t = t;
    if (t.kind == Type::Kind::Basic) {
        const char code = t.code;
        if (code == 'b') {
            if (data.empty()) throw GvError("GVariant 布尔值缺失");
            v.bvalue = static_cast<unsigned char>(data[0]) != 0;
            v.uvalue = v.bvalue ? 1 : 0;
        } else if (code == 'y' || code == 'n' || code == 'q' || code == 'i' || code == 'u' || code == 'h' ||
                   code == 'x' || code == 't') {
            const size_t size = fixed_size(t);
            if (data.size() < size) throw GvError("GVariant 整数长度不足");
            v.uvalue = read_le(data, 0, size);
        } else if (code == 'd') {
            if (data.size() < 8) throw GvError("GVariant double 长度不足");
            v.dbytes = data.substr(0, 8);
        } else if (code == 's' || code == 'o' || code == 'g') {
            if (data.empty() || data.back() != '\0') throw GvError("GVariant 字符串缺少结尾 NUL");
            v.svalue = data.substr(0, data.size() - 1);
        } else if (code == 'v') {
            size_t sep = data.size();
            while (sep > 0 && data[sep - 1] != '\0') sep--;
            if (sep == 0) throw GvError("GVariant variant 缺少分隔符");
            sep--;  // 退到 NUL 所在位置
            const std::string type_text = data.substr(sep + 1);
            size_t p = 0;
            Type child_type = parse_type(type_text, p);
            if (p != type_text.size()) throw GvError("GVariant variant 类型字符串尾部有多余内容");
            v.child = std::make_shared<Value>(parse_value(child_type, data.substr(0, sep)));
        } else {
            throw GvError(std::string("GVariant 不支持的基础类型：") + code);
        }
        v.has_raw = true;
        v.raw = data;
        return v;
    }

    if (t.kind == Type::Kind::Array) {
        const Type &element = *t.element;
        if (element.kind == Type::Kind::Basic && element.code == 'y') {
            v.bytes = data;
            v.has_raw = true;
            v.raw = data;
            return v;
        }
        const size_t efs = fixed_size(element);
        if (efs) {
            if (data.size() % efs != 0) throw GvError("GVariant 定长数组长度不匹配");
            const size_t count = data.size() / efs;
            v.items.reserve(count);
            for (size_t i = 0; i < count; i++) {
                v.items.push_back(parse_value(element, data.substr(i * efs, efs)));
            }
            v.has_raw = true;
            v.raw = data;
            return v;
        }
        if (data.empty()) {
            v.has_raw = true;
            v.raw = data;
            return v;
        }
        const size_t os = get_offset_size(data.size());
        const uint64_t last_end = read_le(data, data.size() - os, os);
        if (last_end > data.size() || (data.size() - last_end) % os != 0) {
            throw GvError("GVariant 数组偏移表损坏");
        }
        const size_t count = static_cast<size_t>((data.size() - last_end) / os);
        if (count == 0 || calc_total_size(static_cast<size_t>(last_end), count) != data.size()) {
            throw GvError("GVariant 数组偏移表不是规范格式");
        }
        const size_t align = alignment(element);
        size_t pos = 0;
        v.items.reserve(count);
        for (size_t i = 0; i < count; i++) {
            pos = align_up(pos, align);
            const uint64_t end = read_le(data, static_cast<size_t>(last_end) + i * os, os);
            if (end < pos || end > last_end) throw GvError("GVariant 数组元素偏移越界");
            v.items.push_back(parse_value(element, data.substr(pos, static_cast<size_t>(end) - pos)));
            pos = static_cast<size_t>(end);
        }
        if (pos != last_end) throw GvError("GVariant 数组尾部有多余数据");
        v.has_raw = true;
        v.raw = data;
        return v;
    }

    const auto &member_types = t.members;
    if (member_types.empty()) {
        v.has_raw = true;
        v.raw = data;
        return v;
    }
    std::vector<long> offset_index(member_types.size(), -1);
    size_t offset_count = 0;
    for (size_t i = 0; i < member_types.size(); i++) {
        if (fixed_size(member_types[i]) || i + 1 == member_types.size()) {
            offset_index[i] = -1;
        } else {
            offset_index[i] = static_cast<long>(offset_count++);
        }
    }
    const size_t os = offset_count > 0 ? get_offset_size(data.size()) : 0;
    const size_t body_end = data.size() - offset_count * os;
    size_t pos = 0;
    v.members.reserve(member_types.size());
    for (size_t i = 0; i < member_types.size(); i++) {
        const Type &m = member_types[i];
        pos = align_up(pos, alignment(m));
        const size_t fs = fixed_size(m);
        size_t end = 0;
        if (fs) {
            end = pos + fs;
        } else if (i + 1 == member_types.size()) {
            end = body_end;
        } else {
            const long idx = offset_index[i];
            if (idx < 0) throw GvError("GVariant tuple 偏移索引缺失");
            end = static_cast<size_t>(read_le(data, data.size() - static_cast<size_t>(idx + 1) * os, os));
        }
        if (end < pos || end > body_end) throw GvError("GVariant tuple 成员偏移越界");
        v.members.push_back(parse_value(m, data.substr(pos, end - pos)));
        pos = end;
    }
    if (pos != body_end) throw GvError("GVariant tuple 尾部有多余数据");
    v.has_raw = true;
    v.raw = data;
    return v;
}

std::string encode_value(const Value &v) {
    if (v.has_raw) return v.raw;
    const Type &t = v.t;
    if (t.kind == Type::Kind::Basic) {
        const char code = t.code;
        if (code == 'b') return std::string(1, v.bvalue ? '\1' : '\0');
        if (code == 'y') return std::string(1, static_cast<char>(v.uvalue & 0xff));
        if (code == 'n' || code == 'q' || code == 'i' || code == 'u' || code == 'h' || code == 'x' || code == 't') {
            const size_t size = fixed_size(t);
            std::string out(size, '\0');
            write_le(out, 0, size, v.uvalue);
            return out;
        }
        if (code == 'd') return v.dbytes.size() == 8 ? v.dbytes : std::string(8, '\0');
        if (code == 's' || code == 'o' || code == 'g') {
            std::string out = v.svalue;
            out.push_back('\0');
            return out;
        }
        if (code == 'v') {
            if (!v.child) throw GvError("GVariant variant 缺少子值");
            const std::string child_bytes = encode_value(*v.child);
            const std::string type_bytes = type_to_string(v.child->t);
            std::string out = child_bytes;
            out.push_back('\0');
            out += type_bytes;
            return out;
        }
        throw GvError(std::string("GVariant 不支持的基础类型：") + code);
    }
    if (t.kind == Type::Kind::Array) {
        const Type &element = *t.element;
        if (element.kind == Type::Kind::Basic && element.code == 'y') return v.bytes;
        const size_t efs = fixed_size(element);
        if (efs) {
            std::string out(efs * v.items.size(), '\0');
            for (size_t i = 0; i < v.items.size(); i++) {
                const std::string encoded = encode_value(v.items[i]);
                const size_t limit = std::min(encoded.size(), efs);
                out.replace(i * efs, limit, encoded, 0, limit);
            }
            return out;
        }
        if (v.items.empty()) return std::string();
        const size_t align = alignment(element);
        std::string parts;
        std::vector<size_t> ends;
        size_t pos = 0;
        for (const Value &item : v.items) {
            const size_t aligned = align_up(pos, align);
            if (aligned > pos) parts.append(aligned - pos, '\0');
            pos = aligned;
            const std::string encoded = encode_value(item);
            parts += encoded;
            pos += encoded.size();
            ends.push_back(pos);
        }
        const size_t total = calc_total_size(pos, v.items.size());
        const size_t os = get_offset_size(total);
        std::string out(total, '\0');
        if (parts.size() > out.size()) throw GvError("GVariant 数组编码越界");
        out.replace(0, parts.size(), parts);
        size_t offset_pos = total - os * v.items.size();
        for (size_t end : ends) {
            write_le(out, offset_pos, os, end);
            offset_pos += os;
        }
        return out;
    }
    const auto &member_types = t.members;
    const auto &members = v.members;
    if (members.size() != member_types.size()) throw GvError("GVariant tuple 成员数量不匹配");
    std::vector<std::string> children;
    children.reserve(members.size());
    for (const Value &m : members) children.push_back(encode_value(m));
    std::vector<size_t> mfs(member_types.size(), 0);
    size_t offset_count = 0;
    for (size_t i = 0; i < member_types.size(); i++) {
        mfs[i] = fixed_size(member_types[i]);
        if (!mfs[i] && i + 1 != member_types.size()) offset_count++;
    }
    size_t pos = 0;
    std::vector<size_t> positions(member_types.size(), 0);
    for (size_t i = 0; i < member_types.size(); i++) {
        pos = align_up(pos, alignment(member_types[i]));
        positions[i] = pos;
        pos += children[i].size();
    }
    const size_t fs = fixed_size(t);
    if (fs) {
        std::string out(fs, '\0');
        for (size_t i = 0; i < children.size(); i++) {
            if (positions[i] + children[i].size() > out.size()) throw GvError("GVariant tuple 编码越界");
            out.replace(positions[i], children[i].size(), children[i]);
        }
        return out;
    }
    const size_t total = calc_total_size(pos, offset_count);
    const size_t os = get_offset_size(total);
    std::string out(total, '\0');
    for (size_t i = 0; i < children.size(); i++) {
        if (positions[i] + children[i].size() > out.size()) throw GvError("GVariant tuple 编码越界");
        out.replace(positions[i], children[i].size(), children[i]);
    }
    size_t slot = total;
    for (size_t i = 0; i < member_types.size(); i++) {
        if (!mfs[i] && i + 1 != member_types.size()) {
            slot -= os;
            write_le(out, slot, os, positions[i] + children[i].size());
        }
    }
    return out;
}

// ---- 构造辅助 ----

Type basic_type(char code) {
    Type t;
    t.kind = Type::Kind::Basic;
    t.code = code;
    return t;
}

Type array_type(Type element) {
    Type t;
    t.kind = Type::Kind::Array;
    t.element = std::make_shared<Type>(std::move(element));
    return t;
}

Type dict_entry_type() {
    Type t;
    t.kind = Type::Kind::Tuple;
    t.members = {basic_type('s'), basic_type('v')};
    t.dict = true;
    return t;
}

Value make_string(const std::string &text) {
    Value v;
    v.t = basic_type('s');
    v.svalue = text;
    return v;
}

Value make_ay(const std::string &bytes) {
    Value v;
    v.t = array_type(basic_type('y'));
    v.bytes = bytes;
    return v;
}

Value make_variant(Value child) {
    Value v;
    v.t = basic_type('v');
    v.child = std::make_shared<Value>(std::move(child));
    return v;
}

Value make_dict_entry(const std::string &key, Value value) {
    Value v;
    v.t = dict_entry_type();
    v.members.push_back(make_string(key));
    v.members.push_back(make_variant(std::move(value)));
    return v;
}

Value make_dict(std::vector<Value> entries) {
    Value v;
    v.t = array_type(dict_entry_type());
    v.items = std::move(entries);
    return v;
}

/** a{sv} 字典：查找条目下标，找不到返回 -1 */
long find_dict_entry(const Value &dict, const std::string &key) {
    for (size_t i = 0; i < dict.items.size(); i++) {
        const Value &entry = dict.items[i];
        if (entry.t.kind != Type::Kind::Tuple || !entry.t.dict || entry.members.size() != 2) continue;
        if (entry.members[0].svalue == key) return static_cast<long>(i);
    }
    return -1;
}

bool is_dict_type(const Type &t) {
    return t.kind == Type::Kind::Array && t.element && t.element->kind == Type::Kind::Tuple && t.element->dict &&
           t.element->members.size() == 2;
}

/** 从变体字典条目中取出 child 值（要求是 {s,v} 条目） */
const Value &entry_value(const Value &entry) {
    if (entry.members.size() != 2 || !entry.members[1].child) throw GvError("GVariant 字典条目损坏");
    return *entry.members[1].child;
}

struct ParsedBundle {
    Value root;
    Value metadata;
    std::string to_checksum;
    std::string commit;
};

ParsedBundle parse_bundle(const std::string &file) {
    if (file.size() >= 8 && file.compare(0, 8, kSignedDeltaMagic) == 0) {
        throw GvError("暂不支持已带 OSTree delta 签名的 Flatpak bundle（OSTSGNDT）");
    }
    size_t pos = 0;
    const Type super_type = parse_type(kSuperblockType, pos);
    if (pos != kSuperblockType.size()) throw GvError("内部错误：superblock 类型解析不完整");
    Value root = parse_value(super_type, file);
    if (root.t.kind != Type::Kind::Tuple || root.members.size() != 8) {
        throw GvError("Flatpak superblock 结构不完整");
    }
    const Value &metadata = root.members[0];
    if (!is_dict_type(metadata.t)) throw GvError("Flatpak superblock metadata 不是 a{sv}");
    const long magic_idx = find_dict_entry(metadata, "flatpak");
    if (magic_idx < 0) throw GvError("Flatpak bundle 缺少 flatpak 魔数键");
    const Value &magic = entry_value(metadata.items[static_cast<size_t>(magic_idx)]);
    if (magic.t.kind != Type::Kind::Basic || magic.t.code != 'u' || magic.uvalue != kFlatpakMagic) {
        throw GvError("不是合法的 Flatpak bundle（魔数不匹配，或为大端字节序）");
    }
    const long endian_idx = find_dict_entry(metadata, "ostree.endianness");
    if (endian_idx >= 0) {
        const Value &endian = entry_value(metadata.items[static_cast<size_t>(endian_idx)]);
        if (endian.t.kind != Type::Kind::Basic || endian.t.code != 'y' || endian.uvalue != 0x6cul) {
            throw GvError("只支持小端字节序的 Flatpak bundle");
        }
    }
    const Value &from = root.members[2];
    if (from.t.kind != Type::Kind::Array || !(from.t.element && from.t.element->kind == Type::Kind::Basic &&
                                              from.t.element->code == 'y')) {
        throw GvError("Flatpak bundle 的 from checksum 类型异常");
    }
    if (!from.bytes.empty() && from.bytes.size() != 32) {
        throw GvError("Flatpak bundle 的 from checksum 长度异常");
    }
    const Value &to = root.members[3];
    if (to.t.kind != Type::Kind::Array ||
        !(to.t.element && to.t.element->kind == Type::Kind::Basic && to.t.element->code == 'y')) {
        throw GvError("Flatpak bundle 的 to checksum 类型异常");
    }
    if (to.bytes.size() != 32) throw GvError("Flatpak bundle 的 commit checksum 长度异常");
    const Value &commit_value = root.members[4];
    if (!commit_value.has_raw || commit_value.raw.empty()) {
        throw GvError("Flatpak bundle 缺少 commit 对象");
    }
    ParsedBundle bundle;
    bundle.metadata = metadata;
    bundle.to_checksum = to.bytes;
    bundle.commit = commit_value.raw;
    bundle.root = std::move(root);
    return bundle;
}

} // namespace

std::string commitmeta_key(const std::string &to_checksum) {
    std::string b64 = base64_encode(to_checksum);
    while (!b64.empty() && b64.back() == '=') b64.pop_back();
    for (char &ch : b64) {
        if (ch == '/') ch = '_';
    }
    if (b64.size() < 2) return std::string();
    return "deltas/" + b64.substr(0, 2) + "/" + b64.substr(2) + "/commitmeta";
}

bool inspect(const std::string &file, std::string &commit, std::string &to_checksum, std::string &err) {
    err.clear();
    try {
        const ParsedBundle bundle = parse_bundle(file);
        commit = bundle.commit;
        to_checksum = bundle.to_checksum;
        return true;
    } catch (const std::exception &ex) {
        err = std::string("解析 Flatpak bundle 失败：") + ex.what();
        return false;
    }
}

bool embed_signatures(const std::string &file, const std::vector<std::string> &signature_packets,
                      const std::string &public_key_armor, std::string &out, std::string &err) {
    err.clear();
    out.clear();
    if (signature_packets.empty()) {
        err = "没有可写入的 Flatpak 签名";
        return false;
    }
    try {
        const ParsedBundle bundle = parse_bundle(file);
        const std::string key = commitmeta_key(bundle.to_checksum);
        if (key.empty()) {
            err = "Flatpak commit checksum 异常";
            return false;
        }

        // 1) commitmeta（a{sv}）：ostree.gpgsigs (aay) 末尾追加签名包
        Value commitmeta = make_dict({});
        const long cm_idx = find_dict_entry(bundle.metadata, key);
        if (cm_idx >= 0) {
            const Value &existing = entry_value(bundle.metadata.items[static_cast<size_t>(cm_idx)]);
            if (!is_dict_type(existing.t)) {
                err = "Flatpak bundle 的 commitmeta 不是 a{sv} 字典";
                return false;
            }
            commitmeta = make_dict(existing.items);
        }

        std::vector<Value> sig_items;
        const long sigs_idx = find_dict_entry(commitmeta, "ostree.gpgsigs");
        if (sigs_idx >= 0) {
            const Value &sigs = entry_value(commitmeta.items[static_cast<size_t>(sigs_idx)]);
            if (sigs.t.kind != Type::Kind::Array || !(sigs.t.element && sigs.t.element->kind == Type::Kind::Array &&
                                                      sigs.t.element->element &&
                                                      sigs.t.element->element->kind == Type::Kind::Basic &&
                                                      sigs.t.element->element->code == 'y')) {
                err = "Flatpak bundle 的 ostree.gpgsigs 不是 aay";
                return false;
            }
            sig_items = sigs.items;
        }
        for (const std::string &packet : signature_packets) {
            if (packet.empty()) continue;
            sig_items.push_back(make_ay(packet));
        }
        if (sig_items.empty()) {
            err = "没有可写入的 Flatpak 签名";
            return false;
        }
        Value new_sigs;
        new_sigs.t = array_type(array_type(basic_type('y')));
        new_sigs.items = std::move(sig_items);
        Value gpg_entry = make_dict_entry("ostree.gpgsigs", std::move(new_sigs));
        if (sigs_idx >= 0) {
            commitmeta.items[static_cast<size_t>(sigs_idx)] = std::move(gpg_entry);
        } else {
            commitmeta.items.push_back(std::move(gpg_entry));
        }

        Value new_meta = make_dict(bundle.metadata.items);
        Value cm_entry = make_dict_entry(key, std::move(commitmeta));
        if (cm_idx >= 0) {
            new_meta.items[static_cast<size_t>(cm_idx)] = std::move(cm_entry);
        } else {
            new_meta.items.push_back(std::move(cm_entry));
        }

        // 2) 顶层 metadata 的 gpg-keys（ay）：把签名公钥写入/追加，供 flatpak install 建立信任
        if (!public_key_armor.empty()) {
            const long gk_idx = find_dict_entry(new_meta, "gpg-keys");
            if (gk_idx >= 0) {
                const Value &existing = entry_value(new_meta.items[static_cast<size_t>(gk_idx)]);
                if (existing.t.kind != Type::Kind::Array ||
                    !(existing.t.element && existing.t.element->kind == Type::Kind::Basic &&
                      existing.t.element->code == 'y')) {
                    err = "Flatpak bundle 的 gpg-keys 不是 ay";
                    return false;
                }
                if (existing.bytes.find(public_key_armor) == std::string::npos) {
                    std::string keys = existing.bytes;
                    if (!keys.empty() && keys.back() != '\n') keys.push_back('\n');
                    keys += public_key_armor;
                    if (!keys.empty() && keys.back() != '\n') keys.push_back('\n');
                    new_meta.items[static_cast<size_t>(gk_idx)] = make_dict_entry("gpg-keys", make_ay(keys));
                }
            } else {
                std::string keys = public_key_armor;
                if (!keys.empty() && keys.back() != '\n') keys.push_back('\n');
                new_meta.items.push_back(make_dict_entry("gpg-keys", make_ay(keys)));
            }
        }

        Value new_root;
        new_root.t = bundle.root.t;
        new_root.members = bundle.root.members;
        new_root.members[0] = std::move(new_meta);
        out = encode_value(new_root);
        return true;
    } catch (const std::exception &ex) {
        out.clear();
        err = std::string("写入 Flatpak 签名失败：") + ex.what();
        return false;
    }
}

} // namespace flatpak
} // namespace cs
