// Office 签名部件遵循 MS-OFFCRYPTO：SignedInfo 同时引用 idPackageObject 与 idOfficeObject。
#include "ooxml.h"

#include "digest.h"
#include "pkcs7.h"
#include "util.h"
#include "zipfmt.h"

#include <openssl/rand.h>
#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <map>
#include <set>
#include <utility>
#include <vector>

namespace cs {
namespace ooxml {

namespace {

const char *kDsNs = "http://www.w3.org/2000/09/xmldsig#";
const char *kOpcSigNs = "http://schemas.openxmlformats.org/package/2006/digital-signature";
const char *kRelNs = "http://schemas.openxmlformats.org/package/2006/relationships";
const char *kCtNs = "http://schemas.openxmlformats.org/package/2006/content-types";
const char *kC14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const char *kRelTransform = "http://schemas.openxmlformats.org/package/2006/RelationshipTransform";
const char *kOriginRelType = "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin";
const char *kSignatureRelType = "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/signature";
const char *kCertificateRelType =
    "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/certificate";
const char *kOriginContentType = "application/vnd.openxmlformats-package.digital-signature-origin";
const char *kSignatureContentType =
    "application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml";
const char *kRelationshipsContentType = "application/vnd.openxmlformats-package.relationships+xml";
const char *kSignaturePartName = "_xmlsignatures/sig1.xml";
const char *kOriginPartName = "_xmlsignatures/origin.sigs";
const char *kMsOfficeSigNs = "http://schemas.microsoft.com/office/2006/digsig";

// ---------------- 通用字符串/编码辅助 ----------------

bool ends_with_ci(const std::string &value, const std::string &suffix) {
    if (value.size() < suffix.size()) return false;
    return to_lower(value.substr(value.size() - suffix.size())) == to_lower(suffix);
}

std::string base64_of_hash(const std::string &data, const std::string &algorithm) {
    const std::string raw = hash_bytes(data, algorithm);
    if (raw.empty()) return std::string();
    return base64_encode(raw);
}

std::string random_hex(size_t bytes) {
    std::vector<unsigned char> buffer(bytes, 0);
    if (RAND_bytes(buffer.data(), static_cast<int>(buffer.size())) != 1) {
        for (size_t i = 0; i < bytes; i++) buffer[i] = static_cast<unsigned char>(std::rand() & 0xff);
    }
    return to_hex(buffer.data(), buffer.size());
}

std::string utc_now_iso8601() {
    std::time_t now = std::time(nullptr);
    std::tm utc{};
#if defined(_WIN32)
    gmtime_s(&utc, &now);
#else
    gmtime_r(&now, &utc);
#endif
    char buffer[32];
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return buffer;
}

std::string pem_from_der(const std::string &der, const char *label) {
    const std::string b64 = base64_encode(der);
    std::string out = std::string("-----BEGIN ") + label + "-----\n";
    for (size_t i = 0; i < b64.size(); i += 64) out += b64.substr(i, 64) + "\n";
    out += std::string("-----END ") + label + "-----\n";
    return out;
}

// ---------------- 极简 XML DOM 与 C14N ----------------

struct XmlAttr {
    std::string prefix;
    std::string local;
    std::string ns_uri;
    std::string value;
};

struct XmlNode {
    enum class Kind { Element, Text, Comment, PI };
    Kind kind = Kind::Element;
    std::string qname;
    std::string prefix;
    std::string local;
    std::string ns_uri;
    std::string text;  // Text / Comment 内容；PI 的数据
    std::vector<XmlAttr> attrs;
    std::map<std::string, std::string> ns_decls;
    std::map<std::string, std::string> in_scope;
    std::vector<XmlNode> children;
};

bool xml_name_start(unsigned char c) {
    return std::isalpha(c) || c == '_' || c == ':' || c >= 0x80;
}

bool xml_name_char(unsigned char c) {
    return std::isalnum(c) || c == '_' || c == '-' || c == '.' || c == ':' || c >= 0x80;
}

void append_utf8(std::string &out, unsigned long cp) {
    if (cp <= 0x7f) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7ff) {
        out.push_back(static_cast<char>(0xc0 | ((cp >> 6) & 0x1f)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else if (cp <= 0xffff) {
        out.push_back(static_cast<char>(0xe0 | ((cp >> 12) & 0x0f)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else if (cp <= 0x10ffff) {
        out.push_back(static_cast<char>(0xf0 | ((cp >> 18) & 0x07)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    }
}

bool decode_entities(const std::string &raw, bool attribute, std::string &out) {
    out.clear();
    for (size_t i = 0; i < raw.size(); i++) {
        const char c = raw[i];
        if (c == '\r') {
            if (i + 1 < raw.size() && raw[i + 1] == '\n') i++;
            out.push_back(attribute ? ' ' : '\n');
            continue;
        }
        if (attribute && (c == '\n' || c == '\t')) {
            out.push_back(' ');
            continue;
        }
        if (c != '&') {
            out.push_back(c);
            continue;
        }
        const size_t semi = raw.find(';', i + 1);
        if (semi == std::string::npos) return false;
        const std::string entity = raw.substr(i + 1, semi - i - 1);
        if (entity == "amp") out.push_back('&');
        else if (entity == "lt") out.push_back('<');
        else if (entity == "gt") out.push_back('>');
        else if (entity == "quot") out.push_back('"');
        else if (entity == "apos") out.push_back('\'');
        else if (!entity.empty() && entity[0] == '#') {
            unsigned long cp = 0;
            if (entity.size() > 2 && (entity[1] == 'x' || entity[1] == 'X')) {
                cp = std::strtoul(entity.c_str() + 2, nullptr, 16);
            } else {
                cp = std::strtoul(entity.c_str() + 1, nullptr, 10);
            }
            if (cp == 0 || cp > 0x10ffff) return false;
            append_utf8(out, cp);
        } else {
            return false;
        }
        i = semi;
    }
    return true;
}

class XmlParser {
public:
    explicit XmlParser(const std::string &source) {
        src_.reserve(source.size());
        for (size_t i = 0; i < source.size(); i++) {
            if (source[i] == '\r') {
                if (i + 1 < source.size() && source[i + 1] == '\n') i++;
                src_.push_back('\n');
            } else {
                src_.push_back(source[i]);
            }
        }
        if (src_.size() >= 3 && static_cast<unsigned char>(src_[0]) == 0xef &&
            static_cast<unsigned char>(src_[1]) == 0xbb && static_cast<unsigned char>(src_[2]) == 0xbf) {
            pos_ = 3;
        }
    }

    bool parse_document(XmlNode &root, std::string &err) {
        for (;;) {
            skip_ws();
            if (eof()) {
                err = "XML 内容为空";
                return false;
            }
            if (starts("<?xml")) {
                if (!skip_until("?>", err)) return false;
                continue;
            }
            if (starts("<!--")) {
                if (!skip_comment(err)) return false;
                continue;
            }
            if (starts("<?")) {
                if (!skip_until("?>", err)) return false;
                continue;
            }
            break;
        }
        if (peek() != '<') {
            err = "XML 根元素缺失";
            return false;
        }
        std::map<std::string, std::string> scope;
        root = XmlNode();
        if (!parse_element(scope, root, err)) return false;
        for (;;) {
            skip_ws();
            if (eof()) break;
            if (starts("<!--")) {
                if (!skip_comment(err)) return false;
                continue;
            }
            if (starts("<?")) {
                if (!skip_until("?>", err)) return false;
                continue;
            }
            err = "XML 根元素之后有多余内容";
            return false;
        }
        return true;
    }

private:
    bool eof() const { return pos_ >= src_.size(); }
    char peek() const { return pos_ < src_.size() ? src_[pos_] : '\0'; }
    bool starts(const char *text) const {
        const size_t len = std::strlen(text);
        return pos_ + len <= src_.size() && src_.compare(pos_, len, text) == 0;
    }
    void skip_ws() {
        while (pos_ < src_.size() && (src_[pos_] == ' ' || src_[pos_] == '\t' || src_[pos_] == '\n')) pos_++;
    }
    bool skip_until(const char *end, std::string &err) {
        const size_t found = src_.find(end, pos_);
        if (found == std::string::npos) {
            err = "XML 声明/处理指令未闭合";
            return false;
        }
        pos_ = found + std::strlen(end);
        return true;
    }
    bool skip_comment(std::string &err) {
        const size_t found = src_.find("-->", pos_ + 4);
        if (found == std::string::npos) {
            err = "XML 注释未闭合";
            return false;
        }
        pos_ = found + 3;
        return true;
    }
    std::string read_name() {
        const size_t start = pos_;
        if (eof() || !xml_name_start(static_cast<unsigned char>(src_[pos_]))) return std::string();
        pos_++;
        while (!eof() && xml_name_char(static_cast<unsigned char>(src_[pos_]))) pos_++;
        return src_.substr(start, pos_ - start);
    }
    static void split_qname(const std::string &qname, std::string &prefix, std::string &local) {
        const size_t colon = qname.find(':');
        if (colon == std::string::npos) {
            prefix.clear();
            local = qname;
        } else {
            prefix = qname.substr(0, colon);
            local = qname.substr(colon + 1);
        }
    }
    bool parse_element(const std::map<std::string, std::string> &parent_scope, XmlNode &out, std::string &err) {
        out = XmlNode();
        out.kind = XmlNode::Kind::Element;
        pos_++;  // '<'
        const std::string qname = read_name();
        if (qname.empty()) {
            err = "XML 标签名不合法";
            return false;
        }
        out.qname = qname;
        bool self_closing = false;
        for (;;) {
            skip_ws();
            if (eof()) {
                err = "XML 标签未闭合";
                return false;
            }
            if (starts("/>")) {
                pos_ += 2;
                self_closing = true;
                break;
            }
            if (peek() == '>') {
                pos_++;
                break;
            }
            const std::string attr_name = read_name();
            if (attr_name.empty()) {
                err = "XML 属性名不合法";
                return false;
            }
            skip_ws();
            if (peek() != '=') {
                err = "XML 属性缺少 =";
                return false;
            }
            pos_++;
            skip_ws();
            const char quote = peek();
            if (quote != '"' && quote != '\'') {
                err = "XML 属性值缺少引号";
                return false;
            }
            pos_++;
            const size_t value_start = pos_;
            while (!eof() && src_[pos_] != quote) pos_++;
            if (eof()) {
                err = "XML 属性值未闭合";
                return false;
            }
            const std::string raw_value = src_.substr(value_start, pos_ - value_start);
            pos_++;
            std::string value;
            if (!decode_entities(raw_value, true, value)) {
                err = "XML 属性实体不合法";
                return false;
            }
            if (attr_name == "xmlns") {
                out.ns_decls[""] = value;
            } else if (attr_name.rfind("xmlns:", 0) == 0) {
                out.ns_decls[attr_name.substr(6)] = value;
            } else {
                XmlAttr attr;
                split_qname(attr_name, attr.prefix, attr.local);
                attr.value = value;
                out.attrs.push_back(std::move(attr));
            }
        }
        std::map<std::string, std::string> scope = parent_scope;
        for (const auto &decl : out.ns_decls) scope[decl.first] = decl.second;
        split_qname(out.qname, out.prefix, out.local);
        if (out.prefix.empty()) {
            auto it = scope.find("");
            out.ns_uri = it == scope.end() ? std::string() : it->second;
        } else {
            auto it = scope.find(out.prefix);
            if (it == scope.end()) {
                err = "XML 使用了未声明的前缀：" + out.prefix;
                return false;
            }
            out.ns_uri = it->second;
        }
        for (auto &attr : out.attrs) {
            if (attr.prefix.empty()) {
                attr.ns_uri.clear();
            } else if (attr.prefix == "xml") {
                attr.ns_uri = "http://www.w3.org/XML/1998/namespace";
            } else {
                auto it = scope.find(attr.prefix);
                if (it == scope.end()) {
                    err = "XML 属性使用了未声明的前缀：" + attr.prefix;
                    return false;
                }
                attr.ns_uri = it->second;
            }
        }
        out.in_scope.clear();
        for (const auto &item : scope) {
            if (item.first == "xml" || item.first == "xmlns") continue;
            out.in_scope[item.first] = item.second;
        }
        if (self_closing) return true;

        for (;;) {
            if (eof()) {
                err = "XML 元素未闭合：" + out.qname;
                return false;
            }
            if (starts("</")) {
                pos_ += 2;
                const std::string closing = read_name();
                skip_ws();
                if (peek() != '>') {
                    err = "XML 结束标签不合法";
                    return false;
                }
                pos_++;
                if (closing != out.qname) {
                    err = "XML 结束标签不匹配：" + closing + " / " + out.qname;
                    return false;
                }
                return true;
            }
            if (starts("<!--")) {
                const size_t found = src_.find("-->", pos_ + 4);
                if (found == std::string::npos) {
                    err = "XML 注释未闭合";
                    return false;
                }
                XmlNode node;
                node.kind = XmlNode::Kind::Comment;
                node.text = src_.substr(pos_ + 4, found - pos_ - 4);
                out.children.push_back(std::move(node));
                pos_ = found + 3;
                continue;
            }
            if (starts("<![CDATA[")) {
                const size_t found = src_.find("]]>", pos_ + 9);
                if (found == std::string::npos) {
                    err = "XML CDATA 未闭合";
                    return false;
                }
                XmlNode node;
                node.kind = XmlNode::Kind::Text;
                node.text = src_.substr(pos_ + 9, found - pos_ - 9);
                out.children.push_back(std::move(node));
                pos_ = found + 3;
                continue;
            }
            if (starts("<?")) {
                const size_t found = src_.find("?>", pos_ + 2);
                if (found == std::string::npos) {
                    err = "XML 处理指令未闭合";
                    return false;
                }
                const std::string content = src_.substr(pos_ + 2, found - pos_ - 2);
                pos_ = found + 2;
                XmlNode node;
                node.kind = XmlNode::Kind::PI;
                size_t split = 0;
                while (split < content.size() && !std::isspace(static_cast<unsigned char>(content[split]))) split++;
                node.qname = content.substr(0, split);
                node.text = trim(content.substr(split));
                out.children.push_back(std::move(node));
                continue;
            }
            if (starts("<!DOCTYPE") || starts("<!")) {
                err = "不支持包含 DTD 的 XML";
                return false;
            }
            if (peek() == '<') {
                XmlNode child;
                if (!parse_element(scope, child, err)) return false;
                out.children.push_back(std::move(child));
                continue;
            }
            const size_t start = pos_;
            while (!eof() && src_[pos_] != '<') pos_++;
            const std::string raw = src_.substr(start, pos_ - start);
            if (!raw.empty()) {
                std::string text;
                if (!decode_entities(raw, false, text)) {
                    err = "XML 文本实体不合法";
                    return false;
                }
                XmlNode node;
                node.kind = XmlNode::Kind::Text;
                node.text = std::move(text);
                out.children.push_back(std::move(node));
            }
        }
    }

    std::string src_;
    size_t pos_ = 0;
};

bool parse_xml(const std::string &xml, XmlNode &root, std::string &err) {
    XmlParser parser(xml);
    return parser.parse_document(root, err);
}

void c14n_escape_text(const std::string &s, std::string &out) {
    for (char c : s) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '\r': out += "&#xD;"; break;
        default: out.push_back(c); break;
        }
    }
}

void c14n_escape_attr(const std::string &s, std::string &out) {
    for (char c : s) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '"': out += "&quot;"; break;
        case '\t': out += "&#x9;"; break;
        case '\n': out += "&#xA;"; break;
        case '\r': out += "&#xD;"; break;
        default: out.push_back(c); break;
        }
    }
}

std::string escape_attr(const std::string &value) {
    std::string out;
    c14n_escape_attr(value, out);
    return out;
}

std::string escape_text(const std::string &value) {
    std::string out;
    c14n_escape_text(value, out);
    return out;
}

bool attr_less(const XmlAttr *a, const XmlAttr *b) {
    if (a->ns_uri != b->ns_uri) return a->ns_uri < b->ns_uri;
    return a->local < b->local;
}

void c14n_node(const XmlNode &node, bool with_comments, std::map<std::string, std::string> rendered,
               std::string &out) {
    switch (node.kind) {
    case XmlNode::Kind::Text:
        c14n_escape_text(node.text, out);
        return;
    case XmlNode::Kind::Comment:
        if (with_comments) {
            out += "<!--";
            out += node.text;
            out += "-->";
        }
        return;
    case XmlNode::Kind::PI:
        out += "<?";
        out += node.qname;
        if (!node.text.empty()) {
            out.push_back(' ');
            out += node.text;
        }
        out += "?>";
        return;
    case XmlNode::Kind::Element:
        break;
    }

    const std::string qname = node.prefix.empty() ? node.local : node.prefix + ":" + node.local;
    out.push_back('<');
    out += qname;

    auto def_it = node.in_scope.find("");
    const std::string def_uri = def_it == node.in_scope.end() ? std::string() : def_it->second;
    auto rendered_def_it = rendered.find("");
    const std::string rendered_def = rendered_def_it == rendered.end() ? std::string() : rendered_def_it->second;
    if (!def_uri.empty()) {
        if (rendered_def != def_uri) {
            out += " xmlns=\"";
            c14n_escape_attr(def_uri, out);
            out.push_back('"');
        }
        rendered[""] = def_uri;
    } else if (!rendered_def.empty()) {
        out += " xmlns=\"\"";
        rendered[""] = "";
    }
    for (const auto &item : node.in_scope) {
        if (item.first.empty() || item.second.empty()) continue;
        auto it = rendered.find(item.first);
        if (it != rendered.end() && it->second == item.second) continue;
        out += " xmlns:";
        out += item.first;
        out += "=\"";
        c14n_escape_attr(item.second, out);
        out.push_back('"');
        rendered[item.first] = item.second;
    }

    std::vector<const XmlAttr *> attrs;
    attrs.reserve(node.attrs.size());
    for (const auto &attr : node.attrs) attrs.push_back(&attr);
    std::sort(attrs.begin(), attrs.end(), attr_less);
    for (const XmlAttr *attr : attrs) {
        out.push_back(' ');
        if (!attr->prefix.empty()) {
            out += attr->prefix;
            out.push_back(':');
        }
        out += attr->local;
        out += "=\"";
        c14n_escape_attr(attr->value, out);
        out.push_back('"');
    }
    out.push_back('>');
    for (const auto &child : node.children) c14n_node(child, with_comments, rendered, out);
    out += "</";
    out += qname;
    out.push_back('>');
}

std::string canonicalize(const XmlNode &node, bool with_comments = false) {
    std::string out;
    std::map<std::string, std::string> rendered;
    c14n_node(node, with_comments, rendered, out);
    return out;
}

const XmlNode *find_child(const XmlNode &node, const std::string &local, const std::string &ns = std::string()) {
    for (const auto &child : node.children) {
        if (child.kind != XmlNode::Kind::Element) continue;
        if (child.local != local) continue;
        if (!ns.empty() && child.ns_uri != ns) continue;
        return &child;
    }
    return nullptr;
}

std::vector<const XmlNode *> find_children(const XmlNode &node, const std::string &local,
                                           const std::string &ns = std::string()) {
    std::vector<const XmlNode *> out;
    for (const auto &child : node.children) {
        if (child.kind != XmlNode::Kind::Element) continue;
        if (child.local != local) continue;
        if (!ns.empty() && child.ns_uri != ns) continue;
        out.push_back(&child);
    }
    return out;
}

const XmlNode *find_descendant_local(const XmlNode &node, const std::string &local) {
    for (const auto &child : node.children) {
        if (child.kind != XmlNode::Kind::Element) continue;
        if (child.local == local) return &child;
        if (const XmlNode *found = find_descendant_local(child, local)) return found;
    }
    return nullptr;
}

std::string get_attr(const XmlNode &node, const std::string &local) {
    for (const auto &attr : node.attrs) {
        if (attr.local == local && attr.ns_uri.empty()) return attr.value;
    }
    return std::string();
}

std::string text_content(const XmlNode &node) {
    std::string out;
    for (const auto &child : node.children) {
        if (child.kind == XmlNode::Kind::Text) out += child.text;
    }
    return out;
}

// ---------------- 内容类型与关系部件 ----------------

struct ContentTypes {
    std::map<std::string, std::string> defaults;   // 小写扩展名 -> 内容类型
    std::map<std::string, std::string> overrides;  // 小写 PartName（带前导 /）-> 内容类型

    std::string for_part(const std::string &part_name) const {
        std::string key = "/" + to_lower(part_name);
        auto it = overrides.find(key);
        if (it != overrides.end()) return it->second;
        const size_t slash = part_name.find_last_of('/');
        const size_t dot = part_name.find_last_of('.');
        if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) return std::string();
        const std::string ext = to_lower(part_name.substr(dot + 1));
        auto def = defaults.find(ext);
        if (def != defaults.end()) return def->second;
        return std::string();
    }
};

bool parse_content_types(const std::string &xml, ContentTypes &out, std::string &err) {
    out = ContentTypes();
    XmlNode root;
    if (!parse_xml(xml, root, err)) {
        err = "解析 [Content_Types].xml 失败：" + err;
        return false;
    }
    if (root.local != "Types") {
        err = "[Content_Types].xml 根元素不是 Types";
        return false;
    }
    for (const auto &child : root.children) {
        if (child.kind != XmlNode::Kind::Element) continue;
        if (child.local == "Default") {
            const std::string ext = to_lower(get_attr(child, "Extension"));
            const std::string ct = get_attr(child, "ContentType");
            if (!ext.empty() && !ct.empty()) out.defaults[ext] = ct;
        } else if (child.local == "Override") {
            std::string part = get_attr(child, "PartName");
            const std::string ct = get_attr(child, "ContentType");
            if (!part.empty() && !ct.empty()) {
                if (part[0] != '/') part.insert(0, 1, '/');
                out.overrides[to_lower(part)] = ct;
            }
        }
    }
    return true;
}

bool is_digital_signature_part_name(const std::string &name) {
    const std::string lower = to_lower(name);
    return starts_with(lower, "_xmlsignatures/") || starts_with(lower, "/_xmlsignatures/") ||
           starts_with(lower, "package/services/digital-signature/") ||
           starts_with(lower, "/package/services/digital-signature/");
}

bool is_digital_signature_content_type(const std::string &ct) {
    return to_lower(ct).find("digital-signature") != std::string::npos;
}

std::string rewrite_content_types(const std::string &old_xml, const ContentTypes &old_types, bool has_rels_default,
                                  std::string &err) {
    struct Item {
        bool override_part;
        std::string key;
        std::string type;
    };
    std::vector<Item> items;
    const std::string lower_xml = to_lower(old_xml);
    if (lower_xml.find("<types") == std::string::npos) {
        err = "原 [Content_Types].xml 格式异常";
        return std::string();
    }
    // 直接解析旧 XML，保留原有 Default/Override，去掉旧数字签名项
    XmlNode root;
    if (!parse_xml(old_xml, root, err)) {
        err = "解析 [Content_Types].xml 失败：" + err;
        return std::string();
    }
    for (const auto &child : root.children) {
        if (child.kind != XmlNode::Kind::Element) continue;
        if (child.local == "Default") {
            const std::string ext = get_attr(child, "Extension");
            const std::string ct = get_attr(child, "ContentType");
            if (ext.empty() || ct.empty()) continue;
            if (is_digital_signature_content_type(ct)) continue;
            items.push_back({false, ext, ct});
        } else if (child.local == "Override") {
            std::string part = get_attr(child, "PartName");
            const std::string ct = get_attr(child, "ContentType");
            if (part.empty() || ct.empty()) continue;
            if (is_digital_signature_content_type(ct) || is_digital_signature_part_name(part)) continue;
            items.push_back({true, part, ct});
        }
    }
    std::string out = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>";
    out += "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">";
    for (const auto &item : items) {
        if (item.override_part) {
            out += "<Override PartName=\"" + escape_attr(item.key) + "\" ContentType=\"" + escape_attr(item.type) +
                   "\" />";
        } else {
            out += "<Default Extension=\"" + escape_attr(item.key) + "\" ContentType=\"" + escape_attr(item.type) +
                   "\" />";
        }
    }
    out += "<Override PartName=\"/_xmlsignatures/origin.sigs\" ContentType=\"" + std::string(kOriginContentType) +
           "\" />";
    out += "<Override PartName=\"/_xmlsignatures/sig1.xml\" ContentType=\"" + std::string(kSignatureContentType) +
           "\" />";
    if (!has_rels_default) {
        if (to_lower(old_types.for_part("_rels/.rels")) != to_lower(kRelationshipsContentType)) {
            out += "<Override PartName=\"/_rels/.rels\" ContentType=\"" + std::string(kRelationshipsContentType) +
                   "\" />";
        }
        out += "<Override PartName=\"/_xmlsignatures/_rels/origin.sigs.rels\" ContentType=\"" +
               std::string(kRelationshipsContentType) + "\" />";
    }
    out += "</Types>";
    return out;
}

struct Relationship {
    std::string id;
    std::string type;
    std::string target;
    std::string target_mode = "Internal";
};

bool parse_relationships(const std::string &xml, std::vector<Relationship> &out, std::string &err) {
    out.clear();
    XmlNode root;
    if (!parse_xml(xml, root, err)) {
        err = "解析关系部件失败：" + err;
        return false;
    }
    if (root.local != "Relationships") {
        err = "关系部件根元素不是 Relationships";
        return false;
    }
    for (const auto &child : root.children) {
        if (child.kind != XmlNode::Kind::Element || child.local != "Relationship") continue;
        Relationship rel;
        rel.id = get_attr(child, "Id");
        rel.type = get_attr(child, "Type");
        rel.target = get_attr(child, "Target");
        const std::string mode = get_attr(child, "TargetMode");
        if (!mode.empty()) rel.target_mode = mode;
        if (rel.id.empty() || rel.type.empty() || rel.target.empty()) {
            err = "关系部件里的 Relationship 缺少必要属性";
            return false;
        }
        out.push_back(std::move(rel));
    }
    return true;
}

std::string build_relationships_xml(const std::vector<Relationship> &rels) {
    std::string out = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>";
    out += "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">";
    for (const auto &rel : rels) {
        out += "<Relationship Id=\"" + escape_attr(rel.id) + "\" Type=\"" + escape_attr(rel.type) + "\" Target=\"" +
               escape_attr(rel.target) + "\"";
        if (!rel.target_mode.empty() && rel.target_mode != "Internal") {
            out += " TargetMode=\"" + escape_attr(rel.target_mode) + "\"";
        }
        out += " />";
    }
    out += "</Relationships>";
    return out;
}

std::string relationship_transform_output(const std::vector<Relationship> &selected) {
    std::map<std::string, Relationship> sorted;
    for (const auto &rel : selected) sorted[rel.id] = rel;
    std::string out;
    out += "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">";
    for (const auto &item : sorted) {
        const Relationship &rel = item.second;
        const std::string mode = rel.target_mode.empty() ? "Internal" : rel.target_mode;
        out += "<Relationship Id=\"" + escape_attr(rel.id) + "\" Target=\"" + escape_attr(rel.target) +
               "\" TargetMode=\"" + escape_attr(mode) + "\" Type=\"" + escape_attr(rel.type) + "\"></Relationship>";
    }
    out += "</Relationships>";
    return out;
}

// ---------------- ZIP 重写 ----------------

void push16(std::string &out, uint16_t value) {
    out.push_back(static_cast<char>(value & 0xff));
    out.push_back(static_cast<char>((value >> 8) & 0xff));
}

void push32(std::string &out, uint32_t value) {
    out.push_back(static_cast<char>(value & 0xff));
    out.push_back(static_cast<char>((value >> 8) & 0xff));
    out.push_back(static_cast<char>((value >> 16) & 0xff));
    out.push_back(static_cast<char>((value >> 24) & 0xff));
}

void put16(std::string &out, size_t offset, uint16_t value) {
    out[offset] = static_cast<char>(value & 0xff);
    out[offset + 1] = static_cast<char>((value >> 8) & 0xff);
}

void put32(std::string &out, size_t offset, uint32_t value) {
    out[offset] = static_cast<char>(value & 0xff);
    out[offset + 1] = static_cast<char>((value >> 8) & 0xff);
    out[offset + 2] = static_cast<char>((value >> 16) & 0xff);
    out[offset + 3] = static_cast<char>((value >> 24) & 0xff);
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

struct ZipWriter {
    std::string data;
    std::vector<std::string> central;

    bool append_stored(const std::string &name, const std::string &content, std::string &err) {
        if (name.size() > 0xffff || content.size() > 0xffffffffull || data.size() > 0xffffffffull) {
            err = "Office 文档过大，无法重写";
            return false;
        }
        const uint32_t offset = static_cast<uint32_t>(data.size());
        const uint32_t size = static_cast<uint32_t>(content.size());
        const uint32_t crc = crc_of(content);
        const uint16_t flags = 0x0800;
        push32(data, 0x04034b50);
        push16(data, 20);
        push16(data, flags);
        push16(data, 0);
        push16(data, 0);
        push16(data, 0);
        push32(data, crc);
        push32(data, size);
        push32(data, size);
        push16(data, static_cast<uint16_t>(name.size()));
        push16(data, 0);
        data += name;
        data += content;

        std::string record;
        push32(record, 0x02014b50);
        push16(record, 20);
        push16(record, 20);
        push16(record, flags);
        push16(record, 0);
        push16(record, 0);
        push16(record, 0);
        push32(record, crc);
        push32(record, size);
        push32(record, size);
        push16(record, static_cast<uint16_t>(name.size()));
        push16(record, 0);
        push16(record, 0);
        push16(record, 0);
        push16(record, 0);
        push32(record, 0);
        push32(record, offset);
        record += name;
        central.push_back(std::move(record));
        return true;
    }

    bool append_copied(const std::string &source, const zipfmt::Entry &entry, std::string &err) {
        if ((entry.flags & 0x0001) != 0) {
            err = "不支持加密的 Office 文档：" + entry.name;
            return false;
        }
        if (entry.name.size() > 0xffff || data.size() > 0xffffffffull ||
            entry.data_offset + entry.compressed_size > source.size()) {
            err = "Office 文档 ZIP 结构异常";
            return false;
        }
        const uint32_t new_offset = static_cast<uint32_t>(data.size());
        const uint16_t flags = static_cast<uint16_t>(entry.flags & ~0x0008u);
        const std::string compressed(source, entry.data_offset, entry.compressed_size);
        push32(data, 0x04034b50);
        push16(data, 20);
        push16(data, flags);
        push16(data, entry.method);
        push16(data, entry.mod_time);
        push16(data, entry.mod_date);
        push32(data, entry.crc32);
        push32(data, entry.compressed_size);
        push32(data, entry.uncompressed_size);
        push16(data, static_cast<uint16_t>(entry.name.size()));
        push16(data, 0);
        data += entry.name;
        data += compressed;
        std::string record = entry.central_record;
        put16(record, 8, flags);
        put32(record, 42, new_offset);
        central.push_back(std::move(record));
        return true;
    }

    bool finish(const std::string &comment, std::string &err) {
        if (central.size() > 0xffff || data.size() > 0xffffffffull) {
            err = "Office 文档条目过多或过大";
            return false;
        }
        const uint32_t cd_offset = static_cast<uint32_t>(data.size());
        for (const auto &record : central) data += record;
        if (data.size() > 0xffffffffull) {
            err = "Office 文档过大";
            return false;
        }
        const uint32_t cd_size = static_cast<uint32_t>(data.size() - cd_offset);
        const uint16_t count = static_cast<uint16_t>(central.size());
        push32(data, 0x06054b50);
        push16(data, 0);
        push16(data, 0);
        push16(data, count);
        push16(data, count);
        push32(data, cd_size);
        push32(data, cd_offset);
        push16(data, static_cast<uint16_t>(comment.size()));
        data += comment;
        return true;
    }
};

std::vector<Relationship> digital_signature_filtered(const std::vector<Relationship> &rels) {
    std::vector<Relationship> out;
    for (const auto &rel : rels) {
        if (to_lower(rel.type).find("/digital-signature/") != std::string::npos) continue;
        out.push_back(rel);
    }
    return out;
}

std::string rels_path_for_part(const std::string &part) {
    const size_t slash = part.find_last_of('/');
    const std::string dir = slash == std::string::npos ? std::string() : part.substr(0, slash + 1);
    const std::string file = slash == std::string::npos ? part : part.substr(slash + 1);
    return dir + "_rels/" + file + ".rels";
}

std::string resolve_relative_part(const std::string &base_dir, const std::string &target) {
    std::string t = target;
    std::replace(t.begin(), t.end(), '\\', '/');
    if (!t.empty() && t[0] == '/') return t.substr(1);
    std::vector<std::string> segments;
    auto add_segments = [&](const std::string &path) {
        size_t start = 0;
        while (start <= path.size()) {
            const size_t end = path.find('/', start);
            const std::string seg = path.substr(start, end == std::string::npos ? std::string::npos : end - start);
            if (!seg.empty() && seg != ".") {
                if (seg == "..") {
                    if (!segments.empty()) segments.pop_back();
                } else {
                    segments.push_back(seg);
                }
            }
            if (end == std::string::npos) break;
            start = end + 1;
        }
    };
    add_segments(base_dir);
    add_segments(t);
    std::string out;
    for (size_t i = 0; i < segments.size(); i++) {
        if (i > 0) out.push_back('/');
        out += segments[i];
    }
    return out;
}

bool percent_decode(const std::string &input, std::string &out) {
    out.clear();
    for (size_t i = 0; i < input.size(); i++) {
        if (input[i] == '%' && i + 2 < input.size()) {
            auto nib = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            const int hi = nib(input[i + 1]);
            const int lo = nib(input[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(input[i]);
    }
    return true;
}

std::string digest_alg_from_uri(const std::string &uri) {
    const std::string lower = to_lower(uri);
    if (lower.find("#sha256") != std::string::npos) return "sha256";
    if (lower.find("#sha384") != std::string::npos) return "sha384";
    if (lower.find("#sha512") != std::string::npos) return "sha512";
    if (lower.find("#sha1") != std::string::npos) return "sha1";
    return std::string();
}

std::string signature_alg_from_uri(const std::string &uri) {
    const std::string lower = to_lower(uri);
    if (lower.find("rsa-sha256") != std::string::npos) return "sha256";
    if (lower.find("rsa-sha384") != std::string::npos) return "sha384";
    if (lower.find("rsa-sha512") != std::string::npos) return "sha512";
    if (lower.find("rsa-sha1") != std::string::npos) return "sha1";
    return std::string();
}

/** XMLDSig DigestMethod Algorithm URI */
std::string digest_method_uri(const std::string &algorithm) {
    const std::string alg = digest::normalize(algorithm);
    if (alg == "sha1") return "http://www.w3.org/2000/09/xmldsig#sha1";
    if (alg == "sha256") return "http://www.w3.org/2001/04/xmlenc#sha256";
    if (alg == "sha384") return "http://www.w3.org/2001/04/xmldsig-more#sha384";
    if (alg == "sha512") return "http://www.w3.org/2001/04/xmlenc#sha512";
    return std::string();
}

/** XMLDSig SignatureMethod Algorithm URI（RSA PKCS#1 v1.5） */
std::string signature_method_uri(const std::string &algorithm) {
    const std::string alg = digest::normalize(algorithm);
    if (alg == "sha1") return "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    if (alg == "sha256") return "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    if (alg == "sha384") return "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
    if (alg == "sha512") return "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
    return std::string();
}

bool is_c14n_uri(const std::string &uri) {
    return uri == "http://www.w3.org/TR/2001/REC-xml-c14n-20010315" ||
           uri == "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
}

// ---------------- 包读取辅助 ----------------

struct PackageFiles {
    zipfmt::Archive archive;
    std::map<std::string, size_t> by_lower;           // 小写名 -> entries 下标
    std::map<std::string, std::string> contents;      // 小写名 -> 解压后内容
    std::string source;

    bool load(const std::string &path, std::string &err) {
        if (!read_file(path, source, err)) return false;
        if (!zipfmt::parse(source, archive, err)) return false;
        by_lower.clear();
        contents.clear();
        for (size_t i = 0; i < archive.entries.size(); i++) {
            const zipfmt::Entry &entry = archive.entries[i];
            if (entry.name.empty() || zipfmt::is_directory(entry)) continue;
            const std::string lower = to_lower(entry.name);
            if (by_lower.find(lower) == by_lower.end()) by_lower[lower] = i;
        }
        return true;
    }

    bool extract_all(const std::map<std::string, bool> &skip, std::string &err) {
        contents.clear();
        for (const auto &item : by_lower) {
            if (skip.find(item.first) != skip.end()) continue;
            const zipfmt::Entry &entry = archive.entries[item.second];
            if ((entry.flags & 0x0001) != 0) {
                err = "不支持加密的 Office 文档条目：" + entry.name;
                return false;
            }
            std::string data;
            if (!zipfmt::extract(source, entry, data, err)) return false;
            contents[item.first] = std::move(data);
        }
        return true;
    }

    const std::string *content(const std::string &name) const {
        auto it = contents.find(to_lower(name));
        if (it == contents.end()) return nullptr;
        return &it->second;
    }
};

// ---------------- 签名准备 ----------------

bool parse_signature_dom(const std::string &xml, XmlNode &root, std::string &err) {
    if (!parse_xml(xml, root, err)) return false;
    if (root.local != "Signature" || root.ns_uri != kDsNs) {
        err = "签名部件根元素不是 XMLDSIG Signature";
        return false;
    }
    return true;
}

bool build_signature_parts(const std::vector<Relationship> &root_rels, const std::string &old_ct_xml,
                           const ContentTypes &old_types, PackageFiles &pkg, const std::map<std::string, bool> &skip,
                           const std::string &algorithm, Prepared &out, std::string &err) {
    const std::string alg = digest::normalize(algorithm);
    const std::string digest_uri = digest_method_uri(alg);
    const std::string signature_method = signature_method_uri(alg);
    if (digest_uri.empty() || signature_method.empty()) {
        err = "不支持的 Office 签名摘要算法：" + algorithm;
        return false;
    }
    bool has_rels_default = false;
    auto rels_default = old_types.defaults.find("rels");
    if (rels_default != old_types.defaults.end() && rels_default->second == kRelationshipsContentType) {
        has_rels_default = true;
    }
    const std::string new_ct_xml = rewrite_content_types(old_ct_xml, old_types, has_rels_default, err);
    if (new_ct_xml.empty()) return false;

    ContentTypes new_types;
    if (!parse_content_types(new_ct_xml, new_types, err)) return false;

    // 根关系：去掉旧的数字签名 origin 关系，加入新的 origin 关系
    std::vector<Relationship> new_root_rels = digital_signature_filtered(root_rels);
    Relationship origin_rel;
    origin_rel.id = "R" + random_hex(8);
    origin_rel.type = kOriginRelType;
    origin_rel.target = std::string("/") + kOriginPartName;
    new_root_rels.push_back(origin_rel);
    std::string root_rels_xml = build_relationships_xml(new_root_rels);

    std::string manifest;
    for (const auto &item : pkg.archive.entries) {
        if (item.name.empty() || zipfmt::is_directory(item)) continue;
        const std::string lower = to_lower(item.name);
        const bool is_root_rels = lower == "_rels/.rels";
        if (skip.find(lower) != skip.end() && !is_root_rels) continue;
        if (lower == "[content_types].xml") continue;
        if (is_digital_signature_part_name(item.name)) continue;

        const std::string content_type = new_types.for_part(item.name);
        if (content_type.empty()) {
            err = "部件缺少内容类型声明：" + item.name;
            return false;
        }
        const std::string content =
            is_root_rels ? root_rels_xml
                         : (pkg.content(item.name) ? *pkg.content(item.name) : std::string());
        if (!is_root_rels && pkg.content(item.name) == nullptr) {
            err = "无法读取部件：" + item.name;
            return false;
        }
        const std::string uri = "/" + item.name + "?ContentType=" + content_type;
        const bool is_relationships = ends_with_ci(item.name, ".rels");
        if (is_relationships) {
            std::vector<Relationship> rels;
            if (!parse_relationships(content, rels, err)) return false;
            std::vector<Relationship> selected = digital_signature_filtered(rels);
            if (selected.empty()) continue;
            const std::string transformed = relationship_transform_output(selected);
            const std::string digest = base64_of_hash(transformed, alg);
            if (digest.empty()) {
                err = "计算关系部件摘要失败";
                return false;
            }
            manifest += "<Reference URI=\"" + escape_attr(uri) + "\"><Transforms><Transform Algorithm=\"" +
                        std::string(kRelTransform) + "\">";
            for (const auto &rel : selected) {
                manifest += "<opc:RelationshipReference SourceId=\"" + escape_attr(rel.id) + "\" />";
            }
            manifest += "</Transform><Transform Algorithm=\"" + std::string(kC14N) +
                        "\" /></Transforms><DigestMethod Algorithm=\"" + digest_uri + "\" /><DigestValue>" +
                        digest + "</DigestValue></Reference>";
        } else {
            const std::string digest = base64_of_hash(content, alg);
            if (digest.empty()) {
                err = "计算部件摘要失败";
                return false;
            }
            manifest += "<Reference URI=\"" + escape_attr(uri) + "\"><DigestMethod Algorithm=\"" + digest_uri +
                        "\" /><DigestValue>" + digest + "</DigestValue></Reference>";
        }
    }
    if (manifest.empty()) {
        err = "Office 文档里没有可签名的部件";
        return false;
    }

    const std::string time_value = utc_now_iso8601();
    const std::string wrapper_open =
        "<Signature xmlns=\"" + std::string(kDsNs) + "\" Id=\"idPackageSignature\">";
    const std::string object_xml =
        "<Object Id=\"idPackageObject\"><Manifest xmlns:opc=\"" + std::string(kOpcSigNs) + "\">" + manifest +
        "</Manifest><SignatureProperties><SignatureProperty Id=\"idSignatureTime\" "
        "Target=\"#idPackageSignature\"><SignatureTime xmlns=\"" +
        std::string(kOpcSigNs) +
        "\"><Format>YYYY-MM-DDThh:mm:ssTZD</Format><Value>" + time_value +
        "</Value></SignatureTime></SignatureProperty></SignatureProperties></Object>";
    // Word 要求 SignedInfo 同时引用 #idPackageObject 与 #idOfficeObject（MS-OFFCRYPTO 2.5.2.1），
    // 缺少 idOfficeObject 会被 Word 报「无法读取签名」。
    const std::string office_object_xml =
        "<Object Id=\"idOfficeObject\"><SignatureProperties><SignatureProperty Id=\"idOfficeV1Details\" "
        "Target=\"#idPackageSignature\"><SignatureInfoV1 xmlns=\"" +
        std::string(kMsOfficeSigNs) +
        "\"><SetupID></SetupID><SignatureText></SignatureText><SignatureImage></SignatureImage>"
        "<SignatureComments>CertumSigner</SignatureComments><WindowsVersion>10.0</WindowsVersion>"
        "<OfficeVersion>16.0</OfficeVersion><ApplicationVersion>16.0</ApplicationVersion><Monitors>1</Monitors>"
        "<HorizontalResolution>1024</HorizontalResolution><VerticalResolution>768</VerticalResolution>"
        "<ColorDepth>32</ColorDepth><SignatureProviderId>{00000000-0000-0000-0000-000000000000}"
        "</SignatureProviderId><SignatureProviderUrl></SignatureProviderUrl>"
        "<SignatureProviderDetails>9</SignatureProviderDetails>"
        "<ManifestHashAlgorithm>" + digest_uri + "</ManifestHashAlgorithm>"
        "<SignatureType>1</SignatureType></SignatureInfoV1></SignatureProperty></SignatureProperties></Object>";

    // 用 DOM + C14N 计算对象摘要，保证与校验端一致
    auto canonical_object_digest = [&](const std::string &xml, const std::string &object_id,
                                       std::string &digest, std::string &error) -> bool {
        XmlNode document;
        if (!parse_xml(wrapper_open + xml + "</Signature>", document, error)) {
            error = "生成 Office 签名对象失败：" + error;
            return false;
        }
        const XmlNode *node = nullptr;
        for (const auto &child : document.children) {
            if (child.kind != XmlNode::Kind::Element) continue;
            if (child.local == "Object" && child.ns_uri == kDsNs && get_attr(child, "Id") == object_id) {
                node = &child;
                break;
            }
        }
        if (!node) {
            error = "生成 Office 签名对象失败";
            return false;
        }
        digest = base64_of_hash(canonicalize(*node), alg);
        if (digest.empty()) {
            error = "计算 Office 签名对象摘要失败";
            return false;
        }
        return true;
    };
    std::string object_digest;
    if (!canonical_object_digest(object_xml, "idPackageObject", object_digest, err)) return false;
    std::string office_object_digest;
    if (!canonical_object_digest(office_object_xml, "idOfficeObject", office_object_digest, err)) return false;

    const std::string signed_info_xml =
        "<SignedInfo><CanonicalizationMethod Algorithm=\"" + std::string(kC14N) +
        "\" /><SignatureMethod Algorithm=\"" + signature_method + "\" />"
        "<Reference URI=\"#idPackageObject\" Type=\"http://www.w3.org/2000/09/xmldsig#Object\">"
        "<DigestMethod Algorithm=\"" +
        digest_uri + "\" /><DigestValue>" + object_digest + "</DigestValue></Reference>"
        "<Reference URI=\"#idOfficeObject\" Type=\"http://www.w3.org/2000/09/xmldsig#Object\">"
        "<DigestMethod Algorithm=\"" +
        digest_uri + "\" /><DigestValue>" + office_object_digest + "</DigestValue></Reference></SignedInfo>";

    XmlNode signed_info_doc;
    if (!parse_xml(wrapper_open + signed_info_xml + "</Signature>", signed_info_doc, err)) {
        err = "生成 Office SignedInfo 失败：" + err;
        return false;
    }
    const XmlNode *signed_info_node = find_child(signed_info_doc, "SignedInfo", kDsNs);
    if (!signed_info_node) {
        err = "生成 Office SignedInfo 失败";
        return false;
    }
    const std::string canonical_signed_info = canonicalize(*signed_info_node);
    const std::string signed_info_raw = hash_bytes(canonical_signed_info, alg);
    if (signed_info_raw.size() != digest::byte_length(alg)) {
        err = "计算 Office SignedInfo 摘要失败";
        return false;
    }

    std::vector<Relationship> origin_rels;
    Relationship sig_rel;
    sig_rel.id = "R" + random_hex(8);
    sig_rel.type = kSignatureRelType;
    sig_rel.target = std::string("/") + kSignaturePartName;
    origin_rels.push_back(sig_rel);

    out = Prepared();
    out.signed_info = canonical_signed_info;
    out.digest_hex = to_hex(signed_info_raw);
    out.signed_info_xml = signed_info_xml;
    out.object_xml = object_xml + office_object_xml;
    out.content_types_xml = new_ct_xml;
    out.root_rels_xml = root_rels_xml;
    out.origin_rels_xml = build_relationships_xml(origin_rels);
    return true;
}

// ---------------- 校验辅助 ----------------

const XmlNode *find_child_with_attr(const XmlNode &node, const std::string &local, const std::string &ns,
                                    const std::string &attr_name, const std::string &attr_value) {
    for (const auto &child : node.children) {
        if (child.kind != XmlNode::Kind::Element) continue;
        if (child.local != local) continue;
        if (!ns.empty() && child.ns_uri != ns) continue;
        if (get_attr(child, attr_name) == attr_value) return &child;
    }
    return nullptr;
}

bool extract_cert_der(const PackageFiles &pkg, const XmlNode &signature, const std::string &sig_part_name,
                      std::string &cert_der, std::string &err) {
    cert_der.clear();
    if (const XmlNode *key_info = find_child(signature, "KeyInfo", kDsNs)) {
        if (const XmlNode *x509_data = find_child(*key_info, "X509Data", kDsNs)) {
            for (const XmlNode *cert : find_children(*x509_data, "X509Certificate", kDsNs)) {
                std::string text;
                for (const auto &child : cert->children) {
                    if (child.kind == XmlNode::Kind::Text) text += child.text;
                }
                std::vector<uint8_t> der = base64_decode(text);
                if (!der.empty()) {
                    cert_der.assign(reinterpret_cast<const char *>(der.data()), der.size());
                    return true;
                }
            }
        }
    }
    // 回退：签名部件关系里指向的证书部件
    const std::string rels_name = rels_path_for_part(sig_part_name);
    const std::string *rels_xml = pkg.content(rels_name);
    if (rels_xml) {
        std::vector<Relationship> rels;
        std::string rels_error;
        if (parse_relationships(*rels_xml, rels, rels_error)) {
            const size_t slash = sig_part_name.find_last_of('/');
            const std::string base_dir = slash == std::string::npos ? std::string() : sig_part_name.substr(0, slash + 1);
            for (const auto &rel : rels) {
                if (!ends_with(to_lower(rel.type), "/digital-signature/certificate")) continue;
                const std::string target = resolve_relative_part(base_dir, rel.target);
                const std::string *cert_part = pkg.content(target);
                if (cert_part && !cert_part->empty()) {
                    cert_der = *cert_part;
                    return true;
                }
            }
        }
    }
    err = "签名里没有找到证书";
    return false;
}

bool verify_reference(const PackageFiles &pkg, const ContentTypes &types, const XmlNode &reference,
                      size_t &verified_count, std::string &err) {
    const std::string uri = get_attr(reference, "URI");
    if (uri.empty() || uri[0] == '#') {
        err = "签名清单包含不支持的 Reference URI：" + uri;
        return false;
    }
    const size_t question = uri.find('?');
    const std::string path_part = question == std::string::npos ? uri : uri.substr(0, question);
    std::string expected_ct;
    if (question != std::string::npos) {
        const std::string query = uri.substr(question + 1);
        size_t start = 0;
        while (start <= query.size()) {
            const size_t amp = query.find('&', start);
            const std::string param = query.substr(start, amp == std::string::npos ? std::string::npos : amp - start);
            if (param.rfind("ContentType=", 0) == 0) expected_ct = param.substr(12);
            if (amp == std::string::npos) break;
            start = amp + 1;
        }
    }
    std::string decoded_path;
    percent_decode(path_part, decoded_path);
    while (!decoded_path.empty() && decoded_path[0] == '/') decoded_path.erase(decoded_path.begin());
    const std::string *raw = pkg.content(decoded_path);
    if (!raw) {
        err = "签名覆盖的部件不存在：" + decoded_path;
        return false;
    }
    const std::string actual_ct = types.for_part(decoded_path);
    if (expected_ct.empty()) {
        err = "签名的 Reference 缺少 ContentType：" + decoded_path;
        return false;
    }
    if (actual_ct.empty()) {
        err = "部件缺少内容类型声明：" + decoded_path;
        return false;
    }
    if (to_lower(actual_ct) != to_lower(expected_ct)) {
        err = "部件内容类型与签名不一致：" + decoded_path;
        return false;
    }

    std::string data = *raw;
    bool relationship_transformed = false;
    if (const XmlNode *transforms = find_child(reference, "Transforms", kDsNs)) {
        for (const XmlNode *transform : find_children(*transforms, "Transform", kDsNs)) {
            const std::string algorithm = get_attr(*transform, "Algorithm");
            if (algorithm.find("RelationshipTransform") != std::string::npos) {
                std::set<std::string> ids;
                std::set<std::string> types_selected;
                for (const auto &child : transform->children) {
                    if (child.kind != XmlNode::Kind::Element) continue;
                    if (child.local == "RelationshipReference") {
                        const std::string id = get_attr(child, "SourceId");
                        if (!id.empty()) ids.insert(id);
                    } else if (child.local == "RelationshipsGroupReference") {
                        const std::string type = get_attr(child, "SourceType");
                        if (!type.empty()) types_selected.insert(type);
                    }
                }
                if (ids.empty() && types_selected.empty()) {
                    err = "关系变换缺少选择器";
                    return false;
                }
                std::vector<Relationship> rels;
                if (!parse_relationships(*raw, rels, err)) return false;
                std::vector<Relationship> selected;
                for (const auto &rel : rels) {
                    if (ids.count(rel.id) || types_selected.count(rel.type)) selected.push_back(rel);
                }
                data = relationship_transform_output(selected);
                relationship_transformed = true;
            } else if (is_c14n_uri(algorithm)) {
                if (relationship_transformed) {
                    relationship_transformed = false;
                    continue;
                }
                const bool with_comments = algorithm.find("#WithComments") != std::string::npos;
                XmlNode xml_root;
                std::string xml_err;
                if (!parse_xml(data, xml_root, xml_err)) {
                    err = "规范化部件失败：" + decoded_path + "（" + xml_err + "）";
                    return false;
                }
                data = canonicalize(xml_root, with_comments);
            } else {
                err = "不支持的 Office 签名变换：" + algorithm;
                return false;
            }
        }
    }

    const XmlNode *digest_method = find_child(reference, "DigestMethod", kDsNs);
    const XmlNode *digest_value = find_child(reference, "DigestValue", kDsNs);
    if (!digest_method || !digest_value) {
        err = "签名 Reference 缺少摘要信息";
        return false;
    }
    const std::string alg = digest_alg_from_uri(get_attr(*digest_method, "Algorithm"));
    if (alg.empty()) {
        err = "不支持的摘要算法：" + get_attr(*digest_method, "Algorithm");
        return false;
    }
    const std::string expected = trim(text_content(*digest_value));
    const std::string computed = base64_of_hash(data, alg);
    if (computed.empty() || computed != expected) {
        err = "部件摘要不匹配（签名后文件被修改）：" + decoded_path;
        return false;
    }
    verified_count++;
    return true;
}

} // namespace

// ---------------- 对外接口 ----------------

bool prepare(const std::string &path, Prepared &out, std::string &err, const std::string &algorithm) {
    err.clear();
    PackageFiles pkg;
    if (!pkg.load(path, err)) return false;

    const zipfmt::Entry *ct_entry = nullptr;
    std::string ct_lower = "[content_types].xml";
    auto ct_it = pkg.by_lower.find(ct_lower);
    if (ct_it == pkg.by_lower.end()) {
        err = "不是合法的 Office 文档（缺少 [Content_Types].xml）";
        return false;
    }
    ct_entry = &pkg.archive.entries[ct_it->second];

    const zipfmt::Entry *root_rels_entry = nullptr;
    auto rels_it = pkg.by_lower.find("_rels/.rels");
    if (rels_it == pkg.by_lower.end()) {
        err = "不是合法的 Office 文档（缺少 _rels/.rels）";
        return false;
    }
    root_rels_entry = &pkg.archive.entries[rels_it->second];

    std::string old_ct_xml;
    if (!zipfmt::extract(pkg.source, *ct_entry, old_ct_xml, err)) return false;
    std::string old_root_rels;
    if (!zipfmt::extract(pkg.source, *root_rels_entry, old_root_rels, err)) return false;

    ContentTypes old_types;
    if (!parse_content_types(old_ct_xml, old_types, err)) return false;
    std::vector<Relationship> old_rels;
    if (!parse_relationships(old_root_rels, old_rels, err)) return false;

    // 预先确定要移除的旧签名相关部件
    std::map<std::string, bool> skip;
    skip[ct_lower] = true;
    skip["_rels/.rels"] = true;
    for (const auto &item : pkg.by_lower) {
        const zipfmt::Entry &entry = pkg.archive.entries[item.second];
        if (is_digital_signature_part_name(entry.name) ||
            is_digital_signature_content_type(old_types.for_part(entry.name))) {
            skip[item.first] = true;
        }
    }
    if (!pkg.extract_all(skip, err)) return false;

    return build_signature_parts(old_rels, old_ct_xml, old_types, pkg, skip, algorithm, out, err);
}

bool write_signed(const std::string &path, const Prepared &prepared, const std::string &signature,
                  const std::string &cert_der, const std::vector<std::string> &chain_der, std::string &err) {
    err.clear();
    if (prepared.signed_info_xml.empty() || prepared.object_xml.empty() || signature.empty() ||
        cert_der.empty()) {
        err = "Office 签名数据不完整";
        return false;
    }
    PackageFiles pkg;
    if (!pkg.load(path, err)) return false;

    auto ct_it = pkg.by_lower.find("[content_types].xml");
    if (ct_it == pkg.by_lower.end()) {
        err = "不是合法的 Office 文档（缺少 [Content_Types].xml）";
        return false;
    }
    std::string ct_xml;
    if (!zipfmt::extract(pkg.source, pkg.archive.entries[ct_it->second], ct_xml, err)) return false;
    ContentTypes old_types;
    if (!parse_content_types(ct_xml, old_types, err)) return false;

    std::string signature_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>";
    signature_xml += "<Signature xmlns=\"" + std::string(kDsNs) + "\" Id=\"idPackageSignature\">";
    signature_xml += prepared.signed_info_xml;
    signature_xml += "<SignatureValue>" + base64_encode(signature) + "</SignatureValue>";
    signature_xml += "<KeyInfo><X509Data>";
    signature_xml += "<X509Certificate>" + base64_encode(cert_der) + "</X509Certificate>";
    // Word 读取没有 XAdES SignedProperties 的签名时，多条 X509Certificate 会导致「无法读取签名」，
    // 因此只嵌入签名证书本身，证书链由系统证书存储 / AIA 补齐。
    (void)chain_der;
    signature_xml += "</X509Data></KeyInfo>";
    signature_xml += prepared.object_xml;
    signature_xml += "</Signature>";

    ZipWriter zip;
    zip.data.reserve(pkg.source.size() + signature_xml.size() + 1024);
    const std::string ct_name = pkg.archive.entries[pkg.by_lower.at("[content_types].xml")].name;
    std::string ct_original = ct_name;
    if (!zip.append_stored(ct_name, prepared.content_types_xml, err)) return false;

    bool wrote_root_rels = false;
    for (const zipfmt::Entry &entry : pkg.archive.entries) {
        if (entry.name.empty()) continue;
        const std::string lower = to_lower(entry.name);
        if (lower == "[content_types].xml") continue;
        if (lower == "_rels/.rels") {
            if (!zip.append_stored(entry.name, prepared.root_rels_xml, err)) return false;
            wrote_root_rels = true;
            continue;
        }
        if (is_digital_signature_part_name(entry.name) ||
            is_digital_signature_content_type(old_types.for_part(entry.name))) {
            continue;
        }
        if (!zip.append_copied(pkg.source, entry, err)) return false;
    }
    if (!wrote_root_rels) {
        if (!zip.append_stored("_rels/.rels", prepared.root_rels_xml, err)) return false;
    }
    if (!zip.append_stored(std::string(kOriginPartName), std::string(), err)) return false;
    if (!zip.append_stored("_xmlsignatures/_rels/origin.sigs.rels", prepared.origin_rels_xml, err)) return false;
    if (!zip.append_stored(std::string(kSignaturePartName), signature_xml, err)) return false;
    if (!zip.finish(pkg.archive.comment, err)) return false;
    (void)ct_original;
    return write_file(path, zip.data, err);
}

bool has_signature(const std::string &path) {
    std::string data;
    std::string err;
    if (!read_file(path, data, err)) return false;
    zipfmt::Archive archive;
    if (!zipfmt::parse(data, archive, err)) return false;
    for (const auto &entry : archive.entries) {
        if (zipfmt::is_directory(entry) || entry.name.empty()) continue;
        const std::string lower = to_lower(entry.name);
        if (starts_with(lower, "_xmlsignatures/") || starts_with(lower, "package/services/digital-signature/")) {
            if (ends_with(lower, ".xml") || ends_with(lower, ".sigs") || ends_with(lower, ".psdsxs") ||
                lower.find("/xml-signature/") != std::string::npos) {
                if (lower != "_xmlsignatures/origin.sigs") return true;
            }
        }
    }
    return false;
}

bool verify(const std::string &path, std::string &summary, std::string &err) {
    err.clear();
    summary.clear();
    PackageFiles pkg;
    if (!pkg.load(path, err)) return false;
    if (!pkg.extract_all({}, err)) return false;

    const std::string *ct_xml = pkg.content("[Content_Types].xml");
    if (!ct_xml) {
        err = "不是合法的 Office 文档（缺少 [Content_Types].xml）";
        return false;
    }
    ContentTypes types;
    if (!parse_content_types(*ct_xml, types, err)) return false;

    std::string sig_part_name;
    for (const auto &item : pkg.by_lower) {
        const zipfmt::Entry &entry = pkg.archive.entries[item.second];
        if (to_lower(types.for_part(entry.name)) == kSignatureContentType) {
            sig_part_name = entry.name;
            break;
        }
    }
    if (sig_part_name.empty()) {
        err = "Office 文档里没有数字签名";
        return false;
    }
    const std::string *sig_xml = pkg.content(sig_part_name);
    if (!sig_xml) {
        err = "无法读取 Office 签名部件";
        return false;
    }

    XmlNode root;
    if (!parse_signature_dom(*sig_xml, root, err)) return false;
    const XmlNode *signed_info = find_child(root, "SignedInfo", kDsNs);
    const XmlNode *signature_value = find_child(root, "SignatureValue", kDsNs);
    const XmlNode *object_node = find_child_with_attr(root, "Object", kDsNs, "Id", "idPackageObject");
    if (!signed_info || !signature_value || !object_node) {
        err = "Office 签名结构不完整";
        return false;
    }

    std::string cert_der;
    if (!extract_cert_der(pkg, root, sig_part_name, cert_der, err)) return false;

    const XmlNode *sig_method = find_child(*signed_info, "SignatureMethod", kDsNs);
    const XmlNode *canon_method = find_child(*signed_info, "CanonicalizationMethod", kDsNs);
    if (!sig_method || !canon_method || !is_c14n_uri(get_attr(*canon_method, "Algorithm"))) {
        err = "Office 签名算法不受支持";
        return false;
    }
    const std::string sig_alg = signature_alg_from_uri(get_attr(*sig_method, "Algorithm"));
    if (sig_alg.empty()) {
        err = "不支持的 Office 签名算法：" + get_attr(*sig_method, "Algorithm");
        return false;
    }
    std::vector<uint8_t> sig_bytes = base64_decode(text_content(*signature_value));
    if (sig_bytes.empty()) {
        err = "Office SignatureValue 不是合法 Base64";
        return false;
    }
    const std::string signature(reinterpret_cast<const char *>(sig_bytes.data()), sig_bytes.size());

    const std::string canonical_signed_info = canonicalize(*signed_info);
    std::string verify_error;
    if (!verify_signature(cert_der, canonical_signed_info, sig_alg, signature, verify_error)) {
        err = "Office 签名校验失败：" + verify_error;
        return false;
    }

    // 验证 SignedInfo 对 idPackageObject 的引用摘要
    const XmlNode *object_ref = nullptr;
    for (const XmlNode *ref : find_children(*signed_info, "Reference", kDsNs)) {
        const std::string uri = get_attr(*ref, "URI");
        if (uri == "#idPackageObject" || uri == "#" + get_attr(*object_node, "Id")) {
            object_ref = ref;
            break;
        }
    }
    if (!object_ref) {
        err = "Office 签名缺少 idPackageObject 引用";
        return false;
    }
    const XmlNode *object_digest_method = find_child(*object_ref, "DigestMethod", kDsNs);
    const XmlNode *object_digest_value = find_child(*object_ref, "DigestValue", kDsNs);
    if (!object_digest_method || !object_digest_value) {
        err = "Office 签名缺少对象摘要";
        return false;
    }
    const std::string object_alg = digest_alg_from_uri(get_attr(*object_digest_method, "Algorithm"));
    if (object_alg.empty()) {
        err = "不支持的签名对象摘要算法";
        return false;
    }
    const std::string computed_object_digest = base64_of_hash(canonicalize(*object_node), object_alg);
    if (computed_object_digest.empty() ||
        computed_object_digest != trim(text_content(*object_digest_value))) {
        err = "Office 签名对象摘要不匹配（清单被篡改）";
        return false;
    }

    // Word 还要求 SignedInfo 引用 #idOfficeObject，并校验其对象摘要
    const XmlNode *office_node = find_child_with_attr(root, "Object", kDsNs, "Id", "idOfficeObject");
    if (!office_node) {
        err = "Office 签名缺少 idOfficeObject 对象";
        return false;
    }
    const XmlNode *office_ref = nullptr;
    for (const XmlNode *ref : find_children(*signed_info, "Reference", kDsNs)) {
        if (get_attr(*ref, "URI") == "#idOfficeObject") {
            office_ref = ref;
            break;
        }
    }
    if (!office_ref) {
        err = "Office 签名缺少 idOfficeObject 引用";
        return false;
    }
    const XmlNode *office_digest_method = find_child(*office_ref, "DigestMethod", kDsNs);
    const XmlNode *office_digest_value = find_child(*office_ref, "DigestValue", kDsNs);
    if (!office_digest_method || !office_digest_value) {
        err = "Office 签名缺少 idOfficeObject 摘要";
        return false;
    }
    const std::string office_alg = digest_alg_from_uri(get_attr(*office_digest_method, "Algorithm"));
    if (office_alg.empty()) {
        err = "不支持的 idOfficeObject 摘要算法";
        return false;
    }
    const std::string computed_office_digest = base64_of_hash(canonicalize(*office_node), office_alg);
    if (computed_office_digest.empty() ||
        computed_office_digest != trim(text_content(*office_digest_value))) {
        err = "Office 签名 idOfficeObject 摘要不匹配（扩展属性被篡改）";
        return false;
    }

    const XmlNode *manifest = find_child(*object_node, "Manifest", kDsNs);
    if (!manifest) {
        err = "Office 签名缺少 Manifest";
        return false;
    }
    size_t verified_count = 0;
    for (const XmlNode *ref : find_children(*manifest, "Reference", kDsNs)) {
        if (!verify_reference(pkg, types, *ref, verified_count, err)) return false;
    }
    if (verified_count == 0) {
        err = "Office 签名清单为空";
        return false;
    }

    std::string subject;
    CertificateBlob blob;
    std::string cert_error;
    if (load_certificate(pem_from_der(cert_der, "CERTIFICATE"), blob, cert_error)) subject = blob.subject;
    std::string sign_time;
    if (const XmlNode *sig_time = find_descendant_local(*object_node, "SignatureTime")) {
        if (const XmlNode *value = find_child(*sig_time, "Value")) sign_time = trim(text_content(*value));
    }
    summary = "签名者：" + (subject.empty() ? std::string("未知证书") : subject);
    if (!sign_time.empty()) summary += "；签名时间：" + sign_time;
    summary += "；已验证 " + std::to_string(verified_count) + " 个部件";
    (void)root;
    return true;
}

} // namespace ooxml
} // namespace cs
