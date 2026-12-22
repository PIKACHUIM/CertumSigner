#include "pdf.h"

#include "pkcs7.h"
#include "util.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <map>
#include <utility>
#include <vector>

namespace cs {
namespace pdf {

namespace {

bool is_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\0';
}

bool is_delim(char c) {
    return is_ws(c) || c == '(' || c == ')' || c == '<' || c == '>' || c == '[' || c == ']' || c == '/' || c == '%';
}

size_t skip_ws(const std::string &s, size_t pos, size_t end) {
    while (pos < end) {
        char c = s[pos];
        if (is_ws(c)) {
            pos++;
        } else if (c == '%') {
            while (pos < end && s[pos] != '\n' && s[pos] != '\r') pos++;
        } else {
            break;
        }
    }
    return pos;
}

size_t skip_literal_string(const std::string &s, size_t pos, size_t end) {
    int depth = 0;
    ++pos;  // '('
    while (pos < end) {
        char c = s[pos++];
        if (c == '\\' && pos < end) {
            pos++;
        } else if (c == '(') {
            depth++;
        } else if (c == ')') {
            if (depth == 0) return pos;
            depth--;
        }
    }
    return end;
}

size_t find_dict_end(const std::string &s, size_t start, size_t end) {
    if (start + 1 >= end || s[start] != '<' || s[start + 1] != '<') return std::string::npos;
    int depth = 0;
    size_t pos = start;
    while (pos < end) {
        char c = s[pos];
        if (c == '%') {
            while (pos < end && s[pos] != '\n' && s[pos] != '\r') pos++;
        } else if (c == '(') {
            pos = skip_literal_string(s, pos, end);
        } else if (c == '<') {
            if (pos + 1 < end && s[pos + 1] == '<') {
                depth++;
                pos += 2;
            } else {
                // hex string
                size_t close = s.find('>', pos + 1);
                if (close == std::string::npos || close >= end) return std::string::npos;
                pos = close + 1;
            }
        } else if (c == '>') {
            if (pos + 1 < end && s[pos + 1] == '>') {
                depth--;
                pos += 2;
                if (depth == 0) return pos;
            } else {
                pos++;
            }
        } else {
            pos++;
        }
    }
    return std::string::npos;
}

size_t find_array_end(const std::string &s, size_t start, size_t end) {
    if (start >= end || s[start] != '[') return std::string::npos;
    int depth = 0;
    size_t pos = start;
    while (pos < end) {
        char c = s[pos];
        if (c == '%') {
            while (pos < end && s[pos] != '\n' && s[pos] != '\r') pos++;
        } else if (c == '(') {
            pos = skip_literal_string(s, pos, end);
        } else if (c == '<') {
            if (pos + 1 < end && s[pos + 1] == '<') {
                size_t de = find_dict_end(s, pos, end);
                if (de == std::string::npos) return de;
                pos = de;
            } else {
                size_t close = s.find('>', pos + 1);
                if (close == std::string::npos || close >= end) return std::string::npos;
                pos = close + 1;
            }
        } else if (c == '[') {
            depth++;
            pos++;
        } else if (c == ']') {
            depth--;
            pos++;
            if (depth == 0) return pos;
        } else {
            pos++;
        }
    }
    return std::string::npos;
}

size_t read_token_end(const std::string &s, size_t pos, size_t end) {
    while (pos < end && !is_delim(s[pos])) pos++;
    return pos;
}

// 解析一个 PDF 值的结束位置（引用 / 数字 / 数组 / 字典 / 字符串 / 名称）
size_t parse_value_end(const std::string &s, size_t pos, size_t end) {
    pos = skip_ws(s, pos, end);
    if (pos >= end) return end;
    char c = s[pos];
    if (c == '<' && pos + 1 < end && s[pos + 1] == '<') {
        size_t de = find_dict_end(s, pos, end);
        return de == std::string::npos ? end : de;
    }
    if (c == '<') {
        size_t close = s.find('>', pos + 1);
        return (close == std::string::npos || close >= end) ? end : close + 1;
    }
    if (c == '[') {
        size_t ae = find_array_end(s, pos, end);
        return ae == std::string::npos ? end : ae;
    }
    if (c == '(') return skip_literal_string(s, pos, end);
    if (c == '/') return read_token_end(s, pos + 1, end);

    size_t first_end = read_token_end(s, pos, end);
    if (first_end == pos) return pos + 1;
    const std::string first = s.substr(pos, first_end - pos);
    if (std::all_of(first.begin(), first.end(), [](char ch) { return std::isdigit(static_cast<unsigned char>(ch)); })) {
        size_t p2 = skip_ws(s, first_end, end);
        size_t second_end = read_token_end(s, p2, end);
        const std::string second = s.substr(p2, second_end - p2);
        if (!second.empty() &&
            std::all_of(second.begin(), second.end(), [](char ch) { return std::isdigit(static_cast<unsigned char>(ch)); })) {
            size_t p3 = skip_ws(s, second_end, end);
            if (p3 < end && s[p3] == 'R' && (p3 + 1 >= end || is_delim(s[p3 + 1]))) return p3 + 1;
        }
    }
    return first_end;
}

// 在字典最外层按 key 查找值（dict 必须包含外层 << >>）
bool find_dict_entry(const std::string &dict, const std::string &key, size_t &value_start, size_t &value_end) {
    value_start = value_end = 0;
    if (dict.size() < 4 || dict[0] != '<' || dict[1] != '<') return false;
    size_t end = dict.size();
    size_t pos = 2;
    while (pos < end) {
        pos = skip_ws(dict, pos, end);
        if (pos + 1 < end && dict[pos] == '>' && dict[pos + 1] == '>') return false;
        if (pos >= end) return false;
        if (dict[pos] == '/') {
            size_t name_end = read_token_end(dict, pos + 1, end);
            std::string name = dict.substr(pos + 1, name_end - pos - 1);
            size_t vs = skip_ws(dict, name_end, end);
            if (vs >= end) return false;
            size_t ve = parse_value_end(dict, vs, end);
            if (name == key && ve > vs) {
                value_start = vs;
                value_end = ve;
                return true;
            }
            pos = std::max(ve, vs + 1);
        } else {
            size_t next = parse_value_end(dict, pos, end);
            pos = std::max(next, pos + 1);
        }
    }
    return false;
}

bool find_dict_value(const std::string &dict, const std::string &key, std::string &out) {
    size_t vs = 0, ve = 0;
    if (!find_dict_entry(dict, key, vs, ve)) return false;
    out = dict.substr(vs, ve - vs);
    return true;
}

bool parse_ref(const std::string &value, long long &num, long long &gen) {
    long long n = 0, g = 0;
    char r = 0;
    if (std::sscanf(value.c_str(), "%lld %lld %c", &n, &g, &r) == 3 && r == 'R') {
        num = n;
        gen = g;
        return true;
    }
    return false;
}

bool parse_integer(const std::string &value, long long &out) {
    char *tail = nullptr;
    long long v = std::strtoll(value.c_str(), &tail, 10);
    while (tail && *tail && is_ws(*tail)) ++tail;
    if (!tail || *tail != '\0') return false;
    out = v;
    return true;
}

// 从末尾向前查找指定编号对象的值（字典、数组等）
bool find_object_value(const std::string &data, long long num, long long gen, size_t &val_start, size_t &val_end) {
    const std::string num_text = std::to_string(num);
    const std::string gen_text = std::to_string(gen);
    size_t search_from = data.size();
    while (true) {
        size_t pos = data.rfind(num_text, search_from);
        if (pos == std::string::npos) return false;
        search_from = pos == 0 ? std::string::npos : pos - 1;
        if (pos > 0 && !is_delim(data[pos - 1])) {
            if (search_from == std::string::npos) return false;
            continue;
        }
        size_t p = pos + num_text.size();
        if (p >= data.size() || !is_ws(data[p])) {
            if (search_from == std::string::npos) return false;
            continue;
        }
        p = skip_ws(data, p, data.size());
        size_t gs = p;
        while (p < data.size() && std::isdigit(static_cast<unsigned char>(data[p]))) p++;
        if (p == gs || data.substr(gs, p - gs) != gen_text) {
            if (search_from == std::string::npos) return false;
            continue;
        }
        p = skip_ws(data, p, data.size());
        if (data.compare(p, 3, "obj") != 0) {
            if (search_from == std::string::npos) return false;
            continue;
        }
        size_t after = p + 3;
        if (after < data.size() && !is_delim(data[after])) {
            if (search_from == std::string::npos) return false;
            continue;
        }
        size_t vs = skip_ws(data, after, data.size());
        size_t ve = parse_value_end(data, vs, data.size());
        if (ve <= vs) {
            if (search_from == std::string::npos) return false;
            continue;
        }
        val_start = vs;
        val_end = ve;
        return true;
    }
}

bool find_trailer(const std::string &data, std::string &dict, long long &prev_xref, std::string &err) {
    size_t sx = data.rfind("startxref");
    if (sx == std::string::npos) {
        err = "PDF 缺少 startxref";
        return false;
    }
    size_t p = skip_ws(data, sx + 9, data.size());
    size_t ps = p;
    while (p < data.size() && std::isdigit(static_cast<unsigned char>(data[p]))) p++;
    if (p == ps) {
        err = "PDF startxref 值无效";
        return false;
    }
    prev_xref = std::strtoll(data.substr(ps, p - ps).c_str(), nullptr, 10);

    // 经典 trailer 字典
    size_t t = data.rfind("trailer", sx);
    if (t != std::string::npos) {
        size_t ds = skip_ws(data, t + 7, data.size());
        if (ds + 1 < data.size() && data[ds] == '<' && data[ds + 1] == '<') {
            size_t de = find_dict_end(data, ds, data.size());
            if (de != std::string::npos) {
                dict = data.substr(ds, de - ds);
                return true;
            }
        }
    }

    // XRef 流：最后一个 /Type /XRef 所在的字典
    size_t search = sx;
    while (true) {
        size_t type_pos = data.rfind("/Type", search);
        if (type_pos == std::string::npos) break;
        size_t vp = skip_ws(data, type_pos + 5, data.size());
        if (data.compare(vp, 5, "/XRef") == 0) {
            size_t ds = data.rfind("<<", type_pos);
            if (ds != std::string::npos) {
                size_t de = find_dict_end(data, ds, data.size());
                if (de != std::string::npos && de > type_pos) {
                    dict = data.substr(ds, de - ds);
                    return true;
                }
            }
        }
        if (type_pos == 0) break;
        search = type_pos - 1;
    }
    err = "找不到 PDF trailer / xref 字典";
    return false;
}

bool find_first_page_ref(const std::string &data, long long &page_num, long long &page_gen) {
    size_t pos = 0;
    while ((pos = data.find(" obj", pos)) != std::string::npos) {
        // 向前读 gen 与 num
        size_t p = pos;
        while (p > 0 && is_ws(data[p - 1])) p--;
        size_t ge = p;
        while (p > 0 && std::isdigit(static_cast<unsigned char>(data[p - 1]))) p--;
        if (p == ge) {
            pos += 4;
            continue;
        }
        size_t gs = p;
        while (p > 0 && is_ws(data[p - 1])) p--;
        size_t ne = p;
        while (p > 0 && std::isdigit(static_cast<unsigned char>(data[p - 1]))) p--;
        if (p == ne) {
            pos += 4;
            continue;
        }
        long long gen = std::strtoll(data.substr(gs, ge - gs).c_str(), nullptr, 10);
        long long num = std::strtoll(data.substr(p, ne - p).c_str(), nullptr, 10);
        size_t vs = skip_ws(data, pos + 4, data.size());
        size_t ve = parse_value_end(data, vs, data.size());
        if (ve > vs && data[vs] == '<' && vs + 1 < data.size() && data[vs + 1] == '<') {
            std::string type_value;
            if (find_dict_value(data.substr(vs, ve - vs), "Type", type_value) && type_value == "/Page") {
                page_num = num;
                page_gen = gen;
                return true;
            }
        }
        pos += 4;
    }
    return false;
}

std::string pdf_date_now() {
    std::time_t now = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "D:%04d%02d%02d%02d%02d%02dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec);
    return buffer;
}

std::string pad_width(long long value, size_t width) {
    std::string digits = std::to_string(value);
    if (digits.size() >= width) return digits;
    return std::string(width - digits.size(), ' ') + digits;
}

// 在间接对象数组 /Fields 里追加字段引用，必要时重新定义数组对象
struct AppendedObject {
    long long num = 0;
    long long gen = 0;
    size_t offset = 0;
};

std::string update_fields_array(const std::string &fields_array, const std::string &field_ref) {
    if (fields_array.size() < 2 || fields_array.front() != '[' || fields_array.back() != ']') return fields_array;
    std::string body = fields_array.substr(1, fields_array.size() - 2);
    if (!body.empty() && !is_ws(body.back())) body += " ";
    return "[" + body + field_ref + "]";
}

// 组装新的 AcroForm 字典：内联 /Fields 数组直接追加字段引用；间接数组由调用方重新定义对象
bool build_acro_form(const std::string &acro_dict, const std::string &field_ref, std::string &out_dict) {
    std::string dict = acro_dict;
    std::string fields_raw;
    if (find_dict_value(dict, "Fields", fields_raw)) {
        if (!fields_raw.empty() && fields_raw[0] == '[') {
            size_t fs = 0, fe = 0;
            find_dict_entry(dict, "Fields", fs, fe);
            dict.replace(fs, fe - fs, update_fields_array(fields_raw, field_ref));
        }
    } else {
        dict.insert(dict.size() - 2, " /Fields [" + field_ref + "]");
    }
    std::string sig_flags;
    if (find_dict_value(dict, "SigFlags", sig_flags)) {
        size_t fs = 0, fe = 0;
        find_dict_entry(dict, "SigFlags", fs, fe);
        dict.replace(fs, fe - fs, "3");
    } else {
        dict.insert(dict.size() - 2, " /SigFlags 3");
    }
    out_dict = dict;
    return true;
}

} // namespace

bool prepare(const std::string &original, Plan &out, std::string &err) {
    err.clear();
    out = Plan();
    if (original.size() < 16 || original.compare(0, 5, "%PDF-") != 0) {
        err = "不是合法的 PDF 文件（缺少 %PDF- 头）";
        return false;
    }
    std::string trailer;
    long long prev_xref = 0;
    if (!find_trailer(original, trailer, prev_xref, err)) return false;
    std::string encrypt_raw;
    if (find_dict_value(trailer, "Encrypt", encrypt_raw)) {
        err = "加密 PDF 不支持追加签名";
        return false;
    }
    std::string root_raw, size_raw;
    if (!find_dict_value(trailer, "Root", root_raw)) {
        err = "PDF trailer 缺少 /Root";
        return false;
    }
    long long root_num = 0, root_gen = 0;
    if (!parse_ref(root_raw, root_num, root_gen)) {
        err = "PDF /Root 引用格式不正确";
        return false;
    }
    long long old_size = 0;
    if (!find_dict_value(trailer, "Size", size_raw) || !parse_integer(size_raw, old_size)) {
        old_size = root_num + 1;
    }
    size_t root_vs = 0, root_ve = 0;
    if (!find_object_value(original, root_num, root_gen, root_vs, root_ve)) {
        err = "找不到 PDF Catalog 对象（可能被压缩在对象流中，暂不支持）";
        return false;
    }
    std::string catalog = original.substr(root_vs, root_ve - root_vs);
    if (catalog.size() < 4 || catalog[0] != '<' || catalog[1] != '<') {
        err = "PDF Catalog 不是字典";
        return false;
    }

    long long next_num = std::max(old_size, 1LL);
    const long long field_num = next_num++;
    const long long sig_num = next_num++;

    std::string appended;
    appended.reserve(4096);
    appended.push_back('\n');
    std::vector<AppendedObject> objects;

    auto add_object = [&](long long num, long long gen, const std::string &body) {
        size_t offset = appended.size();
        appended += std::to_string(num) + " " + std::to_string(gen) + " obj\n";
        appended += body;
        appended += "\nendobj\n";
        objects.push_back({num, gen, offset});
    };

    const std::string field_ref = std::to_string(field_num) + " 0 R";
    bool redefine_catalog = false;
    std::string new_catalog = catalog;

    std::string acro_raw;
    if (find_dict_value(catalog, "AcroForm", acro_raw)) {
        size_t avs = 0, ave = 0;
        find_dict_entry(catalog, "AcroForm", avs, ave);
        if (!acro_raw.empty() && acro_raw[0] == '<') {
            // 内联 AcroForm
            std::string fs_raw;
            if (find_dict_value(acro_raw, "Fields", fs_raw) && !fs_raw.empty() && fs_raw[0] != '[') {
                long long arr_num = 0, arr_gen = 0;
                if (!parse_ref(fs_raw, arr_num, arr_gen)) {
                    err = "PDF /AcroForm /Fields 格式无法识别";
                    return false;
                }
                size_t fvs = 0, fve = 0;
                if (!find_object_value(original, arr_num, arr_gen, fvs, fve)) {
                    err = "找不到 PDF /AcroForm /Fields 数组对象";
                    return false;
                }
                std::string old_array = original.substr(fvs, fve - fvs);
                if (old_array.empty() || old_array[0] != '[') {
                    err = "PDF /AcroForm /Fields 不是数组";
                    return false;
                }
                add_object(arr_num, arr_gen, update_fields_array(old_array, field_ref));
            }
            std::string new_acro;
            if (!build_acro_form(acro_raw, field_ref, new_acro)) return false;
            new_catalog.replace(avs, ave - avs, new_acro);
            redefine_catalog = true;
        } else {
            long long acro_num = 0, acro_gen = 0;
            if (!parse_ref(acro_raw, acro_num, acro_gen)) {
                err = "PDF /AcroForm 引用格式不正确";
                return false;
            }
            size_t vs = 0, ve = 0;
            if (!find_object_value(original, acro_num, acro_gen, vs, ve)) {
                err = "找不到 PDF /AcroForm 对象";
                return false;
            }
            std::string old_acro = original.substr(vs, ve - vs);
            if (old_acro.size() < 4 || old_acro[0] != '<' || old_acro[1] != '<') {
                err = "PDF /AcroForm 不是字典";
                return false;
            }
            std::string fields_raw;
            if (find_dict_value(old_acro, "Fields", fields_raw) && !fields_raw.empty() && fields_raw[0] != '[') {
                long long arr_num = 0, arr_gen = 0;
                if (!parse_ref(fields_raw, arr_num, arr_gen)) {
                    err = "PDF /AcroForm /Fields 格式无法识别";
                    return false;
                }
                size_t fvs = 0, fve = 0;
                if (!find_object_value(original, arr_num, arr_gen, fvs, fve)) {
                    err = "找不到 PDF /AcroForm /Fields 数组对象";
                    return false;
                }
                std::string old_array = original.substr(fvs, fve - fvs);
                if (old_array.empty() || old_array[0] != '[') {
                    err = "PDF /AcroForm /Fields 不是数组";
                    return false;
                }
                add_object(arr_num, arr_gen, update_fields_array(old_array, field_ref));
            }
            std::string new_acro;
            if (!build_acro_form(old_acro, field_ref, new_acro)) return false;
            add_object(acro_num, acro_gen, new_acro);
        }
    } else {
        long long acro_num = next_num++;
        add_object(acro_num, 0, "<< /Fields [" + field_ref + "] /SigFlags 3 >>");
        new_catalog.insert(new_catalog.size() - 2, " /AcroForm " + std::to_string(acro_num) + " 0 R");
        redefine_catalog = true;
    }

    const bool has_page = [&]() {
        long long pn = 0, pg = 0;
        return find_first_page_ref(original, pn, pg);
    }();
    std::string page_part;
    if (has_page) {
        long long pn = 0, pg = 0;
        find_first_page_ref(original, pn, pg);
        page_part = " /P " + std::to_string(pn) + " " + std::to_string(pg) + " R";
    }

    add_object(field_num, 0,
               "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [0 0 0 0] /F 132" + page_part +
                   " /V " + std::to_string(sig_num) + " 0 R >>");

    const size_t placeholder_bytes = 32768;
    const size_t placeholder_hex = placeholder_bytes * 2;
    const std::string byte_range_placeholder = "0000000000 0000000000 0000000000";
    std::string sig_dict = "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached "
                           "/ByteRange [0 " +
                           byte_range_placeholder + " ] /Contents <" +
                           std::string(placeholder_hex, '0') + "> /M (" + pdf_date_now() + ") >>";
    size_t sig_object_start = appended.size();
    add_object(sig_num, 0, sig_dict);

    if (redefine_catalog) add_object(root_num, root_gen, new_catalog);

    // 定位 '<' 在 appended 内偏移
    size_t contents_marker = appended.find("/Contents <", sig_object_start);
    if (contents_marker == std::string::npos) {
        err = "内部错误：找不到签名占位区";
        return false;
    }
    size_t content_open_rel = contents_marker + 10;  // "/Contents <" 的 '<' 下标
    if (appended[content_open_rel] != '<') {
        err = "内部错误：签名占位区格式异常";
        return false;
    }

    // 构建 xref（经典表）与 trailer
    std::sort(objects.begin(), objects.end(),
              [](const AppendedObject &a, const AppendedObject &b) { return a.num < b.num; });
    long long max_num = old_size - 1;
    for (const auto &obj : objects) max_num = std::max(max_num, obj.num);
    if (next_num - 1 > max_num) max_num = next_num - 1;
    const long long new_size = max_num + 1;

    std::string xref = "xref\n";
    size_t i = 0;
    while (i < objects.size()) {
        size_t j = i;
        while (j + 1 < objects.size() && objects[j + 1].num == objects[j].num + 1) j++;
        char header[64];
        std::snprintf(header, sizeof(header), "%lld %zu\n", objects[i].num, j - i + 1);
        xref += header;
        for (size_t k = i; k <= j; k++) {
            char entry[64];
            std::snprintf(entry, sizeof(entry), "%010zu %05lld n \n", original.size() + objects[k].offset,
                          objects[k].gen);
            xref += entry;
        }
        i = j + 1;
    }
    const size_t xref_offset = original.size() + appended.size();
    std::string trailer_out = "trailer\n<< /Size " + std::to_string(new_size) + " /Root " +
                              std::to_string(root_num) + " " + std::to_string(root_gen) + " R /Prev " +
                              std::to_string(prev_xref);
    std::string info_raw, id_raw;
    if (find_dict_value(trailer, "Info", info_raw)) trailer_out += " /Info " + info_raw;
    if (find_dict_value(trailer, "ID", id_raw)) trailer_out += " /ID " + id_raw;
    trailer_out += " >>\nstartxref\n" + std::to_string(xref_offset) + "\n%%EOF\n";

    const size_t total = xref_offset + xref.size() + trailer_out.size();
    const size_t b = original.size() + content_open_rel;
    const size_t c = b + 1 + placeholder_hex + 1;
    const size_t d = total > c ? total - c : 0;
    if (b >= 1000000000ULL || c >= 1000000000ULL || d >= 1000000000ULL) {
        err = "PDF 文件过大，超出 ByteRange 10 位偏移上限";
        return false;
    }
    const std::string byte_range = pad_width(static_cast<long long>(b), 10) + " " +
                                   pad_width(static_cast<long long>(c), 10) + " " +
                                   pad_width(static_cast<long long>(d), 10);
    size_t br_pos = appended.find(byte_range_placeholder, sig_object_start);
    if (br_pos == std::string::npos) {
        err = "内部错误：找不到 ByteRange 占位";
        return false;
    }
    appended.replace(br_pos, byte_range_placeholder.size(), byte_range);

    out.original = original;
    out.prepared = original + appended + xref + trailer_out;
    out.content_open = b;
    out.content_close = c - 1;
    out.content_hex_len = placeholder_hex;
    return true;
}

bool embed(const Plan &plan, const std::string &cms_der, std::string &out, std::string &err) {
    err.clear();
    if (cms_der.empty()) {
        err = "CMS 签名为空";
        return false;
    }
    if (cms_der.size() * 2 > plan.content_hex_len) {
        err = "PDF 签名占位区不足（需要 " + std::to_string(cms_der.size()) + " 字节，占位 " +
              std::to_string(plan.content_hex_len / 2) + " 字节）";
        return false;
    }
    if (plan.content_open + 1 + plan.content_hex_len >= plan.prepared.size() ||
        plan.prepared[plan.content_open] != '<' || plan.prepared[plan.content_close] != '>') {
        err = "PDF 签名占位区已损坏";
        return false;
    }
    out = plan.prepared;
    const std::string hex = to_hex(cms_der);
    out.replace(plan.content_open + 1, hex.size(), hex);
    return true;
}

bool has_signature(const std::string &data) {
    return data.find("/ByteRange") != std::string::npos && data.find("/Contents") != std::string::npos;
}

bool verify_last_signature(const std::string &data, std::string &summary, std::string &err) {
    err.clear();
    summary.clear();
    size_t rp = data.rfind("/ByteRange");
    if (rp == std::string::npos) {
        err = "PDF 里找不到 /ByteRange";
        return false;
    }
    size_t p = rp + 10;
    while (p < data.size() && (is_ws(data[p]) || data[p] == '[' || data[p] == ']' || data[p] == '<' || data[p] == '>'))
        p++;
    long long values[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        p = skip_ws(data, p, data.size());
        size_t start = p;
        while (p < data.size() && std::isdigit(static_cast<unsigned char>(data[p]))) p++;
        if (p == start) {
            err = "PDF /ByteRange 格式不正确";
            return false;
        }
        values[i] = std::strtoll(data.substr(start, p - start).c_str(), nullptr, 10);
        if (i == 0) {
            while (p < data.size() && data[p] != ',' && !is_ws(data[p]) && data[p] != ']') p++;
        }
    }
    const long long a = values[0], b = values[1], c = values[2], d = values[3];
    if (a != 0 || b <= 0 || b >= c || c + d != static_cast<long long>(data.size())) {
        err = "PDF ByteRange 范围不合法";
        return false;
    }
    if (data[static_cast<size_t>(b)] != '<' || data[static_cast<size_t>(c - 1)] != '>') {
        err = "PDF ByteRange 挖空区域不是合法的 /Contents <hex>";
        return false;
    }
    std::string hex = data.substr(static_cast<size_t>(b) + 1, static_cast<size_t>(c - b - 2));
    for (char &ch : hex) {
        if (is_ws(ch)) ch = '0';
    }
    // 去掉尾部填充的 0（DER 解析会忽略尾部多余字节，但避免把 0 误当成另一个元素）
    std::vector<uint8_t> der = from_hex(hex);
    if (der.empty()) {
        err = "PDF /Contents 不是合法十六进制";
        return false;
    }
    std::string cms_bytes(reinterpret_cast<const char *>(der.data()), der.size());
    std::string content = data.substr(0, static_cast<size_t>(b)) + data.substr(static_cast<size_t>(c));
    return verify_cms_detached(cms_bytes, content, "sha256", summary, err);
}

} // namespace pdf
} // namespace cs
