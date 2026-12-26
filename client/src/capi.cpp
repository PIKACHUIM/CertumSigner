// C ABI 实现：把原 gui_win.cpp 里的登录 / Key 管理 / 签名队列 / 校验 / 详情逻辑
// 原样搬到 C++ 侧，界面（nsgo/Go）只负责渲染和交互。
#include "capi.h"

#include "api.h"
#include "catalog.h"
#include "digest.h"
#include "driver_cross.h"
#include "http.h"
#include "json.h"
#include "keygen.h"
#include "pe.h"
#include "pkcs7.h"
#include "proxy_server.h"
#include "settings.h"
#include "signer.h"
#include "tsa.h"
#include "util.h"
#include "verify.h"

#ifdef _WIN32
#include "signature_info.h"
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#else
#include <sys/stat.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace cs {
namespace {

/* --------------------------------- JSON ---------------------------------- */

Json jstr(const std::string &value) {
    Json node;
    node.type = Json::Type::String;
    node.text = value;
    return node;
}

Json jnum(double value) {
    Json node;
    node.type = Json::Type::Number;
    node.number = value;
    return node;
}

Json jbool(bool value) {
    Json node;
    node.type = Json::Type::Bool;
    node.boolean = value;
    return node;
}

Json jarr() {
    Json node;
    node.type = Json::Type::Array;
    return node;
}

Json jobj() {
    Json node;
    node.type = Json::Type::Object;
    return node;
}

void jput(Json &object, const std::string &key, Json value) {
    object.members.emplace_back(key, value);
}

std::string get_str(const Json &node, const std::string &key, const std::string &fallback = std::string()) {
    if (node.type != Json::Type::Object) return fallback;
    return node.get_string(key, fallback);
}

bool get_bool(const Json &node, const std::string &key, bool fallback = false) {
    if (node.type != Json::Type::Object) return fallback;
    return node.get_bool(key, fallback);
}

long long get_int(const Json &node, const std::string &key, long long fallback = 0) {
    if (node.type != Json::Type::Object) return fallback;
    return static_cast<long long>(node.get_number(key, static_cast<double>(fallback)));
}

std::vector<std::string> get_str_list(const Json &node, const std::string &key) {
    std::vector<std::string> out;
    if (node.type != Json::Type::Object) return out;
    const Json *items = node.find(key);
    if (!items || items->type != Json::Type::Array) return out;
    for (const auto &item : items->items) {
        if (item.type == Json::Type::String) out.push_back(item.text);
    }
    return out;
}

char *dup_cstr(const std::string &text) {
    char *out = static_cast<char *>(std::malloc(text.size() + 1));
    if (!out) return nullptr;
    std::memcpy(out, text.data(), text.size());
    out[text.size()] = '\0';
    return out;
}

/* --------------------------------- 平台 ---------------------------------- */

std::string system_lang_cpp() {
#ifdef _WIN32
    const LANGID id = GetUserDefaultUILanguage();
    return (PRIMARYLANGID(id) == LANG_CHINESE) ? "zh" : "en";
#else
    const std::string lang = to_lower(getenv_string("LANG"));
    if (lang.rfind("zh", 0) == 0) return "zh";
    const std::string lc = to_lower(getenv_string("LC_ALL"));
    if (lc.rfind("zh", 0) == 0) return "zh";
    return "en";
#endif
}

bool system_dark_cpp() {
#ifdef _WIN32
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", 0,
                      KEY_READ, &key) != ERROR_SUCCESS) {
        return true;
    }
    DWORD value = 1;
    DWORD size = sizeof(value);
    const LSTATUS status = RegQueryValueExW(key, L"AppsUseLightTheme", nullptr, nullptr,
                                            reinterpret_cast<LPBYTE>(&value), &size);
    RegCloseKey(key);
    return status != ERROR_SUCCESS ? true : value == 0;
#else
    return false;
#endif
}

unsigned long long file_size_of(const std::string &path) {
#ifdef _WIN32
    return siginfo::file_size(path);
#else
    std::error_code ec;
    const auto size = std::filesystem::file_size(std::filesystem::u8path(path), ec);
    return ec ? 0 : static_cast<unsigned long long>(size);
#endif
}

std::string format_size_str(unsigned long long bytes) {
    char buffer[64] = {0};
    if (bytes < 1024) {
        std::snprintf(buffer, sizeof(buffer), "%llu B", bytes);
    } else if (bytes < 1024ull * 1024) {
        std::snprintf(buffer, sizeof(buffer), "%.1f KB", static_cast<double>(bytes) / 1024.0);
    } else if (bytes < 1024ull * 1024 * 1024) {
        std::snprintf(buffer, sizeof(buffer), "%.1f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    } else {
        std::snprintf(buffer, sizeof(buffer), "%.2f GB", static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
    }
    return buffer;
}

/* ------------------------------ 签名信息结构 ------------------------------ */

#ifdef _WIN32
using SigFile = siginfo::FileSignature;
#else
struct CertificateInfo {
    std::string subject;
    std::string issuer;
    std::string serial;
    std::string not_before;
    std::string not_after;
    std::string fingerprint;
};
struct SignatureInfo {
    std::string digest;
    std::string signature_algorithm;
    CertificateInfo signer;
    bool nested = false;
    bool timestamped = false;
};
struct FileSignature {
    bool embedded = false;
    bool cross_signed = false;
    std::vector<SignatureInfo> signatures;
    std::vector<CertificateInfo> chain;
};
using SigFile = FileSignature;
#endif

SigFile load_signature(const std::string &path) {
#ifdef _WIN32
    return siginfo::load(path);
#else
    (void)path;
    return SigFile();
#endif
}

std::vector<std::string> sig_digests(const SigFile &sig) {
    std::vector<std::string> out;
    for (const auto &item : sig.signatures) {
        if (item.digest.empty()) continue;
        if (std::find(out.begin(), out.end(), item.digest) == out.end()) out.push_back(item.digest);
    }
    return out;
}

/* -------------------------------- 状态类型 ------------------------------- */

struct FileItem {
    std::string path;
    int state = 0; // 0 等待 / 1 进行中 / 2 成功 / 3 失败 / 4 已跳过 / 5 病毒查杀中
    unsigned long long size = 0;
    SigFile signature;
    bool verified = false;
    bool verify_ok = false;
    std::string verify_note;
    std::string error;
};

struct KeyItem {
    std::string id;
    std::string name;
    std::string prefix;
    std::string credentialId;
    std::string credentialLabel;
    /** 绑定证书的用途（可多选）：code / document / digest / kernel */
    std::string usage;
    std::vector<std::string> usages;
    bool enabled = true;
    int quota = 0;
    int total_quota = 0;
    int used_today = 0;
    int total_signs = 0;
    long long created_at = 0;
    bool local = false;
    bool orphan = false;
    bool credentialAssigned = true;
};

struct CredentialItem {
    std::string id;
    std::string label;
    std::string email;
    std::string kind;
    std::string usage;
    std::vector<std::string> usages;
    int daily_quota = 0;
    int total_quota = 0;
    int used_today = 0;
    int used_total = 0;
};

struct TsaProbe {
    bool active = false;
    bool ok = false;
    int ms = 0;
    std::string url;
    std::string error;
};

struct StatusInfo {
    std::string code;
    std::string text;
    int ok = 0;
    int fail = 0;
};

struct NoteInfo {
    std::string code;
    std::string text;
};

struct ErrorInfo {
    std::string code;
    std::string message;
};

struct HistoryItem {
    std::string id;
    long long at = 0;
    std::string title;
    int ok = 0;
    int fail = 0;
    bool running = false;
    std::vector<std::string> lines;
};

struct State {
    std::string personal_id;
    Settings settings;
    std::string page = "login";
    std::string lang = "zh";
    bool busy = false;
    StatusInfo status;
    NoteInfo keys_note;
    ErrorInfo error;
    bool has_error = false;
    std::string token;
    std::string captcha_id;
    std::string captcha_svg;
    bool keys_synced = false;
    int cred_index = 0;
    int user_daily_quota = 0;
    int user_daily_used = 0;
    int user_total_quota = 0;
    int user_total_used = 0;
    bool driver_cross_checked = false;
    bool driver_cross_supported = false;
    std::string driver_cross_ca;
    TsaProbe tsa_probe;
    std::vector<FileItem> files;
    std::vector<KeyItem> keys;
    std::vector<CredentialItem> credentials;
    std::vector<std::string> logs;
    std::vector<HistoryItem> history;
    /** 客户端生成的 .cat 路径 -> 生成时使用的原始文件路径列表 */
    std::map<std::string, std::vector<std::string>> cat_sources;
    std::vector<Json> events;
};

State &state() {
    static State *instance = new State();
    return *instance;
}

std::recursive_mutex &mutex_ref() {
    static std::recursive_mutex m;
    return m;
}

using Guard = std::lock_guard<std::recursive_mutex>;

/* --------------------------------- 工具 ---------------------------------- */

std::string join_url(const std::string &base, const std::string &path) {
    std::string out = base;
    while (!out.empty() && out.back() == '/') out.pop_back();
    return out + path;
}

std::string json_escape(const std::string &text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (char ch : text) {
        switch (ch) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        default: out += ch; break;
        }
    }
    return out;
}

std::string error_text_from(const Json &root, const std::string &fallback) {
    const Json *error = root.find("error");
    if (error && error->type == Json::Type::Object) {
        const std::string message = error->get_string("message");
        if (!message.empty()) return message;
    }
    return fallback;
}

std::string error_code_from(const Json &root) {
    const Json *error = root.find("error");
    if (error && error->type == Json::Type::Object) return error->get_string("code");
    return {};
}

long long now_seconds() {
    return static_cast<long long>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

bool current_en() {
    State &s = state();
    const std::string lang = s.settings.lang.empty() ? s.lang : s.settings.lang;
    return lang == "en";
}

void update_system_fields_l() {
    State &s = state();
    s.lang = system_lang_cpp();
}

void append_log_l(const std::string &message) { state().logs.push_back(message); }

/* ------------------------------ 签名历史持久化 ----------------------------- */

constexpr size_t kHistoryLimit = 100;

std::string history_file_l() { return join_path(config_dir(), "history.json"); }

long long now_ms_cpp() {
    return static_cast<long long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
            .count());
}

void save_history_l() {
    State &s = state();
    Json arr = jarr();
    for (const auto &item : s.history) {
        Json node = jobj();
        jput(node, "id", jstr(item.id));
        jput(node, "at", jnum(static_cast<double>(item.at)));
        jput(node, "title", jstr(item.title));
        jput(node, "ok", jnum(item.ok));
        jput(node, "fail", jnum(item.fail));
        jput(node, "running", jbool(item.running));
        Json lines = jarr();
        for (const auto &line : item.lines) lines.items.push_back(jstr(line));
        jput(node, "lines", lines);
        arr.items.push_back(node);
    }
    std::string err;
    make_dirs(config_dir());
    write_file(history_file_l(), arr.dump(), err);
}

void load_history_l() {
    State &s = state();
    s.history.clear();
    std::string text, err;
    if (!read_file(history_file_l(), text, err)) return;
    if (trim(text).empty()) return;
    Json root;
    std::string parse_error;
    if (!Json::parse(text, root, parse_error) || root.type != Json::Type::Array) return;
    for (const auto &node : root.items) {
        if (node.type != Json::Type::Object) continue;
        HistoryItem item;
        item.id = node.get_string("id");
        item.at = static_cast<long long>(node.get_number("at", 0));
        item.title = node.get_string("title");
        item.ok = static_cast<int>(node.get_number("ok", 0));
        item.fail = static_cast<int>(node.get_number("fail", 0));
        item.running = false; // 上次未完成的条目在重新打开后不再视为进行中
        item.lines = node.get_strings("lines");
        if (!item.id.empty()) s.history.push_back(std::move(item));
        if (s.history.size() >= kHistoryLimit) break;
    }
}

std::string cat_sources_file_l() { return join_path(config_dir(), "cat_sources.json"); }

void save_cat_sources_l() {
    State &s = state();
    Json root = jobj();
    for (const auto &item : s.cat_sources) {
        Json list = jarr();
        for (const auto &source : item.second) list.items.push_back(jstr(source));
        jput(root, item.first, list);
    }
    std::string err;
    make_dirs(config_dir());
    write_file(cat_sources_file_l(), root.dump(), err);
}

void load_cat_sources_l() {
    State &s = state();
    s.cat_sources.clear();
    std::string text, err;
    if (!read_file(cat_sources_file_l(), text, err)) return;
    if (trim(text).empty()) return;
    Json root;
    std::string parse_error;
    if (!Json::parse(text, root, parse_error) || root.type != Json::Type::Object) return;
    for (const auto &member : root.members) {
        if (member.second.type != Json::Type::Array || member.first.empty()) continue;
        std::vector<std::string> sources;
        for (const auto &item : member.second.items) {
            if (item.type == Json::Type::String && !item.text.empty()) sources.push_back(item.text);
        }
        if (!sources.empty()) s.cat_sources[member.first] = std::move(sources);
    }
}

std::string create_history_l(const std::string &title) {
    State &s = state();
    HistoryItem item;
    item.at = now_ms_cpp();
    item.id = std::to_string(item.at) + "-" + std::to_string(s.history.size() + 1);
    item.title = title;
    item.running = true;
    s.history.insert(s.history.begin(), item);
    if (s.history.size() > kHistoryLimit) s.history.resize(kHistoryLimit);
    return item.id;
}

void append_history_l(const std::string &id, const std::string &line) {
    if (id.empty()) return;
    State &s = state();
    for (auto &item : s.history) {
        if (item.id == id) {
            item.lines.push_back(line);
            return;
        }
    }
}

void append_job_log_l(const std::string &id, const std::string &line) {
    append_log_l(line);
    append_history_l(id, line);
}

void finish_history_l(const std::string &id, int ok, int fail) {
    State &s = state();
    for (auto &item : s.history) {
        if (item.id == id) {
            item.ok = ok;
            item.fail = fail;
            item.running = false;
            break;
        }
    }
    save_history_l();
}

void set_status_l(const std::string &code, const std::string &text = std::string(), int ok = 0, int fail = 0) {
    State &s = state();
    s.status.code = code;
    s.status.text = text;
    s.status.ok = ok;
    s.status.fail = fail;
}

void set_error_l(const std::string &code, const std::string &message = std::string()) {
    State &s = state();
    s.has_error = true;
    s.error.code = code;
    s.error.message = message;
}

void clear_error_l() {
    State &s = state();
    s.has_error = false;
    s.error = ErrorInfo();
}

void set_note_l(const std::string &code, const std::string &text = std::string()) {
    State &s = state();
    s.keys_note.code = code;
    s.keys_note.text = text;
}

void emit_l(Json event) { state().events.push_back(std::move(event)); }

void emit_toast_l(const std::string &code, const std::string &text = std::string(), bool ok = true, int ok_count = 0,
                  int fail_count = 0) {
    Json event = jobj();
    jput(event, "type", jstr("toast"));
    jput(event, "code", jstr(code));
    if (!text.empty()) jput(event, "text", jstr(text));
    jput(event, "ok", jbool(ok));
    if (code == "batch_done") {
        jput(event, "okCount", jnum(ok_count));
        jput(event, "failCount", jnum(fail_count));
    }
    emit_l(std::move(event));
}

void emit_prompt_l(const std::string &kind, const std::string &plaintext, const std::string &key_name) {
    Json event = jobj();
    jput(event, "type", jstr("prompt"));
    jput(event, "kind", jstr(kind));
    jput(event, "plaintext", jstr(plaintext));
    jput(event, "key_name", jstr(key_name));
    emit_l(std::move(event));
}

void persist_settings_l() {
    State &s = state();
    std::string err;
    if (!save_settings(s.settings, err)) append_log_l("配置保存失败：" + err);
}

std::vector<std::string> parse_usages(const Json &node, const std::string &fallback) {
    std::vector<std::string> out;
    for (const auto &raw : get_str_list(node, "usages")) {
        std::string value = raw;
        if (value == "kernel_cross") value = "code";
        if (value.empty()) continue;
        if (std::find(out.begin(), out.end(), value) == out.end()) out.push_back(value);
    }
    if (out.empty()) {
        std::string value = fallback;
        if (value == "kernel_cross") value = "code";
        if (!value.empty()) out.push_back(value);
    }
    return out;
}

void parse_key_view(const Json &node, KeyItem &out) {
    out.id = get_str(node, "id");
    out.name = get_str(node, "name");
    out.prefix = get_str(node, "prefix");
    out.credentialId = get_str(node, "credentialId");
    const std::string label = get_str(node, "credentialLabel");
    if (!label.empty()) out.credentialLabel = label;
    const std::string usage = get_str(node, "usage");
    out.usages = parse_usages(node, usage);
    out.usage = out.usages.empty() ? usage : out.usages.front();
    if (!out.usage.empty() && out.usages.empty()) out.usages.push_back(out.usage);
    out.credentialAssigned = get_bool(node, "credentialAssigned", true);
    out.enabled = get_bool(node, "enabled", true);
    out.quota = static_cast<int>(get_int(node, "dailyQuota", 0));
    out.total_quota = static_cast<int>(get_int(node, "totalQuota", 0));
    out.used_today = static_cast<int>(get_int(node, "usedToday", 0));
    out.total_signs = static_cast<int>(get_int(node, "totalSigns", 0));
    out.created_at = get_int(node, "createdAt", 0);
}

void parse_credential_view(const Json &node, CredentialItem &out) {
    out.id = get_str(node, "id");
    out.label = get_str(node, "label");
    out.email = get_str(node, "email");
    out.kind = get_str(node, "kind", "certum");
    const std::string usage = get_str(node, "usage", "code");
    out.usages = parse_usages(node, usage.empty() ? "code" : usage);
    out.usage = out.usages.empty() ? "code" : out.usages.front();
    out.daily_quota = static_cast<int>(get_int(node, "dailyQuota", 0));
    out.total_quota = static_cast<int>(get_int(node, "totalQuota", 0));
    out.used_today = static_cast<int>(get_int(node, "usedToday", 0));
    out.used_total = static_cast<int>(get_int(node, "usedTotal", 0));
}

LocalKey *find_local_key_l(const std::string &server, const std::string &id);

void parse_user_quota_l(const Json &root) {
    State &s = state();
    const Json *quota = root.find("quota");
    if (!quota || quota->type != Json::Type::Object) return;
    s.user_daily_quota = static_cast<int>(get_int(*quota, "dailyQuota", 0));
    s.user_daily_used = static_cast<int>(get_int(*quota, "dailyUsed", 0));
    s.user_total_quota = static_cast<int>(get_int(*quota, "totalQuota", 0));
    s.user_total_used = static_cast<int>(get_int(*quota, "totalUsed", 0));
}

const CredentialItem *find_credential_l(const std::string &id) {
    if (id.empty()) return nullptr;
    for (const auto &item : state().credentials) {
        if (item.id == id) return &item;
    }
    return nullptr;
}

/** 当前正在使用的 Key 对应的证书凭据（用于按证书类型限制可添加的文件） */
const CredentialItem *active_credential_l() {
    State &s = state();
    std::string credential_id;
    if (!s.settings.api_key.empty()) {
        for (const auto &key : s.keys) {
            if (key.orphan) continue;
            LocalKey *local = find_local_key_l(s.settings.server, key.id);
            if (local && !local->plaintext.empty() && local->plaintext == s.settings.api_key) {
                credential_id = key.credentialId;
                break;
            }
        }
    }
    if (credential_id.empty() && s.settings.api_key.empty() && !s.settings.key_name.empty()) {
        for (const auto &key : s.keys) {
            if (!key.orphan && key.name == s.settings.key_name) {
                credential_id = key.credentialId;
                break;
            }
        }
    }
    return find_credential_l(credential_id);
}

LocalKey *find_local_key_l(const std::string &server, const std::string &id) {
    State &s = state();
    for (auto &item : s.settings.local_keys) {
        if (item.id == id && item.server == server) return &item;
    }
    return nullptr;
}

void forget_local_key_l(const std::string &id) {
    State &s = state();
    const std::string server = s.settings.server;
    auto &list = s.settings.local_keys;
    list.erase(std::remove_if(list.begin(), list.end(),
                              [&](const LocalKey &item) { return item.id == id && item.server == server; }),
               list.end());
}

void remember_local_key_l(const KeyItem &key, const std::string &plaintext) {
    State &s = state();
    if (key.id.empty() || plaintext.empty()) return;
    LocalKey entry;
    entry.id = key.id;
    entry.name = key.name;
    entry.prefix = key.prefix;
    entry.credential_id = key.credentialId;
    entry.credential_label = key.credentialLabel;
    entry.server = s.settings.server;
    entry.plaintext = plaintext;
    entry.created_at = key.created_at > 0 ? key.created_at : now_seconds();
    forget_local_key_l(key.id);
    s.settings.local_keys.push_back(entry);
    persist_settings_l();
}

/** 平台列表 + 本机副本合并（从 gui_win.cpp 原样搬迁） */
void merge_local_flags_l() {
    State &s = state();
    bool dirty = false;
    for (auto &key : s.keys) {
        key.orphan = false;
        LocalKey *local = find_local_key_l(s.settings.server, key.id);
        if (local && !key.prefix.empty() && !local->prefix.empty() && local->prefix != key.prefix) {
            forget_local_key_l(key.id);
            local = nullptr;
            dirty = true;
            append_log_l("本机保存的 Key 已在别处换发，丢弃旧明文：" + key.name);
        }
        key.local = local != nullptr;
        const std::string known_label = key.credentialLabel;
        key.credentialLabel.clear();
        bool assigned = false;
        for (const auto &credential : s.credentials) {
            if (credential.id != key.credentialId) continue;
            key.credentialLabel = credential.label.empty() ? credential.email : credential.label;
            assigned = true;
        }
        if (!assigned && key.credentialAssigned && !key.orphan && !key.credentialId.empty() && !s.credentials.empty()) {
            key.credentialAssigned = false;
        }
        if (key.credentialLabel.empty()) key.credentialLabel = known_label;
        if (key.credentialLabel.empty() && local) key.credentialLabel = local->credential_label;
    }

    if (!s.settings.api_key.empty()) {
        for (auto &key : s.keys) {
            if (key.local || key.orphan || key.prefix.empty()) continue;
            if (s.settings.api_key.size() <= key.prefix.size()) continue;
            if (s.settings.api_key.compare(0, key.prefix.size(), key.prefix) != 0) continue;
            LocalKey entry;
            entry.id = key.id;
            entry.name = key.name;
            entry.prefix = key.prefix;
            entry.credential_id = key.credentialId;
            entry.credential_label = key.credentialLabel;
            entry.server = s.settings.server;
            entry.plaintext = s.settings.api_key;
            entry.created_at = key.created_at > 0 ? key.created_at : now_seconds();
            s.settings.local_keys.push_back(entry);
            key.local = true;
            if (s.settings.key_name.empty()) s.settings.key_name = key.name;
            dirty = true;
            append_log_l("已把配置里的 Key 认领回本机：" + key.name);
        }
    }

    for (const auto &item : s.settings.local_keys) {
        if (item.server != s.settings.server) continue;
        bool known = false;
        for (const auto &key : s.keys) {
            if (key.id == item.id) known = true;
        }
        if (known) continue;

        KeyItem orphan;
        orphan.id = item.id;
        orphan.name = item.name;
        orphan.prefix = item.prefix;
        orphan.credentialId = item.credential_id;
        orphan.credentialLabel = item.credential_label;
        orphan.created_at = item.created_at;
        orphan.local = true;
        orphan.orphan = true;
        s.keys.push_back(orphan);
    }

    if (dirty) persist_settings_l();
}

FileItem *find_file_l(const std::string &path) {
    for (auto &item : state().files) {
        if (item.path == path) return &item;
    }
    return nullptr;
}

bool is_supported_lower(const std::string &lower) {
    static const char *kSuffixes[] = {".exe", ".dll", ".sys", ".efi", ".ocx", ".cpl", ".scr", ".node",
                                      ".bin", ".cat", ".jar", ".apk", ".pdf", ".ko",  ".docx", ".xlsx", ".pptx",
                                      ".rpm", ".deb", ".appimage", ".flatpak"};
    for (const char *suffix : kSuffixes) {
        if (ends_with(lower, suffix)) return true;
    }
    return false;
}

bool is_supported_file(const std::string &path) { return is_supported_lower(to_lower(path)); }

bool suffix_matches_any(const std::string &lower, const char *const *list, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        if (ends_with(lower, list[i])) return true;
    }
    return false;
}

/**
 * 按证书用途限制可签名后缀（支持同一证书勾选多种用途）：
 *   code         -> PE / JAR / APK / .sys（WHQL 普通代码签名也可签 .sys）
 *   document     -> PDF / Office
 *   kernel       -> .ko / .efi
 *   digest       -> RPM / DEB / AppImage / Flatpak（分离式签名另行放行任意文件）
 * .cat 目录签名不限制证书用途；旧配置中的 kernel_cross 按 code 处理。
 */
bool suffix_allowed_for_usage(const std::string &lower, const std::string &raw_usage) {
    if (ends_with(lower, ".cat")) return true;
    std::string usage = raw_usage == "kernel_cross" ? "code" : raw_usage;
    static const char *kCode[] = {".exe", ".dll", ".ocx", ".cpl", ".scr", ".node", ".bin", ".sys", ".jar", ".apk"};
    static const char *kDocument[] = {".pdf", ".docx", ".xlsx", ".pptx"};
    static const char *kKernel[] = {".ko", ".efi"};
    static const char *kDigest[] = {".rpm", ".deb", ".appimage", ".flatpak"};
    if (usage == "code") return suffix_matches_any(lower, kCode, sizeof(kCode) / sizeof(kCode[0]));
    if (usage == "document") return suffix_matches_any(lower, kDocument, sizeof(kDocument) / sizeof(kDocument[0]));
    if (usage == "kernel") return suffix_matches_any(lower, kKernel, sizeof(kKernel) / sizeof(kKernel[0]));
    if (usage == "digest") return suffix_matches_any(lower, kDigest, sizeof(kDigest) / sizeof(kDigest[0]));
    return true;
}

bool credential_allows_suffix(const CredentialItem &credential, const std::string &lower) {
    if (credential.usages.empty()) return true;
    for (const auto &usage : credential.usages) {
        if (suffix_allowed_for_usage(lower, usage)) return true;
    }
    return false;
}

void add_file_l(const std::string &path) {
    State &s = state();
    for (const auto &item : s.files) {
        if (item.path == path) return;
    }
    FileItem item;
    item.path = path;
    item.size = file_size_of(path);
    item.signature = load_signature(path);
    s.files.push_back(item);
}

void add_paths_l(const std::vector<std::string> &paths) {
    State &s = state();
    const size_t before = s.files.size();
    // 分离式签名不修改原文件，任意类型文件都允许加入队列；
    // 内嵌签名按当前证书用途限制后缀，.cat 与「无视证书签名类型限制」除外。
    const bool allow_any = s.settings.detached;
    const bool ignore_usage = s.settings.ignore_usage || !s.personal_id.empty();
    const CredentialItem *credential = active_credential_l();
    auto allowed = [&](const std::string &path) {
        const std::string lower = to_lower(path);
        if (allow_any) return true;
        if (!is_supported_lower(lower)) return false;
        if (ignore_usage || !credential) return true;
        return credential_allows_suffix(*credential, lower);
    };
    int skipped = 0;
    for (const auto &path : paths) {
        if (is_directory(path)) {
            for (const auto &inner : list_files(path, true)) {
                if (allowed(inner)) add_file_l(inner);
                else ++skipped;
            }
        } else if (allowed(path)) {
            add_file_l(path);
        } else {
            ++skipped;
        }
    }
    if (s.files.size() != before) set_status_l("ready");
    if (skipped > 0) emit_toast_l("usage_filtered", std::to_string(skipped), false);
}

void reload_file_signature_l(size_t index) {
    State &s = state();
    if (index >= s.files.size()) return;
    FileItem &item = s.files[index];
    if (item.size == 0) item.size = file_size_of(item.path);
    item.signature = load_signature(item.path);
}

/* -------------------------------- 登录流程 ------------------------------- */

void start_refresh_whoami_l();

void auto_pick_key_l() {
    State &s = state();
    s.cred_index = 0;
    merge_local_flags_l();
    for (const auto &key : s.keys) {
        if (key.orphan) continue;
        if (!key.credentialAssigned) {
            set_note_l("cred_revoked");
            continue;
        }
        LocalKey *local = find_local_key_l(s.settings.server, key.id);
        if (local && !local->plaintext.empty() && local->plaintext == s.settings.api_key) {
            append_log_l("已登录：" + s.settings.username + "，沿用本机 Key " + key.name);
            s.page = "sign";
            start_refresh_whoami_l();
            return;
        }
    }
    s.page = "keys";
}

void start_refresh_whoami_l() {
    State &s = state();
    if (s.settings.api_key.empty() || s.settings.server.empty()) return;
    const std::string server = s.settings.server;
    const std::string key = s.settings.api_key;
    std::thread([server, key]() {
        HttpHeaders headers;
        headers.emplace_back("Authorization", "Bearer " + key);
        headers.emplace_back("Accept", "application/json");
        headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);
        HttpResponse response = http_get(join_url(server, "/v1/whoami"), headers, 20);
        if (!response.error.empty()) return;

        Json root;
        std::string parse_error;
        const bool parsed = Json::parse(response.body, root, parse_error);
        Guard lock(mutex_ref());
        State &s = state();
        // 请求发出后 Key 或地址被改掉，旧响应不再影响状态
        if (s.settings.api_key != key || s.settings.server != server) return;
        if (parsed && response.ok() && root.get_bool("ok", false)) {
            const Json *key_node = root.find("key");
            if (key_node && key_node->type == Json::Type::Object) {
                const std::string name = key_node->get_string("name");
                if (!name.empty()) s.settings.key_name = name;
            }
        } else if (response.status == 401) {
            // 本机保存的 Key 已失效：回到登录页重新选一把
            set_error_l("unauthorized");
            s.page = "login";
            s.settings.api_key.clear();
            s.settings.key_name.clear();
            persist_settings_l();
        } else if (parsed) {
            const std::string code = error_code_from(root);
            const std::string text = error_text_from(root, "");
            if (code == "credential_not_assigned" || code == "credential_disabled" ||
                code == "credential_missing") {
                set_note_l("cred_revoked", text);
                set_error_l("cred_revoked", text);
                set_status_l("cred_revoked", text);
                s.page = "keys";
            }
        }
    }).detach();
}

void apply_key_result_l(bool ok, const std::string &err_code, const std::string &err_message, bool revealed,
                        bool silent, const std::string &plaintext, const std::string &key_name, const KeyItem &key,
                        bool remember_password = false, const std::string &password = std::string(),
                        const std::string &forget_id = std::string()) {
    State &s = state();
    s.busy = false;
    if (!ok) {
        set_error_l(err_code, err_message);
        return;
    }
    clear_error_l();
    // 只有勾选「记住密码」时才把密码写入本机配置
    s.settings.remember_password = remember_password;
    if (remember_password) {
        s.settings.password = password;
    } else {
        s.settings.password.clear();
    }
    if (!key.id.empty() && key.id != "pending") remember_local_key_l(key, plaintext);
    s.personal_id.clear();
    s.settings.api_key = plaintext;
    s.settings.key_name = key_name;
    if (!forget_id.empty() && forget_id != key.id) {
        forget_local_key_l(forget_id);
        append_log_l("已忘记之前保存的密钥");
    }
    persist_settings_l();
    append_log_l(std::string(revealed ? "已换发 Key：" : "已创建 Key：") + key_name + "（明文只在本机）");
    if (!silent) emit_prompt_l(revealed ? "revealed" : "created", plaintext, key_name);
    set_note_l(revealed ? "reissued" : "created");
    set_status_l(revealed ? "reissued" : "created");
    if (key.id != "pending") {
        bool known = false;
        for (auto &item : s.keys) {
            if (item.id == key.id) {
                item = key;
                known = true;
            }
        }
        if (!known) s.keys.push_back(key);
    }
    merge_local_flags_l();
}

/* -------------------------------- 命令实现 ------------------------------- */

std::string cmd_init(const Json &) {
    State &s = state();
    update_system_fields_l();
    Settings loaded;
    std::string err;
    if (!load_settings(loaded, err)) append_log_l("读取配置失败：" + err);
    s.settings = loaded;
    s.personal_id.clear();
    s.page = "login";
    s.busy = false;
    s.token.clear();
    s.keys_synced = false;
    s.keys.clear();
    s.credentials.clear();
    s.files.clear();
    s.logs.clear();
    s.events.clear();
    load_history_l();
    load_cat_sources_l();
    s.has_error = false;
    s.keys_note = NoteInfo();
    s.status = StatusInfo();
#ifdef _WIN32
    if (s.settings.local_mode) {
        s.page = "sign";
        return "{\"ok\":true}";
    }
#else
    s.settings.local_mode = false;
#endif
    if (!s.settings.api_key.empty()) {
        s.page = "sign";
        append_log_l("就绪：已载入本机保存的 Key。");
        start_refresh_whoami_l();
        if (!s.settings.session_token.empty()) {
            // 复用 keys.sync 的静默分支：这里直接启动一次异步同步
            const std::string server = s.settings.server;
            const std::string token = s.settings.session_token;
            std::thread([server, token]() {
                HttpHeaders headers;
                headers.emplace_back("Authorization", "Bearer " + token);
                headers.emplace_back("Accept", "application/json");
                headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);
                HttpResponse response = http_get(join_url(server, "/api/client/session"), headers, 30);
                Json root;
                std::string parse_error;
                bool unauthorized = false, ok = false;
                std::string err_code, err_msg, username;
                long long expires = 0;
                std::vector<KeyItem> keys;
                std::vector<CredentialItem> credentials;
                if (!response.error.empty()) {
                    err_code = "network";
                    err_msg = response.error;
                } else if (!Json::parse(response.body, root, parse_error)) {
                    if (response.status == 404) {
                        err_code = "old_server";
                    } else {
                        err_code = "server";
                        err_msg = response.body.substr(0, 120);
                    }
                } else if (response.status == 401) {
                    unauthorized = true;
                } else if (!response.ok() || !root.get_bool("ok", false)) {
                    err_code = error_code_from(root);
                    err_msg = error_text_from(root, "失败");
                } else {
                    ok = true;
                    expires = static_cast<long long>(root.get_number("expiresAt", 0));
                    if (const Json *user = root.find("user"); user && user->type == Json::Type::Object) {
                        username = user->get_string("username");
                    }
                    if (const Json *list = root.find("credentials"); list && list->type == Json::Type::Array) {
                        for (const auto &item : list->items) {
                            CredentialItem credential;
                            parse_credential_view(item, credential);
                            if (!credential.id.empty()) credentials.push_back(credential);
                        }
                    }
                    if (const Json *list = root.find("keys"); list && list->type == Json::Type::Array) {
                        for (const auto &item : list->items) {
                            KeyItem key;
                            parse_key_view(item, key);
                            if (!key.id.empty()) keys.push_back(key);
                        }
                    }
                }
                Guard lock(mutex_ref());
                State &s = state();
                if (unauthorized) {
                    s.settings.session_token.clear();
                    s.settings.session_expires = 0;
                    s.token.clear();
                    s.keys_synced = false;
                    persist_settings_l();
                    set_note_l("session_expired");
                    set_status_l("session_expired");
                    return;
                }
                if (!ok) return; // 静默同步失败保持现状（与原实现一致：仅设置 keys_note/error）
                clear_error_l();
                s.token = token;
                s.settings.session_token = token;
                if (expires > 0) s.settings.session_expires = expires;
                if (!username.empty()) s.settings.username = username;
                s.keys = keys;
                s.credentials = credentials;
                parse_user_quota_l(root);
                s.keys_synced = true;
                persist_settings_l();
                set_note_l("synced");
                set_status_l("synced");
                merge_local_flags_l();
                if (s.page == "sign" && !s.settings.api_key.empty()) {
                    for (const auto &key : s.keys) {
                        if (key.orphan) continue;
                        LocalKey *local = find_local_key_l(s.settings.server, key.id);
                        if (!local || local->plaintext != s.settings.api_key) continue;
                        if (!key.credentialAssigned) {
                            set_note_l("cred_revoked");
                            set_status_l("cred_revoked");
                            s.page = "keys";
                        }
                        break;
                    }
                }
            }).detach();
        }
    }
    return "{\"ok\":true}";
}

std::string cmd_login_captcha(const Json &payload) {
    State &s = state();
    std::string server = get_str(payload, "server");
    if (server.empty()) server = s.settings.server;
    if (server.empty()) return "{\"ok\":true}";
    clear_error_l();
    s.busy = true;
    set_status_l("login_busy");
    std::thread([server]() {
        HttpHeaders headers;
        headers.emplace_back("Accept", "application/json");
        headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);
        HttpResponse response = http_get(join_url(server, "/api/client/captcha"), headers, 20);
        Guard lock(mutex_ref());
        State &s = state();
        s.busy = false;
        auto fail = [&](const std::string &code, const std::string &message) {
            set_error_l(code, message);
        };
        if (!response.error.empty()) {
            fail("network", response.error);
            return;
        }
        Json root;
        std::string parse_error;
        if (!Json::parse(response.body, root, parse_error)) {
            fail("server", response.body.substr(0, 120));
            return;
        }
        if (!response.ok() || !root.get_bool("ok", false)) {
            fail(error_code_from(root), error_text_from(root, "获取验证码失败"));
            return;
        }
        clear_error_l();
        s.captcha_id = root.get_string("id");
        s.captcha_svg = root.get_string("svg");
        set_status_l("ready");
    }).detach();
    return "{\"ok\":true}";
}

std::string cmd_login(const Json &payload) {
    State &s = state();
    if (s.busy) return "{\"ok\":true}";
    const std::string server = get_str(payload, "server");
    const std::string username = get_str(payload, "username");
    const std::string password = get_str(payload, "password");
    const std::string captcha_id = get_str(payload, "captcha_id");
    const std::string captcha = get_str(payload, "captcha");
    const bool remember = get_bool(payload, "remember", false);
    if (server.empty() || username.empty() || password.empty()) {
        set_error_l("login_empty");
        return "{\"ok\":true}";
    }
    clear_error_l();
    s.busy = true;
    set_status_l("login_busy");
    std::string body =
        "{\"username\":\"" + json_escape(username) + "\",\"password\":\"" + json_escape(password) + "\"";
    if (!captcha_id.empty() && !captcha.empty()) {
        body += ",\"captchaId\":\"" + json_escape(captcha_id) + "\",\"captcha\":\"" + json_escape(captcha) + "\"";
    }
    body += "}";

    std::thread([server, body, password, remember]() {
        HttpHeaders headers;
        headers.emplace_back("Content-Type", "application/json");
        headers.emplace_back("Accept", "application/json");
        headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);
        HttpResponse response = http_post(join_url(server, "/api/client/login"), headers, body, 30);

        Guard lock(mutex_ref());
        State &s = state();
        auto fail = [&](const std::string &code, const std::string &message) {
            set_error_l(code, message);
            s.busy = false;
        };
        if (!response.error.empty()) {
            fail("network", response.error);
            return;
        }
        Json root;
        std::string parse_error;
        if (!Json::parse(response.body, root, parse_error)) {
            if (response.status == 404) {
                fail("old_server", "");
            } else {
                fail("server", response.body.substr(0, 120));
            }
            return;
        }
        if (!response.ok() || !root.get_bool("ok", false)) {
            // 服务端开启登录验证码时，会在 401 响应里带回新的图形码
            if (const Json *cap = root.find("captcha"); cap && cap->type == Json::Type::Object) {
                s.captcha_id = cap->get_string("id");
                s.captcha_svg = cap->get_string("svg");
            }
            fail(error_code_from(root), error_text_from(root, "登录失败"));
            return;
        }

        clear_error_l();
        s.captcha_id.clear();
        s.captcha_svg.clear();
        s.settings.server = server;
        s.token = root.get_string("token");
        std::string user = root.get_string("username");
        if (const Json *node = root.find("user"); node && node->type == Json::Type::Object) {
            const std::string name = node->get_string("username");
            if (!name.empty()) user = name;
        }
        std::vector<CredentialItem> credentials;
        if (const Json *list = root.find("credentials"); list && list->type == Json::Type::Array) {
            for (const auto &item : list->items) {
                CredentialItem credential;
                parse_credential_view(item, credential);
                if (!credential.id.empty()) credentials.push_back(credential);
            }
        }
        std::vector<KeyItem> keys;
        if (const Json *list = root.find("keys"); list && list->type == Json::Type::Array) {
            for (const auto &item : list->items) {
                KeyItem key;
                parse_key_view(item, key);
                if (!key.id.empty()) keys.push_back(key);
            }
        }
        s.credentials = credentials;
        s.keys = keys;
        parse_user_quota_l(root);
        s.settings.username = user;
        s.settings.session_token = s.token;
        // 登录时按「记住密码」勾选决定是否在本机保存密码
        s.settings.remember_password = remember;
        if (remember) {
            s.settings.password = password;
        } else {
            s.settings.password.clear();
        }
        const long long expires = static_cast<long long>(root.get_number("expiresAt", 0));
        if (expires > 0) s.settings.session_expires = expires;
        s.keys_synced = true;
        set_note_l("synced");
        merge_local_flags_l();
        s.busy = false;
        set_status_l("ready");
        persist_settings_l();
        auto_pick_key_l();
    }).detach();
    return "{\"ok\":true}";
}

void sync_keys_l(bool silent) {
    State &s = state();
    if (s.busy) return;
    const std::string token = !s.token.empty() ? s.token : s.settings.session_token;
    if (token.empty() || s.settings.server.empty()) {
        set_note_l("need_login");
        return;
    }
    if (!silent) {
        s.busy = true;
        set_status_l("keys_busy");
    }
    clear_error_l();
    const std::string server = s.settings.server;
    std::thread([server, token, silent]() {
        HttpHeaders headers;
        headers.emplace_back("Authorization", "Bearer " + token);
        headers.emplace_back("Accept", "application/json");
        headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);
        HttpResponse response = http_get(join_url(server, "/api/client/session"), headers, 30);

        Guard lock(mutex_ref());
        State &s = state();
        s.busy = false;
        if (!response.error.empty()) {
            set_error_l("network", response.error);
            set_note_l("error");
            set_status_l("error");
            return;
        }
        Json root;
        std::string parse_error;
        if (!Json::parse(response.body, root, parse_error)) {
            if (response.status == 404) {
                set_error_l("old_server");
            } else {
                set_error_l("server", response.body.substr(0, 120));
            }
            set_note_l("error");
            set_status_l("error");
            return;
        }
        if (response.status == 401) {
            s.settings.session_token.clear();
            s.settings.session_expires = 0;
            s.token.clear();
            s.keys_synced = false;
            persist_settings_l();
            set_note_l("session_expired");
            set_status_l("session_expired");
            merge_local_flags_l();
            return;
        }
        if (!response.ok() || !root.get_bool("ok", false)) {
            set_error_l(error_code_from(root), error_text_from(root, "失败"));
            set_note_l("error");
            set_status_l("error");
            return;
        }

        clear_error_l();
        s.token = token;
        s.settings.session_token = token;
        const long long expires = static_cast<long long>(root.get_number("expiresAt", 0));
        if (expires > 0) s.settings.session_expires = expires;
        if (const Json *user = root.find("user"); user && user->type == Json::Type::Object) {
            const std::string name = user->get_string("username");
            if (!name.empty()) s.settings.username = name;
        }
        std::vector<CredentialItem> credentials;
        if (const Json *list = root.find("credentials"); list && list->type == Json::Type::Array) {
            for (const auto &item : list->items) {
                CredentialItem credential;
                parse_credential_view(item, credential);
                if (!credential.id.empty()) credentials.push_back(credential);
            }
        }
        std::vector<KeyItem> keys;
        if (const Json *list = root.find("keys"); list && list->type == Json::Type::Array) {
            for (const auto &item : list->items) {
                KeyItem key;
                parse_key_view(item, key);
                if (!key.id.empty()) keys.push_back(key);
            }
        }
        s.keys = keys;
        s.credentials = credentials;
        parse_user_quota_l(root);
        s.keys_synced = true;
        persist_settings_l();
        set_note_l("synced");
        set_status_l("synced");
        merge_local_flags_l();
        if (s.page == "sign" && !s.settings.api_key.empty()) {
            for (const auto &key : s.keys) {
                if (key.orphan) continue;
                LocalKey *local = find_local_key_l(s.settings.server, key.id);
                if (!local || local->plaintext != s.settings.api_key) continue;
                if (!key.credentialAssigned) {
                    set_note_l("cred_revoked");
                    set_status_l("cred_revoked");
                    s.page = "keys";
                }
                break;
            }
        }
        (void)silent;
    }).detach();
}

std::string cmd_keys_sync(const Json &payload) {
    sync_keys_l(get_bool(payload, "silent", false));
    return "{\"ok\":true}";
}

std::string cmd_keys_refresh_creds(const Json &) {
    State &s = state();
    if (s.busy) return "{\"ok\":true}";
    if (s.settings.session_token.empty() && s.token.empty()) {
        set_note_l("need_login");
        set_status_l("need_login");
        s.page = "login";
        return "{\"ok\":true}";
    }
    set_note_l("keys_busy");
    sync_keys_l(false);
    return "{\"ok\":true}";
}

std::string cmd_key_create(const Json &payload) {
    State &s = state();
    if (s.busy) return "{\"ok\":true}";
    if (s.credentials.empty()) {
        set_error_l("no_credential");
        return "{\"ok\":true}";
    }
    int index = s.cred_index;
    if (index < 0) index = 0;
    if (static_cast<size_t>(index) >= s.credentials.size()) return "{\"ok\":true}";
    const std::string wanted_cred = trim(get_str(payload, "credentialId"));
    if (!wanted_cred.empty()) {
        for (size_t i = 0; i < s.credentials.size(); ++i) {
            if (s.credentials[i].id == wanted_cred) {
                index = static_cast<int>(i);
                break;
            }
        }
    }
    const CredentialItem credential = s.credentials[static_cast<size_t>(index)];
    const std::string password = get_str(payload, "password");
    const bool remember = get_bool(payload, "remember", false);
    std::string key_name = trim(get_str(payload, "name"));
    if (key_name.empty()) key_name = current_en() ? "desktop" : "桌面端";

    std::string plaintext, hash, prefix, key_error;
    if (!keygen::generate(plaintext, hash, prefix, key_error)) {
        set_error_l("keygen", key_error);
        return "{\"ok\":true}";
    }

    s.busy = true;
    set_status_l("keys_busy");
    const std::string server = s.settings.server;
    const std::string token = !s.token.empty() ? s.token : s.settings.session_token;
    const std::string body = "{\"name\":\"" + json_escape(key_name) + "\",\"credentialId\":\"" +
                             json_escape(credential.id) + "\",\"hash\":\"" + hash + "\",\"prefix\":\"" +
                             json_escape(prefix) + "\",\"dailyQuota\":0,\"password\":\"" + json_escape(password) +
                             "\"}";

    std::thread([server, token, body, key_name, plaintext, credential, password, remember]() {
        HttpHeaders headers;
        headers.emplace_back("Authorization", "Bearer " + token);
        headers.emplace_back("Content-Type", "application/json");
        headers.emplace_back("Accept", "application/json");
        headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);
        HttpResponse response = http_post(join_url(server, "/api/client/keys"), headers, body, 30);

        Guard lock(mutex_ref());
        Json root;
        std::string parse_error;
        if (!response.error.empty()) {
            apply_key_result_l(false, "network", response.error, false, false, "", "", KeyItem());
            return;
        }
        if (!Json::parse(response.body, root, parse_error)) {
            apply_key_result_l(false, "server", response.body.substr(0, 120), false, false, "", "", KeyItem());
            return;
        }
        if (!response.ok() || !root.get_bool("ok", false)) {
            apply_key_result_l(false, error_code_from(root), error_text_from(root, "失败"), false, false, "", "",
                               KeyItem());
            return;
        }
        KeyItem key;
        key.id = "pending";
        if (const Json *node = root.find("key"); node && node->type == Json::Type::Object) parse_key_view(*node, key);
        key.name = key_name;
        key.credentialId = credential.id;
        key.credentialLabel = credential.label;
        key.usage = credential.usage;
        key.usages = credential.usages;
        apply_key_result_l(true, "", "", false, false, plaintext, key_name, key, remember, password);
    }).detach();
    return "{\"ok\":true}";
}

std::string cmd_key_reveal(const Json &payload) {
    State &s = state();
    if (s.busy) return "{\"ok\":true}";
    const std::string id = get_str(payload, "id");
    KeyItem target;
    bool found = false;
    for (const auto &item : s.keys) {
        if (item.id == id) {
            target = item;
            found = true;
            break;
        }
    }
    if (!found) return "{\"ok\":true}";
    if (!target.credentialAssigned) {
        set_error_l("cred_revoked", "");
        set_note_l("cred_revoked");
        set_status_l("cred_revoked");
        return "{\"ok\":true}";
    }

    const std::string password = get_str(payload, "password");
    const bool remember = get_bool(payload, "remember", false);
    const std::string forget_id = get_str(payload, "forget_id");
    std::string plaintext, hash, prefix, key_error;
    if (!keygen::generate(plaintext, hash, prefix, key_error)) {
        set_error_l("keygen", key_error);
        return "{\"ok\":true}";
    }
    s.busy = true;
    set_status_l("rotate_busy");
    const std::string server = s.settings.server;
    const std::string token = !s.token.empty() ? s.token : s.settings.session_token;
    const std::string body = "{\"hash\":\"" + hash + "\",\"prefix\":\"" + json_escape(prefix) +
                             "\",\"password\":\"" + json_escape(password) + "\"}";

    std::thread([server, token, target, plaintext, prefix, body, password, remember, forget_id]() {
        HttpHeaders headers;
        headers.emplace_back("Authorization", "Bearer " + token);
        headers.emplace_back("Content-Type", "application/json");
        headers.emplace_back("Accept", "application/json");
        headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);
        HttpResponse response =
            http_post(join_url(server, "/api/client/keys/" + target.id + "/reveal"), headers, body, 30);

        Guard lock(mutex_ref());
        Json root;
        std::string parse_error;
        if (!response.error.empty()) {
            apply_key_result_l(false, "network", response.error, true, false, "", "", KeyItem());
            return;
        }
        if (!Json::parse(response.body, root, parse_error)) {
            apply_key_result_l(false, "server", response.body.substr(0, 120), true, false, "", "", KeyItem());
            return;
        }
        if (!response.ok() || !root.get_bool("ok", false)) {
            apply_key_result_l(false, error_code_from(root), error_text_from(root, "失败"), true, false, "", "",
                               KeyItem());
            return;
        }
        KeyItem key = target;
        key.prefix = prefix;
        if (const Json *node = root.find("key"); node && node->type == Json::Type::Object) parse_key_view(*node, key);
        const std::string key_name = key.name;
        apply_key_result_l(true, "", "", true, false, plaintext, key_name, key, remember, password, forget_id);
    }).detach();
    return "{\"ok\":true}";
}

std::string cmd_key_use(const Json &payload) {
    State &s = state();
    if (s.busy) return "{\"ok\":true}";
    const std::string id = get_str(payload, "id");
    const KeyItem *target = nullptr;
    for (const auto &item : s.keys) {
        if (item.id == id) {
            target = &item;
            break;
        }
    }
    if (!target) return "{\"ok\":true}";
    if (target->orphan) {
        set_note_l("orphan");
        return "{\"ok\":true}";
    }
    if (!target->credentialAssigned) {
        set_note_l("cred_revoked");
        set_status_l("cred_revoked");
        return "{\"ok\":true}";
    }
    LocalKey *local = find_local_key_l(s.settings.server, target->id);
    if (local && !local->plaintext.empty()) {
        const std::string forget_id = get_str(payload, "forget_id");
        s.personal_id.clear();
        s.settings.api_key = local->plaintext;
        s.settings.key_name = target->name.empty() ? local->name : target->name;
        if (!forget_id.empty() && forget_id != target->id) {
            forget_local_key_l(forget_id);
            append_log_l("已忘记之前保存的密钥");
        }
        persist_settings_l();
        set_note_l("used");
        set_status_l("used");
        append_log_l("切换到本机 Key：" + s.settings.key_name);
        merge_local_flags_l();
    }
    return "{\"ok\":true}";
}

/** 忘记本机保存的 Key 明文：平台记录保留，仅删除本机副本 */
std::string cmd_key_forget(const Json &payload) {
    State &s = state();
    if (s.busy) return "{\"ok\":true}";
    std::string id = get_str(payload, "id");
    if (id.empty() && !s.settings.api_key.empty()) {
        for (const auto &key : s.keys) {
            LocalKey *local = find_local_key_l(s.settings.server, key.id);
            if (local && local->plaintext == s.settings.api_key) {
                id = key.id;
                break;
            }
        }
    }
    if (id.empty()) return "{\"ok\":true}";
    LocalKey *local = find_local_key_l(s.settings.server, id);
    if (!local) {
        set_note_l("not_local");
        return "{\"ok\":true}";
    }
    const bool was_active = !s.settings.api_key.empty() && local->plaintext == s.settings.api_key;
    const std::string name = local->name;
    bool was_orphan = false;
    for (auto it = s.keys.begin(); it != s.keys.end();) {
        if (it->id == id && it->orphan) {
            was_orphan = true;
            it = s.keys.erase(it);
        } else {
            ++it;
        }
    }
    forget_local_key_l(id);
    if (was_active) {
        s.settings.api_key.clear();
        s.settings.key_name.clear();
    }
    persist_settings_l();
    append_log_l("已忘记本机保存的密钥：" + name);
    set_note_l("forgotten");
    set_status_l("forgotten");
    if (!was_orphan) merge_local_flags_l();
    return "{\"ok\":true}";
}

std::string cmd_key_delete(const Json &payload) {
    State &s = state();
    if (s.busy) return "{\"ok\":true}";
    const std::string id = get_str(payload, "id");
    size_t index = static_cast<size_t>(-1);
    for (size_t i = 0; i < s.keys.size(); ++i) {
        if (s.keys[i].id == id) {
            index = i;
            break;
        }
    }
    if (index == static_cast<size_t>(-1)) return "{\"ok\":true}";
    const KeyItem key = s.keys[index];

    if (key.orphan) {
        const LocalKey *victim = find_local_key_l(s.settings.server, key.id);
        const bool was_current = victim && victim->plaintext == s.settings.api_key;
        forget_local_key_l(key.id);
        if (was_current) {
            s.settings.api_key.clear();
            s.settings.key_name.clear();
        }
        for (auto it = s.keys.begin(); it != s.keys.end(); ++it) {
            if (it->id == key.id) {
                s.keys.erase(it);
                break;
            }
        }
        persist_settings_l();
        set_note_l("local_deleted");
        set_status_l("local_deleted");
        merge_local_flags_l();
        return "{\"ok\":true}";
    }

    s.busy = true;
    set_status_l("delete_busy");
    const std::string server = s.settings.server;
    const std::string token = !s.token.empty() ? s.token : s.settings.session_token;
    std::thread([server, token, key]() {
        HttpHeaders headers;
        headers.emplace_back("Authorization", "Bearer " + token);
        headers.emplace_back("Accept", "application/json");
        headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);
        HttpResponse response = http_delete(join_url(server, "/api/client/keys/" + key.id), headers, 30);

        Guard lock(mutex_ref());
        State &s = state();
        s.busy = false;
        auto fail = [&](const std::string &code, const std::string &message) {
            set_error_l(code, message);
            set_note_l("error");
            set_status_l("error");
        };
        if (!response.error.empty()) {
            fail("network", response.error);
            return;
        }
        Json root;
        std::string parse_error;
        if (!Json::parse(response.body, root, parse_error)) {
            fail("server", response.body.substr(0, 120));
            return;
        }
        if (!response.ok() || !root.get_bool("ok", false)) {
            fail(error_code_from(root), error_text_from(root, "失败"));
            return;
        }
        clear_error_l();
        for (auto it = s.keys.begin(); it != s.keys.end();) {
            if (it->id == key.id) {
                it = s.keys.erase(it);
            } else {
                ++it;
            }
        }
        LocalKey *local = find_local_key_l(s.settings.server, key.id);
        if (local && local->plaintext == s.settings.api_key) {
            s.settings.api_key.clear();
            s.settings.key_name.clear();
            persist_settings_l();
        }
        forget_local_key_l(key.id);
        persist_settings_l();
        set_note_l("deleted");
        set_status_l("deleted");
        append_log_l("已删除平台 Key：" + key.name);
        merge_local_flags_l();
    }).detach();
    return "{\"ok\":true}";
}

std::string cmd_relogin(const Json &) {
    State &s = state();
    s.settings.local_mode = false;
    s.personal_id.clear();
    s.settings.api_key.clear();
    s.settings.key_name.clear();
    s.settings.session_token.clear();
    s.settings.session_expires = 0;
    s.token.clear();
    s.keys.clear();
    s.credentials.clear();
    s.has_error = false;
    s.error = ErrorInfo();
    s.keys_synced = false;
    s.keys_note = NoteInfo();
    s.captcha_id.clear();
    s.captcha_svg.clear();
    s.user_daily_quota = 0;
    s.user_daily_used = 0;
    s.user_total_quota = 0;
    s.user_total_used = 0;
    s.driver_cross_checked = false;
    s.driver_cross_supported = false;
    s.driver_cross_ca.clear();
    persist_settings_l();
    s.page = "login";
    return "{\"ok\":true}";
}

std::string cmd_page_set(const Json &payload) {
    State &s = state();
    const std::string page = get_str(payload, "page");
    if (s.settings.local_mode && page == "keys") return "{\"ok\":false,\"error\":\"请先登录\"}";
    if (page == "local" || page == "login" || page == "keys" || page == "sign" || page == "settings" || page == "license" ||
        page == "log") {
        s.page = page;
    }
    return "{\"ok\":true}";
}

std::string cmd_settings_save(const Json &payload) {
    State &s = state();
    const bool previous_allow_expired = s.settings.allow_expired_selection;
    const std::string server = get_str(payload, "server");
    if (!server.empty()) s.settings.server = server;
    if (payload.type == Json::Type::Object && payload.find("api_key")) {
        const std::string next_key = get_str(payload, "api_key");
        if (next_key != s.settings.api_key) {
            s.driver_cross_checked = false;
            s.driver_cross_supported = false;
            s.driver_cross_ca.clear();
        }
        s.settings.api_key = next_key;
    }
    if (const auto *list = payload.find("disabled_certs"); list && list->type == Json::Type::Array) {
        s.settings.disabled_certs = payload.get_strings("disabled_certs");
    }
    if (const auto *list = payload.find("custom_tsa"); list && list->type == Json::Type::Array) {
        s.settings.custom_tsa.clear();
        for (const auto &item : list->items) {
            s.settings.custom_tsa.push_back({item.get_string("name"), item.get_string("url"), item.get_bool("allow_time")});
        }
    }
    if (const Json *value = payload.find("tsa_name"); value && value->type == Json::Type::String) {
        s.settings.tsa_name = value->text;
    }
    if (const Json *value = payload.find("tsa_url"); value && value->type == Json::Type::String) {
        s.settings.tsa_url = value->text;
    }
    if (payload.find("tsa_proxy")) s.settings.tsa_proxy = get_bool(payload, "tsa_proxy", s.settings.tsa_proxy);
    if (const Json *value = payload.find("tsa_custom_time"); value && value->type == Json::Type::String) {
        s.settings.tsa_custom_time = value->text;
    }
    if (payload.find("driver_cross")) s.settings.driver_cross = get_bool(payload, "driver_cross", s.settings.driver_cross);
    if (payload.find("ignore_usage")) s.settings.ignore_usage = get_bool(payload, "ignore_usage", s.settings.ignore_usage);
    if (payload.find("allow_expired_selection")) {
        s.settings.allow_expired_selection = get_bool(payload, "allow_expired_selection", false);
        if (previous_allow_expired && !s.settings.allow_expired_selection && !s.personal_id.empty()) {
            RemoteCertificate certificate;
            std::string error;
            if (!personal_certificate(s.personal_id, certificate, error)) {
                s.personal_id.clear();
                s.driver_cross_checked = false;
                s.driver_cross_supported = false;
                s.driver_cross_ca.clear();
            }
        }
    }
    if (payload.find("remember_password")) {
        s.settings.remember_password = get_bool(payload, "remember_password", s.settings.remember_password);
    }
    if (const Json *value = payload.find("password"); value && value->type == Json::Type::String) {
        if (s.settings.remember_password) s.settings.password = value->text;
        else s.settings.password.clear();
    }
    if (!s.settings.remember_password) s.settings.password.clear();
    if (const Json *value = payload.find("algorithms"); value && value->type == Json::Type::Array) {
        s.settings.algorithms = get_str_list(payload, "algorithms");
    }
    if (payload.find("timestamp")) s.settings.timestamp = get_bool(payload, "timestamp", s.settings.timestamp);
    if (payload.find("backup")) s.settings.backup = get_bool(payload, "backup", s.settings.backup);
    if (payload.find("sidebar_collapsed")) {
        s.settings.sidebar_collapsed = get_bool(payload, "sidebar_collapsed", s.settings.sidebar_collapsed);
    }
    if (payload.find("skip_signed")) {
        s.settings.skip_signed = get_bool(payload, "skip_signed", s.settings.skip_signed);
    }
    if (payload.find("detached")) s.settings.detached = get_bool(payload, "detached", s.settings.detached);
    if (payload.find("detach_p7s")) s.settings.detach_p7s = get_bool(payload, "detach_p7s", s.settings.detach_p7s);
    if (payload.find("detach_sig")) s.settings.detach_sig = get_bool(payload, "detach_sig", s.settings.detach_sig);
    if (payload.find("detach_cat")) s.settings.detach_cat = get_bool(payload, "detach_cat", s.settings.detach_cat);
    if (const Json *value = payload.find("lang"); value && value->type == Json::Type::String) s.settings.lang = value->text;
    if (const Json *value = payload.find("theme"); value && value->type == Json::Type::String) s.settings.theme = value->text;
    if (const Json *value = payload.find("theme_preset"); value && value->type == Json::Type::String) {
        const std::string preset = value->text;
        if (preset == "minimal" || preset == "executive" || preset == "tech" || preset == "gold" ||
            preset == "cute" || preset == "glass") {
            s.settings.theme_preset = preset;
        }
    }
    if (const Json *value = payload.find("font_family"); value && value->type == Json::Type::String) {
        if (value->text == "sarasa" || value->text == "maple" || value->text == "system") s.settings.font_family = value->text;
    }
    if (payload.find("transparent_mode")) {
        s.settings.transparent_mode = get_bool(payload, "transparent_mode", s.settings.transparent_mode);
    }
    if (const Json *value = payload.find("background_image"); value && value->type == Json::Type::String) {
        s.settings.background_image = value->text;
    }

    std::string err;
    if (!save_settings(s.settings, err)) {
        Json out = jobj();
        jput(out, "ok", jbool(false));
        jput(out, "error", jstr(err));
        return out.dump();
    }
    return "{\"ok\":true}";
}

std::string cmd_files_add(const Json &payload) {
    const std::vector<std::string> paths = get_str_list(payload, "paths");
    add_paths_l(paths);
    return "{\"ok\":true}";
}

std::string cmd_files_remove(const Json &payload) {
    State &s = state();
    const long long index = get_int(payload, "index", -1);
    if (index >= 0 && static_cast<size_t>(index) < s.files.size()) {
        s.files.erase(s.files.begin() + static_cast<std::ptrdiff_t>(index));
    }
    return "{\"ok\":true}";
}

std::string cmd_files_clear(const Json &) {
    state().files.clear();
    return "{\"ok\":true}";
}

std::string cmd_files_cat(const Json &payload) {
    State &s = state();
    const std::vector<std::string> raw_paths = get_str_list(payload, "paths");
    std::vector<std::string> paths;
    for (const auto &path : raw_paths) {
        if (!path.empty() && std::find(paths.begin(), paths.end(), path) == paths.end()) paths.push_back(path);
    }
    auto fail = [](const std::string &message) {
        Json out = jobj();
        jput(out, "ok", jbool(false));
        jput(out, "error", jstr(message));
        return out.dump();
    };
    if (paths.empty()) return fail("请先选择要生成 CAT 的文件");

    std::vector<catalog::CatalogEntry> entries;
    entries.reserve(paths.size());
    for (const auto &path : paths) {
        if (is_directory(path)) return fail("只能选择文件生成 CAT：" + path);
        if (!file_exists(path)) return fail("文件不存在：" + path);
        std::string data, err;
        if (!read_file(path, data, err)) return fail(err.empty() ? "读取文件失败：" + path : err);
        if (data.empty()) return fail("文件为空，无法生成 CAT：" + file_name(path));
        const std::string sha256 = to_lower(to_hex(hash_bytes(data, "sha256")));
        if (sha256.empty()) return fail("计算文件 SHA-256 失败：" + file_name(path));
        pe::Layout layout;
        std::string layout_error;
        const bool pe_image = pe::analyze(data, layout, layout_error);
        entries.push_back(catalog::CatalogEntry{sha256, pe_image});
    }

    std::string err;
    const std::string cat_data = catalog::build_unsigned(entries, "sha256", err);
    if (cat_data.empty()) return fail(err.empty() ? "生成 CAT 失败" : err);

    const std::string first = file_name(paths[0]);
    std::string stem = first;
    const size_t dot = stem.find_last_of('.');
    if (dot != std::string::npos && dot > 0) stem = stem.substr(0, dot);
    if (stem.empty()) stem = "catalog";
    const std::string base = paths.size() == 1 ? stem : std::string("catalog");
    const std::string dir = dir_name(paths[0]);
    std::string output = join_path(dir, base + ".cat");
    for (int suffix = 2; file_exists(output) && suffix < 10000; ++suffix) {
        output = join_path(dir, base + "-" + std::to_string(suffix) + ".cat");
    }
    if (!write_file(output, cat_data, err)) return fail(err.empty() ? "写入 CAT 失败" : err);
    s.cat_sources[output] = paths;
    save_cat_sources_l();
    add_file_l(output);
    append_log_l("已生成 CAT：" + file_name(output));
    emit_toast_l("cat_created", file_name(output), true);
    Json out = jobj();
    jput(out, "ok", jbool(true));
    jput(out, "path", jstr(output));
    return out.dump();
}

std::string cmd_logs_clear(const Json &) {
    State &s = state();
    s.logs.clear();
    s.history.clear();
    save_history_l();
    return "{\"ok\":true}";
}

std::string cmd_files_verify(const Json &payload) {
    State &s = state();
    if (s.files.empty()) {
        emit_toast_l("pick_first", "", false);
        return "{\"ok\":true}";
    }
    long long index = get_int(payload, "index", -1);
    if (index < 0 || static_cast<size_t>(index) >= s.files.size()) index = 0;
    const size_t target = static_cast<size_t>(index);
    const std::string path = s.files[target].path;
    const std::string name = file_name(path);

    const VerifyResult result = verify_file(path);
    FileItem &file = s.files[target];
    file.verified = true;
    file.verify_ok = result.valid;
    file.verify_note.clear();
    if (result.valid) {
        append_log_l("校验通过：" + name + " " + result.message + "。");
        file.state = 2;
        emit_toast_l("verify_valid", name, true);
    } else {
        append_log_l(result.message + " · " + name);
        file.verify_note = result.message;
        file.state = 3;
        emit_toast_l("verify_invalid", name, false);
    }
    reload_file_signature_l(target);
    return "{\"ok\":true}";
}

std::string cmd_file_details(const Json &payload) {
    State &s = state();
    const long long index = get_int(payload, "index", -1);
    if (index < 0 || static_cast<size_t>(index) >= s.files.size()) return "{\"ok\":false}";
    const FileItem &file = s.files[static_cast<size_t>(index)];

    Json out = jobj();
    jput(out, "ok", jbool(true));
    jput(out, "path", jstr(file.path));
    jput(out, "name", jstr(file_name(file.path)));
    jput(out, "size", jnum(static_cast<double>(file.size)));
    jput(out, "size_text", jstr(format_size_str(file.size)));
    jput(out, "state", jnum(file.state));
    jput(out, "error", jstr(file.error));
    jput(out, "verified", jbool(file.verified));
    jput(out, "verify_ok", jbool(file.verify_ok));
    jput(out, "verify_note", jstr(file.verify_note));

    const std::vector<std::string> algorithms = sig_digests(file.signature);
    Json digests = jarr();
    for (const auto &item : algorithms) digests.items.push_back(jstr(item));
    jput(out, "digests", digests);
    jput(out, "cross_signed", jbool(file.signature.cross_signed));
    jput(out, "has_signature", jbool(!file.signature.signatures.empty()));

    Json hashes = jarr();
    if (!algorithms.empty() && file.size > 0 && file.size <= 64ull * 1024 * 1024) {
        for (const auto &algorithm : algorithms) {
            std::string digest_bytes, digest_error;
            if (pe::authentihash(file.path, algorithm, digest_bytes, digest_error)) {
                Json item = jobj();
                const char *display = digest::display_name(algorithm);
                jput(item, "algo", jstr(algorithm));
                jput(item, "display", jstr(display ? display : algorithm));
                jput(item, "hex", jstr(to_hex(digest_bytes)));
                hashes.items.push_back(item);
            }
        }
    }
    jput(out, "hashes", hashes);

    Json signatures = jarr();
    const size_t limit = std::min<size_t>(file.signature.signatures.size(), 3);
    for (size_t i = 0; i < limit; ++i) {
        const auto &signature = file.signature.signatures[i];
        Json item = jobj();
        const char *display = digest::display_name(signature.digest);
        jput(item, "digest", jstr(signature.digest));
        jput(item, "display", jstr(display ? display : signature.digest));
        jput(item, "nested", jbool(signature.nested));
        jput(item, "signature_algorithm", jstr(signature.signature_algorithm));
        jput(item, "subject", jstr(signature.signer.subject));
        jput(item, "issuer", jstr(signature.signer.issuer));
        jput(item, "serial", jstr(signature.signer.serial));
        jput(item, "not_before", jstr(signature.signer.not_before));
        jput(item, "not_after", jstr(signature.signer.not_after));
        jput(item, "fingerprint", jstr(signature.signer.fingerprint));
        jput(item, "timestamped", jbool(signature.timestamped));
        signatures.items.push_back(item);
    }
    jput(out, "signatures", signatures);
    return out.dump();
}

std::string cmd_file_open_properties(const Json &payload) {
#ifdef _WIN32
    const std::string path = get_str(payload, "path");
    if (path.empty()) return "{\"ok\":false}";
    const std::string name = file_name(path);
    auto widen = [](const std::string &text) {
        if (text.empty()) return std::wstring();
        int length = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
        if (length <= 0) return std::wstring();
        std::wstring out(static_cast<size_t>(length), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), length);
        return out;
    };
    const std::wstring wide = widen(path);
    const std::wstring title = widen(name);
    SHELLEXECUTEINFOW execute{};
    execute.cbSize = sizeof(execute);
    execute.fMask = SEE_MASK_INVOKEIDLIST;
    execute.lpVerb = L"properties";
    execute.lpFile = wide.c_str();
    execute.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&execute)) return "{\"ok\":false}";

    // 打开属性页后自动切到「数字签名」标签（与原实现一致）
    std::thread([title]() {
        struct Search {
            const std::wstring *name = nullptr;
            HWND sheet = nullptr;
            HWND tab = nullptr;
        };
        for (int attempt = 0; attempt < 60; ++attempt) {
            Sleep(50);
            HWND sheet = nullptr;
            struct Ctx {
                const std::wstring *name;
                HWND sheet;
            } ctx{&title, nullptr};
            EnumWindows(
                [](HWND window, LPARAM param) -> BOOL {
                    auto *c = reinterpret_cast<Ctx *>(param);
                    wchar_t klass[32] = {0};
                    if (!GetClassNameW(window, klass, 32) || _wcsicmp(klass, L"#32770") != 0) return TRUE;
                    wchar_t text[512] = {0};
                    if (GetWindowTextW(window, text, 512) <= 0) return TRUE;
                    const std::wstring value = text;
                    if (value.size() < c->name->size()) return TRUE;
                    if (_wcsnicmp(value.c_str(), c->name->c_str(), c->name->size()) != 0) return TRUE;
                    c->sheet = window;
                    return FALSE;
                },
                reinterpret_cast<LPARAM>(&ctx));
            sheet = ctx.sheet;
            if (!sheet) continue;
            HWND tab = nullptr;
            EnumChildWindows(
                sheet,
                [](HWND child, LPARAM param) -> BOOL {
                    wchar_t klass[64] = {0};
                    GetClassNameW(child, klass, 64);
                    if (_wcsicmp(klass, L"SysTabControl32") != 0) return TRUE;
                    *reinterpret_cast<HWND *>(param) = child;
                    return FALSE;
                },
                reinterpret_cast<LPARAM>(&tab));
            if (!tab) continue;
            const int count = static_cast<int>(SendMessageW(tab, TCM_GETITEMCOUNT, 0, 0));
            for (int i = 0; i < count; ++i) {
                wchar_t text[128] = {0};
                TCITEMW item{};
                item.mask = TCIF_TEXT;
                item.pszText = text;
                item.cchTextMax = 128;
                if (!SendMessageW(tab, TCM_GETITEMW, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&item))) continue;
                const std::wstring label = text;
                if (label.find(L"数字签名") != std::wstring::npos ||
                    label.find(L"Digital Signature") != std::wstring::npos) {
                    SendMessageW(tab, TCM_SETCURSEL, static_cast<WPARAM>(i), 0);
                    NMHDR header{};
                    header.hwndFrom = tab;
                    header.idFrom = static_cast<UINT_PTR>(GetDlgCtrlID(tab));
                    header.code = TCN_SELCHANGE;
                    HWND parent = GetParent(tab);
                    SendMessageW(parent ? parent : sheet, WM_NOTIFY, header.idFrom, reinterpret_cast<LPARAM>(&header));
                    SetFocus(tab);
                    return;
                }
            }
            return;
        }
    }).detach();
    return "{\"ok\":true}";
#else
    (void)payload;
    return "{\"ok\":false}";
#endif
}

std::string cmd_sign_start(const Json &payload) {
    State &s = state();
    const auto &disabled = s.settings.disabled_certs;
    if ((s.settings.local_mode && s.personal_id.empty()) ||
        std::find(disabled.begin(), disabled.end(), s.personal_id) != disabled.end()) {
        return "{\"ok\":false,\"error\":\"请选择已启用的个人证书\"}";
    }
    if (!s.personal_id.empty()) {
        RemoteCertificate certificate;
        std::string error;
        if (!personal_certificate(s.personal_id, certificate, error, {}, {}, nullptr,
                                   s.settings.allow_expired_selection)) {
            return "{\"ok\":false,\"error\":\"" + json_escape(error) + "\"}";
        }
    }
    if (s.busy) return "{\"ok\":true}";
    if (s.files.empty()) {
        emit_toast_l("pick_first", "", false);
        return "{\"ok\":true}";
    }
    persist_settings_l();

    std::vector<size_t> pending;
    for (size_t i = 0; i < s.files.size(); ++i) {
        if (s.files[i].state != 2) pending.push_back(i);
    }
    if (pending.empty()) pending.push_back(0);
    for (size_t index : pending) s.files[index].state = 0;

    struct Job {
        std::string server;
        std::string key;
        std::vector<std::string> algorithms;
        std::string tsa;
        std::string personal_id;
        bool test_time = false;
        bool timestamp = true;
        bool backup = false;
        bool skip_signed = true;
        bool detached = false;
        bool detach_p7s = true;
        bool detach_sig = false;
        bool detach_cat = false;
        bool ignore_usage = false;
        bool allow_expired = false;
        bool driver_cross = false;
        std::string history_id;
        std::vector<std::string> paths;
        std::vector<size_t> indices;
        std::map<std::string, std::vector<std::string>> cat_sources;
    };
    auto job = std::make_shared<Job>();
    job->personal_id = s.personal_id;
    if (job->personal_id.empty()) {
        job->server = s.settings.server;
        job->key = s.settings.api_key;
    }
    job->algorithms = effective_algorithms(s.settings.algorithms);
    job->tsa = payload.get_string("tsa_url", effective_tsa(s.settings));
    job->timestamp = payload.get_bool("timestamp", s.settings.timestamp);
    job->test_time = payload.get_bool("test_time");
    if (job->timestamp && !job->personal_id.empty() && job->tsa == "worker") {
        return "{\"ok\":false,\"error\":\"使用个人证书请直接选择时间戳服务或关闭时间戳\"}";
    }
    job->backup = s.settings.backup;
    job->skip_signed = s.settings.skip_signed;
    job->detached = s.settings.detached;
    job->detach_p7s = s.settings.detach_p7s;
    job->detach_sig = s.settings.detach_sig;
    job->detach_cat = s.settings.detach_cat;
    job->ignore_usage = s.settings.ignore_usage;
    job->allow_expired = s.settings.allow_expired_selection;
    job->driver_cross = s.settings.driver_cross;
    job->cat_sources = s.cat_sources;
    for (size_t index : pending) {
        job->paths.push_back(s.files[index].path);
        job->indices.push_back(index);
    }
    {
        std::string title = job->paths.empty() ? std::string("—") : file_name(job->paths.front());
        if (job->paths.size() > 1) {
            title += (current_en() ? " and " : " 等 ") + std::to_string(job->paths.size()) +
                     (current_en() ? " files" : " 个文件");
        }
        job->history_id = create_history_l(title);
        save_history_l();
    }

    s.busy = true;
    set_status_l("sign_busy");
    {
        const std::string start_label = current_en() ? "Sign all" : "开始签名";
        append_job_log_l(job->history_id, start_label + " · " + std::to_string(job->paths.size()) + " 个文件");
    }

    std::thread([job]() {
        const std::string history_id = job->history_id;
        Signer signer;
        signer.options.server = job->server;
        signer.options.api_key = job->key;
        signer.options.local_cert = job->personal_id;
        signer.options.test_time = job->test_time;
        signer.options.algorithms = job->algorithms;
        signer.options.timestamp = job->timestamp;
        signer.options.backup = job->backup;
        signer.options.skip_signed = job->skip_signed;
        signer.options.detached = job->detached;
        signer.options.detach_p7s = job->detach_p7s;
        signer.options.detach_sig = job->detach_sig;
        signer.options.detach_cat = job->detach_cat;
        signer.options.cat_sources = job->cat_sources;
        signer.options.ignore_usage = job->ignore_usage;
        signer.options.allow_expired = job->allow_expired;
        signer.options.driver_cross = job->driver_cross;
        if (!job->tsa.empty()) signer.options.tsa_url = job->tsa;
        signer.log = [history_id](const std::string &message) {
            Guard lock(mutex_ref());
            append_job_log_l(history_id, message);
        };

        std::string error;
        const bool ready = signer.prepare(error);
        if (!ready) signer.log("错误：" + error);
        const std::string prepare_error = error;

        int ok_count = 0;
        int fail_count = 0;
        int skip_count = 0;
        for (size_t i = 0; i < job->paths.size(); ++i) {
            const size_t index = job->indices[i];
            const std::string &path = job->paths[i];
            {
                Guard lock(mutex_ref());
                State &s = state();
                if (index < s.files.size()) {
                    s.files[index].error.clear();
                    s.files[index].state = 1;
                }
            }

            bool ok = ready;
            bool skipped = false;
            if (ok) {
                const size_t captured = index;
                signer.stage = [captured](SignStage stage) {
                    Guard lock(mutex_ref());
                    State &s = state();
                    if (captured < s.files.size()) s.files[captured].state = stage == SignStage::Scan ? 5 : 1;
                };
                std::string file_error;
                ok = signer.sign_file(path, file_error, &skipped);
                signer.stage = nullptr;
                if (!ok) {
                    Guard lock(mutex_ref());
                    append_job_log_l(history_id, "错误：" + file_error);
                    State &s = state();
                    if (index < s.files.size()) s.files[index].error = file_error;
                }
            } else if (!prepare_error.empty()) {
                Guard lock(mutex_ref());
                State &s = state();
                if (index < s.files.size()) s.files[index].error = prepare_error;
            }

            if (ok) {
                ++ok_count;
                if (skipped) ++skip_count;
            } else {
                ++fail_count;
            }

            SigFile sig;
            unsigned long long size = 0;
            if (ok && (skipped || ready)) {
                size = file_size_of(path);
                sig = load_signature(path);
            }
            {
                Guard lock(mutex_ref());
                State &s = state();
                if (index < s.files.size()) {
                    s.files[index].state = ok ? (skipped ? 4 : 2) : 3;
                    if (ok) {
                        if (size > 0) s.files[index].size = size;
                        s.files[index].signature = sig;
                    }
                }
            }
        }

        {
            Guard lock(mutex_ref());
            if (skip_count > 0) append_job_log_l(history_id, "已跳过 " + std::to_string(skip_count) + " 个已有签名的文件");
            State &s = state();
            s.busy = false;
            set_status_l("batch_done", "", ok_count, fail_count);
            std::string done;
            if (current_en()) {
                done = "Done: " + std::to_string(ok_count) + " signed, " + std::to_string(fail_count) + " failed";
            } else {
                done = "完成：" + std::to_string(ok_count) + " 成功，" + std::to_string(fail_count) + " 失败";
            }
            append_job_log_l(history_id, done);
            finish_history_l(history_id, ok_count, fail_count);
            emit_toast_l("batch_done", done, fail_count == 0, ok_count, fail_count);
        }
    }).detach();
    return "{\"ok\":true}";
}

/* --------------------------- 驱动交叉证书探测 --------------------------- */

std::string cmd_cert_probe(const Json &) {
    State &s = state();
    if (s.settings.local_mode || !s.personal_id.empty()) return "{\"ok\":true}";
    const std::string server = s.settings.server;
    const std::string key = s.settings.api_key;
    if (server.empty() || key.empty()) {
        s.driver_cross_checked = false;
        s.driver_cross_supported = false;
        s.driver_cross_ca.clear();
        return "{\"ok\":true}";
    }
    std::thread([server, key]() {
        HttpHeaders headers;
        headers.emplace_back("Authorization", "Bearer " + key);
        headers.emplace_back("Accept", "application/json");
        headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);
        HttpResponse response = http_get(join_url(server, "/v1/certificate"), headers, 20);
        std::string pem;
        std::vector<std::string> chain;
        if (!response.error.empty()) return;
        Json root;
        std::string parse_error;
        if (!Json::parse(response.body, root, parse_error)) return;
        if (!response.ok() || !root.get_bool("ok", false)) return;
        if (const Json *cert = root.find("certificate"); cert && cert->type == Json::Type::Object) {
            pem = cert->get_string("pem");
            chain = cert->get_strings("chain");
        }
        bool supported = false;
        std::string subject;
        if (!pem.empty()) supported = driver_cross_supported(pem, chain, &subject);

        Guard lock(mutex_ref());
        State &s = state();
        if (s.settings.server != server || s.settings.api_key != key || !s.personal_id.empty() || s.settings.local_mode) return;
        s.driver_cross_checked = true;
        s.driver_cross_supported = supported;
        s.driver_cross_ca = supported ? subject : std::string();
        if (!supported && s.settings.driver_cross) {
            s.settings.driver_cross = false;
            persist_settings_l();
        }
    }).detach();
    return "{\"ok\":true}";
}

#ifdef _WIN32
std::string cmd_personal(const Json &payload) {
    State &s = state();
    if (s.busy) return "{\"ok\":false,\"error\":\"Busy\"}";
    const auto id = to_lower(payload.get_string("id"));
    const auto &disabled = s.settings.disabled_certs;
    if (!looks_like_hex(id, 64) || std::find(disabled.begin(), disabled.end(), id) != disabled.end()) {
        return "{\"ok\":false,\"error\":\"证书无效或已停用\"}";
    }
    RemoteCertificate cert;
    std::string err;
    if (!personal_certificate(id, cert, err, {}, {}, nullptr, s.settings.allow_expired_selection)) return "{\"ok\":false,\"error\":\"" + json_escape(err) + "\"}";
    s.personal_id = id;
    s.driver_cross_ca.clear();
    s.driver_cross_supported = driver_cross_supported(cert.pem, cert.chain, &s.driver_cross_ca);
    s.driver_cross_checked = true;
    if (!s.driver_cross_supported) s.settings.driver_cross = false;
    s.page = "sign";
    return "{\"ok\":true}";
}
#endif

/* ------------------------------- 时间戳测速 ------------------------------- */

std::string cmd_tsa_test(const Json &) {
    State &s = state();
    Settings options = s.settings;
    if (options.local_mode) options.tsa_proxy = false;
    const bool proxy = options.tsa_proxy;
    const std::string server = s.settings.server;
    const std::string api_key = s.settings.api_key;
    std::string url;
    HttpHeaders headers;
    if (proxy) {
        if (server.empty()) {
            s.tsa_probe = TsaProbe();
            s.tsa_probe.ok = false;
            s.tsa_probe.error = "server_empty";
            return "{\"ok\":true}";
        }
        url = join_url(server, "/v1/timestamp");
        if (!api_key.empty()) headers.emplace_back("Authorization", "Bearer " + api_key);
    } else {
        url = effective_tsa(options);
    }
    s.tsa_probe = TsaProbe();
    if (url.empty() || url == "worker") {
        s.tsa_probe.ok = false;
        s.tsa_probe.error = "no_tsa";
        return "{\"ok\":true}";
    }
    s.tsa_probe.active = true;
    s.tsa_probe.url = proxy ? std::string("worker") : url;

    std::thread([url, headers]() {
        // 用一个固定的假摘要发一次完整的 RFC3161 请求，测的是真实往返耗时
        const std::string dummy(32, 'A');
        std::string token, error;
        const auto begin = std::chrono::steady_clock::now();
        const bool ok = request_timestamp(url, headers, dummy, token, error);
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - begin)
                                 .count();
        Guard lock(mutex_ref());
        State &s = state();
        s.tsa_probe.active = false;
        s.tsa_probe.ok = ok;
        s.tsa_probe.ms = static_cast<int>(elapsed);
        s.tsa_probe.error = ok ? std::string() : error;
    }).detach();
    return "{\"ok\":true}";
}

/* --------------------------------- 快照 ---------------------------------- */

Json snapshot_settings_l() {
    State &s = state();
    Json out = jobj();
    jput(out, "server", jstr(s.settings.server));
    jput(out, "api_key", jstr(s.settings.api_key));
    jput(out, "tsa_name", jstr(s.settings.tsa_name));
    jput(out, "tsa_url", jstr(s.settings.tsa_url));
    jput(out, "tsa_proxy", jbool(s.settings.tsa_proxy && !s.settings.local_mode));
    jput(out, "tsa_custom_time", jstr(s.settings.tsa_custom_time));
    jput(out, "local_mode", jbool(s.settings.local_mode));
    jput(out, "personal_id", jstr(s.personal_id));
    Json services = jarr(), disabled = jarr();
    for (const auto &entry : s.settings.custom_tsa) {
        Json item = jobj();
        jput(item, "name", jstr(entry.name));
        jput(item, "url", jstr(entry.url));
        jput(item, "allow_time", jbool(entry.allow_time));
        services.items.push_back(std::move(item));
    }
    for (const auto &id : s.settings.disabled_certs) disabled.items.push_back(jstr(id));
    jput(out, "custom_tsa", std::move(services));
    jput(out, "disabled_certs", std::move(disabled));
    Json algos = jarr();
    for (const auto &item : s.settings.algorithms) algos.items.push_back(jstr(item));
    jput(out, "algorithms", algos);
    jput(out, "timestamp", jbool(s.settings.timestamp));
    jput(out, "backup", jbool(s.settings.backup));
    jput(out, "sidebar_collapsed", jbool(s.settings.sidebar_collapsed));
    jput(out, "skip_signed", jbool(s.settings.skip_signed));
    jput(out, "detached", jbool(s.settings.detached));
    jput(out, "detach_p7s", jbool(s.settings.detach_p7s));
    jput(out, "detach_sig", jbool(s.settings.detach_sig));
    jput(out, "detach_cat", jbool(s.settings.detach_cat));
    jput(out, "driver_cross", jbool(s.settings.driver_cross));
    jput(out, "ignore_usage", jbool(s.settings.ignore_usage));
    jput(out, "allow_expired_selection", jbool(s.settings.allow_expired_selection));
    jput(out, "remember_password", jbool(s.settings.remember_password));
    jput(out, "saved_password", jstr(s.settings.remember_password ? s.settings.password : std::string()));
    jput(out, "lang", jstr(s.settings.lang));
    jput(out, "theme", jstr(s.settings.theme));
    jput(out, "theme_preset", jstr(s.settings.theme_preset));
    jput(out, "font_family", jstr(s.settings.font_family));
    jput(out, "transparent_mode", jbool(s.settings.transparent_mode));
    jput(out, "background_image", jstr(s.settings.background_image));
    jput(out, "username", jstr(s.settings.username));
    jput(out, "key_name", jstr(s.settings.key_name));
    jput(out, "session_token", jstr(s.settings.session_token));
    jput(out, "session_expires", jnum(static_cast<double>(s.settings.session_expires)));
    return out;
}

Json snapshot_state_l() {
    State &s = state();
    Json out = jobj();
    jput(out, "page", jstr(s.page));
    jput(out, "settings", snapshot_settings_l());
    jput(out, "system_lang", jstr(s.lang));
    jput(out, "system_dark", jbool(system_dark_cpp()));
    jput(out, "busy", jbool(s.busy));

    Json status = jobj();
    jput(status, "code", jstr(s.status.code));
    jput(status, "text", jstr(s.status.text));
    jput(status, "ok", jnum(s.status.ok));
    jput(status, "fail", jnum(s.status.fail));
    jput(out, "status", status);

    Json note = jobj();
    jput(note, "code", jstr(s.keys_note.code));
    jput(note, "text", jstr(s.keys_note.text));
    jput(out, "keys_note", note);

    if (s.has_error) {
        Json err = jobj();
        jput(err, "code", jstr(s.error.code));
        jput(err, "message", jstr(s.error.message));
        jput(out, "error", err);
    } else {
        Json err;
        jput(out, "error", err);
    }

    jput(out, "has_session", jbool(!s.settings.session_token.empty()));
    jput(out, "login_captcha_id", jstr(s.captcha_id));
    jput(out, "login_captcha_svg", jstr(s.captcha_svg));
    jput(out, "keys_synced", jbool(s.keys_synced));
    jput(out, "cred_index", jnum(s.cred_index));

    Json quota = jobj();
    jput(quota, "daily_quota", jnum(s.user_daily_quota));
    jput(quota, "daily_used", jnum(s.user_daily_used));
    jput(quota, "total_quota", jnum(s.user_total_quota));
    jput(quota, "total_used", jnum(s.user_total_used));
    jput(out, "quota", quota);

    Json probe = jobj();
    jput(probe, "active", jbool(s.tsa_probe.active));
    jput(probe, "ok", jbool(s.tsa_probe.ok));
    jput(probe, "ms", jnum(s.tsa_probe.ms));
    jput(probe, "url", jstr(s.tsa_probe.url));
    jput(probe, "error", jstr(s.tsa_probe.error));
    jput(out, "tsa_probe", probe);

    jput(out, "driver_cross_checked", jbool(s.driver_cross_checked));
    jput(out, "driver_cross_supported", jbool(s.driver_cross_supported));
    jput(out, "driver_cross_ca", jstr(s.driver_cross_ca));

    Json tsa = jarr();
    for (const auto &item : builtin_tsa()) {
        Json node = jobj();
        jput(node, "name", jstr(item.name));
        jput(node, "url", jstr(item.url));
        jput(node, "allow_time", jbool(item.allow_time));
        tsa.items.push_back(node);
    }
    jput(out, "builtin_tsa", tsa);

    Json keys = jarr();
    for (const auto &key : s.keys) {
        LocalKey *local = find_local_key_l(s.settings.server, key.id);
        const bool active = local && !s.settings.api_key.empty() && local->plaintext == s.settings.api_key;
        Json node = jobj();
        jput(node, "id", jstr(key.id));
        jput(node, "name", jstr(key.name));
        jput(node, "prefix", jstr(key.prefix));
        jput(node, "credentialId", jstr(key.credentialId));
        jput(node, "credentialLabel", jstr(key.credentialLabel));
        jput(node, "usage", jstr(key.usage));
        Json usage_list = jarr();
        for (const auto &item : key.usages) usage_list.items.push_back(jstr(item));
        if (usage_list.items.empty() && !key.usage.empty()) usage_list.items.push_back(jstr(key.usage));
        jput(node, "usages", usage_list);
        jput(node, "enabled", jbool(key.enabled));
        jput(node, "quota", jnum(key.quota));
        jput(node, "total_quota", jnum(key.total_quota));
        jput(node, "used_today", jnum(key.used_today));
        jput(node, "total_signs", jnum(key.total_signs));
        jput(node, "created_at", jnum(static_cast<double>(key.created_at)));
        jput(node, "local", jbool(key.local));
        jput(node, "orphan", jbool(key.orphan));
        jput(node, "credentialAssigned", jbool(key.credentialAssigned));
        jput(node, "active", jbool(active));
        keys.items.push_back(node);
    }
    jput(out, "keys", keys);

    Json credentials = jarr();
    for (const auto &credential : s.credentials) {
        Json node = jobj();
        jput(node, "id", jstr(credential.id));
        jput(node, "label", jstr(credential.label));
        jput(node, "email", jstr(credential.email));
        jput(node, "kind", jstr(credential.kind.empty() ? "certum" : credential.kind));
        jput(node, "usage", jstr(credential.usage.empty() ? "code" : credential.usage));
        Json usage_list = jarr();
        for (const auto &item : credential.usages) usage_list.items.push_back(jstr(item));
        if (usage_list.items.empty()) {
            usage_list.items.push_back(jstr(credential.usage.empty() ? "code" : credential.usage));
        }
        jput(node, "usages", usage_list);
        jput(node, "daily_quota", jnum(credential.daily_quota));
        jput(node, "total_quota", jnum(credential.total_quota));
        jput(node, "used_today", jnum(credential.used_today));
        jput(node, "used_total", jnum(credential.used_total));
        credentials.items.push_back(node);
    }
    jput(out, "credentials", credentials);

    int local_count = 0;
    for (const auto &item : s.settings.local_keys) {
        if (item.server == s.settings.server) ++local_count;
    }
    jput(out, "local_count", jnum(local_count));

    Json files = jarr();
    for (const auto &file : s.files) {
        Json node = jobj();
        jput(node, "path", jstr(file.path));
        jput(node, "name", jstr(file_name(file.path)));
        jput(node, "dir", jstr(dir_name(file.path)));
        jput(node, "size", jnum(static_cast<double>(file.size)));
        jput(node, "size_text", jstr(format_size_str(file.size)));
        jput(node, "state", jnum(file.state));
        jput(node, "error", jstr(file.error));
        jput(node, "verified", jbool(file.verified));
        jput(node, "verify_ok", jbool(file.verify_ok));
        jput(node, "verify_note", jstr(file.verify_note));
        const std::vector<std::string> digests = sig_digests(file.signature);
        Json list = jarr();
        for (const auto &item : digests) list.items.push_back(jstr(item));
        jput(node, "digests", list);
        jput(node, "cross_signed", jbool(file.signature.cross_signed));
        jput(node, "has_signature", jbool(!file.signature.signatures.empty()));
        files.items.push_back(node);
    }
    jput(out, "files", files);

    Json logs = jarr();
    for (const auto &line : s.logs) logs.items.push_back(jstr(line));
    jput(out, "logs", logs);
    Json history = jarr();
    for (const auto &item : s.history) {
        Json node = jobj();
        jput(node, "id", jstr(item.id));
        jput(node, "at", jnum(static_cast<double>(item.at)));
        jput(node, "title", jstr(item.title));
        jput(node, "ok", jnum(item.ok));
        jput(node, "fail", jnum(item.fail));
        jput(node, "running", jbool(item.running));
        Json lines = jarr();
        for (const auto &line : item.lines) lines.items.push_back(jstr(line));
        jput(node, "lines", lines);
        history.items.push_back(node);
    }
    jput(out, "history", history);
    return out;
}

} // namespace

extern "C" {

CS_CAPI_EXPORT const char *cs_version(void) { return CS_VERSION; }

CS_CAPI_EXPORT char *cs_call(const char *command, const char *payload_text) {
    if (!command) return dup_cstr("{\"ok\":false,\"error\":\"missing command\"}");
    std::string cmd;
    try {
        cmd = command;
    } catch (...) {
        return dup_cstr("{\"ok\":false,\"error\":\"invalid command\"}");
    }
    Json payload;
    if (payload_text && *payload_text) {
        std::string parse_error;
        Json parsed;
        if (Json::parse(payload_text, parsed, parse_error) && parsed.type == Json::Type::Object) {
            payload = parsed;
        } else {
            payload = jobj();
        }
    } else {
        payload = jobj();
    }
    try {
        Guard lock(mutex_ref());
        std::string result;
        if (cmd == "init") result = cmd_init(payload);
#ifdef _WIN32
        else if (cmd == "local.enter") {
            auto &s = state();
            if (s.busy || s.page != "login") return dup_cstr("{\"ok\":false,\"error\":\"Busy\"}");
            s.settings.local_mode = true;
            s.personal_id.clear();
            s.has_error = false;
            s.page = "sign";
            persist_settings_l();
            result = "{\"ok\":true}";
        }
        else if (cmd == "local.use") result = cmd_personal(payload);
#endif
        else if (state().settings.local_mode && (cmd == "login" || cmd == "login.captcha" ||
                 cmd.rfind("key.", 0) == 0 || cmd.rfind("keys.", 0) == 0)) {
            result = "{\"ok\":false,\"error\":\"请先登录\"}";
        }
        else if (cmd == "login") result = cmd_login(payload);
        else if (cmd == "login.captcha") result = cmd_login_captcha(payload);
        else if (cmd == "keys.sync") result = cmd_keys_sync(payload);
        else if (cmd == "keys.refresh_credentials") result = cmd_keys_refresh_creds(payload);
        else if (cmd == "key.create") result = cmd_key_create(payload);
        else if (cmd == "key.reveal") result = cmd_key_reveal(payload);
        else if (cmd == "key.use") result = cmd_key_use(payload);
        else if (cmd == "key.delete") result = cmd_key_delete(payload);
        else if (cmd == "key.forget") result = cmd_key_forget(payload);
        else if (cmd == "relogin") result = cmd_relogin(payload);
        else if (cmd == "page.set") result = cmd_page_set(payload);
        else if (cmd == "settings.save") result = cmd_settings_save(payload);
        else if (cmd == "tsa.test") result = cmd_tsa_test(payload);
        else if (cmd == "cert.probe") result = cmd_cert_probe(payload);
        else if (cmd == "files.add") result = cmd_files_add(payload);
        else if (cmd == "files.remove") result = cmd_files_remove(payload);
        else if (cmd == "files.clear") result = cmd_files_clear(payload);
        else if (cmd == "files.cat") result = cmd_files_cat(payload);
        else if (cmd == "logs.clear") result = cmd_logs_clear(payload);
        else if (cmd == "files.verify") result = cmd_files_verify(payload);
        else if (cmd == "file.details") result = cmd_file_details(payload);
        else if (cmd == "file.open_properties") result = cmd_file_open_properties(payload);
        else if (cmd == "sign.start") result = cmd_sign_start(payload);
        else result = "{\"ok\":false,\"error\":\"unknown command\"}";
        return dup_cstr(result);
    } catch (const std::exception &e) {
        std::string out = std::string("{\"ok\":false,\"error\":\"") + json_escape(e.what()) + "\"}";
        return dup_cstr(out);
    } catch (...) {
        return dup_cstr("{\"ok\":false,\"error\":\"internal error\"}");
    }
}

CS_CAPI_EXPORT char *cs_snapshot(void) {
    try {
        Guard lock(mutex_ref());
        Json out = jobj();
        Json events = jarr();
        State &s = state();
        events.items.swap(s.events);
        jput(out, "events", events);
        jput(out, "state", snapshot_state_l());
        return dup_cstr(out.dump());
    } catch (...) {
        return dup_cstr("{\"events\":[],\"state\":{}}");
    }
}

CS_CAPI_EXPORT void cs_free(char *ptr) { std::free(ptr); }

CS_CAPI_EXPORT void cs_set_config_dir(const char *dir) {
    Guard lock(mutex_ref());
    set_config_dir_override(dir ? std::string(dir) : std::string());
}

} // extern "C"
} // namespace cs
