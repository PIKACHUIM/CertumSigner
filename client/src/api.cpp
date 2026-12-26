#include "api.h"
#include "proxy_server.h"

#include "http.h"
#include "json.h"
#include "util.h"

#include <utility>

namespace cs {

namespace {

std::string error_message(const Json &root, const std::string &fallback) {
    const Json *error = root.find("error");
    if (error && error->type == Json::Type::Object) {
        std::string message = error->get_string("message");
        if (!message.empty()) return message;
    }
    return fallback;
}

std::string shorten(const std::string &text, size_t limit = 200) {
    std::string flat;
    flat.reserve(text.size());
    for (char c : text) flat.push_back((c == '\n' || c == '\r' || c == '\t') ? ' ' : c);
    return flat.size() > limit ? flat.substr(0, limit) + "…" : flat;
}

std::string json_escape(const std::string &text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (unsigned char c : text) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                static const char *hex = "0123456789abcdef";
                out += "\\u00";
                out.push_back(hex[c >> 4]);
                out.push_back(hex[c & 0x0F]);
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
    }
    return out;
}

std::string url_encode(const std::string &text) {
    static const char *hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(text.size() * 3);
    for (unsigned char c : text) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
            c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(hex[c >> 4]);
            out.push_back(hex[c & 0x0F]);
        }
    }
    return out;
}

void read_verdict(const Json &node, ScanVerdict &out) {
    out.malicious = static_cast<int>(node.get_number("malicious", 0));
    out.suspicious = static_cast<int>(node.get_number("suspicious", 0));
    out.undetected = static_cast<int>(node.get_number("undetected", 0));
    out.harmless = static_cast<int>(node.get_number("harmless", 0));
    out.total = static_cast<int>(node.get_number("total", 0));
    out.sha256 = node.get_string("sha256");
    out.permalink = node.get_string("permalink");
}

void read_identity(const Json &root, RemoteCertificate &out) {
    const std::string kind = root.get_string("kind");
    if (!kind.empty()) out.kind = kind;
    const std::string usage = root.get_string("usage");
    if (!usage.empty()) out.usage = usage;
    const Json *pgp = root.find("openpgp");
    if (pgp && pgp->type == Json::Type::Object) {
        out.openpgp.public_key = pgp->get_string("publicKey");
        out.openpgp.public_key_packet = pgp->get_string("publicKeyPacket");
        out.openpgp.key_id = pgp->get_string("keyId");
        out.openpgp.fingerprint = pgp->get_string("fingerprint");
        out.has_openpgp = !out.openpgp.fingerprint.empty() || !out.openpgp.key_id.empty();
    }
}

void read_certificate_fields(const Json *certificate, RemoteCertificate &out) {
    if (!certificate || certificate->type != Json::Type::Object) return;
    const std::string pem = certificate->get_string("pem");
    if (!pem.empty()) {
        out.pem = pem;
        out.chain = certificate->get_strings("chain");
        out.serial = certificate->get_string("serial");
        out.fingerprint256 = certificate->get_string("fingerprint256");
    }
}

} // namespace

ApiClient::ApiClient(std::string base_url, std::string api_key, bool ignore_usage, std::string local_cert,
                     bool allow_expired)
    : local_cert_(std::move(local_cert)), base_url_(std::move(base_url)), api_key_(std::move(api_key)),
      ignore_usage_(ignore_usage), allow_expired_(allow_expired) {
    while (!base_url_.empty() && base_url_.back() == '/') base_url_.pop_back();
}

std::string ApiClient::url_for(const std::string &path) const {
    return base_url_ + (path.empty() || path[0] == '/' ? path : "/" + path);
}

bool ApiClient::fetch_certificate(RemoteCertificate &out, std::string &err) {
    if (!local_cert_.empty()) return personal_certificate(local_cert_, out, err, {}, {}, nullptr, allow_expired_);
    HttpHeaders headers;
    headers.emplace_back("Authorization", "Bearer " + api_key_);
    headers.emplace_back("Accept", "application/json");
    headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);

    HttpResponse response = http_get(url_for("/v1/certificate"), headers);
    if (!response.error.empty()) {
        err = "请求签名服务失败：" + response.error;
        return false;
    }

    Json root;
    if (!Json::parse(response.body, root, err)) {
        err = "签名服务返回的不是 JSON：" + shorten(response.body);
        return false;
    }
    if (!response.ok()) {
        err = error_message(root, "获取证书失败（HTTP " + std::to_string(response.status) + "）");
        return false;
    }

    const Json *certificate = root.find("certificate");
    read_identity(root, out);
    read_certificate_fields(certificate, out);
    if (out.kind == "openpgp") {
        if (!out.has_openpgp) {
            err = "响应里缺少 OpenPGP 密钥信息";
            return false;
        }
        return true;
    }
    if (out.pem.empty()) {
        err = "证书 PEM 为空";
        return false;
    }
    return true;
}

bool ApiClient::sign_digest(const std::string &digest_hex, const std::string &algorithm,
                            std::string &signature_hex, RemoteCertificate &certificate, std::string &err,
                            const std::string &file_sha256, const std::string &format,
                            const std::string &file_name) {
    if (!local_cert_.empty()) {
        return personal_certificate(local_cert_, certificate, err, algorithm, digest_hex, &signature_hex, allow_expired_);
    }
    std::string body = "{\"hash\":\"" + digest_hex + "\",\"algorithm\":\"" + algorithm + "\"";
    // 原始文件信息：查杀需要 sha256；服务端日志记录文件名用于审计展示
    if (!file_sha256.empty() || !file_name.empty()) {
        body += ",\"file\":{";
        bool first = true;
        if (!file_sha256.empty()) {
            body += "\"sha256\":\"" + file_sha256 + "\"";
            first = false;
        }
        if (!file_name.empty()) {
            if (!first) body += ",";
            body += "\"name\":\"" + json_escape(file_name) + "\"";
        }
        body += "}";
    }
    if (!format.empty()) body += ",\"format\":\"" + format + "\"";
    if (ignore_usage_) body += ",\"ignoreUsage\":true";
    body += "}";

    HttpHeaders headers;
    headers.emplace_back("Authorization", "Bearer " + api_key_);
    headers.emplace_back("Content-Type", "application/json");
    headers.emplace_back("Accept", "application/json");
    headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);

    HttpResponse response = http_post(url_for("/v1/sign"), headers, body);
    if (!response.error.empty()) {
        err = "请求签名服务失败：" + response.error;
        return false;
    }

    Json root;
    if (!Json::parse(response.body, root, err)) {
        err = "签名服务返回的不是 JSON：" + shorten(response.body);
        return false;
    }
    if (!response.ok() || !root.get_bool("ok", false)) {
        err = error_message(root, "签名失败（HTTP " + std::to_string(response.status) + "）");
        return false;
    }

    std::vector<std::string> signatures = root.get_strings("signatures");
    if (signatures.size() != 1) {
        err = "签名响应里的签名数量不正确";
        return false;
    }
    signature_hex = to_lower(signatures[0]);

    const Json *cert = root.find("certificate");
    if (cert && cert->type == Json::Type::Object) {
        std::string pem = cert->get_string("pem");
        if (!pem.empty()) {
            certificate.pem = pem;
            certificate.chain = cert->get_strings("chain");
            certificate.serial = cert->get_string("serial");
            certificate.fingerprint256 = cert->get_string("fingerprint256");
        }
    }

    return true;
}

bool ApiClient::sign_uploaded_file(const std::string &path, const std::string &meta_json,
                                   std::vector<std::string> &signatures_hex, RemoteCertificate &certificate,
                                   std::string &err) {
    HttpHeaders headers;
    headers.emplace_back("Authorization", "Bearer " + api_key_);
    headers.emplace_back("Accept", "application/json");
    headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);

    std::vector<std::pair<std::string, std::string>> fields;
    std::string meta = meta_json;
    // 客户端勾选「无视证书签名类型限制」时把开关带进严格模式 meta
    if (ignore_usage_ && meta.size() >= 2 && meta.back() == '}' && meta.find("ignoreUsage") == std::string::npos) {
        meta.insert(meta.size() - 1, ",\"ignoreUsage\":true");
    }
    fields.emplace_back("meta", meta);
    HttpResponse response =
        http_post_file_multipart_fields(url_for("/v1/sign/file"), headers, fields, "file", file_name(path),
                                        path, 600);
    if (!response.error.empty()) {
        err = "上传待签文件失败：" + response.error;
        return false;
    }
    if (response.status == 413) {
        err = "文件超过服务端允许的上传体积（受 Cloudflare 套餐的入站上限约束，Free / Pro 为 100 MB）";
        return false;
    }

    Json root;
    if (!Json::parse(response.body, root, err)) {
        err = "签名服务返回的不是 JSON：" + shorten(response.body);
        return false;
    }
    if (!response.ok() || !root.get_bool("ok", false)) {
        err = error_message(root, "严格模式签名失败（HTTP " + std::to_string(response.status) + "）");
        return false;
    }

    std::vector<std::string> signatures = root.get_strings("signatures");
    if (signatures.empty()) {
        err = "签名响应里的签名数量不正确";
        return false;
    }
    signatures_hex.clear();
    for (const std::string &sig : signatures) signatures_hex.push_back(to_lower(sig));

    read_identity(root, certificate);
    read_certificate_fields(root.find("certificate"), certificate);
    return true;
}

bool ApiClient::fetch_scan_policy(ScanPolicy &out, std::string &err) {
    HttpHeaders headers;
    headers.emplace_back("Authorization", "Bearer " + api_key_);
    headers.emplace_back("Accept", "application/json");
    headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);

    HttpResponse response = http_get(url_for("/v1/scan/policy"), headers);
    if (!response.error.empty()) {
        err = "请求查杀策略失败：" + response.error;
        return false;
    }
    // 旧版 Worker 没有查杀接口，按「不要求扫描」处理，保持向后兼容
    if (response.status == 404) {
        out = ScanPolicy{};
        return true;
    }

    Json root;
    if (!Json::parse(response.body, root, err)) {
        err = "查杀策略不是 JSON：" + shorten(response.body);
        return false;
    }
    if (!response.ok()) {
        err = error_message(root, "获取查杀策略失败（HTTP " + std::to_string(response.status) + "）");
        return false;
    }

    out.mode = root.find("policy") ? root.find("policy")->get_string("mode", "off") : "off";
    out.strict_signing = root.get_bool("strictSigning", false);
    out.required = out.mode == "manual" || out.mode == "auto" || out.strict_signing;
    out.max_risk = root.find("policy") ? static_cast<int>(root.find("policy")->get_number("maxRisk", 0)) : 0;
    out.provider = root.get_string("provider");
    out.max_upload_mb = static_cast<int>(root.get_number("maxUploadMb", 100));
    out.direct_upload = root.get_bool("directUpload", false);
    out.manual_url = root.get_string("manualUrl");
    return true;
}

bool ApiClient::check_scan(const std::string &sha256, ScanVerdict &out, std::string &err) {
    HttpHeaders headers;
    headers.emplace_back("Authorization", "Bearer " + api_key_);
    headers.emplace_back("Accept", "application/json");
    headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);

    HttpResponse response = http_get(url_for("/v1/scan/check?sha256=" + url_encode(sha256)), headers);
    if (!response.error.empty()) {
        err = "查询病毒查杀结果失败：" + response.error;
        return false;
    }

    Json root;
    if (!Json::parse(response.body, root, err)) {
        err = "查杀服务返回的不是 JSON：" + shorten(response.body);
        return false;
    }
    if (!response.ok()) {
        err = error_message(root, "查询查杀结果失败（HTTP " + std::to_string(response.status) + "）");
        return false;
    }

    out = ScanVerdict{};
    out.found = root.get_bool("found", false);
    out.allowed = root.get_bool("allowed", false);
    out.risk = static_cast<int>(root.get_number("risk", 0));
    out.reason = root.get_string("reason");
    if (const Json *verdict = root.find("verdict")) read_verdict(*verdict, out);
    return true;
}

bool ApiClient::upload_scan(const std::string &path, const std::string &sha256, std::string &analysis_id,
                            std::string &uploaded_sha256, std::string &err) {
    std::string bytes;
    if (!read_file(path, bytes, err)) return false;
    if (bytes.empty()) {
        err = "文件为空：" + path;
        return false;
    }

    HttpHeaders headers;
    headers.emplace_back("Authorization", "Bearer " + api_key_);
    headers.emplace_back("Content-Type", "application/octet-stream");
    headers.emplace_back("Accept", "application/json");
    headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);

    const std::string url = url_for("/v1/scan/upload?sha256=" + url_encode(sha256) +
                                    "&name=" + url_encode(file_name(path)));
    HttpResponse response = http_post(url, headers, bytes, 180);
    if (!response.error.empty()) {
        err = "上传扫描失败：" + response.error;
        return false;
    }
    // 超过域名套餐的入站上限时，Cloudflare 会在 Worker 之前直接返回 HTML 413
    if (response.status == 413) {
        err = "文件超过服务端允许的上传体积（受 Cloudflare 套餐的入站上限约束，Free / Pro 为 100 MB）";
        return false;
    }

    Json root;
    if (!Json::parse(response.body, root, err)) {
        err = "查杀服务返回的不是 JSON：" + shorten(response.body);
        return false;
    }
    if (!response.ok()) {
        err = error_message(root, "上传扫描失败（HTTP " + std::to_string(response.status) + "）");
        return false;
    }

    analysis_id = root.get_string("analysisId");
    uploaded_sha256 = root.get_string("sha256");
    if (analysis_id.empty()) {
        err = "查杀服务没有返回分析 ID";
        return false;
    }
    return true;
}

bool ApiClient::fetch_upload_target(std::string &upload_url, std::string &api_key, long long &max_bytes,
                                    std::string &err) {
    HttpHeaders headers;
    headers.emplace_back("Authorization", "Bearer " + api_key_);
    headers.emplace_back("Content-Type", "application/json");
    headers.emplace_back("Accept", "application/json");
    headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);

    HttpResponse response = http_post(url_for("/v1/scan/upload-target"), headers, "{}", 60);
    if (!response.error.empty()) {
        err = "获取直传地址失败：" + response.error;
        return false;
    }

    Json root;
    if (!Json::parse(response.body, root, err)) {
        err = "查杀服务返回的不是 JSON：" + shorten(response.body);
        return false;
    }
    if (!response.ok()) {
        err = error_message(root, "获取直传地址失败（HTTP " + std::to_string(response.status) + "）");
        return false;
    }

    upload_url = root.get_string("uploadUrl");
    api_key = root.get_string("apiKey");
    max_bytes = static_cast<long long>(root.get_number("maxBytes", 0));
    if (upload_url.empty() || api_key.empty()) {
        err = "服务端没有返回可用的直传地址";
        return false;
    }
    return true;
}

bool ApiClient::register_analysis(const std::string &analysis_id, const std::string &sha256, std::string &err) {
    HttpHeaders headers;
    headers.emplace_back("Authorization", "Bearer " + api_key_);
    headers.emplace_back("Content-Type", "application/json");
    headers.emplace_back("Accept", "application/json");
    headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);

    const std::string body = "{\"analysisId\":\"" + analysis_id + "\",\"sha256\":\"" + sha256 + "\"}";
    HttpResponse response = http_post(url_for("/v1/scan/analysis"), headers, body, 60);
    if (!response.error.empty()) {
        err = "登记扫描任务失败：" + response.error;
        return false;
    }

    Json root;
    if (!Json::parse(response.body, root, err)) {
        err = "查杀服务返回的不是 JSON：" + shorten(response.body);
        return false;
    }
    if (!response.ok() || !root.get_bool("ok", false)) {
        err = error_message(root, "登记扫描任务失败（HTTP " + std::to_string(response.status) + "）");
        return false;
    }
    return true;
}

bool ApiClient::poll_scan(const std::string &analysis_id, ScanVerdict &out, bool &done, std::string &err) {
    HttpHeaders headers;
    headers.emplace_back("Authorization", "Bearer " + api_key_);
    headers.emplace_back("Accept", "application/json");
    headers.emplace_back("X-Client", "certumsigner/" CS_VERSION);

    HttpResponse response = http_get(url_for("/v1/scan/analysis/" + url_encode(analysis_id)), headers);
    if (!response.error.empty()) {
        err = "查询扫描进度失败：" + response.error;
        return false;
    }

    Json root;
    if (!Json::parse(response.body, root, err)) {
        err = "查杀服务返回的不是 JSON：" + shorten(response.body);
        return false;
    }
    if (!response.ok()) {
        err = error_message(root, "查询扫描进度失败（HTTP " + std::to_string(response.status) + "）");
        return false;
    }

    out = ScanVerdict{};
    done = root.get_string("status") == "completed";
    out.found = done;
    out.allowed = root.get_bool("allowed", false);
    out.risk = static_cast<int>(root.get_number("risk", 0));
    out.sha256 = root.get_string("sha256");
    const std::string fallback_sha = out.sha256;
    if (const Json *verdict = root.find("verdict"); verdict && verdict->type == Json::Type::Object) {
        read_verdict(*verdict, out);
    }
    if (out.sha256.empty()) out.sha256 = fallback_sha;
    return true;
}

} // namespace cs
