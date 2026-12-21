#include "signer.h"

#include "api.h"
#include "apk.h"
#include "digest.h"
#include "jar.h"
#include "pe.h"
#include "pkcs7.h"
#include "scan.h"
#include "spc.h"
#include "tsa.h"
#include "util.h"

#include <algorithm>

namespace cs {

std::vector<std::string> effective_algorithms(const std::vector<std::string> &algorithms) {
    std::vector<std::string> out;
    for (const auto &raw : algorithms) {
        const std::string name = digest::normalize(raw);
        if (!digest::valid(name)) continue;
        if (std::find(out.begin(), out.end(), name) == out.end()) out.push_back(name);
    }
    if (out.empty()) out.push_back("sha256");
    return out;
}

bool SignOptions::wants(const std::string &algorithm) const {
    const std::string name = digest::normalize(algorithm);
    const auto list = effective_algorithms(algorithms);
    return std::find(list.begin(), list.end(), name) != list.end();
}

namespace {

const char *kDefaultTsa = "http://time.certum.pl/";

std::string bytes_from_hex(const std::string &hex) {
    std::vector<uint8_t> bytes = from_hex(hex);
    if (bytes.empty()) return {};
    return std::string(reinterpret_cast<const char *>(bytes.data()), bytes.size());
}

std::string lower_ascii(std::string text) {
    for (char &ch : text) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    return text;
}

/** tsa_url 写成 worker / auto / proxy 时表示「走 Worker 的 /v1/timestamp 代理」 */
bool wants_worker_tsa(const std::string &url) {
    const std::string lower = lower_ascii(trim(url));
    return lower == "worker" || lower == "auto" || lower == "proxy";
}

std::string worker_tsa_url(const std::string &server) {
    std::string base = server;
    while (!base.empty() && base.back() == '/') base.pop_back();
    if (base.empty()) return {};
    return base + "/v1/timestamp";
}

} // namespace

bool Signer::adopt_certificate(const std::string &pem, const std::vector<std::string> &chain,
                               const std::string &serial, std::string &err) {
    CertificateBlob blob;
    if (!load_certificate(pem, blob, err)) return false;

    certificate_pem_ = pem;
    chain_pem_ = chain;
    subject_ = blob.subject;
    fingerprint_ = blob.fingerprint_sha256;
    card_serial_ = serial;

    write("签名证书：" + subject_);
    write("证书 SHA-256：" + fingerprint_);
    if (!serial.empty()) write("卡片序列号：" + serial);
    if (!chain.empty()) write("附带证书链：" + std::to_string(chain.size()) + " 张");
    return true;
}

bool Signer::adopt_remote(const RemoteCertificate &remote, std::string &err) {
    if (!remote.pem.empty() && remote.pem != certificate_pem_) {
        // 云端换了证书（重签/续期），后续必须用新的那张来组装
        if (!adopt_certificate(remote.pem, remote.chain, remote.serial, err)) return false;
    }
    return true;
}

void Signer::backup_original(const std::string &path) {
    if (!options.backup) return;
    const std::string backup = path + ".orig";
    if (file_exists(backup)) return;
    std::string original;
    std::string read_error;
    if (!read_file(path, original, read_error)) return;
    std::string write_error;
    if (!write_file(backup, original, write_error)) {
        write("警告：备份失败（" + write_error + "）");
    } else {
        write("已备份原文件：" + file_name(backup));
    }
}

std::string Signer::fetch_timestamp_token(const std::string &signature) {
    if (!options.timestamp) return {};

    const std::string proxy = worker_tsa_url(options.server);
    HttpHeaders auth;
    if (!options.api_key.empty()) auth.emplace_back("Authorization", "Bearer " + options.api_key);

    const std::string direct_url = wants_worker_tsa(options.tsa_url)
                                       ? std::string()
                                       : (options.tsa_url.empty() ? std::string(kDefaultTsa) : options.tsa_url);

    std::string token;
    std::string direct_error;
    bool ok = !direct_url.empty() && request_timestamp(direct_url, HttpHeaders(), signature, token, direct_error);
    if (ok) {
        write("已获取时间戳：" + direct_url);
        return token;
    }

    // 直连 TSA 失败多半是企业网的安全软件拦了未签名程序的出网请求，
    // 客户端到 Worker 的连接通常是通的，改走 Worker 代理再试一次
    std::string proxy_error;
    if (!proxy.empty() && request_timestamp(proxy, auth, signature, token, proxy_error)) {
        if (!direct_error.empty()) write("直连 " + direct_url + " 失败（" + direct_error + "），已改走 Worker 代理");
        write("已获取时间戳：" + proxy);
        return token;
    }
    std::string detail = direct_error;
    if (!proxy_error.empty()) {
        if (!detail.empty()) detail += "；Worker 代理也失败：";
        detail += proxy_error;
    }
    // 时间戳失败不阻断签名：产物仍然有效，只是没有可信时间
    write("警告：时间戳失败（" + detail + "），继续生成不带时间戳的签名");
    return {};
}

bool Signer::prepare(std::string &err) {
    if (options.server.empty()) {
        err = "没有配置签名服务地址（--server 或 config set --server）";
        return false;
    }
    if (options.api_key.empty()) {
        err = "没有配置 API Key（--api-key 或 config set --api-key）";
        return false;
    }

    ApiClient api(options.server, options.api_key);
    RemoteCertificate remote;
    if (!api.fetch_certificate(remote, err)) return false;
    if (!adopt_certificate(remote.pem, remote.chain, remote.serial, err)) return false;

    // 查杀策略挂在证书上：旧版 Worker 没有 /v1/scan/policy，取不到时按「不要求扫描」处理
    if (!api.fetch_scan_policy(scan_policy_, err)) return false;
    if (scan_policy_.required) {
        write("病毒查杀：" + std::string(scan_policy_.mode == "auto" ? "自动上传" : "手动上传") +
              "，允许风险 ≤ " + std::to_string(scan_policy_.max_risk) +
              (scan_policy_.provider.empty() ? "" : "（" + scan_policy_.provider + "）"));
    }
    if (scan_policy_.strict_signing) {
        write("严格签名模式：签名前会上传完整待签文件由服务端校验");
    }
    return true;
}

bool Signer::sign_file(const std::string &path, std::string &err, bool *skipped) {
    err.clear();
    if (skipped) *skipped = false;
    if (certificate_pem_.empty()) {
        err = "内部错误：签名前没有调用 prepare()";
        return false;
    }
    if (!file_exists(path)) {
        err = "文件不存在：" + path;
        return false;
    }
    if (is_directory(path)) {
        err = "这是目录，不支持直接签名：" + path;
        return false;
    }

    const std::string name = file_name(path);
    const std::string lower = lower_ascii(path);
    const bool is_apk = ends_with(lower, ".apk");
    const bool is_jar = !is_apk && ends_with(lower, ".jar");

    if (options.skip_signed) {
        const bool signed_file = is_apk ? apk::has_signature(path)
                                        : (is_jar ? jar::has_signature(path) : pe::has_signature(path));
        if (signed_file) {
            if (skipped) *skipped = true;
            write("跳过（文件已有签名）：" + name);
            return true;
        }
    }

    // 证书要求先过病毒查杀时，签名前把原始文件 SHA-256 一起提交给 Worker 复核
    ApiClient api(options.server, options.api_key);
    std::string file_sha256;
    if (scan_policy_.required) {
        if (stage) stage(SignStage::Scan);
        auto scan_log = [this](const std::string &message) { write(message); };
        if (!scan::ensure_clear(api, scan_policy_, path, scan_log, file_sha256, err)) return false;
        if (stage) stage(SignStage::Sign);
    }

    if (is_apk) return sign_apk_file(path, name, file_sha256, api, err);
    if (is_jar) return sign_jar_file(path, name, file_sha256, api, err);
    return sign_pe_file(path, name, effective_algorithms(options.algorithms), file_sha256, api, err);
}

bool Signer::sign_pe_file(const std::string &path, const std::string &name,
                          const std::vector<std::string> &requested_algorithms, const std::string &file_sha256,
                          ApiClient &api, std::string &err) {
    std::vector<std::string> algorithms = requested_algorithms;
    const bool strict = scan_policy_.strict_signing;

    if (strict) {
        const bool has_sha256 = std::find(algorithms.begin(), algorithms.end(), "sha256") != algorithms.end();
        if (!has_sha256) {
            err = "服务端已启用严格签名模式，目前只支持 SHA-256，请改用 --sha256（或移除其他算法）";
            return false;
        }
        if (algorithms.size() > 1) write("严格签名模式仅支持 SHA-256，其他所选算法已忽略");

        write("计算摘要（SHA-256）：" + name);
        std::string file_digest;
        if (!pe::authentihash(path, "sha256", file_digest, err)) return false;
        if (file_digest.size() != digest::byte_length("sha256")) {
            err = "摘要长度异常";
            return false;
        }

        const std::string content = spc::build(file_digest, "sha256");
        if (content.empty()) {
            err = "不支持的摘要算法：sha256";
            return false;
        }
        const std::string signed_attrs = build_signed_attributes(content, "sha256");
        const std::string attrs_digest = hash_bytes(signed_attrs, "sha256");
        if (attrs_digest.size() != 32) {
            err = "计算签名输入摘要失败";
            return false;
        }

        const std::string meta =
            "{\"format\":\"pe\",\"algorithm\":\"sha256\",\"digest\":\"" + to_hex(file_digest) + "\"}";
        write("请求云端签名（SHA-256，严格模式上传校验）：" + to_hex(attrs_digest).substr(0, 16) + "…");
        RemoteCertificate remote;
        std::vector<std::string> signatures_hex;
        if (!api.sign_uploaded_file(path, meta, signatures_hex, remote, err)) return false;
        if (signatures_hex.size() != 1) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
        if (!adopt_remote(remote, err)) return false;

        const std::string signature = bytes_from_hex(signatures_hex[0]);
        if (signature.empty()) {
            err = "云端返回的签名不是合法十六进制";
            return false;
        }

        CertificateBlob certificate;
        if (!load_certificate(certificate_pem_, certificate, err)) return false;
        const std::vector<std::string> chain = load_certificate_chain(chain_pem_);

        if (options.self_check) {
            std::string verify_error;
            if (!verify_signature(certificate.der, signed_attrs, "sha256", signature, verify_error)) {
                err = verify_error;
                return false;
            }
            write("签名自检通过（SHA-256）");
        }

        Pkcs7Request request;
        request.content = content;
        request.certificate = certificate;
        request.chain_der = chain;
        request.algorithm = "sha256";
        request.signature = signature;
        request.timestamp_token = fetch_timestamp_token(signature);

        std::string pkcs7 = build_pkcs7(request, err);
        if (pkcs7.empty()) return false;

        backup_original(path);
        if (!pe::embed(path, pkcs7, err)) return false;
        write("签名完成：" + name + "（SHA-256）");
        return true;
    }

    std::vector<Pkcs7Request> requests;
    requests.reserve(algorithms.size());

    for (const std::string &algorithm : algorithms) {
        const std::string label = digest::display_name(algorithm);
        const char *api_algorithm = digest::api_name(algorithm);
        if (!api_algorithm) {
            err = "不支持的摘要算法：" + algorithm;
            return false;
        }

        write("计算摘要（" + label + "）：" + name);
        std::string file_digest;
        if (!pe::authentihash(path, algorithm, file_digest, err)) return false;
        if (file_digest.size() != digest::byte_length(algorithm)) {
            err = "摘要长度异常";
            return false;
        }

        const std::string content = spc::build(file_digest, algorithm);
        if (content.empty()) {
            err = "不支持的摘要算法：" + algorithm;
            return false;
        }
        const std::string signed_attrs = build_signed_attributes(content, algorithm);
        const std::string attrs_digest = hash_bytes(signed_attrs, algorithm);
        if (attrs_digest.empty()) {
            err = "计算签名输入摘要失败";
            return false;
        }

        write("请求云端签名（" + label + "）：" + to_hex(attrs_digest).substr(0, 16) + "…");
        RemoteCertificate remote;
        std::string signature_hex;
        if (!api.sign_digest(to_hex(attrs_digest), api_algorithm, signature_hex, remote, err, file_sha256)) {
            return false;
        }

        if (!remote.pem.empty() && remote.pem != certificate_pem_) {
            // 云端换了证书（重签/续期），后续必须用新的那张来组装
            if (!adopt_certificate(remote.pem, remote.chain, remote.serial, err)) return false;
        }

        const std::string signature = bytes_from_hex(signature_hex);
        if (signature.empty()) {
            err = "云端返回的签名不是合法十六进制";
            return false;
        }

        CertificateBlob certificate;
        if (!load_certificate(certificate_pem_, certificate, err)) return false;
        const std::vector<std::string> chain = load_certificate_chain(chain_pem_);

        if (options.self_check) {
            std::string verify_error;
            if (!verify_signature(certificate.der, signed_attrs, algorithm, signature, verify_error)) {
                err = verify_error;
                return false;
            }
            write("签名自检通过（" + label + "）");
        }

        Pkcs7Request request;
        request.content = content;
        request.certificate = certificate;
        request.chain_der = chain;
        request.algorithm = algorithm;
        request.signature = signature;
        request.timestamp_token = fetch_timestamp_token(signature);
        requests.push_back(std::move(request));
    }

    // Authenticode 只看证书表里的第一条记录，多个摘要算法不能各写一条：
    // 第一个算法做外层签名，其余算法作为嵌套签名（SPC_NESTED_SIGNATURE）放进它的未认证属性。
    Pkcs7Request outer = requests.front();
    for (size_t i = 1; i < requests.size(); i++) {
        std::string nested = build_pkcs7(requests[i], err);
        if (nested.empty()) return false;
        outer.nested.push_back(std::move(nested));
    }

    std::string pkcs7 = build_pkcs7(outer, err);
    if (pkcs7.empty()) return false;

    backup_original(path);
    if (!pe::embed(path, pkcs7, err)) return false;

    std::string joined;
    for (const std::string &algorithm : algorithms) {
        if (!joined.empty()) joined += " + ";
        joined += digest::display_name(algorithm);
    }
    write("签名完成：" + name + "（" + joined + "）");
    return true;
}

bool Signer::sign_jar_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                           ApiClient &api, std::string &err) {
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    if (std::find(algorithms.begin(), algorithms.end(), "sha256") == algorithms.end()) {
        err = "JAR 签名目前只支持 SHA-256，请改用 --sha256（或移除其他算法）";
        return false;
    }
    if (algorithms.size() > 1) write("JAR 签名固定使用 SHA-256，其他所选算法已忽略");

    write("生成 JAR 清单与签名文件（SHA-256）：" + name);
    jar::Prepared prepared;
    if (!jar::prepare(path, prepared, err)) return false;

    const bool strict = scan_policy_.strict_signing;
    RemoteCertificate remote;
    std::string signature_hex;
    if (strict) {
        const std::string meta = "{\"format\":\"jar\",\"algorithm\":\"sha256\",\"manifest\":\"" +
                                 base64_encode(prepared.manifest) + "\",\"sf\":\"" + base64_encode(prepared.sf) +
                                 "\",\"digest\":\"" + prepared.digest_hex + "\"}";
        write("请求云端签名（SHA-256，严格模式上传校验）：" + prepared.digest_hex.substr(0, 16) + "…");
        std::vector<std::string> signatures_hex;
        if (!api.sign_uploaded_file(path, meta, signatures_hex, remote, err)) return false;
        if (signatures_hex.size() != 1) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
        signature_hex = signatures_hex[0];
    } else {
        write("请求云端签名（SHA-256）：" + prepared.digest_hex.substr(0, 16) + "…");
        if (!api.sign_digest(prepared.digest_hex, "SHA256", signature_hex, remote, err, file_sha256)) return false;
    }
    if (!adopt_remote(remote, err)) return false;

    const std::string signature = bytes_from_hex(signature_hex);
    if (signature.empty()) {
        err = "云端返回的签名不是合法十六进制";
        return false;
    }

    CertificateBlob certificate;
    if (!load_certificate(certificate_pem_, certificate, err)) return false;
    const std::vector<std::string> chain = load_certificate_chain(chain_pem_);

    if (options.self_check) {
        std::string verify_error;
        if (!verify_signature(certificate.der, prepared.signed_attrs, "sha256", signature, verify_error)) {
            err = verify_error;
            return false;
        }
        write("签名自检通过（SHA-256）");
    }

    CmsRequest request;
    request.content = prepared.sf;
    request.signed_attrs = prepared.signed_attrs;
    request.certificate = certificate;
    request.chain_der = chain;
    request.algorithm = "sha256";
    request.signature = signature;
    request.timestamp_token = fetch_timestamp_token(signature);

    std::string pkcs7 = build_cms_pkcs7(request, err);
    if (pkcs7.empty()) return false;

    backup_original(path);
    if (!jar::write_signed(path, prepared, pkcs7, err)) return false;
    write("签名完成：" + name + "（SHA-256）");
    return true;
}

bool Signer::sign_apk_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                           ApiClient &api, std::string &err) {
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    if (std::find(algorithms.begin(), algorithms.end(), "sha256") == algorithms.end()) {
        err = "APK 签名目前只支持 SHA-256，请改用 --sha256（或移除其他算法）";
        return false;
    }
    if (algorithms.size() > 1) write("APK 签名固定使用 SHA-256，其他所选算法已忽略");
    if (options.timestamp) write("提示：APK v2/v3 签名不包含 RFC3161 时间戳");

    CertificateBlob certificate;
    if (!load_certificate(certificate_pem_, certificate, err)) return false;

    write("计算 APK 分块摘要并生成签名数据（v2 + v3）：" + name);
    apk::Prepared prepared;
    if (!apk::prepare(path, certificate.der, prepared, err)) return false;

    const bool strict = scan_policy_.strict_signing;
    std::vector<std::string> signatures_hex;
    RemoteCertificate remote;
    if (strict) {
        std::string meta = "{\"format\":\"apk\",\"algorithm\":\"sha256\",\"signers\":[";
        for (size_t i = 0; i < prepared.plans.size(); i++) {
            if (i > 0) meta += ",";
            const apk::SchemePlan &plan = prepared.plans[i];
            meta += "{\"scheme\":\"" + plan.scheme + "\",\"signedData\":\"" + base64_encode(plan.signed_data) +
                    "\",\"digest\":\"" + plan.digest_hex + "\"}";
        }
        meta += "]}";
        write("请求云端签名（SHA-256，严格模式上传校验）：" + prepared.plans[0].digest_hex.substr(0, 16) + "…");
        if (!api.sign_uploaded_file(path, meta, signatures_hex, remote, err)) return false;
        if (signatures_hex.size() != prepared.plans.size()) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
    } else {
        for (const apk::SchemePlan &plan : prepared.plans) {
            write("请求云端签名（" + plan.scheme + " / SHA-256）：" + plan.digest_hex.substr(0, 16) + "…");
            std::string signature_hex;
            if (!api.sign_digest(plan.digest_hex, "SHA256", signature_hex, remote, err, file_sha256)) return false;
            if (!remote.pem.empty() && remote.pem != certificate_pem_) {
                err = "签名期间服务端证书发生变化，请重试";
                return false;
            }
            signatures_hex.push_back(signature_hex);
        }
    }
    if (!remote.pem.empty() && remote.pem != certificate_pem_) {
        err = "签名期间服务端证书发生变化，请重试";
        return false;
    }

    std::vector<std::string> signatures;
    signatures.reserve(signatures_hex.size());
    for (size_t i = 0; i < signatures_hex.size(); i++) {
        const std::string signature = bytes_from_hex(signatures_hex[i]);
        if (signature.empty()) {
            err = "云端返回的签名不是合法十六进制";
            return false;
        }
        if (options.self_check) {
            std::string verify_error;
            if (!verify_signature(certificate.der, prepared.plans[i].signed_data, "sha256", signature, verify_error)) {
                err = verify_error;
                return false;
            }
        }
        signatures.push_back(signature);
    }
    if (options.self_check) write("签名自检通过（v2 + v3 / SHA-256）");

    backup_original(path);
    if (!apk::write_signed(path, prepared, signatures, err)) return false;
    write("签名完成：" + name + "（SHA-256，APK v2 + v3）");
    return true;
}

} // namespace cs
