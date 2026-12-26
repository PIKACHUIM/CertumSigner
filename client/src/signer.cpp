#include "signer.h"

#include "api.h"
#include "apk.h"
#include "catalog.h"
#include "digest.h"
#include "driver_cross.h"
#include "flatpak.h"
#include "jar.h"
#include "ko.h"
#include "linuxpkg.h"
#include "openpgp.h"
#include "ooxml.h"
#include "pdf.h"
#include "pe.h"
#include "pkcs7.h"
#include "scan.h"
#include "spc.h"
#include "tsa.h"
#include "util.h"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <system_error>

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

/** 严格模式需要上传的字节不一定已经在磁盘上（PDF 占位文件 / 剥离旧签名的 .ko），落到临时文件 */
std::string make_temp_upload(const std::string &target, const std::string &bytes, std::string &err) {
    const std::string temp = target + ".certumsigner.tmp";
    if (!write_file(temp, bytes, err)) return {};
    return temp;
}

void remove_temp_file(const std::string &path) {
    if (path.empty()) return;
    std::error_code ec;
    std::filesystem::remove(std::filesystem::u8path(path), ec);
}

struct TempFileGuard {
    std::string path;
    ~TempFileGuard() { remove_temp_file(path); }
};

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
    if (!remote.kind.empty()) kind_ = remote.kind;
    if (!remote.usage.empty()) usage_ = remote.usage;
    if (remote.has_openpgp) openpgp_ = remote.openpgp;
    if (kind_ == "openpgp") return true;
    if (!remote.pem.empty() && remote.pem != certificate_pem_) {
        // 云端换了证书（重签/续期），后续必须用新的那张来组装
        if (!adopt_certificate(remote.pem, remote.chain, remote.serial, err)) return false;
    }
    return true;
}

bool Signer::request_signature(const std::string &format, const std::string &meta_json,
                               const std::string &upload_path, const std::string &digest_hex,
                               const std::string &file_sha256, ApiClient &api, std::string &signature_hex,
                               std::string &err) {
    RemoteCertificate remote;
    if (scan_policy_.strict_signing) {
        std::vector<std::string> signatures;
        if (!api.sign_uploaded_file(upload_path, meta_json, signatures, remote, err)) return false;
        if (signatures.size() != 1) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
        signature_hex = signatures[0];
    } else {
        if (!api.sign_digest(digest_hex, "SHA256", signature_hex, remote, err, file_sha256, format)) return false;
    }
    return adopt_remote(remote, err);
}

void Signer::backup_original(const std::string &path) {
    if (!options.backup || options.detached) return;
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

    const std::string proxy = options.local_cert.empty() && !options.test_time ? worker_tsa_url(options.server) : std::string();
    if (options.test_time) write("测试时间戳：指定时间不代表实际签署时间");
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
    const bool local = !options.local_cert.empty();
    if (!local && options.server.empty()) {
        err = "没有配置签名服务地址（--server 或 config set --server）";
        return false;
    }
    if (!local && options.api_key.empty()) {
        err = "没有配置 API Key（--api-key 或 config set --api-key）";
        return false;
    }

    ApiClient api(options.server, options.api_key, options.ignore_usage, options.local_cert, options.allow_expired);
    RemoteCertificate remote;
    if (!api.fetch_certificate(remote, err)) return false;
    kind_ = remote.kind.empty() ? "certum" : remote.kind;
    usage_ = remote.usage.empty() ? "code" : remote.usage;
    if (kind_ == "openpgp") {
        if (!remote.has_openpgp || remote.openpgp.key_id.empty() || remote.openpgp.fingerprint.empty()) {
            err = "OpenPGP 凭据响应缺少密钥信息";
            return false;
        }
        openpgp_ = remote.openpgp;
        certificate_pem_.clear();
        chain_pem_.clear();
        subject_ = "OpenPGP " + openpgp_.key_id;
        fingerprint_ = openpgp_.fingerprint;
        card_serial_.clear();
        write("签名密钥：OpenPGP " + openpgp_.key_id);
        write("指纹：" + openpgp_.fingerprint);
    } else {
        openpgp_ = OpenPgpIdentity{};
        if (!adopt_certificate(remote.pem, remote.chain, remote.serial, err)) return false;
    }

    // 驱动交叉签名：只有驱动交叉 CA 下签发的证书才能启用，并在签名前校验
    driver_cross_pems_.clear();
    if (options.driver_cross && !options.detached) {
        if (kind_ == "openpgp") {
            err = "OpenPGP 凭据不支持驱动交叉签名";
            return false;
        }
        std::string matched;
        if (!driver_cross_supported(certificate_pem_, chain_pem_, &matched)) {
            err = "当前证书不是驱动交叉 CA 签发的证书，无法启用驱动交叉签名";
            return false;
        }
        driver_cross_pems_ = driver_cross_chain_pems(certificate_pem_, chain_pem_);
        if (driver_cross_pems_.empty()) {
            err = "没有找到与当前证书匹配的驱动交叉证书";
            return false;
        }
        write("驱动交叉签名：已内置交叉证书（" + matched + "）");
    }

    // 查杀策略挂在证书上：旧版 Worker 没有 /v1/scan/policy，取不到时按「不要求扫描」处理
    scan_policy_ = {};
    if (!local && !api.fetch_scan_policy(scan_policy_, err)) return false;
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
    if (certificate_pem_.empty() && kind_ != "openpgp") {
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
    const bool is_pdf = ends_with(lower, ".pdf");
    const bool is_ko = ends_with(lower, ".ko");
    const bool is_ooxml = ends_with(lower, ".docx") || ends_with(lower, ".xlsx") || ends_with(lower, ".pptx");
    const bool is_cat = ends_with(lower, ".cat");
    const bool is_openpgp_pkg = ends_with(lower, ".rpm") || ends_with(lower, ".deb") ||
                                ends_with(lower, ".appimage") || ends_with(lower, ".flatpak");

    if (kind_ == "openpgp" && !is_openpgp_pkg && !options.detached) {
        err = "当前凭据类型为 OpenPGP，只支持 RPM / DEB / AppImage / Flatpak 包或 --detached 分离签名";
        return false;
    }
    if (kind_ != "openpgp" && is_openpgp_pkg) {
        err = "RPM / DEB / AppImage / Flatpak 签名需要导入 OpenPGP 凭据，请让管理员在后台配置";
        return false;
    }

    if (options.skip_signed && !options.detached) {
        bool signed_file = false;
        if (is_apk) {
            signed_file = apk::has_signature(path);
        } else if (is_jar) {
            signed_file = jar::has_signature(path);
        } else if (is_pdf) {
            std::string data;
            std::string read_error;
            signed_file = read_file(path, data, read_error) && pdf::has_signature(data);
        } else if (is_ko) {
            signed_file = ko::has_signature(path);
        } else if (is_ooxml) {
            signed_file = ooxml::has_signature(path);
        } else if (is_cat) {
            std::string data;
            std::string read_error;
            signed_file = read_file(path, data, read_error) && catalog::has_signature(data);
        } else if (!options.detached && !is_openpgp_pkg) {
            signed_file = pe::has_signature(path);
        }
        if (signed_file) {
            if (skipped) *skipped = true;
            write("跳过（文件已有签名）：" + name);
            return true;
        }
    }

    // 证书要求先过病毒查杀时，签名前把原始文件 SHA-256 一起提交给 Worker 复核
    ApiClient api(options.server, options.api_key, options.ignore_usage, options.local_cert, options.allow_expired);
    // 目录文件本身只是成员摘要清单，严格模式/查杀都针对它记录的原始文件，在 sign_cat_file 内处理
    if (is_cat && !options.detached) return sign_cat_file(path, name, api, err);
    std::string file_sha256;
    // 严格模式下的 PDF / Office 需要扫描实际提交的占位文件（追加签名域或占位签名部件后的字节），改在各自流程内部做
    if (scan_policy_.required && !(scan_policy_.strict_signing && (is_pdf || is_ooxml))) {
        if (stage) stage(SignStage::Scan);
        auto scan_log = [this](const std::string &message) { write(message); };
        if (!scan::ensure_clear(api, scan_policy_, path, scan_log, file_sha256, err)) return false;
        if (stage) stage(SignStage::Sign);
    }

    if (options.detached) return sign_detached_file(path, name, file_sha256, api, err);
    if (is_apk) return sign_apk_file(path, name, file_sha256, api, err);
    if (is_jar) return sign_jar_file(path, name, file_sha256, api, err);
    if (is_pdf) return sign_pdf_file(path, name, file_sha256, api, err);
    if (is_ko) return sign_ko_file(path, name, file_sha256, api, err);
    if (is_ooxml) return sign_ooxml_file(path, name, file_sha256, api, err);
    if (is_cat) return sign_cat_file(path, name, api, err);
    if (is_openpgp_pkg) {
        if (ends_with(lower, ".deb")) return sign_deb_file(path, name, file_sha256, api, err);
        if (ends_with(lower, ".rpm")) return sign_rpm_file(path, name, file_sha256, api, err);
        if (ends_with(lower, ".appimage")) return sign_appimage_file(path, name, file_sha256, api, err);
        return sign_flatpak_file(path, name, file_sha256, api, err);
    }
    std::string format = "pe";
    if (ends_with(lower, ".efi")) format = "efi";
    else if (ends_with(lower, ".sys")) format = "sys";
    return sign_pe_file(path, name, format, effective_algorithms(options.algorithms), file_sha256, api, err);
}

bool Signer::sign_pe_file(const std::string &path, const std::string &name, const std::string &format,
                          const std::vector<std::string> &requested_algorithms, const std::string &file_sha256,
                          ApiClient &api, std::string &err) {
    const std::vector<std::string> algorithms = requested_algorithms;
    const bool strict = scan_policy_.strict_signing;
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
        if (attrs_digest.size() != digest::byte_length(algorithm)) {
            err = "计算签名输入摘要失败";
            return false;
        }

        RemoteCertificate remote;
        std::string signature_hex;
        if (strict) {
            const std::string meta = "{\"format\":\"" + format + "\",\"algorithm\":\"" + algorithm +
                                     "\",\"digest\":\"" + to_hex(file_digest) + "\"}";
            write(sign_log_prefix() + label + "，严格模式上传校验）：" + to_hex(attrs_digest).substr(0, 16) + "…");
            std::vector<std::string> signatures_hex;
            if (!api.sign_uploaded_file(path, meta, signatures_hex, remote, err)) return false;
            if (signatures_hex.size() != 1) {
                err = "签名响应里的签名数量不正确";
                return false;
            }
            signature_hex = signatures_hex[0];
        } else {
            write(sign_log_prefix() + label + "）：" + to_hex(attrs_digest).substr(0, 16) + "…");
            if (!api.sign_digest(to_hex(attrs_digest), api_algorithm, signature_hex, remote, err, file_sha256,
                                 format, name)) {
                return false;
            }
        }
        if (!adopt_remote(remote, err)) return false;

        const std::string signature = bytes_from_hex(signature_hex);
        if (signature.empty()) {
            err = "云端返回的签名不是合法十六进制";
            return false;
        }

        CertificateBlob certificate;
        if (!load_certificate(certificate_pem_, certificate, err)) return false;
        std::vector<std::string> chain_pems = chain_pem_;
        chain_pems.insert(chain_pems.end(), driver_cross_pems_.begin(), driver_cross_pems_.end());
        const std::vector<std::string> chain = load_certificate_chain(chain_pems);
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
    const std::string algorithm = algorithms.front();
    const std::string label = digest::display_name(algorithm);
    if (algorithms.size() > 1) {
        write("JAR 签名仅支持单一算法，将使用 " + label + "，其他所选算法已忽略");
    }

    write("生成 JAR 清单与签名文件（" + label + "）：" + name);
    jar::Prepared prepared;
    if (!jar::prepare(path, prepared, err, algorithm)) return false;

    const bool strict = scan_policy_.strict_signing;
    RemoteCertificate remote;
    std::string signature_hex;
    if (strict) {
        const std::string meta = "{\"format\":\"jar\",\"algorithm\":\"" + algorithm + "\",\"manifest\":\"" +
                                 base64_encode(prepared.manifest) + "\",\"sf\":\"" + base64_encode(prepared.sf) +
                                 "\",\"digest\":\"" + prepared.digest_hex + "\"}";
        write(sign_log_prefix() + label + "，严格模式上传校验）：" + prepared.digest_hex.substr(0, 16) + "…");
        std::vector<std::string> signatures_hex;
        if (!api.sign_uploaded_file(path, meta, signatures_hex, remote, err)) return false;
        if (signatures_hex.size() != 1) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
        signature_hex = signatures_hex[0];
    } else {
        write(sign_log_prefix() + label + "）：" + prepared.digest_hex.substr(0, 16) + "…");
        if (!api.sign_digest(prepared.digest_hex, digest::api_name(algorithm), signature_hex, remote, err,
                             file_sha256, "jar", name)) {
            return false;
        }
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
        if (!verify_signature(certificate.der, prepared.signed_attrs, algorithm, signature, verify_error)) {
            err = verify_error;
            return false;
        }
        write("签名自检通过（" + label + "）");
    }

    CmsRequest request;
    request.content = prepared.sf;
    request.signed_attrs = prepared.signed_attrs;
    request.certificate = certificate;
    request.chain_der = chain;
    request.algorithm = algorithm;
    request.signature = signature;
    request.timestamp_token = fetch_timestamp_token(signature);

    std::string pkcs7 = build_cms_pkcs7(request, err);
    if (pkcs7.empty()) return false;

    backup_original(path);
    if (!jar::write_signed(path, prepared, pkcs7, err)) return false;
    write("签名完成：" + name + "（" + label + "）");
    return true;
}

bool Signer::sign_apk_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                           ApiClient &api, std::string &err) {
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    std::string algorithm;
    for (const std::string &candidate : algorithms) {
        if (candidate == "sha256" || candidate == "sha512") {
            algorithm = candidate;
            break;
        }
    }
    if (algorithm.empty()) {
        err = "APK v2/v3 签名仅支持 SHA-256 / SHA-512，请改用 --sha256 或 --sha512";
        return false;
    }
    const std::string label = digest::display_name(algorithm);
    if (algorithms.size() > 1) {
        write("APK 签名仅支持单一算法，将使用 " + label + "，其他所选算法已忽略");
    }
    if (options.timestamp) write("提示：APK v2/v3 签名不包含 RFC3161 时间戳");

    CertificateBlob certificate;
    if (!load_certificate(certificate_pem_, certificate, err)) return false;

    write("计算 APK 分块摘要并生成签名数据（v2 + v3 / " + label + "）：" + name);
    apk::Prepared prepared;
    if (!apk::prepare(path, certificate.der, prepared, err, algorithm)) return false;

    const bool strict = scan_policy_.strict_signing;
    std::vector<std::string> signatures_hex;
    RemoteCertificate remote;
    if (strict) {
        std::string meta = "{\"format\":\"apk\",\"algorithm\":\"" + algorithm + "\",\"signers\":[";
        for (size_t i = 0; i < prepared.plans.size(); i++) {
            if (i > 0) meta += ",";
            const apk::SchemePlan &plan = prepared.plans[i];
            meta += "{\"scheme\":\"" + plan.scheme + "\",\"signedData\":\"" + base64_encode(plan.signed_data) +
                    "\",\"digest\":\"" + plan.digest_hex + "\"}";
        }
        meta += "]}";
        write(sign_log_prefix() + label + "，严格模式上传校验）：" + prepared.plans[0].digest_hex.substr(0, 16) + "…");
        if (!api.sign_uploaded_file(path, meta, signatures_hex, remote, err)) return false;
        if (signatures_hex.size() != prepared.plans.size()) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
    } else {
        for (const apk::SchemePlan &plan : prepared.plans) {
            write(sign_log_prefix() + plan.scheme + " / " + label + "）：" + plan.digest_hex.substr(0, 16) + "…");
            std::string signature_hex;
            if (!api.sign_digest(plan.digest_hex, digest::api_name(algorithm), signature_hex, remote, err,
                                 file_sha256, "apk", name)) {
                return false;
            }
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
            if (!verify_signature(certificate.der, prepared.plans[i].signed_data, algorithm, signature, verify_error)) {
                err = verify_error;
                return false;
            }
        }
        signatures.push_back(signature);
    }
    if (options.self_check) write("签名自检通过（v2 + v3 / " + label + "）");

    backup_original(path);
    if (!apk::write_signed(path, prepared, signatures, err)) return false;
    write("签名完成：" + name + "（" + label + "，APK v2 + v3）");
    return true;
}

bool Signer::sign_pdf_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                           ApiClient &api, std::string &err) {
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    const std::string algorithm = algorithms.front();
    const std::string label = digest::display_name(algorithm);
    if (algorithms.size() > 1) {
        write("PDF 签名仅支持单一算法，将使用 " + label + "，其他所选算法已忽略");
    }
    if (options.timestamp) write("提示：PDF 签名默认使用 CMS 时间戳，不会修改文档内容时间");

    std::string original;
    if (!read_file(path, original, err)) return false;

    write("准备 PDF 增量签名域（" + label + "）：" + name);
    pdf::Plan plan;
    if (!pdf::prepare(original, plan, err)) return false;

    // ByteRange 覆盖的两段内容（挖掉 /Contents <...> 区间）才是被签名的数据
    const std::string signed_content =
        plan.prepared.substr(0, plan.content_open) + plan.prepared.substr(plan.content_close + 1);
    const std::string content_digest = hash_bytes(signed_content, algorithm);
    if (content_digest.size() != digest::byte_length(algorithm)) {
        err = "计算 PDF 内容摘要失败";
        return false;
    }
    const std::string signed_attrs = build_data_signed_attributes_from_digest(content_digest, algorithm);
    if (signed_attrs.empty()) {
        err = "生成 PDF 签名属性失败";
        return false;
    }
    const std::string attrs_digest = hash_bytes(signed_attrs, algorithm);
    if (attrs_digest.size() != digest::byte_length(algorithm)) {
        err = "计算签名输入摘要失败";
        return false;
    }

    RemoteCertificate remote;
    std::string signature_hex;
    if (scan_policy_.strict_signing) {
        TempFileGuard temp;
        temp.path = make_temp_upload(path, plan.prepared, err);
        if (temp.path.empty()) return false;
        if (scan_policy_.required) {
            if (stage) stage(SignStage::Scan);
            auto scan_log = [this](const std::string &message) { write(message); };
            std::string temp_sha256;
            if (!scan::ensure_clear(api, scan_policy_, temp.path, scan_log, temp_sha256, err)) return false;
            if (stage) stage(SignStage::Sign);
        }
        const std::string meta = "{\"format\":\"pdf\",\"algorithm\":\"" + algorithm + "\",\"signedAttrs\":\"" +
                                 base64_encode(signed_attrs) + "\"}";
        write(sign_log_prefix() + label + "，严格模式上传校验）：" + to_hex(attrs_digest).substr(0, 16) + "…");
        std::vector<std::string> signatures_hex;
        if (!api.sign_uploaded_file(temp.path, meta, signatures_hex, remote, err)) return false;
        if (signatures_hex.size() != 1) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
        signature_hex = signatures_hex[0];
    } else {
        write(sign_log_prefix() + label + "）：" + to_hex(attrs_digest).substr(0, 16) + "…");
        if (!api.sign_digest(to_hex(attrs_digest), digest::api_name(algorithm), signature_hex, remote, err,
                             file_sha256, "pdf", name)) {
            return false;
        }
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
        if (!verify_signature(certificate.der, signed_attrs, algorithm, signature, verify_error)) {
            err = verify_error;
            return false;
        }
        write("签名自检通过（" + label + "）");
    }

    CmsRequest request;
    request.content.clear();
    request.detached = true;
    request.signed_attrs = signed_attrs;
    request.certificate = certificate;
    request.chain_der = chain;
    request.algorithm = algorithm;
    request.signature = signature;
    request.timestamp_token = fetch_timestamp_token(signature);

    std::string cms = build_cms_pkcs7(request, err);
    if (cms.empty()) return false;

    std::string final_pdf;
    if (!pdf::embed(plan, cms, final_pdf, err)) return false;
    backup_original(path);
    if (!write_file(path, final_pdf, err)) return false;
    write("签名完成：" + name + "（" + label + "）");
    return true;
}

bool Signer::sign_detached_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                                ApiClient &api, std::string &err) {
    std::string bytes;
    if (!read_file(path, bytes, err)) return false;
    if (bytes.empty()) {
        err = "文件为空：" + path;
        return false;
    }
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    const std::string algorithm = algorithms.front();
    const std::string label = digest::display_name(algorithm);
    if (algorithms.size() > 1) {
        write("分离式签名仅支持单一算法，将使用 " + label + "，其他所选算法已忽略");
    }

    std::vector<std::string> selected;
    if (options.detach_p7s) selected.push_back("p7s");
    if (options.detach_sig) selected.push_back("sig");
    if (options.detach_cat) selected.push_back("cat");
    if (selected.empty()) selected.push_back(kind_ == "openpgp" ? "sig" : "p7s");

    std::vector<std::string> formats;
    for (const std::string &format : selected) {
        const bool compatible = format == "sig" ? kind_ == "openpgp" : kind_ != "openpgp";
        if (compatible) {
            if (std::find(formats.begin(), formats.end(), format) == formats.end()) formats.push_back(format);
        } else {
            write("提示：" + format + " 与当前凭据类型不兼容，已跳过");
        }
    }
    if (formats.empty()) {
        const std::string fallback = kind_ == "openpgp" ? "sig" : "p7s";
        write("提示：所选输出格式均与当前凭据类型不兼容，改用默认 ." + fallback);
        formats.push_back(fallback);
    }

    auto sign_openpgp = [&]() -> bool {
        std::string packet;
        if (!sign_openpgp_bytes(bytes, 0, "detached", scan_policy_.strict_signing ? path : std::string(), file_sha256,
                                algorithm, api, packet, err)) {
            return false;
        }
        const std::string output = path + ".sig";
        if (!write_file(output, packet, err)) return false;
        write("签名完成：" + name + " → " + file_name(output) + "（OpenPGP 分离签名 / " + label + "）");
        return true;
    };

    auto sign_cms = [&]() -> bool {
        const std::string content_digest = hash_bytes(bytes, algorithm);
        if (content_digest.size() != digest::byte_length(algorithm)) {
            err = "计算文件摘要失败";
            return false;
        }
        const std::string signed_attrs = build_data_signed_attributes_from_digest(content_digest, algorithm);
        if (signed_attrs.empty()) {
            err = "生成分离签名属性失败";
            return false;
        }
        const std::string attrs_digest = hash_bytes(signed_attrs, algorithm);
        if (attrs_digest.size() != digest::byte_length(algorithm)) {
            err = "计算签名输入摘要失败";
            return false;
        }

        RemoteCertificate remote;
        std::string signature_hex;
        if (scan_policy_.strict_signing) {
            const std::string meta = "{\"format\":\"detached\",\"algorithm\":\"" + algorithm +
                                     "\",\"signedAttrs\":\"" + base64_encode(signed_attrs) + "\"}";
            write(sign_log_prefix() + label + "，严格模式上传校验）：" + to_hex(attrs_digest).substr(0, 16) + "…");
            std::vector<std::string> signatures_hex;
            if (!api.sign_uploaded_file(path, meta, signatures_hex, remote, err)) return false;
            if (signatures_hex.size() != 1) {
                err = "签名响应里的签名数量不正确";
                return false;
            }
            signature_hex = signatures_hex[0];
        } else {
            write(sign_log_prefix() + "分离式 CMS / " + label + "）：" + to_hex(attrs_digest).substr(0, 16) + "…");
            if (!api.sign_digest(to_hex(attrs_digest), digest::api_name(algorithm), signature_hex, remote, err,
                                 file_sha256, "detached", name)) {
                return false;
            }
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
            if (!verify_signature(certificate.der, signed_attrs, algorithm, signature, verify_error)) {
                err = verify_error;
                return false;
            }
            write("签名自检通过（" + label + "）");
        }

        CmsRequest request;
        request.content.clear();
        request.detached = true;
        request.signed_attrs = signed_attrs;
        request.certificate = certificate;
        request.chain_der = chain;
        request.algorithm = algorithm;
        request.signature = signature;
        request.timestamp_token = fetch_timestamp_token(signature);

        std::string cms = build_cms_pkcs7(request, err);
        if (cms.empty()) return false;

        const std::string output = path + ".p7s";
        if (!write_file(output, cms, err)) return false;
        write("签名完成：" + name + " → " + file_name(output) + "（分离式 CMS / " + label + "）");
        return true;
    };

    auto sign_catalog = [&]() -> bool {
        // 分离式目录：为原文件生成只含它自己的 .cat 并签名，原文件保持不变
        const std::string file_hash = to_hex(hash_bytes(bytes, "sha256"));
        if (file_hash.empty()) {
            err = "计算文件 SHA-256 失败";
            return false;
        }
        pe::Layout layout;
        std::string layout_error;
        const bool pe_image = pe::analyze(bytes, layout, layout_error);
        std::vector<catalog::CatalogEntry> entries;
        entries.push_back(catalog::CatalogEntry{file_hash, pe_image});
        std::string build_error;
        const std::string unsigned_catalog = catalog::build_unsigned(entries, "sha256", build_error);
        if (unsigned_catalog.empty()) {
            err = build_error.empty() ? "生成目录数据失败" : build_error;
            return false;
        }
        const std::string output = path + ".cat";
        if (!write_file(output, unsigned_catalog, err)) return false;
        const std::string catalog_alg = "sha256";
        const std::string catalog_label = digest::display_name(catalog_alg);
        const std::string primary_sha = file_sha256.empty() ? file_hash : file_sha256;
        if (!sign_catalog_file(output, file_name(output), unsigned_catalog, {file_hash}, primary_sha, api, false,
                               err)) {
            remove_temp_file(output);
            return false;
        }
        write("签名完成：" + name + " → " + file_name(output) + "（分离式目录 / " + catalog_label + "）");
        return true;
    };

    for (const std::string &format : formats) {
        std::string format_error;
        bool ok = false;
        if (format == "p7s") {
            ok = sign_cms();
            format_error = err;
        } else if (format == "sig") {
            ok = sign_openpgp();
            format_error = err;
        } else {
            ok = sign_catalog();
            format_error = err;
        }
        if (!ok) {
            err = format + " 分离签名生成失败：" + (format_error.empty() ? std::string("未知错误") : format_error);
            return false;
        }
        err.clear();
    }
    return true;
}

bool Signer::sign_ko_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                          ApiClient &api, std::string &err) {
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    const std::string algorithm = algorithms.front();
    const std::string label = digest::display_name(algorithm);
    if (algorithms.size() > 1) {
        write("内核模块签名仅支持单一算法，将使用 " + label + "，其他所选算法已忽略");
    }

    std::string raw;
    if (!read_file(path, raw, err)) return false;
    if (raw.empty()) {
        err = "文件为空：" + path;
        return false;
    }

    std::string module = raw;
    if (ko::has_signature(path)) {
        std::string old_signature;
        if (!ko::split_signed(raw, module, old_signature, err)) return false;
        write("检测到已有模块签名，重新签名会替换旧签名");
    }

    const std::string digest = hash_bytes(module, algorithm);
    if (digest.size() != digest::byte_length(algorithm)) {
        err = "计算模块摘要失败";
        return false;
    }

    RemoteCertificate remote;
    std::string signature_hex;
    if (scan_policy_.strict_signing) {
        TempFileGuard temp;
        temp.path = make_temp_upload(path, module, err);
        if (temp.path.empty()) return false;
        const std::string meta = "{\"format\":\"ko\",\"algorithm\":\"" + algorithm + "\",\"digest\":\"" +
                                 to_hex(digest) + "\"}";
        write(sign_log_prefix() + "模块摘要 / " + label + "，严格模式上传校验）：" + to_hex(digest).substr(0, 16) + "…");
        std::vector<std::string> signatures_hex;
        if (!api.sign_uploaded_file(temp.path, meta, signatures_hex, remote, err)) return false;
        if (signatures_hex.size() != 1) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
        signature_hex = signatures_hex[0];
    } else {
        write(sign_log_prefix() + "模块摘要 / " + label + "）：" + to_hex(digest).substr(0, 16) + "…");
        if (!api.sign_digest(to_hex(digest), digest::api_name(algorithm), signature_hex, remote, err, file_sha256,
                             "ko", name)) {
            return false;
        }
    }
    if (!adopt_remote(remote, err)) return false;

    const std::string signature = bytes_from_hex(signature_hex);
    if (signature.empty()) {
        err = "云端返回的签名不是合法十六进制";
        return false;
    }

    CertificateBlob certificate;
    if (!load_certificate(certificate_pem_, certificate, err)) return false;

    if (options.self_check) {
        std::string verify_error;
        // 内核模块签名不带 signedAttrs，签名输入就是模块内容的摘要
        if (!verify_signature(certificate.der, module, algorithm, signature, verify_error)) {
            err = verify_error;
            return false;
        }
        write("签名自检通过（" + label + "）");
    }

    CmsRequest request;
    request.detached = true;
    request.omit_signed_attrs = true;
    request.include_certs = false;
    request.certificate = certificate;
    request.algorithm = algorithm;
    request.signature = signature;

    std::string cms = build_cms_pkcs7(request, err);
    if (cms.empty()) return false;

    backup_original(path);
    if (!ko::append_signature(path, cms, err)) return false;
    write("签名完成：" + name + "（" + label + "，内核模块签名）");
    return true;
}

bool Signer::sign_openpgp_bytes(const std::string &data, uint8_t sig_type, const std::string &format,
                                const std::string &upload_path, const std::string &file_sha256,
                                const std::string &algorithm, ApiClient &api, std::string &signature_packet,
                                std::string &err) {
    if (openpgp_.fingerprint.empty() || openpgp_.key_id.empty()) {
        err = "当前凭据不是有效的 OpenPGP 凭据";
        return false;
    }
    const std::string alg = digest::normalize(algorithm);
    const uint8_t hash_algo = pgp::hash_algo_id(alg);
    if (hash_algo == 0) {
        err = "OpenPGP 签名不支持的摘要算法：" + algorithm;
        return false;
    }
    const std::string label = digest::display_name(alg);
    const uint32_t created = static_cast<uint32_t>(std::time(nullptr));
    const std::string hashed = pgp::hashed_creation_time(created);
    const std::string unhashed = pgp::unhashed_issuer_key_id(openpgp_);
    const std::string trailer = pgp::signature_trailer(sig_type, hashed, hash_algo);
    const std::string digest = hash_bytes(data + trailer, alg);
    if (digest.size() != digest::byte_length(alg)) {
        err = "计算 OpenPGP 签名摘要失败";
        return false;
    }

    RemoteCertificate remote;
    std::string signature_hex;
    if (scan_policy_.strict_signing) {
        if ((format != "detached" && format != "deb" && format != "rpm" && format != "appimage" &&
             format != "flatpak") ||
            upload_path.empty()) {
            err = "服务端已启用严格签名模式，暂不支持该 OpenPGP 包格式（" + format + "）的签名";
            return false;
        }
        const std::string meta =
            "{\"format\":\"" + format + "\",\"algorithm\":\"" + alg + "\",\"openpgp\":{\"sigType\":" +
            std::to_string(static_cast<int>(sig_type)) + ",\"hashAlgo\":" +
            std::to_string(static_cast<int>(hash_algo)) + ",\"hashedSubpackets\":\"" + base64_encode(hashed) + "\"}}";
        write(sign_log_prefix() + "OpenPGP / " + label + "，严格模式上传校验）：" + to_hex(digest).substr(0, 16) + "…");
        std::vector<std::string> signatures_hex;
        if (!api.sign_uploaded_file(upload_path, meta, signatures_hex, remote, err)) return false;
        if (signatures_hex.size() != 1) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
        signature_hex = signatures_hex[0];
    } else {
        write(sign_log_prefix() + "OpenPGP / " + label + "）：" + to_hex(digest).substr(0, 16) + "…");
        if (!api.sign_digest(to_hex(digest), digest::api_name(alg), signature_hex, remote, err, file_sha256, format)) {
            return false;
        }
    }
    if (!adopt_remote(remote, err)) return false;

    const std::string signature = bytes_from_hex(signature_hex);
    if (signature.empty()) {
        err = "云端返回的签名不是合法十六进制";
        return false;
    }
    signature_packet = pgp::build_signature_packet(sig_type, hashed, unhashed, digest, signature, hash_algo);
    if (signature_packet.empty()) {
        err = "生成 OpenPGP 签名包失败";
        return false;
    }
    return true;
}

bool Signer::sign_ooxml_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                             ApiClient &api, std::string &err) {
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    const std::string algorithm = algorithms.front();
    const std::string label = digest::display_name(algorithm);
    if (algorithms.size() > 1) {
        write("Office 文档签名仅支持单一算法，将使用 " + label + "，其他所选算法已忽略");
    }
    if (options.timestamp) write("提示：Office 数字签名使用签名时间属性，不包含 RFC3161 时间戳");

    write("生成 Office 签名数据（" + label + "）：" + name);
    ooxml::Prepared prepared;
    if (!ooxml::prepare(path, prepared, err, algorithm)) return false;

    RemoteCertificate remote;
    std::string signature_hex;
    if (scan_policy_.strict_signing) {
        // 生成带占位签名部件的临时文档上传：服务端从签名部件重算 SignedInfo 摘要后才签发
        CertificateBlob placeholder_cert;
        if (!load_certificate(certificate_pem_, placeholder_cert, err)) return false;
        const std::vector<std::string> placeholder_chain = load_certificate_chain(chain_pem_);
        std::string original;
        if (!read_file(path, original, err)) return false;
        TempFileGuard temp;
        temp.path = make_temp_upload(path, original, err);
        if (temp.path.empty()) return false;
        if (!ooxml::write_signed(temp.path, prepared, std::string(256, '\0'), placeholder_cert.der, placeholder_chain,
                                 err)) {
            return false;
        }
        if (scan_policy_.required) {
            if (stage) stage(SignStage::Scan);
            auto scan_log = [this](const std::string &message) { write(message); };
            std::string temp_sha256;
            if (!scan::ensure_clear(api, scan_policy_, temp.path, scan_log, temp_sha256, err)) return false;
            if (stage) stage(SignStage::Sign);
        }
        const std::string meta = "{\"format\":\"ooxml\",\"algorithm\":\"" + algorithm + "\",\"signedInfo\":\"" +
                                 base64_encode(prepared.signed_info) + "\"}";
        write(sign_log_prefix() + label + "，严格模式上传校验）：" + prepared.digest_hex.substr(0, 16) + "…");
        std::vector<std::string> signatures_hex;
        if (!api.sign_uploaded_file(temp.path, meta, signatures_hex, remote, err)) return false;
        if (signatures_hex.size() != 1) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
        signature_hex = signatures_hex[0];
    } else {
        write(sign_log_prefix() + label + "）：" + prepared.digest_hex.substr(0, 16) + "…");
        if (!api.sign_digest(prepared.digest_hex, digest::api_name(algorithm), signature_hex, remote, err,
                             file_sha256, "ooxml", name)) {
            return false;
        }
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
        if (!verify_signature(certificate.der, prepared.signed_info, algorithm, signature, verify_error)) {
            err = verify_error;
            return false;
        }
        write("签名自检通过（" + label + "）");
    }

    backup_original(path);
    if (!ooxml::write_signed(path, prepared, signature, certificate.der, chain, err)) return false;
    write("签名完成：" + name + "（" + label + "）");
    return true;
}

bool Signer::sign_catalog_file(const std::string &path, const std::string &display_name,
                               const std::string &cat_data, const std::vector<std::string> &source_sha256,
                               const std::string &file_sha256, ApiClient &api, bool backup_output, std::string &err) {
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    const std::string algorithm = algorithms.front();
    const std::string label = digest::display_name(algorithm);
    if (algorithms.size() > 1) {
        write("目录（.cat）签名仅支持单一算法，将使用 " + label + "，其他所选算法已忽略");
    }
    catalog::Catalog parsed;
    if (!catalog::parse(cat_data, parsed, err)) return false;

    write("生成目录签名数据（" + label + "）：" + display_name);
    const std::string signed_attrs = catalog::build_signed_attributes(parsed.ctl, parsed.content_type_oid, algorithm);
    if (signed_attrs.empty()) {
        err = "生成目录签名属性失败";
        return false;
    }
    const std::string digest = hash_bytes(signed_attrs, algorithm);
    if (digest.size() != digest::byte_length(algorithm)) {
        err = "计算目录签名输入摘要失败";
        return false;
    }
    const std::string digest_hex = to_hex(digest);

    RemoteCertificate remote;
    std::string signature_hex;
    if (scan_policy_.strict_signing) {
        std::string meta = "{\"format\":\"cat\",\"algorithm\":\"" + algorithm + "\",\"signedAttrs\":\"" +
                           base64_encode(signed_attrs) + "\"";
        if (!source_sha256.empty()) {
            meta += ",\"sourceSha256\":[";
            for (size_t i = 0; i < source_sha256.size(); i++) {
                if (i > 0) meta += ",";
                meta += "\"" + source_sha256[i] + "\"";
            }
            meta += "]";
        }
        meta += "}";
        write(sign_log_prefix() + label + "，严格模式上传校验）：" + digest_hex.substr(0, 16) + "…");
        std::vector<std::string> signatures_hex;
        if (!api.sign_uploaded_file(path, meta, signatures_hex, remote, err)) return false;
        if (signatures_hex.size() != 1) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
        signature_hex = signatures_hex[0];
    } else {
        write(sign_log_prefix() + label + "）：" + digest_hex.substr(0, 16) + "…");
        if (!api.sign_digest(digest_hex, digest::api_name(algorithm), signature_hex, remote, err, file_sha256, "cat",
                             display_name)) {
            return false;
        }
    }
    if (!adopt_remote(remote, err)) return false;

    const std::string signature = bytes_from_hex(signature_hex);
    if (signature.empty()) {
        err = "云端返回的签名不是合法十六进制";
        return false;
    }

    CertificateBlob certificate;
    if (!load_certificate(certificate_pem_, certificate, err)) return false;
    std::vector<std::string> cat_chain_pems = chain_pem_;
    cat_chain_pems.insert(cat_chain_pems.end(), driver_cross_pems_.begin(), driver_cross_pems_.end());
    const std::vector<std::string> chain = load_certificate_chain(cat_chain_pems);

    if (options.self_check) {
        std::string verify_error;
        if (!verify_signature(certificate.der, signed_attrs, algorithm, signature, verify_error)) {
            err = verify_error;
            return false;
        }
        write("签名自检通过（" + label + "）");
    }

    const std::string timestamp_token = fetch_timestamp_token(signature);
    const std::string signed_catalog = catalog::build_signed(parsed, signed_attrs, certificate.der,
                                                             certificate.issuer_der, certificate.serial_der, chain,
                                                             algorithm, signature, timestamp_token, err);
    if (signed_catalog.empty()) return false;

    if (backup_output) backup_original(path);
    if (!write_file(path, signed_catalog, err)) return false;
    write("签名完成：" + display_name + "（" + label + "）");
    return true;
}

bool Signer::sign_cat_file(const std::string &path, const std::string &name, ApiClient &api, std::string &err) {
    std::string data;
    if (!read_file(path, data, err)) return false;
    std::vector<catalog::MemberDigest> members;
    if (!catalog::member_digests(data, members, err)) return false;

    // 客户端「生成 CAT」时记录了原始文件路径，优先按原始文件查杀；没有记录时只按目录里的 SHA-256 查记录
    std::vector<std::string> source_paths;
    auto found = options.cat_sources.find(path);
    if (found != options.cat_sources.end()) {
        source_paths = found->second;
    } else {
        const std::string lower = lower_ascii(path);
        for (const auto &item : options.cat_sources) {
            if (lower_ascii(item.first) == lower) {
                source_paths = item.second;
                break;
            }
        }
    }

    auto scan_log = [this](const std::string &message) { write(message); };
    std::vector<std::string> source_sha256;
    if (scan_policy_.required) {
        if (stage) stage(SignStage::Scan);
        if (!source_paths.empty()) {
            for (const std::string &source : source_paths) {
                if (!file_exists(source)) {
                    err = "目录的原始文件不存在：" + source;
                    return false;
                }
                std::string sha;
                if (!scan::ensure_clear(api, scan_policy_, source, scan_log, sha, err)) return false;
                source_sha256.push_back(to_lower(sha));
            }
            if (members.empty()) {
                err = "目录里没有可核对查杀的成员";
                return false;
            }
            std::vector<std::string> member_hashes;
            for (const auto &member : members) {
                if (member.algorithm != "sha256") {
                    err = "目录成员不是 SHA-256 摘要，无法核对原始文件查杀结果，请用「生成 CAT」重新生成目录";
                    return false;
                }
                member_hashes.push_back(to_lower(member.digest_hex));
            }
            std::sort(member_hashes.begin(), member_hashes.end());
            member_hashes.erase(std::unique(member_hashes.begin(), member_hashes.end()), member_hashes.end());
            std::vector<std::string> scanned = source_sha256;
            std::sort(scanned.begin(), scanned.end());
            scanned.erase(std::unique(scanned.begin(), scanned.end()), scanned.end());
            if (member_hashes != scanned) {
                err = "目录内容与记录的原始文件不一致，请重新生成 CAT：" + name;
                return false;
            }
            source_sha256 = scanned;
        } else {
            if (members.empty()) {
                err = "目录里没有可核对查杀的成员";
                return false;
            }
            for (const auto &member : members) {
                if (member.algorithm != "sha256") {
                    err = "目录成员不是 SHA-256 摘要，无法核对原始文件查杀结果，请用「生成 CAT」重新生成目录";
                    return false;
                }
                if (!scan::ensure_hash_clear(api, scan_policy_, to_lower(member.digest_hex), scan_log, err)) {
                    return false;
                }
                source_sha256.push_back(to_lower(member.digest_hex));
            }
            std::sort(source_sha256.begin(), source_sha256.end());
            source_sha256.erase(std::unique(source_sha256.begin(), source_sha256.end()), source_sha256.end());
        }
        if (stage) stage(SignStage::Sign);
    } else {
        bool all_sha256 = !members.empty();
        for (const auto &member : members) {
            if (member.algorithm != "sha256") all_sha256 = false;
        }
        if (all_sha256) {
            for (const auto &member : members) source_sha256.push_back(to_lower(member.digest_hex));
            std::sort(source_sha256.begin(), source_sha256.end());
            source_sha256.erase(std::unique(source_sha256.begin(), source_sha256.end()), source_sha256.end());
        }
    }

    std::string primary_sha = source_sha256.empty() ? std::string() : source_sha256.front();
    if (primary_sha.empty()) {
        std::string sha;
        std::string sha_error;
        if (scan::file_sha256(path, sha, sha_error)) primary_sha = sha;
    }
    return sign_catalog_file(path, name, data, source_sha256, primary_sha, api, true, err);
}

bool Signer::sign_deb_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                           ApiClient &api, std::string &err) {
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    const std::string algorithm = algorithms.front();
    const std::string label = digest::display_name(algorithm);
    if (algorithms.size() > 1) {
        write("DEB 签名仅支持单一算法，将使用 " + label + "，其他所选算法已忽略");
    }
    std::string file;
    if (!read_file(path, file, err)) return false;
    std::vector<linuxpkg::ArMember> members;
    if (!linuxpkg::ar_parse(file, members, err)) return false;
    const std::string signed_data = linuxpkg::deb_signed_data(members);
    if (signed_data.empty()) {
        err = "DEB 包里没有可签名的成员";
        return false;
    }

    std::string packet;
    if (!sign_openpgp_bytes(signed_data, 0, "deb", scan_policy_.strict_signing ? path : std::string(), file_sha256,
                            algorithm, api, packet, err)) {
        return false;
    }
    const std::string armor = pgp::armor_signature(packet);

    std::string rebuilt;
    if (!linuxpkg::deb_rebuild(members, armor, rebuilt, err)) return false;
    backup_original(path);
    if (!write_file(path, rebuilt, err)) return false;
    write("签名完成：" + name + "（OpenPGP / " + label + "，DEB _gpgorigin）");
    return true;
}

bool Signer::sign_rpm_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                           ApiClient &api, std::string &err) {
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    const std::string algorithm = algorithms.front();
    const std::string label = digest::display_name(algorithm);
    if (algorithms.size() > 1) {
        write("RPM 签名仅支持单一算法，将使用 " + label + "，其他所选算法已忽略");
    }
    std::string file;
    if (!read_file(path, file, err)) return false;
    linuxpkg::RpmPackage rpm;
    if (!linuxpkg::rpm_parse(file, rpm, err)) return false;

    std::string header_packet;
    std::string package_packet;
    if (scan_policy_.strict_signing) {
        if (openpgp_.fingerprint.empty() || openpgp_.key_id.empty()) {
            err = "当前凭据不是有效的 OpenPGP 凭据";
            return false;
        }
        const uint8_t hash_algo = pgp::hash_algo_id(algorithm);
        if (hash_algo == 0) {
            err = "OpenPGP 签名不支持的摘要算法：" + algorithm;
            return false;
        }
        const uint32_t created = static_cast<uint32_t>(std::time(nullptr));
        const std::string hashed = pgp::hashed_creation_time(created);
        const std::string unhashed = pgp::unhashed_issuer_key_id(openpgp_);
        const std::string trailer = pgp::signature_trailer(0, hashed, hash_algo);
        const std::string digest_header = hash_bytes(rpm.main_header + trailer, algorithm);
        const std::string digest_pkg = hash_bytes(rpm.main_header + rpm.payload + trailer, algorithm);
        const size_t digest_len = digest::byte_length(algorithm);
        if (digest_header.size() != digest_len || digest_pkg.size() != digest_len) {
            err = "计算 RPM 签名摘要失败";
            return false;
        }
        const std::string meta =
            "{\"format\":\"rpm\",\"algorithm\":\"" + algorithm +
            "\",\"openpgp\":{\"sigType\":0,\"hashAlgo\":" + std::to_string(static_cast<int>(hash_algo)) +
            ",\"hashedSubpackets\":\"" + base64_encode(hashed) + "\"}}";
        write(sign_log_prefix() + "OpenPGP / " + label + "，严格模式上传校验）：" + to_hex(digest_header).substr(0, 16) + "…");
        RemoteCertificate remote;
        std::vector<std::string> signatures_hex;
        if (!api.sign_uploaded_file(path, meta, signatures_hex, remote, err)) return false;
        if (signatures_hex.size() != 2) {
            err = "签名响应里的签名数量不正确";
            return false;
        }
        if (!adopt_remote(remote, err)) return false;
        const std::string digests[2] = {digest_header, digest_pkg};
        std::string packets[2];
        for (int i = 0; i < 2; i++) {
            const std::string signature = bytes_from_hex(signatures_hex[i]);
            if (signature.empty()) {
                err = "云端返回的签名不是合法十六进制";
                return false;
            }
            packets[i] = pgp::build_signature_packet(0, hashed, unhashed, digests[i], signature, hash_algo);
            if (packets[i].empty()) {
                err = "生成 OpenPGP 签名包失败";
                return false;
            }
        }
        header_packet = packets[0];
        package_packet = packets[1];
    } else {
        if (!sign_openpgp_bytes(rpm.main_header, 0, "rpm", std::string(), file_sha256, algorithm, api, header_packet,
                                err)) {
            return false;
        }
        if (!sign_openpgp_bytes(rpm.main_header + rpm.payload, 0, "rpm", std::string(), file_sha256, algorithm, api,
                                package_packet, err)) {
            return false;
        }
    }

    std::string rebuilt;
    if (!linuxpkg::rpm_rebuild(rpm, header_packet, package_packet, rebuilt, err)) return false;
    backup_original(path);
    if (!write_file(path, rebuilt, err)) return false;
    write("签名完成：" + name + "（OpenPGP / " + label + "，RPM RSAHEADER + PGP）");
    return true;
}

bool Signer::sign_appimage_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                                ApiClient &api, std::string &err) {
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    const std::string algorithm = algorithms.front();
    const std::string label = digest::display_name(algorithm);
    if (algorithms.size() > 1) {
        write("AppImage 签名仅支持单一算法，将使用 " + label + "，其他所选算法已忽略");
    }
    std::string file;
    if (!read_file(path, file, err)) return false;
    linuxpkg::ElfSections sections;
    if (!linuxpkg::appimage_locate(file, sections, err)) return false;
    const std::string digest_hex = linuxpkg::appimage_digest_hex(file, sections, algorithm);
    if (digest_hex.size() != digest::byte_length(algorithm) * 2) {
        err = "计算 AppImage 摘要失败";
        return false;
    }

    // AppImage 规范：对所选算法的十六进制字符串做文本模式的 OpenPGP 分离签名，Armor 后写入 .sha256_sig
    std::string packet;
    if (!sign_openpgp_bytes(digest_hex, 1, "appimage", scan_policy_.strict_signing ? path : std::string(), file_sha256,
                            algorithm, api, packet, err)) {
        return false;
    }
    const std::string armor = pgp::armor_signature(packet);

    std::string rebuilt;
    if (!linuxpkg::appimage_embed(file, sections, armor, openpgp_.public_key, rebuilt, err)) return false;
    backup_original(path);
    if (!write_file(path, rebuilt, err)) return false;
    write("签名完成：" + name + "（OpenPGP / " + label + "，AppImage .sha256_sig）");
    return true;
}

bool Signer::sign_flatpak_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                               ApiClient &api, std::string &err) {
    const std::vector<std::string> algorithms = effective_algorithms(options.algorithms);
    std::string file;
    if (!read_file(path, file, err)) return false;
    std::string commit;
    std::string to_checksum;
    if (!flatpak::inspect(file, commit, to_checksum, err)) return false;

    // Flatpak/OSTree 对 superblock 内 commit 对象的原始序列化字节做分离签名，写入 commitmeta 的 ostree.gpgsigs
    std::vector<std::string> packets;
    packets.reserve(algorithms.size());
    std::string labels;
    for (const std::string &algorithm : algorithms) {
        std::string packet;
        if (!sign_openpgp_bytes(commit, 0, "flatpak", scan_policy_.strict_signing ? path : std::string(), file_sha256,
                                algorithm, api, packet, err)) {
            return false;
        }
        packets.push_back(packet);
        if (!labels.empty()) labels += " + ";
        labels += digest::display_name(algorithm);
    }

    std::string out;
    if (!flatpak::embed_signatures(file, packets, openpgp_.public_key, out, err)) return false;
    backup_original(path);
    if (!write_file(path, out, err)) return false;
    write("签名完成：" + name + "（OpenPGP / " + labels + "，Flatpak commitmeta）");
    return true;
}

} // namespace cs
