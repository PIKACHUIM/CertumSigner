#pragma once
// 签名流程编排：摘要 → 病毒查杀 → 云端签名 → PKCS#7 → 写入 PE
#include "api.h"

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace cs {

struct SignOptions {
    std::string server;
    std::string api_key;
    std::string local_cert;
    bool test_time = false;
    /** 可多选：sha1 / sha256 / sha384 / sha512，默认只用 sha256；每选中一种就多一个签名 */
    std::vector<std::string> algorithms{"sha256"};
    std::string tsa_url = "http://time.certum.pl/";
    bool timestamp = true;
    bool backup = false;
    /** 文件已经带签名时直接跳过（图形界面的签名页默认勾选；命令行默认不跳过） */
    bool skip_signed = false;
    bool self_check = true;
    /** 为任意文件生成分离式签名，而不是原地嵌入；输出格式可多选 */
    bool detached = false;
    bool detach_p7s = false;
    bool detach_sig = false;
    bool detach_cat = false;
    /** 客户端生成的 .cat 对应的原始文件路径（用于严格模式下查杀原文件） */
    std::map<std::string, std::vector<std::string>> cat_sources;
    /** 驱动交叉签名：在 PE / .cat 的证书链里内置对应 Microsoft 交叉证书 */
    bool driver_cross = false;
    /** 无视证书签名类型限制（客户端设置勾选时透传给 Worker） */
    bool ignore_usage = false;
    /** 允许用已过期的本地证书签名（时间戳与信任状态由验证方判断） */
    bool allow_expired = false;

    bool wants(const std::string &algorithm) const;
};

/** 实际要用的算法列表：去重、只留受支持的，空的话回落到 sha256 */
std::vector<std::string> effective_algorithms(const std::vector<std::string> &algorithms);

using LogFn = std::function<void(const std::string &)>;

/** 单个文件的处理阶段：界面用它显示「病毒查杀中…」这类中间状态 */
enum class SignStage { Scan, Sign };

class Signer {
public:
    SignOptions options;
    LogFn log;
    std::function<void(SignStage)> stage;

    /** 拉取并缓存签名证书（每次运行一次即可） */
    bool prepare(std::string &err);
    /** 返回值 true 表示这个文件处理成功（包含“已有签名，按要求跳过”）；skipped 用来区分 */
    bool sign_file(const std::string &path, std::string &err, bool *skipped = nullptr);

    const std::string &certificate_subject() const { return subject_; }
    const std::string &certificate_fingerprint() const { return fingerprint_; }
    const std::string &card_serial() const { return card_serial_; }
    const std::string &credential_kind() const { return kind_; }
    const std::string &credential_usage() const { return usage_; }
    const ScanPolicy &scan_policy() const { return scan_policy_; }

private:
    std::string sign_log_prefix() const {
        return options.local_cert.empty() ? "请求云端签名（" : "本地签名（";
    }
    void write(const std::string &message) const {
        if (log) log(message);
    }
    bool adopt_certificate(const std::string &pem, const std::vector<std::string> &chain,
                           const std::string &serial, std::string &err);
    bool adopt_remote(const RemoteCertificate &remote, std::string &err);
    bool request_signature(const std::string &format, const std::string &meta_json, const std::string &upload_path,
                           const std::string &digest_hex, const std::string &file_sha256, ApiClient &api,
                           std::string &signature_hex, std::string &err);
    void backup_original(const std::string &path);
    std::string fetch_timestamp_token(const std::string &signature);
    bool sign_pe_file(const std::string &path, const std::string &name, const std::string &format,
                      const std::vector<std::string> &requested_algorithms, const std::string &file_sha256,
                      ApiClient &api, std::string &err);
    bool sign_jar_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                       ApiClient &api, std::string &err);
    bool sign_apk_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                       ApiClient &api, std::string &err);
    bool sign_pdf_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                       ApiClient &api, std::string &err);
    bool sign_detached_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                            ApiClient &api, std::string &err);
    bool sign_ko_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                      ApiClient &api, std::string &err);
    bool sign_ooxml_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                         ApiClient &api, std::string &err);
    bool sign_cat_file(const std::string &path, const std::string &name, ApiClient &api, std::string &err);
    bool sign_catalog_file(const std::string &path, const std::string &display_name, const std::string &cat_data,
                           const std::vector<std::string> &source_sha256, const std::string &file_sha256,
                           ApiClient &api, bool backup_output, std::string &err);
    bool sign_deb_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                       ApiClient &api, std::string &err);
    bool sign_rpm_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                       ApiClient &api, std::string &err);
    bool sign_appimage_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                            ApiClient &api, std::string &err);
    bool sign_flatpak_file(const std::string &path, const std::string &name, const std::string &file_sha256,
                           ApiClient &api, std::string &err);
    bool sign_openpgp_bytes(const std::string &data, uint8_t sig_type, const std::string &format,
                            const std::string &upload_path, const std::string &file_sha256,
                            const std::string &algorithm, ApiClient &api, std::string &signature_packet,
                            std::string &err);

    std::string certificate_pem_;
    std::vector<std::string> chain_pem_;
    /** 驱动交叉签名时追加到 PE / .cat 证书链末尾的交叉证书与 Microsoft 根 */
    std::vector<std::string> driver_cross_pems_;
    std::string subject_;
    std::string fingerprint_;
    std::string card_serial_;
    std::string kind_ = "certum";
    std::string usage_ = "code";
    OpenPgpIdentity openpgp_;
    ScanPolicy scan_policy_;
};

} // namespace cs
