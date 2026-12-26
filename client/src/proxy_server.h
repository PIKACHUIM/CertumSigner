#pragma once
// 代理签名服务端：在本机开 HTTPS 端口，供 Worker 通过 X25519 + HMAC 鉴权调用实体智能卡签名。
#include <string>

namespace cs {

struct RemoteCertificate;

// 仅按完整 SHA-256 选择当前用户的个人证书，空摘要只读取证书链。
bool personal_certificate(const std::string &fingerprint, RemoteCertificate &out, std::string &err,
                          const std::string &algorithm = {}, const std::string &digest_hex = {},
                          std::string *signature_hex = nullptr, bool allow_expired = false);

struct ProxyIdentity {
    std::string private_key;  // 32 字节 X25519 私钥
    std::string public_key;   // 32 字节 X25519 公钥
    std::string public_key_base64url;
};

struct ProxyServerOptions {
    std::string bind = "0.0.0.0";
    int port = 8443;
    /** 智能卡证书选择器：SHA-256（忽略分隔符/大小写）或序列号十六进制；留空且仅一张可用证书时自动选择 */
    std::string cert_filter;
    /** TLS 证书与私钥；留空使用配置目录下的自动生成自签证书 */
    std::string tls_cert_path;
    std::string tls_key_path;
};

/** 读取或首次生成持久化的 X25519 身份（私钥保存在配置目录 proxy_x25519.key） */
bool proxy_load_or_create_identity(ProxyIdentity &out, std::string &err);

/** 启动代理签名服务并阻塞运行；启动失败返回 1 并设置 err */
int run_proxy_server(const ProxyServerOptions &options, std::string &err);

} // namespace cs
