#pragma once
// 本地配置：服务地址、API Key、签名/时间戳选项、界面语言与主题
#include <string>
#include <vector>

namespace cs {

struct BuiltinTsa {
    const char *name;
    const char *url;
    bool allow_time = false;
};

/** 界面里可选的内置时间戳服务（默认第一项 DigiCert） */
const std::vector<BuiltinTsa> &builtin_tsa();
/** 按名字找内置服务；找不到返回 nullptr */
const BuiltinTsa *find_builtin_tsa(const std::string &name);

/** 本机保存的 Key：平台只存哈希，换发前拿不回明文，所以本地必须留一份 */
struct LocalKey {
    /** 平台上的 Key id */
    std::string id;
    std::string name;
    /** csk_ 开头的前 12 位，用来核对本地明文与平台记录 */
    std::string prefix;
    std::string credential_id;
    std::string credential_label;
    /** 属于哪个平台，切换服务器时不会串 */
    std::string server;
    std::string plaintext;
    long long created_at = 0;
};

struct CustomTsa {
    std::string name;
    std::string url;
    bool allow_time = false;
};

struct Settings {
    bool local_mode = false;
    std::vector<std::string> disabled_certs;
    std::vector<CustomTsa> custom_tsa;
    /** 平台地址；首次使用由用户在登录页填写 */
    std::string server;
    std::string api_key;
    /** 内置时间戳服务的名字，界面下拉框用，默认 DigiCert */
    std::string tsa_name = "DigiCert";
    /** 自定义时间戳地址；非空时优先于 tsa_name（环境变量或旧配置） */
    std::string tsa_url;
    /** 勾选后通过 Worker /v1/timestamp 代理获取时间戳（等价于旧版 tsa_url=worker） */
    bool tsa_proxy = false;
    /** 测试时间戳的指定时间（YYYY-MM-DD HH:mm:ss） */
    std::string tsa_custom_time;
    /** 多选摘要算法：sha1 / sha256 / sha384 / sha512，默认只用 sha256 */
    std::vector<std::string> algorithms{"sha256"};
    bool timestamp = true;
    bool backup = false;
    /** 侧边栏是否折叠（新界面默认收起） */
    bool sidebar_collapsed = true;
    /** 签名页的「跳过已有签名」，默认勾选 */
    bool skip_signed = true;
    /** 生成分离式签名（<文件>.p7s / .sig / .cat），不修改原文件 */
    bool detached = false;
    /** 分离式签名输出格式（可多选）：p7s = CMS，sig = OpenPGP，cat = 目录 */
    bool detach_p7s = true;
    bool detach_sig = false;
    bool detach_cat = false;
    /** 驱动交叉签名：内置 Microsoft 驱动交叉证书（仅驱动交叉 CA 签发的证书可用） */
    bool driver_cross = false;
    /** 无视证书签名类型限制：允许添加任意受支持后缀（可能产生无效签名） */
    bool ignore_usage = false;
    bool allow_expired_selection = false;
    /** 记住登录密码（仅勾选时才把密码写入本机配置） */
    bool remember_password = false;
    std::string password;
    /** zh | en；空 = 跟随系统语言 */
    std::string lang;
    /** auto | dark | light */
    std::string theme = "auto";
    /** 主题预设：minimal | executive | tech | gold | cute | glass */
    std::string theme_preset = "minimal";
    /** 界面字体：sarasa（更纱黑体，默认）| maple（Maple Mono CN）| system（系统默认） */
    std::string font_family = "sarasa";
    /** 透明（毛玻璃）模式；开启后窗口与卡片半透明，可选自定义背景图片 */
    bool transparent_mode = false;
    /** 自定义背景图片绝对路径；空 = 不设置 */
    std::string background_image;
    /** 上次登录的用户名（只用于显示） */
    std::string username;
    /** 上次使用的 Key 名称（只用于显示） */
    std::string key_name;
    /** /api/client 会话，用来实时拉取平台上的 Key；过期后需要重新登录 */
    std::string session_token;
    long long session_expires = 0;
    /** 本机保存的明文 Key（可能跨多个平台，按 server + id 区分） */
    std::vector<LocalKey> local_keys;
};

/** 真正要请求的时间戳地址：Worker 代理 > 自定义 tsa_url > 内置 tsa_name > DigiCert */
std::string effective_tsa(const Settings &settings);

/** 读配置；文件不存在不算错误，环境变量优先于文件 */
bool load_settings(Settings &out, std::string &err);
bool save_settings(const Settings &settings, std::string &err);

} // namespace cs
