#pragma once
// 统一的文件签名校验入口：CLI 与 Windows GUI 共用，按扩展名选择校验方式。
#include <string>

namespace cs {

struct VerifyResult {
    bool valid = false;
    /** 0 = 有效，1 = 无效/错误，2 = 需要外部工具或当前平台不支持 */
    int code = 1;
    std::string message;
};

/** 校验文件或分离式签名；path 可以是 .p7s/.sig 或原始文件，sig_path 可显式指定分离式签名 */
VerifyResult verify_file(const std::string &path, const std::string &sig_path = std::string());

} // namespace cs
