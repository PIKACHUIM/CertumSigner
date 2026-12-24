#pragma once
// C ABI 导出：供 nsgo 图形界面（Go）调用现有 C++ 核心。
// 所有字符串均为 UTF-8；返回的 char* 由 cs_free 释放。
#ifdef _WIN32
#define CS_CAPI_EXPORT __declspec(dllexport)
#else
#define CS_CAPI_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** 库版本号，静态字符串 */
CS_CAPI_EXPORT const char *cs_version(void);

/**
 * 同步命令入口：command 为命令名，payload 为 JSON 对象（可为空串或 "{}"）。
 * 返回 JSON 对象字符串。耗时/联网操作（登录、同步、新建/换发/删除 Key、签名）
 * 在后台线程执行，本函数立即返回，结果通过 cs_snapshot 读取。
 */
CS_CAPI_EXPORT char *cs_call(const char *command, const char *payload);

/** 读取当前完整状态与待处理事件：{"events":[...],"state":{...}}，并清空事件队列 */
CS_CAPI_EXPORT char *cs_snapshot(void);

/** 释放 cs_call / cs_snapshot 返回的字符串 */
CS_CAPI_EXPORT void cs_free(char *ptr);

/** 覆盖配置目录（在 cs_call("init") 之前调用；空串恢复默认） */
CS_CAPI_EXPORT void cs_set_config_dir(const char *dir);

#ifdef __cplusplus
}
#endif
