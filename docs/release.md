# 发布与版本

| 触发 | 结果 |
| --- | --- |
| 推 `v*` tag（如 `v1.0`） | 构建 8 个产物，发布带版本号的正式 Release，并设为 Latest |
| `client/src/**`、`client/CMakeLists.txt` 或 `LICENSE` 合进 `main` | 自动构建并刷新 [`beta`](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta) 预发布（不算 Latest） |
| Actions 里手动运行 `Release` | 用输入的 tag 名发布正式版 |

```bash
git tag v1.0 && git push origin v1.0        # 发正式版
```

早期的滚动 `latest` release 已下线：主页与 README 里的 `/releases/latest` 会自动跟随最新正式版，`beta` 是预发布，不会顶掉它。构建流程在 `.github/workflows/build-clients.yml`（可复用），发布入口分别是 `release.yml` 与 `beta.yml`。

## Windows 产物签名

`v1.3` 起，Windows 的 `certumsigner.exe` 在发布前会用 **Finnox Tech Ltd** 的 Certum 云签名证书签一遍：CI 里跑本项目自己的 CLI（`certumsigner sign`），把摘要发给平台，再由 Certum 云端 HSM 返回签名，私钥不落地。这需要两个仓库 Secret：

| Secret | 内容 |
| --- | --- |
| `CERTUM_SIGNER_SERVER` | 平台地址，例如 `https://certum.524228.xyz` |
| `CERTUM_SIGNER_API_KEY` | 绑定 Finnox 证书的 `csk_…` Key |

配置顺序：后台「用户 → 分配证书」把 Finnox 证书分给签名账号 → 用客户端新建一把绑定该证书的 Key → 把地址与 Key 存进 Secrets。缺 Secret 时 beta 只告警不签名，打 `v*` tag 发正式版会直接失败（避免发出未签名产物）。

签名由 x64 的 CLI 统一完成，arm64 的 exe 也不需要跑起来；签完立刻用 `WinVerifyTrust` 校验，不通过就中断发布。
