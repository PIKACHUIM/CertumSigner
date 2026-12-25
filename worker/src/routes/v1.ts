/**
 * 对外签名 API。
 *
 *   POST /v1/sign              { hash | hashes, algorithm, encoding, file? }
 *   GET  /v1/certificate       签名证书 + 可选证书链
 *   GET  /v1/whoami            当前 Key 的身份与额度
 *   POST /v1/timestamp         RFC3161 时间戳代理（客户端出网被拦时走这里）
 *   GET  /v1/scan/policy       当前证书的病毒查杀策略
 *   GET  /v1/scan/check        按原始文件 SHA-256 查扫描结果
 *   POST /v1/scan/upload       上传文件到查杀服务（自动模式 / 手动上传都走这里）
 *   GET  /v1/scan/analysis/:id 轮询查杀任务
 *
 * 鉴权：Authorization: Bearer csk_xxx（也接受 X-Api-Key，方便一些 CI 插件）。
 */
import { Hono } from "hono";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import type { ApiKeyRecord, ArtifactFormat, CredentialRecord, Env, SignAlgorithm, SignLogRecord } from "../types";
import { CertumError } from "../certum/errors";
import { base64Decode, pemToDer } from "../lib/pem";
import { normalizeHex, randomId, sha256Hex, toHex } from "../lib/encoding";
import { bumpDailyUsage, bumpUserDailyUsage, getDailyUsage, getUserDailyUsage, getUserTotalUsage, touchApiKey, verifyApiKey } from "../store/keys";
import {
  bumpCredentialDailyUsage,
  bumpCredentialTotalUsage,
  getCredential,
  getCredentialDailyUsage,
  getCredentialTotalUsage,
} from "../store/credentials";
import { assignmentIssue } from "../lib/assignment";
import { quotaReached } from "../lib/quota";
import { takeRateLimit } from "../lib/ratelimit";
import { getUser } from "../store/users";
import { readStats, recordSign } from "../store/stats";
import { readConfig } from "../store/config.ts";
import type { RuntimeConfig } from "../store/config.ts";
import {
  SCAN_BUFFER_LIMIT_BYTES,
  SCAN_MAX_BYTES,
  ScanError,
  evaluateVerdict,
  isScanConfigured,
  lookupVerdict,
  pollScanAnalysis,
  readScanSettings,
  scanPolicyOf,
  registerAnalysis,
  scanRequired,
  effectiveScanPolicy,
  scanUploadLimitBytes,
  uploadForScan,
  uploadStreamForScan,
  virustotalUploadUrl,
} from "../scan";
import { SigningVerifyError, resolveCatalogScanTargets, verifyUploadedArtifact, type UploadMeta } from "../signing/index.ts";
import {
  assertUsageForFormat,
  normalizeArtifactFormat,
  resolveIdentity,
  serializeIdentity,
  signDigestsWithCredential,
} from "../signing/identity.ts";
import {
  credentialDirectUpload,
  credentialKind,
  credentialStrictSigning,
  credentialUsage,
  credentialUsages,
} from "../store/credentials.ts";

export type AppEnv = {
  Bindings: Env;
  Variables: { apiKey: ApiKeyRecord; credential: CredentialRecord };
};

const MAX_DIGESTS = 16;

/**
 * 统一检查 Key 每日、用户每日/累计、凭据每日/累计配额。
 * 返回错误文案表示已超限；null 表示可以继续签名。
 */
async function quotaError(
  env: Env,
  key: ApiKeyRecord,
  credential: CredentialRecord,
  count: number,
): Promise<string | null> {
  if (key.dailyQuota > 0) {
    const used = await getDailyUsage(env, key.id);
    if (quotaReached(used, key.dailyQuota, count)) {
      return `已超出今日限额（${used}/${key.dailyQuota}）`;
    }
  }
  const keyTotalQuota = key.totalQuota ?? 0;
  if (keyTotalQuota > 0) {
    const usedTotal = key.totalSigns ?? 0;
    if (quotaReached(usedTotal, keyTotalQuota, count)) {
      return `已超出 Key 总限额（${usedTotal}/${keyTotalQuota}），请联系管理员调整`;
    }
  }
  // 用户级额度：该用户名下所有 Key 共用当日额度与总限额，0 = 不限
  if (key.userId) {
    const owner = await getUser(env, key.userId);
    if (owner) {
      const usedToday = await getUserDailyUsage(env, key.userId);
      if (quotaReached(usedToday, owner.dailyQuota, count)) {
        return `已超出账号今日限额（${usedToday}/${owner.dailyQuota}）`;
      }
      // 总限额按名下所有 Key 的累计签名数算，管理员「重置总用量」后从基准重新计。
      // 没设总限额的账号直接跳过，省掉一次「列出全部 Key」的开销。
      if (owner.totalQuota && owner.totalQuota > 0) {
        const usedTotal = await getUserTotalUsage(env, key.userId, owner.totalUsedBase ?? 0);
        if (quotaReached(usedTotal, owner.totalQuota, count)) {
          return `已超出账号总限额（${usedTotal}/${owner.totalQuota}），请联系管理员调整`;
        }
      }
    }
  }
  // 凭据级额度：同一套证书下的所有 Key 共用
  const credDailyQuota = credential.dailyQuota ?? 0;
  if (credDailyQuota > 0) {
    const used = await getCredentialDailyUsage(env, credential.id);
    if (quotaReached(used, credDailyQuota, count)) {
      return `已超出证书今日限额（${used}/${credDailyQuota}）`;
    }
  }
  const credTotalQuota = credential.totalQuota ?? 0;
  if (credTotalQuota > 0) {
    const used = await getCredentialTotalUsage(env, credential.id);
    if (quotaReached(used, credTotalQuota, count)) {
      return `已超出证书总限额（${used}/${credTotalQuota}），请联系管理员调整`;
    }
  }
  return null;
}

export const v1 = new Hono<AppEnv>();

function jsonError(c: Context<AppEnv>, status: number, code: string, message: string) {
  return c.json({ ok: false, error: { code, message } }, status as ContentfulStatusCode);
}

/** 查杀接口的统一错误出口；非 ScanError 继续往上抛 */
function scanFailure(c: Context<AppEnv>, error: unknown): Response {
  if (error instanceof ScanError) {
    return c.json({ ok: false, error: { code: error.code, message: error.message } }, error.status as ContentfulStatusCode);
  }
  throw error;
}

function uploadFileName(raw: string | undefined, sha256: string): string {
  const base = (raw ?? "")
    .split(/[\\/]/)
    .pop()
    ?.replace(/[\u0000-\u001f]/g, "")
    .trim();
  return base ? base.slice(0, 120) : `${sha256}.bin`;
}

/** 提取并校验 Key */
v1.use("*", async (c, next) => {
  if (c.req.method === "OPTIONS") return next();

  const header = c.req.header("authorization") ?? "";
  const bearer = /^Bearer\s+(.+)$/i.exec(header)?.[1]?.trim();
  const raw = bearer || c.req.header("x-api-key")?.trim() || "";
  if (!raw) {
    return c.json({ ok: false, error: { code: "unauthorized", message: "缺少 API Key（Authorization: Bearer csk_…）" } }, 401);
  }

  const record = await verifyApiKey(c.env, raw);
  if (!record) {
    return c.json({ ok: false, error: { code: "unauthorized", message: "API Key 无效、已停用或已过期" } }, 401);
  }

  // 每把 Key 绑定一套 Certum 凭据，没有兜底
  const credential = await getCredential(c.env, record.credentialId);
  if (!credential) {
    return c.json(
      { ok: false, error: { code: "credential_missing", message: "该 Key 没有绑定可用的 Certum 凭据，请联系管理员" } },
      403,
    );
  }
  if (!credential.enabled) {
    return c.json(
      { ok: false, error: { code: "credential_disabled", message: `凭据「${credential.label}」已停用` } },
      403,
    );
  }

  // Key 绑的证书必须仍分配给 Key 的主人：后台撤销分配后，旧 Key 不能继续用这套证书签名
  if (record.userId) {
    const owner = await getUser(c.env, record.userId);
    const issue = assignmentIssue(owner, record.credentialId, credential.label);
    if (issue) return c.json({ ok: false, error: issue }, 403);
  }

  c.set("apiKey", record);
  c.set("credential", credential);
  await next();
});

interface SignBody {
  hash?: string;
  hashes?: string[];
  algorithm?: string;
  encoding?: string;
  /** 声明签名格式（新版客户端传），旧客户端不传时按已绑定证书用途做兼容处理 */
  format?: string;
  /** 原始文件信息：开启病毒查杀的证书必须携带 sha256 */
  file?: { sha256?: string; name?: string; size?: number };
  /** 无视证书用途限制（用户明确在客户端勾选） */
  ignoreUsage?: boolean;
}

function normalizeSha256(raw: unknown): string {
  const value = typeof raw === "string" ? normalizeHex(raw) : "";
  return /^[0-9a-f]{64}$/.test(value) ? value : "";
}

function logFileName(raw: unknown): string | undefined {
  const name = typeof raw === "string" ? raw.trim() : "";
  return name ? name.slice(0, 120) : undefined;
}

function manualScanUrl(config: RuntimeConfig, requestUrl: string): string {
  const base = config.publicBaseUrl || new URL(requestUrl).origin;
  return `${base.replace(/\/+$/, "")}/user/scan`;
}

function normalizeAlgorithm(raw: string | undefined): SignAlgorithm {
  const value = (raw ?? "sha256").toLowerCase().replace(/[-_]/g, "");
  if (value === "sha1") return "sha1";
  if (value === "sha256") return "sha256";
  if (value === "sha384") return "sha384";
  if (value === "sha512") return "sha512";
  throw new CertumError("bad_algorithm", `不支持的摘要算法: ${raw}（支持 sha1 / sha256 / sha384 / sha512）`, 400);
}

const DIGEST_HEX_LENGTH: Record<SignAlgorithm, number> = { sha1: 40, sha256: 64, sha384: 96, sha512: 128 };

/** 记日志用：算法非法时退回 sha256，别让日志本身抛错 */
function safeAlgorithm(raw: string | undefined): SignAlgorithm {
  try {
    return normalizeAlgorithm(raw);
  } catch {
    return "sha256";
  }
}

function normalizeDigests(input: string[], encoding: string, algorithm: SignAlgorithm): string[] {
  const expected = DIGEST_HEX_LENGTH[algorithm];
  return input.map((item, index) => {
    const trimmed = item.trim();
    if (!trimmed) throw new CertumError("bad_hash", `第 ${index + 1} 个摘要为空`, 400);

    let hex: string;
    if (encoding === "base64") {
      try {
        hex = toHex(base64Decode(trimmed));
      } catch {
        throw new CertumError("bad_hash", `第 ${index + 1} 个摘要不是合法 base64`, 400);
      }
    } else {
      hex = normalizeHex(trimmed);
    }

    if (hex.length !== expected) {
      throw new CertumError(
        "bad_hash",
        `第 ${index + 1} 个摘要长度 ${hex.length}，${algorithm.toUpperCase()} 要求 ${expected} 位十六进制`,
        400,
      );
    }
    return hex;
  });
}

v1.post("/sign", async (c) => {
  const started = Date.now();
  const key = c.get("apiKey") as ApiKeyRecord;
  const credential = c.get("credential") as CredentialRecord;

  let body: SignBody;
  try {
    body = (await c.req.json()) as SignBody;
  } catch {
    return jsonError(c, 400, "bad_json", "请求体必须是 JSON");
  }

  try {
    const algorithm = normalizeAlgorithm(body.algorithm);
    const encoding = (body.encoding ?? "hex").toLowerCase();
    if (encoding !== "hex" && encoding !== "base64") {
      return jsonError(c, 400, "bad_encoding", "encoding 只能是 hex 或 base64");
    }

    const rawList = body.hashes ?? (body.hash ? [body.hash] : []);
    if (!Array.isArray(rawList) || rawList.length === 0) {
      return jsonError(c, 400, "bad_request", "缺少 hash（或 hashes 数组）");
    }
    if (rawList.length > MAX_DIGESTS) {
      return jsonError(c, 400, "too_many", `一次最多 ${MAX_DIGESTS} 个摘要`);
    }

    const digests = normalizeDigests(rawList, encoding, algorithm);
    let declaredFormat: ArtifactFormat | undefined;
    if (typeof body.format === "string" && body.format.trim()) {
      declaredFormat = normalizeArtifactFormat(body.format);
      assertUsageForFormat(credential, declaredFormat, { ignoreUsage: body.ignoreUsage === true });
    }

    // 证书级病毒查杀：off 不校验；manual / auto 都要求先有扫描结果
    const config = await readConfig(c.env);
    if (credentialStrictSigning(credential)) {
      return jsonError(
        c,
        403,
        "artifact_binding_required",
        "服务端已启用严格签名模式：不接受只带摘要的签名请求，请升级客户端并通过 /v1/sign/file 上传完整待签文件",
      );
    }
    const scanSettings = readScanSettings(config);
    const policy = scanPolicyOf(credential);
    let scanMeta: { sha256: string; risk: number; provider: string } | undefined;
    if (policy.mode !== "off") {
      if (!isScanConfigured(scanSettings)) {
        return jsonError(
          c,
          503,
          "scan_not_configured",
          "该证书要求病毒查杀，但管理员还没有在系统设置里配置查杀 API Key",
        );
      }

      const sha256 = normalizeSha256(body.file?.sha256);
      if (!sha256) {
        return jsonError(
          c,
          400,
          "scan_proof_required",
          "该证书要求病毒查杀，签名请求必须携带 file.sha256（原始文件 SHA-256），请升级客户端",
        );
      }

      const verdict = await lookupVerdict(c.env, scanSettings, sha256);
      if (!verdict) {
        const uploadUrl = manualScanUrl(config, c.req.url);
        return c.json(
          {
            ok: false,
            error: {
              code: "scan_required",
              message:
                policy.mode === "auto"
                  ? "文件尚未通过病毒查杀，客户端应自动上传扫描；也可以打开手动上传页"
                  : `文件尚未通过病毒查杀，请先打开 ${uploadUrl} 手动上传扫描，或运行 certumsigner scan <文件> 后再签名`,
            },
            scan: {
              policy,
              sha256,
              provider: scanSettings.provider,
              uploadMode: policy.mode,
              manualUrl: uploadUrl,
            },
          },
          409,
        );
      }

      const { risk, allowed } = evaluateVerdict(verdict, policy.maxRisk);
      if (!allowed) {
        return c.json(
          {
            ok: false,
            error: {
              code: "scan_risk_too_high",
              message: `病毒查杀未通过：风险等级 ${risk}（报毒 ${verdict.malicious} + 可疑 ${verdict.suspicious}），超过允许的 ${policy.maxRisk}`,
            },
            scan: { policy, verdict, risk, maxRisk: policy.maxRisk, allowed: false },
          },
          403,
        );
      }
      scanMeta = { sha256, risk, provider: scanSettings.provider };
    }

    const limited = await quotaError(c.env, key, credential, digests.length);
    if (limited) return jsonError(c, 429, "quota_exceeded", limited);

    const { signatures, identity } = await signDigestsWithCredential(c.env, credential, digests, algorithm);
    const duration = Date.now() - started;

    const log: SignLogRecord = {
      id: randomId(),
      at: started,
      keyId: key.id,
      keyName: key.name,
      algorithm,
      digestPrefix: digests[0]!.slice(0, 16),
      count: digests.length,
      ok: true,
      durationMs: duration,
      ip: c.req.header("cf-connecting-ip") ?? "unknown",
      userAgent: (c.req.header("user-agent") ?? "").slice(0, 120),
      userId: key.userId,
      credentialId: credential.id,
      credentialKind: credentialKind(credential),
      credentialUsage: credentialUsage(credential),
      binding: "declared",
      ...(declaredFormat ? { format: declaredFormat } : {}),
      ...(logFileName(body.file?.name) ? { fileName: logFileName(body.file?.name) } : {}),
      ...(scanMeta
        ? { scanSha256: scanMeta.sha256, scanRisk: scanMeta.risk, scanProvider: scanMeta.provider }
        : {}),
    };

    c.executionCtx.waitUntil(
      (async () => {
        await recordSign(c.env, { record: log, algorithm, ok: true, count: digests.length });
        await touchApiKey(c.env, key, digests.length);
        await bumpDailyUsage(c.env, key.id, digests.length);
        if (key.userId) await bumpUserDailyUsage(c.env, key.userId, digests.length);
        await bumpCredentialDailyUsage(c.env, credential.id, digests.length);
        await bumpCredentialTotalUsage(c.env, credential.id, digests.length);
      })(),
    );

    const serialized = serializeIdentity(identity);
    return c.json({
      ok: true,
      algorithm,
      signatures: signatures.map((sig) => sig.toLowerCase()),
      ...serialized,
      meta: {
        keyId: key.id,
        keyName: key.name,
        credentialId: credential.id,
        credentialLabel: credential.label,
        count: digests.length,
        durationMs: duration,
        requestId: log.id,
      },
    });
  } catch (error) {
    const duration = Date.now() - started;
    const certumError = error instanceof CertumError ? error : null;
    const scanError = error instanceof ScanError ? error : null;
    const verifyError = error instanceof SigningVerifyError ? error : null;
    const status = verifyError?.status ?? certumError?.status ?? scanError?.status ?? 500;
    const code = verifyError?.code ?? certumError?.code ?? scanError?.code ?? "internal_error";
    const message = verifyError?.message ?? certumError?.message ?? scanError?.message ?? `内部错误：${String(error)}`;

    const log: SignLogRecord = {
      id: randomId(),
      at: started,
      keyId: key.id,
      keyName: key.name,
      algorithm: safeAlgorithm(body.algorithm),
      digestPrefix: (body.hash ?? body.hashes?.[0] ?? "").slice(0, 16),
      count: body.hashes?.length ?? (body.hash ? 1 : 0),
      ok: false,
      durationMs: duration,
      ip: c.req.header("cf-connecting-ip") ?? "unknown",
      userAgent: (c.req.header("user-agent") ?? "").slice(0, 120),
      error: `${code}: ${message}`.slice(0, 240),
      userId: key.userId,
      credentialId: credential.id,
      ...(logFileName(body.file?.name) ? { fileName: logFileName(body.file?.name) } : {}),
    };
    c.executionCtx.waitUntil(recordSign(c.env, { record: log, algorithm: log.algorithm, ok: false, count: 0 }));

    return c.json({ ok: false, error: { code, message } }, status as ContentfulStatusCode);
  }
});

/**
 * 严格模式签名：multipart/form-data，包含 file（原始待签文件）与 meta（JSON）。
 * 服务端从上传字节重算整文件 SHA-256 并强制查杀，再按格式重算摘要核对后才请求云端签名；
 * 文件仅在本次请求内存中处理，不持久化。
 */
v1.post("/sign/file", async (c) => {
  const started = Date.now();
  const key = c.get("apiKey") as ApiKeyRecord;
  const credential = c.get("credential") as CredentialRecord;
  const config = await readConfig(c.env);
  const settings = readScanSettings(config);
  const strict = credentialStrictSigning(credential);
  const policy = effectiveScanPolicy(credential);
  let format: ArtifactFormat | undefined;
  let algorithm: SignAlgorithm = "sha256";
  let digestPrefix = "";
  let count = 0;
  let fileName: string | undefined;

  try {
    const maxBytes = scanUploadLimitBytes(settings);
    const declaredRaw = c.req.header("content-length");
    const declared = declaredRaw ? Number(declaredRaw) : 0;
    if (Number.isFinite(declared) && declared > maxBytes + 2 * 1024 * 1024) {
      return jsonError(c, 413, "file_too_large", `上传内容超过单文件上限 ${settings.maxUploadMb} MB`);
    }

    let form: FormData;
    try {
      form = await c.req.formData();
    } catch {
      return jsonError(c, 400, "bad_multipart", "请求必须是 multipart/form-data（file + meta）");
    }
    const filePart = form.get("file");
    const metaPart = form.get("meta");
    if (filePart === null || typeof filePart === "string") {
      throw new SigningVerifyError("bad_request", "缺少上传文件 file");
    }
    const blob = filePart as Blob;
    fileName = logFileName((filePart as { name?: unknown }).name);
    if (blob.size <= 0) throw new SigningVerifyError("bad_request", "上传文件为空");
    if (blob.size > maxBytes) {
      return jsonError(c, 413, "file_too_large", `文件 ${(blob.size / 1048576).toFixed(1)} MB 超过单文件上限 ${settings.maxUploadMb} MB`);
    }
    if (typeof metaPart !== "string" || !metaPart.trim()) {
      throw new SigningVerifyError("bad_request", "缺少 meta（JSON 字符串）");
    }
    let meta: UploadMeta;
    try {
      meta = JSON.parse(metaPart) as UploadMeta;
    } catch {
      throw new SigningVerifyError("bad_request", "meta 不是合法 JSON");
    }
    if (meta && typeof meta === "object" && typeof (meta as { format?: unknown }).format === "string") {
      format = normalizeArtifactFormat((meta as { format: string }).format);
      assertUsageForFormat(credential, format, {
        ignoreUsage: (meta as { ignoreUsage?: unknown }).ignoreUsage === true,
      });
    }
    algorithm = safeAlgorithm((meta as { algorithm?: string } | null)?.algorithm);

    const fileBytes = new Uint8Array(await blob.arrayBuffer());
    const artifactSha256 = await sha256Hex(fileBytes);

    // 严格模式下无论证书是否单独开启查杀，都要求上传文件哈希有通过的查杀结果。
    // .cat 目录只是成员摘要清单：查杀目标是它记录的原始文件（meta.sourceSha256），而不是 .cat 本身。
    let scanTargets: string[] = [artifactSha256];
    if (strict && format === "cat") {
      scanTargets = resolveCatalogScanTargets(fileBytes, (meta as { sourceSha256?: unknown }).sourceSha256);
    }

    let scanMeta: { sha256: string; risk: number; provider: string } | undefined;
    if (scanRequired(policy, strict)) {
      if (!isScanConfigured(settings)) {
        return jsonError(c, 503, "scan_not_configured", "服务端要求病毒查杀，但管理员还没有配置查杀 API Key");
      }
      let maxRisk = 0;
      for (const target of scanTargets) {
        const verdict = await lookupVerdict(c.env, settings, target);
        if (!verdict) {
          const uploadUrl = manualScanUrl(config, c.req.url);
          return c.json(
            {
              ok: false,
              error: {
                code: "scan_required",
                message:
                  policy.mode === "auto"
                    ? "上传文件的原始文件尚未通过病毒查杀，客户端应先自动上传扫描；也可以打开手动上传页"
                    : `上传文件的原始文件尚未通过病毒查杀，请先打开 ${uploadUrl} 手动上传扫描，或运行 certumsigner scan <文件> 后再签名`,
              },
              scan: {
                policy,
                sha256: target,
                provider: settings.provider,
                uploadMode: policy.mode,
                manualUrl: uploadUrl,
              },
            },
            409,
          );
        }
        const { risk, allowed } = evaluateVerdict(verdict, policy.maxRisk);
        if (!allowed) {
          return c.json(
            {
              ok: false,
              error: {
                code: "scan_risk_too_high",
                message: `病毒查杀未通过：风险等级 ${risk}（报毒 ${verdict.malicious} + 可疑 ${verdict.suspicious}），超过允许的 ${policy.maxRisk}`,
              },
              scan: { policy, verdict, risk, maxRisk: policy.maxRisk, allowed: false, sha256: target },
            },
            403,
          );
        }
        maxRisk = Math.max(maxRisk, risk);
      }
      scanMeta = { sha256: scanTargets[0]!, risk: maxRisk, provider: settings.provider };
    }

    const preIdentity = await resolveIdentity(c.env, credential);
    const clientCertDer = pemToDer(preIdentity.certificatePem);
    const verified = await verifyUploadedArtifact(meta, fileBytes, clientCertDer);
    format = verified.format;
    algorithm = verified.algorithm;
    count = verified.digests.length;
    digestPrefix = verified.digests[0]!.slice(0, 16);

    const limited = await quotaError(c.env, key, credential, count);
    if (limited) return jsonError(c, 429, "quota_exceeded", limited);

    const { signatures, identity } = await signDigestsWithCredential(c.env, credential, verified.digests, algorithm);
    const duration = Date.now() - started;
    const log: SignLogRecord = {
      id: randomId(),
      at: started,
      keyId: key.id,
      keyName: key.name,
      algorithm,
      digestPrefix,
      count,
      ok: true,
      durationMs: duration,
      ip: c.req.header("cf-connecting-ip") ?? "unknown",
      userAgent: (c.req.header("user-agent") ?? "").slice(0, 120),
      userId: key.userId,
      credentialId: credential.id,
      credentialKind: credentialKind(credential),
      credentialUsage: credentialUsage(credential),
      binding: "verified",
      format,
      ...(fileName ? { fileName } : {}),
      ...(scanMeta
        ? { scanSha256: scanMeta.sha256, scanRisk: scanMeta.risk, scanProvider: scanMeta.provider }
        : {}),
    };
    c.executionCtx.waitUntil(
      (async () => {
        await recordSign(c.env, { record: log, algorithm, ok: true, count });
        await touchApiKey(c.env, key, count);
        await bumpDailyUsage(c.env, key.id, count);
        if (key.userId) await bumpUserDailyUsage(c.env, key.userId, count);
        await bumpCredentialDailyUsage(c.env, credential.id, count);
        await bumpCredentialTotalUsage(c.env, credential.id, count);
      })(),
    );

    return c.json({
      ok: true,
      algorithm,
      binding: "verified",
      format: verified.format,
      fileSha256: verified.sha256,
      signatures: signatures.map((sig) => sig.toLowerCase()),
      ...serializeIdentity(identity),
      meta: {
        keyId: key.id,
        keyName: key.name,
        credentialId: credential.id,
        credentialLabel: credential.label,
        count,
        durationMs: duration,
        requestId: log.id,
      },
    });
  } catch (error) {
    const duration = Date.now() - started;
    const certumError = error instanceof CertumError ? error : null;
    const scanError = error instanceof ScanError ? error : null;
    const verifyError = error instanceof SigningVerifyError ? error : null;
    const status = verifyError?.status ?? certumError?.status ?? scanError?.status ?? 500;
    const code = verifyError?.code ?? certumError?.code ?? scanError?.code ?? "internal_error";
    const message = verifyError?.message ?? certumError?.message ?? scanError?.message ?? `内部错误：${String(error)}`;

    const log: SignLogRecord = {
      id: randomId(),
      at: started,
      keyId: key.id,
      keyName: key.name,
      algorithm,
      digestPrefix,
      count,
      ok: false,
      durationMs: duration,
      ip: c.req.header("cf-connecting-ip") ?? "unknown",
      userAgent: (c.req.header("user-agent") ?? "").slice(0, 120),
      error: `${code}: ${message}`.slice(0, 240),
      userId: key.userId,
      credentialId: credential.id,
      binding: "verified",
      ...(format ? { format } : {}),
      ...(fileName ? { fileName } : {}),
    };
    c.executionCtx.waitUntil(recordSign(c.env, { record: log, algorithm, ok: false, count: 0 }));
    return c.json({ ok: false, error: { code, message } }, status as ContentfulStatusCode);
  }
});

v1.get("/certificate", async (c) => {
  const credential = c.get("credential") as CredentialRecord;
  try {
    const identity = await resolveIdentity(c.env, credential);
    const usages = credentialUsages(credential);
    return c.json({
      ok: true,
      kind: identity.kind,
      usage: identity.usage,
      usages,
      certificate: {
        pem: identity.certificatePem,
        chain: identity.chain,
        serial: identity.serial,
        fingerprint1: identity.fingerprint1 ?? null,
        fingerprint256: identity.fingerprint256,
        fetchedAt: Date.now(),
      },
      ...(identity.openpgp ? { openpgp: identity.openpgp } : {}),
      credential: { id: credential.id, label: credential.label, kind: identity.kind, usage: identity.usage, usages },
    });
  } catch (error) {
    const certumError = error instanceof CertumError ? error : null;
    const verifyError = error instanceof SigningVerifyError ? error : null;
    return c.json(
      {
        ok: false,
        error: {
          code: verifyError?.code ?? certumError?.code ?? "internal_error",
          message: verifyError?.message ?? certumError?.message ?? `拉取证书失败：${String(error)}`,
        },
      },
      (verifyError?.status ?? certumError?.status ?? 500) as ContentfulStatusCode,
    );
  }
});

v1.get("/whoami", async (c) => {
  const key = c.get("apiKey") as ApiKeyRecord;
  const credential = c.get("credential") as CredentialRecord;
  const used = await getDailyUsage(c.env, key.id);
  const owner = key.userId ? await getUser(c.env, key.userId) : null;
  const userUsed = key.userId ? await getUserDailyUsage(c.env, key.userId) : 0;
  const userTotal = owner ? await getUserTotalUsage(c.env, owner.id, owner.totalUsedBase ?? 0) : 0;
  const credUsed = await getCredentialDailyUsage(c.env, credential.id);
  const credTotal = await getCredentialTotalUsage(c.env, credential.id);
  return c.json({
    ok: true,
    key: {
      id: key.id,
      name: key.name,
      prefix: key.prefix,
      dailyQuota: key.dailyQuota,
      totalQuota: key.totalQuota ?? 0,
      usedToday: used,
      totalSigns: key.totalSigns,
      expiresAt: key.expiresAt ?? null,
      userId: key.userId ?? null,
    },
    user: owner
      ? {
          id: owner.id,
          email: owner.email,
          dailyQuota: owner.dailyQuota,
          usedToday: userUsed,
          totalQuota: owner.totalQuota ?? 0,
          usedTotal: userTotal,
        }
      : null,
    credential: {
      id: credential.id,
      label: credential.label,
      email: credential.email,
      kind: credentialKind(credential),
      usage: credentialUsage(credential),
      usages: credentialUsages(credential),
      certificateSha1: credential.certificateSha1 ?? null,
      dailyQuota: credential.dailyQuota ?? 0,
      usedToday: credUsed,
      totalQuota: credential.totalQuota ?? 0,
      usedTotal: credTotal,
    },
  });
});

v1.get("/stats", async (c) => {
  const key = c.get("apiKey") as ApiKeyRecord;
  const credential = c.get("credential") as CredentialRecord;
  const stats = await readStats(c.env, 7);
  const used = await getDailyUsage(c.env, key.id);
  const owner = key.userId ? await getUser(c.env, key.userId) : null;
  const userUsed = key.userId ? await getUserDailyUsage(c.env, key.userId) : 0;
  const userTotal = owner ? await getUserTotalUsage(c.env, owner.id, owner.totalUsedBase ?? 0) : 0;
  const credUsed = await getCredentialDailyUsage(c.env, credential.id);
  const credTotal = await getCredentialTotalUsage(c.env, credential.id);
  return c.json({
    ok: true,
    key: {
      id: key.id,
      name: key.name,
      dailyQuota: key.dailyQuota,
      totalQuota: key.totalQuota ?? 0,
      usedToday: used,
      totalSigns: key.totalSigns,
    },
    user: owner
      ? {
          id: owner.id,
          email: owner.email,
          dailyQuota: owner.dailyQuota,
          usedToday: userUsed,
          totalQuota: owner.totalQuota ?? 0,
          usedTotal: userTotal,
        }
      : null,
    credential: {
      id: credential.id,
      label: credential.label,
      dailyQuota: credential.dailyQuota ?? 0,
      usedToday: credUsed,
      totalQuota: credential.totalQuota ?? 0,
      usedTotal: credTotal,
    },
    today: stats.today,
    total: stats.total,
  });
});

/* -------------------------------- 病毒查杀 -------------------------------- */

/** 当前 Key 绑定的证书要求哪种查杀策略；旧客户端可以忽略，新版会据此决定是否自动上传 */
v1.get("/scan/policy", async (c) => {
  const credential = c.get("credential") as CredentialRecord;
  const config = await readConfig(c.env);
  const settings = readScanSettings(config);
  return c.json({
    ok: true,
    policy: effectiveScanPolicy(credential),
    kind: credentialKind(credential),
    usage: credentialUsage(credential),
    usages: credentialUsages(credential),
    provider: settings.provider,
    configured: isScanConfigured(settings),
    maxUploadMb: settings.maxUploadMb,
    /** 开启后客户端可以拿 Key 直传；按凭据设置，默认关闭 */
    directUpload: credentialDirectUpload(credential),
    /** 严格模式：客户端必须走 /v1/sign/file 上传文件校验；按凭据设置，默认开启 */
    strictSigning: credentialStrictSigning(credential),
    manualUrl: manualScanUrl(config, c.req.url),
  });
});

/** 按原始文件 SHA-256 查结果；found=false 表示查杀服务里还没有这个文件 */
v1.get("/scan/check", async (c) => {
  const credential = c.get("credential") as CredentialRecord;
  const sha256 = normalizeSha256(c.req.query("sha256"));
  if (!sha256) return jsonError(c, 400, "bad_sha256", "sha256 必须是 64 位十六进制");

  const config = await readConfig(c.env);
  const settings = readScanSettings(config);
  const policy = effectiveScanPolicy(credential);
  const strict = credentialStrictSigning(credential);
  const manualUrl = manualScanUrl(config, c.req.url);
  const provider = settings.provider;

  if (!scanRequired(policy, strict)) {
    return c.json({ ok: true, policy, provider, configured: isScanConfigured(settings), found: false, allowed: true, skipped: true, manualUrl });
  }
  if (!isScanConfigured(settings)) {
    return jsonError(c, 503, "scan_not_configured", "该证书要求病毒查杀，但管理员还没有配置查杀 API Key");
  }

  try {
    const verdict = await lookupVerdict(c.env, settings, sha256);
    if (!verdict) {
      return c.json({
        ok: true,
        policy,
        provider,
        configured: true,
        found: false,
        allowed: false,
        reason: "not_scanned",
        sha256,
        manualUrl,
      });
    }
    const { risk, allowed } = evaluateVerdict(verdict, policy.maxRisk);
    return c.json({
      ok: true,
      policy,
      provider,
      configured: true,
      found: true,
      allowed,
      risk,
      maxRisk: policy.maxRisk,
      reason: allowed ? "ok" : "risk_too_high",
      verdict,
      manualUrl,
    });
  } catch (error) {
    return scanFailure(c, error);
  }
});

/**
 * 上传文件到查杀服务：自动模式由客户端直接调用，手动模式由用户门户 / CLI 调用。
 * 请求体是原始文件字节（application/octet-stream），不是 multipart，省一次内存拷贝。
 */
v1.post("/scan/upload", async (c) => {
  const key = c.get("apiKey") as ApiKeyRecord;
  const credential = c.get("credential") as CredentialRecord;
  const config = await readConfig(c.env);
  const policy = effectiveScanPolicy(credential);
  const strict = credentialStrictSigning(credential);
  if (!scanRequired(policy, strict)) {
    return jsonError(c, 403, "scan_disabled", "这套证书没有开启病毒查杀，不需要上传扫描");
  }

  // 上传会消耗查杀服务的配额，也会把样本推到第三方：按 Key 限流，避免被脚本刷
  const rate = await takeRateLimit(c.env, `scanup:${key.id}`, 10, 60);
  if (!rate.allowed) {
    return jsonError(c, 429, "rate_limited", "上传过于频繁，请稍后再试");
  }

  const settings = readScanSettings(config);
  if (!isScanConfigured(settings)) {
    return jsonError(c, 503, "scan_not_configured", "管理员还没有配置查杀 API Key");
  }

  const limit = Math.min(scanUploadLimitBytes(settings), SCAN_MAX_BYTES);
  const declaredRaw = c.req.header("content-length");
  const declared = declaredRaw ? Number(declaredRaw) : 0;
  const knownLength = Number.isFinite(declared) && declared > 0;
  if (knownLength && declared > limit) {
    return jsonError(
      c,
      413,
      "scan_file_too_large",
      `文件 ${(declared / 1048576).toFixed(1)} MB，超过上传上限 ${Math.floor(limit / 1048576)} MB`,
    );
  }

  const declaredSha = normalizeSha256(c.req.query("sha256")) || undefined;
  const filename = uploadFileName(c.req.query("name"), declaredSha ?? "upload");

  // 超过 32 MB 或长度未知时不读进内存，直接把请求体流式转发给查杀服务。
  // 大文件走 VirusTotal 的 /files/upload_url（单文件上限 650 MB）。
  if (!knownLength || declared > SCAN_BUFFER_LIMIT_BYTES) {
    if (!declaredSha) {
      return jsonError(c, 400, "scan_proof_required", "大文件上传必须带 sha256 参数（原始文件 SHA-256）");
    }
    const stream = c.req.raw.body;
    if (!stream) return jsonError(c, 400, "scan_empty_file", "上传内容为空");

    try {
      const result = await uploadStreamForScan(c.env, settings, stream, filename, declaredSha, true);
      return c.json({
        ok: true,
        status: "queued",
        analysisId: result.id,
        sha256: result.sha256,
        provider: settings.provider,
        streaming: true,
        policy,
      });
    } catch (error) {
      return scanFailure(c, error);
    }
  }

  // 小文件仍缓冲，以便重新计算 SHA-256 并核对声明的值
  const bytes = new Uint8Array(await c.req.arrayBuffer());
  if (bytes.byteLength === 0) return jsonError(c, 400, "scan_empty_file", "上传内容为空");
  if (bytes.byteLength > limit) {
    return jsonError(c, 413, "scan_file_too_large", `文件超过后台设置的上传上限 ${settings.maxUploadMb} MB`);
  }

  try {
    const result = await uploadForScan(c.env, settings, bytes, filename, declaredSha);
    return c.json({
      ok: true,
      status: "queued",
      analysisId: result.id,
      sha256: result.sha256,
      provider: settings.provider,
      policy,
    });
  } catch (error) {
    return scanFailure(c, error);
  }
});

/**
 * 客户端直传：把一次性上传地址和查杀 Key 一起下发。
 * 仅当管理员显式开启 scanDirectUpload 时可用；Key 会暴露给持有平台 API Key 的客户端，
 * 换来的是绕过 Worker 入站上限（Free/Pro 100 MB），可传 VirusTotal 的 650 MB。
 */
v1.post("/scan/upload-target", async (c) => {
  const credential = c.get("credential") as CredentialRecord;
  const config = await readConfig(c.env);
  const policy = effectiveScanPolicy(credential);
  const strict = credentialStrictSigning(credential);
  if (!scanRequired(policy, strict)) {
    return jsonError(c, 403, "scan_disabled", "这套证书没有开启病毒查杀，不需要上传扫描");
  }

  const settings = readScanSettings(config);
  if (!isScanConfigured(settings)) {
    return jsonError(c, 503, "scan_not_configured", "管理员还没有配置查杀 API Key");
  }
  if (!credentialDirectUpload(credential)) {
    return jsonError(c, 403, "scan_direct_disabled", "该凭据没有开启客户端直传，请让文件经 Worker 中转");
  }
  if (settings.provider !== "virustotal") {
    return jsonError(c, 501, "scan_direct_unsupported", "客户端直传目前只支持 VirusTotal");
  }

  try {
    const url = await virustotalUploadUrl(settings);
    return c.json({
      ok: true,
      provider: settings.provider,
      uploadUrl: url,
      apiKey: settings.apiKey,
      maxBytes: SCAN_MAX_BYTES,
      warning: "查杀 API Key 已下发到客户端，请仅在可信环境使用",
    });
  } catch (error) {
    return scanFailure(c, error);
  }
});

/** 登记客户端直传得到的分析 ID，之后照常轮询 /scan/analysis/:id */
v1.post("/scan/analysis", async (c) => {
  const credential = c.get("credential") as CredentialRecord;
  const config = await readConfig(c.env);
  const policy = effectiveScanPolicy(credential);
  const strict = credentialStrictSigning(credential);
  if (!scanRequired(policy, strict)) {
    return jsonError(c, 403, "scan_disabled", "这套证书没有开启病毒查杀");
  }

  const settings = readScanSettings(config);
  if (!isScanConfigured(settings)) {
    return jsonError(c, 503, "scan_not_configured", "管理员还没有配置查杀 API Key");
  }

  let body: { analysisId?: string; sha256?: string };
  try {
    body = (await c.req.json()) as { analysisId?: string; sha256?: string };
  } catch {
    return jsonError(c, 400, "bad_json", "请求体必须是 JSON");
  }

  const id = typeof body.analysisId === "string" ? body.analysisId.trim() : "";
  if (!/^[A-Za-z0-9._=+-]{1,300}$/.test(id)) return jsonError(c, 400, "bad_analysis_id", "分析 ID 格式不正确");
  const sha256 = normalizeSha256(body.sha256);
  if (!sha256) return jsonError(c, 400, "bad_sha256", "sha256 必须是 64 位十六进制");

  try {
    await registerAnalysis(c.env, settings, id, sha256);
    return c.json({ ok: true, analysisId: id, sha256, provider: settings.provider });
  } catch (error) {
    return scanFailure(c, error);
  }
});

/** 轮询分析结果；Worker 内部有 20 秒节流，客户端可以放心每 3–5 秒问一次 */
v1.get("/scan/analysis/:id", async (c) => {
  const credential = c.get("credential") as CredentialRecord;
  // VirusTotal 的分析 ID 是带 == 填充的 Base64；个别边缘会保留百分号编码，这里先解一次
  const rawId = c.req.param("id");
  let id = rawId;
  if (/%[0-9A-Fa-f]{2}/.test(rawId)) {
    try {
      id = decodeURIComponent(rawId);
    } catch {
      id = rawId;
    }
  }
  if (!/^[A-Za-z0-9._=+-]{1,300}$/.test(id)) return jsonError(c, 400, "bad_analysis_id", "分析 ID 格式不正确");

  const config = await readConfig(c.env);
  const settings = readScanSettings(config);
  const policy = effectiveScanPolicy(credential);
  const manualUrl = manualScanUrl(config, c.req.url);
  try {
    const state = await pollScanAnalysis(c.env, settings, id);
    if (!state) return jsonError(c, 404, "scan_analysis_not_found", "查杀任务不存在或已过期，请重新上传");
    const evaluation = state.done && state.verdict ? evaluateVerdict(state.verdict, policy.maxRisk) : null;
    return c.json({
      ok: true,
      status: state.done ? "completed" : "pending",
      sha256: state.sha256,
      provider: state.provider,
      verdict: state.verdict ?? null,
      risk: evaluation?.risk ?? 0,
      maxRisk: policy.maxRisk,
      allowed: evaluation?.allowed ?? false,
      policy,
      manualUrl,
    });
  } catch (error) {
    return scanFailure(c, error);
  }
});

/**
 * RFC3161 时间戳代理：把 TSQ 原样转发给上游 TSA，再把 TSR 原样返回。
 *
 * 存在的理由：企业网里的安全软件（实测腾讯 iOA）会拦未签名程序的出网请求，
 * 返回 403 +「检测到风险软件的网络连接」，但客户端到 Worker 的连接是通的。
 */
v1.post("/timestamp", async (c) => {
  const query = await c.req.arrayBuffer();
  if (query.byteLength === 0 || query.byteLength > 64 * 1024) {
    return jsonError(c, 400, "bad_timestamp_query", "时间戳请求为空或超过 64 KB");
  }

  const upstream = (await readConfig(c.env)).tsaUpstream;
  let response: Response;
  try {
    response = await fetch(upstream, {
      method: "POST",
      headers: { "content-type": "application/timestamp-query", accept: "application/timestamp-reply" },
      body: query,
    });
  } catch (error) {
    return jsonError(c, 502, "timestamp_upstream_failed", `连不上时间戳服务 ${upstream}：${String(error)}`);
  }

  if (!response.ok) {
    const status = response.status >= 400 && response.status < 600 ? response.status : 502;
    return jsonError(c, status, "timestamp_upstream_rejected", `时间戳服务 ${upstream} 返回 HTTP ${response.status}`);
  }

  return new Response(await response.arrayBuffer(), {
    status: 200,
    headers: { "content-type": "application/timestamp-reply" },
  });
});
