/**
 * 运行时配置：全部存在 KV（`settings:config`），后台「系统设置 → 服务与地址」改。
 * 部署时不用把基础地址、TSA、发件人、证书链塞进 wrangler.jsonc，保存即生效。
 */
import type { Env, ScanProviderId } from "../types";
import { DEFAULT_API_BASE } from "../certum/config.ts";

const CONFIG_KEY = "settings:config";

export const DEFAULT_TSA_UPSTREAM = "http://time.certum.pl/";

export interface RuntimeConfig {
  /** 对外基础地址，邮件里的绝对链接用；空 = 按本次请求的 Origin 推导 */
  publicBaseUrl: string;
  /** Certum 云签名 API 根地址 */
  certumApiBase: string;
  /** 额外中间证书（PEM，多张用换行分隔） */
  certumChainPem: string;
  /** Resend API Key，存在 KV，后台「服务与地址」里填 */
  resendApiKey: string;
  /** 发件人，例如 "CertumSigner <noreply@example.com>" */
  resendFrom: string;
  /** Turnstile 站点密钥（公开，渲染到登录页） */
  turnstileSiteKey: string;
  /** Turnstile 服务端密钥（不回传浏览器） */
  turnstileSecretKey: string;
  /** /v1/timestamp 转发的 RFC3161 服务 */
  tsaUpstream: string;
  /** 病毒查杀服务 */
  scanProvider: ScanProviderId;
  /** 查杀服务 API Key（只存在 KV，不回传浏览器） */
  scanApiKey: string;
  /** 自定义查杀 API 根地址；空 = 用 provider 默认地址（可指向自建代理） */
  scanBaseUrl: string;
  /** 单文件上传上限（MB）；默认与 Cloudflare Free/Pro 的 Worker 入站上限一致 */
  scanMaxUploadMb: number;
  /** 查杀结果缓存时长（分钟）；缓存能显著节省免费 API 配额 */
  scanCacheMinutes: number;
  /** 允许客户端拿查杀 API Key 直传 provider（绕过 Worker 入站上限，但会下发 Key） */
  scanDirectUpload: boolean;
  /**
   * 严格签名模式：拒绝只传摘要的 /v1/sign，所有签名必须上传完整文件到 /v1/sign/file；
   * 服务端重算整文件 SHA-256 查查杀、并按格式重算摘要核对，校验不过不签。
   */
  strictSigning: boolean;
  /** 是否记录签名明细日志（关掉只留统计） */
  logSignatures: boolean;
  updatedAt?: number;
}

type StoredConfig = Partial<Omit<RuntimeConfig, "updatedAt">> & { updatedAt?: number };

function text(value?: string): string {
  return (value ?? "").trim();
}

function clampInt(value: unknown, fallback: number, min: number, max: number): number {
  const number = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(number)) return fallback;
  return Math.min(max, Math.max(min, Math.floor(number)));
}

function normalizeProvider(value: unknown): ScanProviderId {
  return value === "metadefender" ? "metadefender" : "virustotal";
}

export const DEFAULT_SCAN_MAX_UPLOAD_MB = 100;

/** KV 里的值优先，缺失时用默认值 */
export async function readConfig(env: Env): Promise<RuntimeConfig> {
  const stored = (await env.CERTUM_KV.get<StoredConfig>(CONFIG_KEY, "json")) ?? {};
  const strictSigning = stored.strictSigning === true;
  return {
    publicBaseUrl: text(stored.publicBaseUrl).replace(/\/+$/, ""),
    certumApiBase: (text(stored.certumApiBase) || DEFAULT_API_BASE).replace(/\/+$/, ""),
    certumChainPem: text(stored.certumChainPem),
    resendApiKey: text(stored.resendApiKey),
    resendFrom: text(stored.resendFrom),
    turnstileSiteKey: text(stored.turnstileSiteKey),
    turnstileSecretKey: text(stored.turnstileSecretKey),
    tsaUpstream: (text(stored.tsaUpstream) || DEFAULT_TSA_UPSTREAM).replace(/\/+$/, ""),
    scanProvider: normalizeProvider(stored.scanProvider),
    scanApiKey: text(stored.scanApiKey),
    scanBaseUrl: text(stored.scanBaseUrl).replace(/\/+$/, ""),
    scanMaxUploadMb: clampInt(stored.scanMaxUploadMb, DEFAULT_SCAN_MAX_UPLOAD_MB, 1, 650),
    scanCacheMinutes: clampInt(stored.scanCacheMinutes, 1440, 1, 10080),
    // 与严格签名模式互斥：严格模式下必须由 Worker 接收完整文件，直传一律视为关闭
    scanDirectUpload: !strictSigning && stored.scanDirectUpload === true,
    strictSigning,
    logSignatures: typeof stored.logSignatures === "boolean" ? stored.logSignatures : true,
    updatedAt: stored.updatedAt,
  };
}

/** 只写 KV，字段按 patch 覆盖；空字符串表示「清掉，回到默认/环境变量」 */
export async function writeConfig(env: Env, patch: Partial<Omit<RuntimeConfig, "updatedAt">>): Promise<RuntimeConfig> {
  const stored = (await env.CERTUM_KV.get<StoredConfig>(CONFIG_KEY, "json")) ?? {};
  const next: StoredConfig = { ...stored, ...patch, updatedAt: Date.now() };
  // 空值不必落盘，交给默认值兜底
  for (const key of [
    "publicBaseUrl",
    "certumApiBase",
    "certumChainPem",
    "resendApiKey",
    "resendFrom",
    "turnstileSiteKey",
    "turnstileSecretKey",
    "tsaUpstream",
    "scanApiKey",
    "scanBaseUrl",
  ] as const) {
    if (typeof next[key] === "string" && !next[key]!.trim()) delete next[key];
  }
  next.scanProvider = normalizeProvider(next.scanProvider);
  if (next.scanMaxUploadMb !== undefined) next.scanMaxUploadMb = clampInt(next.scanMaxUploadMb, DEFAULT_SCAN_MAX_UPLOAD_MB, 1, 650);
  if (next.scanCacheMinutes !== undefined) next.scanCacheMinutes = clampInt(next.scanCacheMinutes, 1440, 1, 10080);
  // 严格签名模式与客户端直传互斥：严格模式优先，不能同时保留两个开关
  if (next.strictSigning === true && next.scanDirectUpload === true) next.scanDirectUpload = false;
  await env.CERTUM_KV.put(CONFIG_KEY, JSON.stringify(next));
  return readConfig(env);
}
