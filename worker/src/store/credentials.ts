/**
 * Certum 凭据（邮箱 + TOTP 种子 + 证书指纹）存 KV。
 *
 * 这是敏感数据：拿到 otpUri 就能登录对应 Certum 账号并调用云端 HSM 签名。
 * KV 在 Cloudflare 侧是静态加密的，但任何能读这个 namespace 的代码/令牌都能拿到明文，
 * 所以生产环境请收紧 API Token 权限（只给这个 namespace 的 KV 读写）。
 */
import type { CertUsage, CredentialKind, CredentialRecord, Env, ScanMode } from "../types";
import { randomToken } from "../lib/encoding.ts";
import { normalizeQuota } from "../lib/quota.ts";
import { getJsonMany } from "../lib/kv.ts";
import { base32Decode, parseOtpUri, resolveOtpConfig, type OtpConfig } from "../lib/totp.ts";
import { parseCertificatePem, parsePrivateKeyPem } from "../signing/rsa.ts";
import { parseOpenPgpPrivateKey, parseOpenPgpPublicKey, buildPublicKeyArmor } from "../signing/openpgp.ts";

const PREFIX = "cred:";
export const CRED_SESSION_PREFIX = "certum:sess:";
export const CRED_CARD_PREFIX = "certum:card:";
export const PROXY_CERT_PREFIX = "proxy:cert:";

const SCAN_MODES: readonly ScanMode[] = ["off", "manual", "auto"];
const CREDENTIAL_KINDS: readonly CredentialKind[] = ["certum", "x509", "openpgp", "proxy"];
const CERT_USAGES: readonly CertUsage[] = ["code", "document", "digest", "kernel"];

export function normalizeScanMode(value: unknown): ScanMode {
  return SCAN_MODES.includes(value as ScanMode) ? (value as ScanMode) : "off";
}

export function normalizeCredentialKind(value: unknown): CredentialKind {
  return CREDENTIAL_KINDS.includes(value as CredentialKind) ? (value as CredentialKind) : "certum";
}

/** 旧数据里的 kernel_cross 已删除，归并到普通代码签名（WHQL 即普通代码签名） */
export function normalizeCertUsage(value: unknown): CertUsage {
  if (value === "kernel_cross") return "code";
  return CERT_USAGES.includes(value as CertUsage) ? (value as CertUsage) : "code";
}

/** 多选用途：去重；为空时回退 fallback，仍为空则默认 code */
export function normalizeCertUsages(value: unknown, fallback?: unknown): CertUsage[] {
  const raw: unknown[] = Array.isArray(value) ? value : typeof value === "string" ? value.split(",") : [];
  const out: CertUsage[] = [];
  for (const item of raw) {
    if (typeof item !== "string" && typeof item !== "number") continue;
    const usage = normalizeCertUsage(typeof item === "string" ? item.trim() : item);
    if (!out.includes(usage)) out.push(usage);
  }
  if (out.length === 0 && fallback !== undefined && fallback !== null && fallback !== "") {
    out.push(normalizeCertUsage(fallback));
  }
  if (out.length === 0) out.push("code");
  return out;
}

/** 旧凭据没有 kind 字段，默认是 Certum 云端凭据 */
export function credentialKind(cred: Pick<CredentialRecord, "kind">): CredentialKind {
  return normalizeCredentialKind(cred.kind);
}

/** 凭据允许的用途列表（兼容旧版的单选 usage） */
export function credentialUsages(cred: Pick<CredentialRecord, "usage" | "usages">): CertUsage[] {
  if (Array.isArray(cred.usages) && cred.usages.length > 0) return normalizeCertUsages(cred.usages);
  return normalizeCertUsages(undefined, cred.usage);
}

/** 兼容旧调用：返回第一个用途；新代码优先使用 credentialUsages */
export function credentialUsage(cred: Pick<CredentialRecord, "usage" | "usages">): CertUsage {
  return credentialUsages(cred)[0] ?? "code";
}

/**
 * 严格签名模式按凭据单独设置：旧记录没有该字段时默认开启；
 * 「允许客户端直传」与严格模式互斥，直传打开时严格模式必然关闭。
 */
export function credentialStrictSigning(cred: Pick<CredentialRecord, "strictSigning" | "directUpload">): boolean {
  if (cred.directUpload === true) return false;
  return cred.strictSigning !== false;
}

export function credentialDirectUpload(cred: Pick<CredentialRecord, "strictSigning" | "directUpload">): boolean {
  return cred.directUpload === true && !credentialStrictSigning(cred);
}

export interface CreateCredentialInput {
  kind?: CredentialKind;
  usage?: CertUsage;
  /** 多选用途；未传时回退 usage */
  usages?: CertUsage[];
  label?: string;
  email?: string;
  /** otpauth:// URI 或裸 Base32 种子 */
  otp?: string;
  certificateSha1?: string;
  /** 导入的 X.509 证书与私钥 */
  x509CertPem?: string;
  x509ChainPem?: string;
  x509PrivateKeyPem?: string;
  /** 导入的 OpenPGP 公钥/私钥 */
  openpgpPublicKey?: string;
  openpgpPrivateKey?: string;
  /** 代理签名 */
  proxyUrl?: string;
  proxyPublicKey?: string;
  proxyCertificateSha256?: string;
  scanMode?: ScanMode;
  scanMaxRisk?: number;
  /** 默认开启；显式传 false 才关闭 */
  strictSigning?: boolean;
  /** 默认关闭；与 strictSigning 互斥 */
  directUpload?: boolean;
  /** 凭据级每日 / 累计签名上限，0 = 不限 */
  dailyQuota?: number;
  totalQuota?: number;
  createdBy: string;
}

export function clampScanRisk(value: unknown): number {
  const number = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(number)) return 0;
  return Math.min(100, Math.max(0, Math.floor(number)));
}


/** 统一成 otpauth:// URI；裸种子补上 Certum 默认参数 */
export function normalizeOtpInput(input: string, email: string): string {
  const text = input.trim();
  if (!text) throw new Error("OTP 种子不能为空");

  if (/^otpauth:\/\//i.test(text)) {
    const parsed = parseOtpUri(text);
    base32Decode(parsed.secret!);
    return text;
  }

  const secret = text.replace(/[\s-]/g, "").replace(/=+$/, "").toUpperCase();
  if (!/^[A-Z2-7]+$/.test(secret)) throw new Error("OTP 种子只能是 Base32 字符（A-Z、2-7）");
  base32Decode(secret);
  const label = encodeURIComponent(`Certum:${email}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=Certum&algorithm=SHA256&digits=6&period=30`;
}

/** 列表里只展示非敏感参数，种子用 **** 代替 */
export function maskOtpUri(uri: string): string {
  try {
    const parsed = parseOtpUri(uri);
    const params = new URLSearchParams(uri.slice(uri.indexOf("?") + 1));
    const algorithm = params.get("algorithm") ?? "SHA1";
    const digits = params.get("digits") ?? "6";
    const period = params.get("period") ?? "30";
    return `secret ****${parsed.secret!.slice(-4)} · ${algorithm} · ${digits} 位 · ${period}s`;
  } catch {
    return "无法解析";
  }
}

export function credentialOtp(cred: CredentialRecord): OtpConfig {
  return resolveOtpConfig({ uri: cred.otpUri });
}

function normalizeSha256Fingerprint(raw: string | undefined): string {
  const clean = (raw ?? "").replace(/[\s:]/g, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error("证书摘要 SHA-256 必须是 64 位十六进制");
  return clean;
}

function validateX509(certPem: string, keyPem: string): void {
  try {
    const cert = parseCertificatePem(certPem);
    const key = parsePrivateKeyPem(keyPem);
    if (cert.publicKey.n !== key.n || cert.publicKey.e !== key.e) {
      throw new Error("私钥与证书公钥不匹配");
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`X.509 证书/私钥无效：${message}`);
  }
}

function validateProxyFields(url: string, publicKey: string, fingerprint: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("代理地址不是合法 URL");
  }
  if (parsed.protocol !== "https:") throw new Error("代理地址必须使用 HTTPS");
  if (!/^[A-Za-z0-9_-]{43}$/.test(publicKey)) throw new Error("代理 X25519 公钥必须是 43 位 base64url");
  normalizeSha256Fingerprint(fingerprint);
}

async function validateOpenPgp(
  privateKey: string,
  publicKey: string | undefined,
): Promise<{ keyId: string; fingerprint: string; publicKeyArmor: string }> {
  const secret = await parseOpenPgpPrivateKey(privateKey);
  let publicKeyArmor = (publicKey ?? "").trim();
  if (publicKeyArmor) {
    const pub = await parseOpenPgpPublicKey(publicKeyArmor);
    if (pub.fingerprint !== secret.fingerprint) throw new Error("OpenPGP 公钥与私钥不匹配");
  } else {
    publicKeyArmor = buildPublicKeyArmor(secret.publicKeyPacket);
  }
  return { keyId: secret.keyId, fingerprint: secret.fingerprint, publicKeyArmor };
}

export async function createCredential(env: Env, input: CreateCredentialInput): Promise<CredentialRecord> {
  const kind = normalizeCredentialKind(input.kind);
  const usages = normalizeCertUsages(input.usages, input.usage);
  const usage = usages[0]!;
  const email = (input.email ?? "").trim();
  const labelInput = (input.label ?? "").trim();
  let label = labelInput || email;
  let otpUri = "";
  let certificateSha1: string | undefined;

  const strictInput = input.strictSigning === undefined ? true : input.strictSigning === true;
  const directInput = input.directUpload === true;
  // 互斥：同时要求时严格模式优先；直传只在关闭严格模式后生效
  const strictSigning = strictInput;
  const directUpload = strictSigning ? false : directInput;
  const recordBase: CredentialRecord = {
    id: `cred_${randomToken(8).replace(/[^A-Za-z0-9]/g, "").slice(0, 12)}`,
    label: "",
    kind,
    usages,
    usage,
    email,
    otpUri: "",
    scanMode: normalizeScanMode(input.scanMode),
    scanMaxRisk: clampScanRisk(input.scanMaxRisk),
    strictSigning,
    directUpload,
    dailyQuota: normalizeQuota(input.dailyQuota ?? 0),
    totalQuota: normalizeQuota(input.totalQuota ?? 0),
    enabled: true,
    createdAt: Date.now(),
    createdBy: input.createdBy,
  };

  if (kind === "certum") {
    if (!email || !/^[^@\s]+@[^@\s]+$/.test(email)) throw new Error("邮箱格式不正确");
    if (!input.otp || !input.otp.trim()) throw new Error("OTP 种子不能为空");
    otpUri = normalizeOtpInput(input.otp, email);
    certificateSha1 = normalizeSha1(input.certificateSha1);
    if (!label) label = email;
    recordBase.label = label.slice(0, 60);
    recordBase.otpUri = otpUri;
    recordBase.certificateSha1 = certificateSha1;
  } else if (kind === "x509") {
    const certPem = (input.x509CertPem ?? "").trim();
    const keyPem = (input.x509PrivateKeyPem ?? "").trim();
    if (!certPem || !keyPem) throw new Error("导入 X.509 需要同时填写证书 PEM 和私钥 PEM");
    validateX509(certPem, keyPem);
    if (!label) label = "X.509 证书";
    recordBase.label = label.slice(0, 60);
    recordBase.x509CertPem = certPem;
    recordBase.x509ChainPem = (input.x509ChainPem ?? "").trim();
    recordBase.x509PrivateKeyPem = keyPem;
  } else if (kind === "openpgp") {
    const privateKey = (input.openpgpPrivateKey ?? "").trim();
    if (!privateKey) throw new Error("导入 OpenPGP 需要填写私钥");
    const info = await validateOpenPgp(privateKey, input.openpgpPublicKey);
    if (!label) label = `OpenPGP ${info.keyId}`;
    recordBase.label = label.slice(0, 60);
    recordBase.openpgpPrivateKey = privateKey;
    recordBase.openpgpPublicKey = info.publicKeyArmor;
  } else {
    const proxyUrl = (input.proxyUrl ?? "").trim().replace(/\/+$/, "");
    const proxyPublicKey = (input.proxyPublicKey ?? "").trim();
    const proxyCertificateSha256 = normalizeSha256Fingerprint(input.proxyCertificateSha256);
    validateProxyFields(proxyUrl, proxyPublicKey, proxyCertificateSha256);
    if (!label) label = "代理签名";
    recordBase.label = label.slice(0, 60);
    recordBase.proxyUrl = proxyUrl;
    recordBase.proxyPublicKey = proxyPublicKey;
    recordBase.proxyCertificateSha256 = proxyCertificateSha256;
  }

  await env.CERTUM_KV.put(`${PREFIX}${recordBase.id}`, JSON.stringify(recordBase));
  return recordBase;
}

function normalizeSha1(raw: string | undefined): string | undefined {
  const clean = (raw ?? "").replace(/[\s:]/g, "").toLowerCase();
  if (!clean) return undefined;
  if (!/^[0-9a-f]{40}$/.test(clean)) throw new Error("证书 SHA-1 必须是 40 位十六进制");
  return clean;
}

/**
 * 这次修改要不要扔掉已缓存的 Certum 会话 / 证书卡片。
 *
 * 改了登录邮箱或 TOTP 种子 = 换了另一个 Certum 账号，旧会话仍会以老账号身份签名；
 * 换了证书指纹 = 旧卡片缓存指向另一张证书。两种情况都必须让缓存立刻失效，
 * 否则管理员改完设置后签名结果还是旧的。
 */
export function credentialCacheImpact(
  existing: Pick<CredentialRecord, "email" | "certificateSha1">,
  patch: { email?: string; otp?: string; certificateSha1?: string },
): { session: boolean; card: boolean } {
  const emailChanged =
    patch.email !== undefined && !!patch.email.trim() && patch.email.trim().toLowerCase() !== existing.email.toLowerCase();
  const session = emailChanged || !!patch.otp?.trim();

  let certChanged = false;
  if (patch.certificateSha1 !== undefined) {
    try {
      certChanged = normalizeSha1(patch.certificateSha1) !== existing.certificateSha1;
    } catch {
      // 非法指纹会在 updateCredential 里报错，这里不必重复处理
      certChanged = false;
    }
  }
  return { session, card: session || certChanged };
}

export async function listCredentials(env: Env): Promise<CredentialRecord[]> {
  const list = await env.CERTUM_KV.list({ prefix: PREFIX, limit: 1000 });
  const records = await getJsonMany<CredentialRecord>(
    env,
    list.keys.map((item) => item.name),
  );
  return records.sort((a, b) => a.createdAt - b.createdAt);
}

export async function getCredential(env: Env, id: string): Promise<CredentialRecord | null> {
  if (!id) return null;
  return env.CERTUM_KV.get<CredentialRecord>(`${PREFIX}${id}`, "json");
}

export async function saveCredential(env: Env, record: CredentialRecord): Promise<void> {
  await env.CERTUM_KV.put(`${PREFIX}${record.id}`, JSON.stringify(record));
}

export async function setCredentialEnabled(env: Env, id: string, enabled: boolean): Promise<boolean> {
  const record = await getCredential(env, id);
  if (!record) return false;
  record.enabled = enabled;
  await saveCredential(env, record);
  return true;
}

export async function updateCredential(
  env: Env,
  id: string,
  patch: {
    label?: string;
    usage?: CertUsage;
    usages?: CertUsage[];
    email?: string;
    otp?: string;
    certificateSha1?: string;
    x509CertPem?: string;
    x509ChainPem?: string;
    x509PrivateKeyPem?: string;
    openpgpPublicKey?: string;
    openpgpPrivateKey?: string;
    proxyUrl?: string;
    proxyPublicKey?: string;
    proxyCertificateSha256?: string;
    scanMode?: ScanMode;
    scanMaxRisk?: number;
    strictSigning?: boolean;
    directUpload?: boolean;
    dailyQuota?: number;
    totalQuota?: number;
  },
): Promise<boolean> {
  const record = await getCredential(env, id);
  if (!record) return false;
  const kind = credentialKind(record);
  if (patch.label !== undefined) record.label = patch.label.trim().slice(0, 60) || record.label;
  if (patch.usages !== undefined) {
    record.usages = normalizeCertUsages(patch.usages);
    record.usage = record.usages[0]!;
  } else if (patch.usage !== undefined) {
    record.usages = normalizeCertUsages(undefined, patch.usage);
    record.usage = record.usages[0]!;
  }
  if (patch.scanMode !== undefined) record.scanMode = normalizeScanMode(patch.scanMode);
  if (patch.scanMaxRisk !== undefined) record.scanMaxRisk = clampScanRisk(patch.scanMaxRisk);
  if (patch.dailyQuota !== undefined) record.dailyQuota = normalizeQuota(patch.dailyQuota);
  if (patch.totalQuota !== undefined) record.totalQuota = normalizeQuota(patch.totalQuota);
  if (patch.strictSigning !== undefined || patch.directUpload !== undefined) {
    let strict = patch.strictSigning !== undefined ? patch.strictSigning === true : credentialStrictSigning(record);
    let direct = patch.directUpload !== undefined ? patch.directUpload === true : credentialDirectUpload(record);
    if (strict && direct) {
      if (patch.strictSigning === true) direct = false;
      else strict = false;
    }
    record.strictSigning = strict;
    record.directUpload = strict ? false : direct;
  }
  record.kind = kind;

  if (kind === "certum") {
    if (patch.email !== undefined && patch.email.trim()) record.email = patch.email.trim();
    if (patch.otp !== undefined && patch.otp.trim()) {
      record.otpUri = normalizeOtpInput(patch.otp, record.email);
    }
    if (patch.certificateSha1 !== undefined) record.certificateSha1 = normalizeSha1(patch.certificateSha1);
  } else if (kind === "x509") {
    const cert = patch.x509CertPem !== undefined ? patch.x509CertPem.trim() || record.x509CertPem || "" : record.x509CertPem || "";
    const key =
      patch.x509PrivateKeyPem !== undefined
        ? patch.x509PrivateKeyPem.trim() || record.x509PrivateKeyPem || ""
        : record.x509PrivateKeyPem || "";
    if (!cert || !key) throw new Error("导入 X.509 需要同时保留证书与私钥");
    validateX509(cert, key);
    record.x509CertPem = cert;
    record.x509PrivateKeyPem = key;
    if (patch.x509ChainPem !== undefined && patch.x509ChainPem.trim()) {
      record.x509ChainPem = patch.x509ChainPem.trim();
    }
  } else if (kind === "openpgp") {
    const priv =
      patch.openpgpPrivateKey !== undefined
        ? patch.openpgpPrivateKey.trim() || record.openpgpPrivateKey || ""
        : record.openpgpPrivateKey || "";
    const pub =
      patch.openpgpPublicKey !== undefined ? patch.openpgpPublicKey.trim() || record.openpgpPublicKey || "" : record.openpgpPublicKey || "";
    const info = await validateOpenPgp(priv, pub || undefined);
    record.openpgpPrivateKey = priv;
    record.openpgpPublicKey = info.publicKeyArmor;
  } else {
    const url = patch.proxyUrl !== undefined ? patch.proxyUrl.trim().replace(/\/+$/, "") || record.proxyUrl || "" : record.proxyUrl || "";
    const pub =
      patch.proxyPublicKey !== undefined ? patch.proxyPublicKey.trim() || record.proxyPublicKey || "" : record.proxyPublicKey || "";
    const fp =
      patch.proxyCertificateSha256 !== undefined
        ? normalizeSha256Fingerprint(patch.proxyCertificateSha256 || record.proxyCertificateSha256 || "")
        : record.proxyCertificateSha256 || "";
    validateProxyFields(url, pub, fp);
    record.proxyUrl = url;
    record.proxyPublicKey = pub;
    record.proxyCertificateSha256 = fp;
    await env.CERTUM_KV.delete(`${PROXY_CERT_PREFIX}${id}`);
  }
  record.lastError = undefined;
  await saveCredential(env, record);
  return true;
}

export async function deleteCredential(env: Env, id: string): Promise<boolean> {
  const record = await getCredential(env, id);
  if (!record) return false;
  await Promise.all([
    env.CERTUM_KV.delete(`${PREFIX}${id}`),
    env.CERTUM_KV.delete(`${CRED_SESSION_PREFIX}${id}`),
    env.CERTUM_KV.delete(`${CRED_CARD_PREFIX}${id}`),
    env.CERTUM_KV.delete(`${PROXY_CERT_PREFIX}${id}`),
    env.CERTUM_KV.delete(`credtotal:${id}`),
  ]);
  return true;
}

/** 凭据级每日用量（用于限额），按 UTC 日期分桶，两天后自动过期 */
function credDailyKey(id: string): string {
  return `creduse:${id}:${new Date().toISOString().slice(0, 10)}`;
}

export async function getCredentialDailyUsage(env: Env, id: string): Promise<number> {
  const value = await env.CERTUM_KV.get(credDailyKey(id));
  const parsed = Number(value ?? "0");
  return Number.isFinite(parsed) ? parsed : 0;
}

export async function bumpCredentialDailyUsage(env: Env, id: string, count: number): Promise<void> {
  const current = await getCredentialDailyUsage(env, id);
  await env.CERTUM_KV.put(credDailyKey(id), String(current + count), { expirationTtl: 2 * 24 * 60 * 60 });
}

/** 凭据级累计用量（用于总限额） */
export async function getCredentialTotalUsage(env: Env, id: string): Promise<number> {
  const value = await env.CERTUM_KV.get(`credtotal:${id}`);
  const parsed = Number(value ?? "0");
  return Number.isFinite(parsed) ? parsed : 0;
}

export async function bumpCredentialTotalUsage(env: Env, id: string, count: number): Promise<void> {
  const current = await getCredentialTotalUsage(env, id);
  await env.CERTUM_KV.put(`credtotal:${id}`, String(current + count));
}

