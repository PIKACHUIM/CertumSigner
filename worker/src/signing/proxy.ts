/**
 * 代理签名（kind=proxy）：Worker 通过 HTTPS 调用客户端 PC 上运行的代理客户端，
 * 由它用实体智能卡证书签名。
 *
 * 鉴权：Worker 每次生成临时 X25519 密钥对，与凭据里登记的代理 X25519 公钥做 ECDH，
 * 双方得到同一个共享密钥后对请求/响应做 HMAC-SHA256；请求头带时间戳和随机数防重放，
 * 并校验代理返回的证书 SHA-256 是否等于后台登记的值。
 */
import type { CredentialRecord, Env, SignAlgorithm } from "../types.ts";
import { base64UrlEncode, randomBytes, randomToken, toHex } from "../lib/encoding.ts";
import { x25519, x25519PublicKey } from "../lib/x25519.ts";
import { PROXY_CERT_PREFIX } from "../store/credentials.ts";
import { base64Encode, pemToDer } from "../lib/pem.ts";
import type { CardCache } from "../types.ts";

const PROXY_CONTEXT = new TextEncoder().encode("CertumSigner-Proxy-v1\0");
const PROXY_CERT_TTL_MS = 60 * 60 * 1000;

function base64UrlDecode(text: string): Uint8Array {
  const normalized = text.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

async function deriveKey(privateKey: Uint8Array, peerPublicKey: Uint8Array): Promise<CryptoKey> {
  const shared = x25519(privateKey, peerPublicKey);
  const material = new Uint8Array(PROXY_CONTEXT.length + shared.length);
  material.set(PROXY_CONTEXT, 0);
  material.set(shared, PROXY_CONTEXT.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", material));
  return crypto.subtle.importKey("raw", digest, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

async function hmacHex(key: CryptoKey, text: string): Promise<string> {
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text));
  return toHex(new Uint8Array(signature));
}

interface ProxyCertCache extends CardCache {
  chain?: string[];
}

async function proxyRequest(
  cred: CredentialRecord,
  method: "GET" | "POST",
  path: string,
  payload?: unknown,
): Promise<{ json: Record<string, unknown>; body: string }> {
  const base = (cred.proxyUrl ?? "").replace(/\/+$/, "");
  if (!/^https:\/\//i.test(base)) throw new Error("代理地址必须是 HTTPS URL");
  const proxyPublic = base64UrlDecode(cred.proxyPublicKey ?? "");
  if (proxyPublic.length !== 32) throw new Error("代理 X25519 公钥长度不正确");

  const ephemeral = randomBytes(32);
  const key = await deriveKey(ephemeral, proxyPublic);
  const body = payload === undefined ? "" : JSON.stringify(payload);
  const timestamp = String(Date.now());
  const nonce = randomToken(12);
  const signature = await hmacHex(key, `${method}\n${path}\n${timestamp}\n${nonce}\n${body}`);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);
  let response: Response;
  try {
    response = await fetch(base + path, {
      method,
      headers: {
        accept: "application/json",
        ...(body ? { "content-type": "application/json" } : {}),
        "x-cs-public": base64UrlEncode(x25519PublicKey(ephemeral)),
        "x-cs-timestamp": timestamp,
        "x-cs-nonce": nonce,
        "x-cs-signature": signature,
      },
      body: body || undefined,
      signal: controller.signal,
    });
  } catch (error) {
    throw new Error(`连接代理签名客户端失败：${String(error)}`);
  } finally {
    clearTimeout(timer);
  }
  const text = await response.text();
  const responseSig = response.headers.get("x-cs-signature") ?? "";
  if (!responseSig) throw new Error("代理响应缺少签名头");
  const expectedSig = await hmacHex(key, text);
  if (responseSig.toLowerCase() !== expectedSig) throw new Error("代理响应签名校验失败");
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new Error("代理响应不是合法 JSON");
  }
  if (!response.ok || parsed.ok !== true) {
    const err = parsed.error;
    const message =
      err && typeof err === "object" && typeof (err as { message?: unknown }).message === "string"
        ? String((err as { message: string }).message)
        : `代理签名失败（HTTP ${response.status}）`;
    throw new Error(message);
  }
  return { json: parsed, body: text };
}

export interface ProxyCertificate {
  pem: string;
  chain: string[];
  serial: string;
  fingerprint1?: string;
  fingerprint256: string;
}

export async function fetchProxyCertificate(env: Env, cred: CredentialRecord, force = false): Promise<ProxyCertificate> {
  const cacheKey = `${PROXY_CERT_PREFIX}${cred.id}`;
  if (!force) {
    const cached = await env.CERTUM_KV.get<ProxyCertCache>(cacheKey, "json");
    if (cached && Date.now() - cached.fetchedAt < PROXY_CERT_TTL_MS) {
      return {
        pem: cached.certificatePem,
        chain: cached.chain ?? [],
        serial: cached.serial,
        fingerprint1: cached.fingerprint1,
        fingerprint256: cached.fingerprint256,
      };
    }
  }
  const { json } = await proxyRequest(cred, "GET", "/certificate");
  const certificate = json.certificate;
  if (!certificate || typeof certificate !== "object") throw new Error("代理没有返回证书");
  const certObj = certificate as Record<string, unknown>;
  const pem = typeof certObj.pem === "string" ? certObj.pem : "";
  if (!pem.includes("BEGIN CERTIFICATE")) throw new Error("代理返回的证书 PEM 为空");
  const chain = Array.isArray(certObj.chain) ? certObj.chain.filter((item): item is string => typeof item === "string") : [];
  const der = pemToDer(pem);
  if (!der) throw new Error("代理证书无法解析");
  const digest = await crypto.subtle.digest("SHA-256", der);
  const fingerprint256 = toHex(new Uint8Array(digest));
  const expected = (cred.proxyCertificateSha256 ?? "").toLowerCase();
  if (!expected || fingerprint256 !== expected) {
    throw new Error("代理返回的证书 SHA-256 与凭据登记的不一致");
  }
  const sha1 = await crypto.subtle.digest("SHA-1", der);
  const fingerprint1 = toHex(new Uint8Array(sha1));
  const serial = typeof certObj.serial === "string" ? certObj.serial : "";
  const cache: ProxyCertCache = {
    serial,
    certificatePem: pem,
    certificateRawB64: base64Encode(der),
    fingerprint1,
    fingerprint256,
    fetchedAt: Date.now(),
    chain,
  };
  await env.CERTUM_KV.put(cacheKey, JSON.stringify(cache), { expirationTtl: Math.floor(PROXY_CERT_TTL_MS / 1000) });
  return { pem, chain, serial, fingerprint1, fingerprint256 };
}

export async function proxySignDigests(
  cred: CredentialRecord,
  hashes: string[],
  algorithm: SignAlgorithm,
): Promise<string[]> {
  const { json } = await proxyRequest(cred, "POST", "/sign", {
    algorithm,
    hashes: hashes.map((hash) => hash.toLowerCase()),
  });
  const signatures = json.signatures;
  if (!Array.isArray(signatures) || signatures.length !== hashes.length) {
    throw new Error("代理返回的签名数量不正确");
  }
  return signatures.map((item) => {
    if (typeof item !== "string" || !/^[0-9a-fA-F]+$/.test(item)) throw new Error("代理返回的签名不是合法十六进制");
    return item.toLowerCase();
  });
}

export async function proxyPublicKeyFromPrivate(privateKeyBase64Url: string): Promise<string> {
  const bytes = base64UrlDecode(privateKeyBase64Url);
  if (bytes.length !== 32) throw new Error("X25519 私钥必须是 32 字节");
  return base64UrlEncode(x25519PublicKey(bytes));
}

export function normalizeProxyCertificateSha256(raw: string): string {
  const clean = raw.replace(/[\s:]/g, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error("证书 SHA-256 必须是 64 位十六进制");
  return clean;
}

export { base64UrlDecode };
