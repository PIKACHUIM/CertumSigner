/**
 * 统一凭据身份解析与签名分发：
 *   certum  -> 云端 HSM 签名（原有逻辑）
 *   x509    -> 导入的 X.509 私钥本地 RSA 签名
 *   openpgp -> 导入的 OpenPGP RSA 私钥本地签名（客户端组装包签名）
 *   proxy   -> 通过 HTTPS + X25519 调客户端 PC 上的智能卡代理
 */
import type { ArtifactFormat, CertUsage, CredentialKind, CredentialRecord, Env, SignAlgorithm } from "../types.ts";
import { rsaSignDigest, rsaVerifyDigest, parseCertificatePem, parsePrivateKeyPem } from "./rsa.ts";
import { parseOpenPgpPrivateKey, buildPublicKeyArmor } from "./openpgp.ts";
import { fetchProxyCertificate, proxySignDigests } from "./proxy.ts";
import { credentialKind, credentialUsages, credentialUsage } from "../store/credentials.ts";
import { fromHex, sha1Hex, sha256Hex, toHex } from "../lib/encoding.ts";
import { splitPemChain } from "../lib/pem.ts";
import { SigningVerifyError } from "./error.ts";

export interface SignerIdentity {
  kind: CredentialKind;
  usage: CertUsage;
  usages: CertUsage[];
  certificatePem: string;
  chain: string[];
  serial: string;
  fingerprint1?: string;
  fingerprint256: string;
  openpgp?: {
    publicKey: string;
    publicKeyPacket: string; // base64
    keyId: string;
    fingerprint: string;
  };
}

const FORMAT_USAGE: Record<ArtifactFormat, CertUsage[]> = {
  pe: ["code"],
  jar: ["code"],
  apk: ["code"],
  pdf: ["document"],
  ooxml: ["document"],
  detached: ["digest"],
  ko: ["kernel"],
  efi: ["kernel"],
  // WHQL 驱动签名要求普通代码签名证书，普通代码签名也可以签 .sys / .cat
  sys: ["code"],
  cat: ["code"],
  rpm: ["digest"],
  deb: ["digest"],
  appimage: ["digest"],
  flatpak: ["digest"],
};

/** .cat 目录签名与分离式签名（.p7s / .sig）不限制证书用途，任意证书都可以签 */
export function formatIgnoresUsage(format: ArtifactFormat): boolean {
  return format === "cat" || format === "detached";
}

export function usageAllowsFormat(usage: CertUsage, format: ArtifactFormat): boolean {
  if (formatIgnoresUsage(format)) return true;
  return (FORMAT_USAGE[format] ?? []).includes(usage);
}

export function usagesAllowFormat(usages: CertUsage[], format: ArtifactFormat): boolean {
  return usages.some((usage) => usageAllowsFormat(usage, format));
}

export function normalizeArtifactFormat(raw: unknown): ArtifactFormat {
  const value = typeof raw === "string" ? raw.toLowerCase() : "";
  const aliases: Record<string, ArtifactFormat> = {
    p7s: "detached",
    sig: "detached",
    docx: "ooxml",
    xlsx: "ooxml",
    pptx: "ooxml",
    office: "ooxml",
    flat: "flatpak",
  };
  if (value in aliases) return aliases[value]!;
  if (value in FORMAT_USAGE) return value as ArtifactFormat;
  throw new SigningVerifyError("bad_format", `不支持的格式：${String(raw)}`);
}

const OPENPGP_FORMATS: readonly ArtifactFormat[] = ["rpm", "deb", "appimage", "flatpak"];

export function formatAllowsKind(format: ArtifactFormat, kind: CredentialKind): boolean {
  // 分离式签名既可以是 X.509 CMS（.p7s），也可以是 OpenPGP（.sig）
  if (format === "detached") return true;
  const needsOpenPgp = OPENPGP_FORMATS.includes(format);
  return needsOpenPgp ? kind === "openpgp" : kind !== "openpgp";
}

export function assertUsageForFormat(
  cred: CredentialRecord,
  format: ArtifactFormat,
  options: { ignoreUsage?: boolean } = {},
): void {
  const kind = credentialKind(cred);
  if (!formatAllowsKind(format, kind)) {
    throw new SigningVerifyError(
      "kind_mismatch",
      OPENPGP_FORMATS.includes(format)
        ? `${format} 签名需要使用导入的 OpenPGP 凭据`
        : `${format} 签名需要 X.509 / 云端 / 代理凭据，不能使用 OpenPGP 凭据`,
      403,
    );
  }
  // 客户端明确选择「无视证书签名类型限制」时跳过用途检查（签名可能无效，由用户自行承担）
  if (options.ignoreUsage) return;
  const usages = credentialUsages(cred);
  if (!usagesAllowFormat(usages, format)) {
    throw new SigningVerifyError(
      "usage_mismatch",
      `该证书用途为「${usages.join(" / ")}」，不能用于 ${format} 签名；请在后台为该凭据选择匹配的证书用途`,
      403,
    );
  }
}

export async function resolveIdentity(env: Env, cred: CredentialRecord, options: { forceCard?: boolean } = {}): Promise<SignerIdentity> {
  const kind = credentialKind(cred);
  const usages = credentialUsages(cred);
  const usage = usages[0]!;
  if (!cred.enabled) throw new SigningVerifyError("credential_disabled", `凭据「${cred.label}」已停用`, 403);

  if (kind === "certum") {
    const { getCardFor, chainPem } = await import("../certum/session.ts");
    const card = await getCardFor(env, cred, { force: options.forceCard });
    return {
      kind,
      usage,
      usages,
      certificatePem: card.certificatePem,
      chain: await chainPem(env),
      serial: card.serial,
      fingerprint1: card.fingerprint1,
      fingerprint256: card.fingerprint256,
    };
  }

  if (kind === "x509") {
    const pem = cred.x509CertPem ?? "";
    if (!pem) throw new SigningVerifyError("bad_credential", "X.509 凭据缺少证书", 500);
    const cert = parseCertificatePem(pem);
    const fingerprint1 = await sha1Hex(cert.der);
    const fingerprint256 = await sha256Hex(cert.der);
    return {
      kind,
      usage,
      usages,
      certificatePem: pem,
      chain: splitPemChain(cred.x509ChainPem ?? ""),
      serial: "",
      fingerprint1,
      fingerprint256,
    };
  }

  if (kind === "openpgp") {
    const privateKey = cred.openpgpPrivateKey ?? "";
    if (!privateKey) throw new SigningVerifyError("bad_credential", "OpenPGP 凭据缺少私钥", 500);
    const info = await parseOpenPgpPrivateKey(privateKey);
    const packet = new Uint8Array(info.publicKeyPacket);
    let binary = "";
    for (const b of packet) binary += String.fromCharCode(b);
    return {
      kind,
      usage,
      usages,
      certificatePem: "",
      chain: [],
      serial: info.keyId,
      fingerprint1: undefined,
      fingerprint256: info.fingerprint.toLowerCase(),
      openpgp: {
        publicKey: cred.openpgpPublicKey || buildPublicKeyArmor(info.publicKeyPacket),
        publicKeyPacket: btoa(binary),
        keyId: info.keyId,
        fingerprint: info.fingerprint,
      },
    };
  }

  const proxyCert = await fetchProxyCertificate(env, cred, options.forceCard ?? false);
  return {
    kind,
    usage,
    usages,
    certificatePem: proxyCert.pem,
    chain: proxyCert.chain,
    serial: proxyCert.serial,
    fingerprint1: proxyCert.fingerprint1,
    fingerprint256: proxyCert.fingerprint256,
  };
}

export async function signDigestsWithCredential(
  env: Env,
  cred: CredentialRecord,
  digests: string[],
  algorithm: SignAlgorithm,
): Promise<{ signatures: string[]; identity: SignerIdentity }> {
  const kind = credentialKind(cred);
  if (kind === "certum") {
    const { signDigestsFor, chainPem } = await import("../certum/session.ts");
    const { signatures, card } = await signDigestsFor(env, cred, digests, algorithm);
    const usages = credentialUsages(cred);
    return {
      signatures,
      identity: {
        kind,
        usage: usages[0]!,
        usages,
        certificatePem: card.certificatePem,
        chain: await chainPem(env),
        serial: card.serial,
        fingerprint1: card.fingerprint1,
        fingerprint256: card.fingerprint256,
      },
    };
  }

  const identity = await resolveIdentity(env, cred);

  if (kind === "x509") {
    const key = parsePrivateKeyPem(cred.x509PrivateKeyPem ?? "");
    const cert = parseCertificatePem(cred.x509CertPem ?? "");
    if (cert.publicKey.n !== key.n || cert.publicKey.e !== key.e) {
      throw new SigningVerifyError("bad_credential", "X.509 凭据的私钥与证书不匹配", 500);
    }
    const signatures = digests.map((digest) => toHex(rsaSignDigest(key, fromHex(digest), algorithm)));
    return { signatures, identity };
  }

  if (kind === "openpgp") {
    const info = await parseOpenPgpPrivateKey(cred.openpgpPrivateKey ?? "");
    const signatures = digests.map((digest) => toHex(rsaSignDigest(info.privateKey, fromHex(digest), algorithm)));
    return { signatures, identity };
  }

  const signatures = await proxySignDigests(cred, digests, algorithm);
  // 代理返回后按证书公钥验一遍，避免代理端软件错误返回坏签名
  if (identity.certificatePem) {
    const cert = parseCertificatePem(identity.certificatePem);
    for (let i = 0; i < digests.length; i++) {
      const ok = rsaVerifyDigest(cert.publicKey, fromHex(digests[i]!), fromHex(signatures[i]!), algorithm);
      if (!ok) throw new SigningVerifyError("proxy_bad_signature", "代理返回的签名与证书不匹配", 502);
    }
  }
  return { signatures, identity };
}

export function serializeIdentity(identity: SignerIdentity): Record<string, unknown> {
  return {
    kind: identity.kind,
    usage: identity.usage,
    usages: identity.usages,
    certificate: {
      pem: identity.certificatePem,
      chain: identity.chain,
      serial: identity.serial,
      fingerprint1: identity.fingerprint1 ?? null,
      fingerprint256: identity.fingerprint256,
    },
    ...(identity.openpgp ? { openpgp: identity.openpgp } : {}),
  };
}
