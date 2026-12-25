import { SigningVerifyError } from "./error.ts";
import { verifyApkUpload, type ApkSignerMeta } from "./apk.ts";
import { verifyJarUpload } from "./jar.ts";
import { peAuthenticodeSha256, peSignedAttrsDigest } from "./pe.ts";
import { parseZipLayout } from "./zip.ts";
import {
  hashByteLength,
  hashHexFrom,
  normalizeHashAlgorithm,
  sha256HexFrom,
  type HashAlgorithm,
} from "./digest.ts";
import { base64Decode } from "../lib/pem.ts";
import { bytesCompare, concatBytes, derOctetString, derOid, derSequence, derSet } from "./der.ts";
import { verifyCatalogUpload } from "./cat.ts";
import { verifyOoxmlUpload } from "./ooxml.ts";
import { appimageDigestHex, debSignedData, rpmSignedData } from "./linuxpkg.ts";
import { flatpakCommitBytes } from "./flatpak.ts";
import type { ArtifactFormat } from "../types.ts";

export { SigningVerifyError } from "./error.ts";
export { peAuthenticodeSha256, peSignedAttrsDigest } from "./pe.ts";
export { verifyJarUpload, buildJarSignedAttrsDigest, jarAlgorithmName } from "./jar.ts";
export { verifyApkUpload, apkChunkedContentDigest, apkSignatureAlgorithmId, locateApkLayout, parseSignedData } from "./apk.ts";
export { parseZipLayout, findEocd } from "./zip.ts";
export {
  sha256HexFrom,
  Sha256,
  type HashAlgorithm,
  type Hasher,
  normalizeHashAlgorithm,
  hashByteLength,
  hashOid,
  bytesToHex,
  hexToBytes,
  createHasher,
  hashHexFrom,
} from "./digest.ts";
export {
  buildCatalogSignedAttrs,
  extractCatalogMemberDigests,
  resolveCatalogScanTargets,
  verifyCatalogUpload,
  type CatalogMemberDigest,
} from "./cat.ts";
export { canonicalizeXml, verifyOoxmlUpload } from "./ooxml.ts";
export { appimageDigestHex, debSignedData, rpmSignedData } from "./linuxpkg.ts";
export { parseFlatpakBundle, flatpakCommitBytes, OSTREE_COMMIT_TYPE, FLATPAK_SUPERBLOCK_TYPE } from "./flatpak.ts";

export type { ArtifactFormat };

export interface PeUploadMeta {
  format: "pe" | "efi" | "sys";
  algorithm?: string;
  digest?: string;
}

export interface JarUploadMeta {
  format: "jar";
  algorithm?: string;
  manifest: string;
  sf: string;
  digest?: string;
}

export interface ApkUploadMeta {
  format: "apk";
  algorithm?: string;
  signers: ApkSignerMeta[];
}

/** 分离式 CMS（.p7s）、内核模块 .ko、PDF、.cat、Office、RPM/DEB/AppImage/Flatpak：从上传文件重算摘要 */
export interface SignedAttrsUploadMeta {
  format: "detached" | "ko" | "pdf" | "cat" | "ooxml" | "deb" | "rpm" | "appimage" | "flatpak";
  algorithm?: string;
  signedAttrs?: string;
  /** 目录 .cat 成员的原始文件 SHA-256（严格模式查杀原文件，而不是 .cat 本身） */
  sourceSha256?: string[];
  /** Office 占位文档里的规范化 SignedInfo（可选核对） */
  signedInfo?: string;
  digest?: string;
  /** OpenPGP 签名（.sig/DEB/RPM/AppImage/Flatpak）：服务端按被签字节 + 签名尾部复算哈希 */
  openpgp?: {
    sigType?: number;
    hashAlgo?: number | string;
    hashedSubpackets?: string;
  };
}

export type UploadMeta = PeUploadMeta | JarUploadMeta | ApkUploadMeta | SignedAttrsUploadMeta;

export interface VerifiedUpload {
  format: ArtifactFormat;
  algorithm: HashAlgorithm;
  /** 整文件 SHA-256（用于日志/查杀/展示，不受签名算法影响） */
  sha256: string;
  digests: string[];
}

const OID_ID_DATA = "1.2.840.113549.1.7.1";
const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";

export function buildDetachedSignedAttrs(fileDigestHex: string, algorithm: HashAlgorithm = "sha256"): Uint8Array {
  const length = hashByteLength(algorithm);
  const digest = new Uint8Array(length);
  for (let i = 0; i < length; i++) digest[i] = parseInt(fileDigestHex.slice(i * 2, i * 2 + 2), 16);
  const contentTypeAttr = derSequence(derOid(OID_CONTENT_TYPE), derSet(derOid(OID_ID_DATA)));
  const messageDigestAttr = derSequence(derOid(OID_MESSAGE_DIGEST), derSet(derOctetString(digest)));
  const attrs = [contentTypeAttr, messageDigestAttr].sort(bytesCompare);
  return derSet(concatBytes(...attrs));
}

function decodeSignedAttrs(meta: SignedAttrsUploadMeta): Uint8Array {
  if (typeof meta.signedAttrs !== "string" || !meta.signedAttrs.trim()) {
    throw new SigningVerifyError("bad_request", "缺少 meta.signedAttrs");
  }
  try {
    return base64Decode(meta.signedAttrs);
  } catch {
    throw new SigningVerifyError("bad_request", "meta.signedAttrs 不是合法 base64");
  }
}

/** OpenPGP v4 签名尾部：被签数据 = 签名目标字节 + 尾部；hashAlgo 为 OpenPGP 哈希算法 id */
export function buildOpenPgpSignatureTrailer(
  sigType: number,
  hashedSubpackets: Uint8Array,
  hashAlgo = 8,
): Uint8Array {
  const out = new Uint8Array(6 + hashedSubpackets.length + 6);
  out[0] = 4;
  out[1] = sigType & 0xff;
  out[2] = 1; // RSA
  out[3] = hashAlgo & 0xff;
  out[4] = (hashedSubpackets.length >> 8) & 0xff;
  out[5] = hashedSubpackets.length & 0xff;
  out.set(hashedSubpackets, 6);
  const p = 6 + hashedSubpackets.length;
  const length = 6 + hashedSubpackets.length;
  out[p] = 4;
  out[p + 1] = 0xff;
  out[p + 2] = (length >>> 24) & 0xff;
  out[p + 3] = (length >>> 16) & 0xff;
  out[p + 4] = (length >>> 8) & 0xff;
  out[p + 5] = length & 0xff;
  return out;
}

const OPENPGP_HASH_IDS: Record<HashAlgorithm, number> = { sha1: 2, sha256: 8, sha384: 9, sha512: 10 };
const OPENPGP_HASHES_BY_ID: Record<number, HashAlgorithm> = { 2: "sha1", 8: "sha256", 9: "sha384", 10: "sha512" };

function parseOpenPgpHashAlgo(raw: unknown): HashAlgorithm | null {
  if (typeof raw === "number") return OPENPGP_HASHES_BY_ID[raw] ?? null;
  if (typeof raw === "string") {
    const trimmed = raw.trim().toLowerCase();
    if (/^\d+$/.test(trimmed)) return OPENPGP_HASHES_BY_ID[Number(trimmed)] ?? null;
    return normalizeHashAlgorithm(trimmed);
  }
  return null;
}

function openPgpTrailer(
  meta: SignedAttrsUploadMeta,
  algorithm: HashAlgorithm,
): { trailer: Uint8Array; sigType: number; algorithm: HashAlgorithm } {
  const info = meta.openpgp;
  if (!info || typeof info !== "object") {
    throw new SigningVerifyError("bad_request", "缺少 meta.openpgp");
  }
  const sigType = info.sigType === undefined ? 0 : Number(info.sigType);
  if (!Number.isInteger(sigType) || sigType < 0 || sigType > 255) {
    throw new SigningVerifyError("bad_request", "meta.openpgp.sigType 不合法");
  }
  let hashAlg = algorithm;
  if (info.hashAlgo !== undefined && info.hashAlgo !== null && info.hashAlgo !== "") {
    const parsed = parseOpenPgpHashAlgo(info.hashAlgo);
    if (!parsed) {
      throw new SigningVerifyError("bad_algorithm", "OpenPGP 签名仅支持 SHA-1 / SHA-256 / SHA-384 / SHA-512");
    }
    if (typeof meta.algorithm === "string" && meta.algorithm.trim() && parsed !== algorithm) {
      throw new SigningVerifyError("bad_algorithm", "meta.algorithm 与 meta.openpgp.hashAlgo 不一致");
    }
    hashAlg = parsed;
  }
  if (typeof info.hashedSubpackets !== "string" || !info.hashedSubpackets.trim()) {
    throw new SigningVerifyError("bad_request", "缺少 meta.openpgp.hashedSubpackets");
  }
  let hashed: Uint8Array;
  try {
    hashed = base64Decode(info.hashedSubpackets);
  } catch {
    throw new SigningVerifyError("bad_request", "meta.openpgp.hashedSubpackets 不是合法 base64");
  }
  if (hashed.length > 65535) {
    throw new SigningVerifyError("bad_request", "OpenPGP 哈希子包过长");
  }
  return {
    trailer: buildOpenPgpSignatureTrailer(sigType, hashed, OPENPGP_HASH_IDS[hashAlg]),
    sigType,
    algorithm: hashAlg,
  };
}

function verifyOpenPgpDetached(
  fileBytes: Uint8Array,
  meta: SignedAttrsUploadMeta,
  algorithm: HashAlgorithm,
): VerifiedUpload {
  const { trailer, algorithm: hashAlg } = openPgpTrailer(meta, algorithm);
  const sha256 = sha256HexFrom([fileBytes]);
  const digest = hashHexFrom(hashAlg, [fileBytes, trailer]);
  return { format: "detached", algorithm: hashAlg, sha256, digests: [digest] };
}

/** DEB / RPM / AppImage / Flatpak：服务端从上传文件推导被签字节，再按 OpenPGP 尾部计算摘要 */
function verifyOpenPgpPackage(
  fileBytes: Uint8Array,
  meta: SignedAttrsUploadMeta,
  format: "deb" | "rpm" | "appimage" | "flatpak",
  algorithm: HashAlgorithm,
): VerifiedUpload {
  const { trailer, algorithm: hashAlg } = openPgpTrailer(meta, algorithm);
  const sha256 = sha256HexFrom([fileBytes]);
  if (format === "deb") {
    const signedData = debSignedData(fileBytes);
    return { format, algorithm: hashAlg, sha256, digests: [hashHexFrom(hashAlg, [signedData, trailer])] };
  }
  if (format === "rpm") {
    const { header, pkg } = rpmSignedData(fileBytes);
    return {
      format,
      algorithm: hashAlg,
      sha256,
      digests: [hashHexFrom(hashAlg, [header, trailer]), hashHexFrom(hashAlg, [pkg, trailer])],
    };
  }
  if (format === "flatpak") {
    // Flatpak/GPG 对 superblock 内 commit 对象的原始序列化字节做分离签名
    const commit = flatpakCommitBytes(fileBytes);
    return { format, algorithm: hashAlg, sha256, digests: [hashHexFrom(hashAlg, [commit, trailer])] };
  }
  const digestText = appimageDigestHex(fileBytes, hashAlg);
  const ascii = new TextEncoder().encode(digestText);
  return { format, algorithm: hashAlg, sha256, digests: [hashHexFrom(hashAlg, [ascii, trailer])] };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function verifyDetachedOrKo(
  fileBytes: Uint8Array,
  meta: SignedAttrsUploadMeta,
  format: "detached" | "ko",
  algorithm: HashAlgorithm,
): VerifiedUpload {
  if (format === "detached" && meta.openpgp) {
    return verifyOpenPgpDetached(fileBytes, meta, algorithm);
  }
  if (format === "ko") {
    return verifyKo(fileBytes, meta, algorithm);
  }
  const sha256 = sha256HexFrom([fileBytes]);
  const submitted = decodeSignedAttrs(meta);
  const digest = hashHexFrom(algorithm, [fileBytes]);
  const expected = buildDetachedSignedAttrs(digest, algorithm);
  if (!bytesEqual(submitted, expected)) {
    throw new SigningVerifyError(
      "signed_attrs_mismatch",
      "提交的 signedAttrs 与上传文件重算出的摘要不一致",
    );
  }
  return { format, algorithm, sha256, digests: [hashHexFrom(algorithm, [expected])] };
}

/**
 * 内核模块 .ko：按 scripts/sign-file 生成不带 signedAttrs 的 CMS，签名输入就是模块内容的摘要。
 * 服务端从上传模块字节重算摘要，核对客户端可选提交的 digest 后直接返回该摘要。
 */
function verifyKo(fileBytes: Uint8Array, meta: SignedAttrsUploadMeta, algorithm: HashAlgorithm): VerifiedUpload {
  const sha256 = sha256HexFrom([fileBytes]);
  const digest = hashHexFrom(algorithm, [fileBytes]);
  const declared = typeof meta.digest === "string" ? meta.digest.toLowerCase().replace(/^0x/, "") : "";
  if (declared && declared !== digest) {
    throw new SigningVerifyError("digest_mismatch", "提交的模块摘要与上传文件重算结果不一致");
  }
  return { format: "ko", algorithm, sha256, digests: [digest] };
}

function verifyPdf(fileBytes: Uint8Array, meta: SignedAttrsUploadMeta, algorithm: HashAlgorithm): VerifiedUpload {
  // 转成 latin1 字符串只用于定位 PDF 语法字段；摘要仍直接对原始字节计算
  let text = "";
  const chunk = 8192;
  for (let i = 0; i < fileBytes.length; i += chunk) {
    text += String.fromCharCode(...fileBytes.subarray(i, Math.min(fileBytes.length, i + chunk)));
  }
  const rangePattern = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g;
  let last: RegExpExecArray | null = null;
  let match: RegExpExecArray | null;
  while ((match = rangePattern.exec(text)) !== null) last = match;
  if (!last) throw new SigningVerifyError("bad_pdf", "PDF 里找不到 /ByteRange");
  const a = Number(last[1]);
  const b = Number(last[2]);
  const c = Number(last[3]);
  const d = Number(last[4]);
  // PDF /ByteRange = [offset1 length1 offset2 length2]：a=0 时 first length 即 '<' 的偏移
  if (a !== 0 || b <= 0 || b >= c || c + d !== fileBytes.length) {
    throw new SigningVerifyError("bad_pdf", "PDF ByteRange 范围不合法");
  }
  if (fileBytes[b] !== 0x3c || fileBytes[c - 1] !== 0x3e) {
    throw new SigningVerifyError("bad_pdf", "ByteRange 挖空区域不是合法的 /Contents <hex>");
  }
  const digest = hashHexFrom(algorithm, [fileBytes.subarray(0, b), fileBytes.subarray(c)]);
  const submitted = decodeSignedAttrs(meta);
  const expected = buildDetachedSignedAttrs(digest, algorithm);
  if (!bytesEqual(submitted, expected)) {
    throw new SigningVerifyError("signed_attrs_mismatch", "PDF ByteRange 摘要与提交的 signedAttrs 不一致");
  }
  return {
    format: "pdf",
    algorithm,
    sha256: sha256HexFrom([fileBytes]),
    digests: [hashHexFrom(algorithm, [expected])],
  };
}

function normalizeFormat(raw: unknown): ArtifactFormat {
  const value = typeof raw === "string" ? raw.toLowerCase() : "";
  if (value === "p7s" || value === "sig") return "detached";
  if (value === "docx" || value === "xlsx" || value === "pptx") return "ooxml";
  if (value === "flat") return "flatpak";
  if (
    value === "pe" ||
    value === "jar" ||
    value === "apk" ||
    value === "pdf" ||
    value === "ooxml" ||
    value === "detached" ||
    value === "ko" ||
    value === "efi" ||
    value === "sys" ||
    value === "cat" ||
    value === "rpm" ||
    value === "deb" ||
    value === "appimage" ||
    value === "flatpak"
  ) {
    return value;
  }
  throw new SigningVerifyError("bad_format", "format 不支持");
}

/**
 * 只接受服务端从上传字节重算出的摘要；客户端附带 digest 仅用于核对，
 * 不一致直接拒绝（对应方案 2 的校验）。
 */
export async function verifyUploadedArtifact(
  meta: UploadMeta,
  fileBytes: Uint8Array,
  clientCertDer: Uint8Array | null,
): Promise<VerifiedUpload> {
  if (!meta || typeof meta !== "object") {
    throw new SigningVerifyError("bad_request", "缺少 meta");
  }
  const format = normalizeFormat((meta as { format?: unknown }).format);
  const rawAlgorithm = (meta as { algorithm?: unknown }).algorithm;
  let algorithm: HashAlgorithm = "sha256";
  if (rawAlgorithm !== undefined && rawAlgorithm !== null && rawAlgorithm !== "") {
    const parsed = normalizeHashAlgorithm(rawAlgorithm);
    if (!parsed) {
      throw new SigningVerifyError("bad_algorithm", "严格模式仅支持 SHA-1 / SHA-256 / SHA-384 / SHA-512");
    }
    algorithm = parsed;
  }
  if (fileBytes.length === 0) throw new SigningVerifyError("bad_request", "上传文件为空");

  const sha256 = sha256HexFrom([fileBytes]);

  if (format === "pe" || format === "efi" || format === "sys") {
    // 旧客户端只传 format=pe；新版 .efi / .sys 同样走 Authenticode
    const fileDigest = peAuthenticodeSha256(fileBytes, algorithm);
    const declared = (meta as PeUploadMeta).digest;
    if (typeof declared === "string" && declared.toLowerCase() !== fileDigest) {
      throw new SigningVerifyError("pe_digest_mismatch", "提交的 Authenticode 摘要与上传文件重算结果不一致");
    }
    return { format, algorithm, sha256, digests: [peSignedAttrsDigest(fileDigest, algorithm)] };
  }

  if (format === "jar") {
    const jarMeta = meta as JarUploadMeta;
    // 必须是合法 ZIP/JAR，防止把任意字节伪装成 JAR
    parseZipLayout(fileBytes);
    const digest = await verifyJarUpload(
      fileBytes,
      typeof jarMeta.manifest === "string" ? jarMeta.manifest : "",
      typeof jarMeta.sf === "string" ? jarMeta.sf : "",
      typeof jarMeta.digest === "string" ? jarMeta.digest : "",
      algorithm,
    );
    return { format, algorithm, sha256, digests: [digest] };
  }

  if (format === "apk") {
    const apkMeta = meta as ApkUploadMeta;
    const result = await verifyApkUpload(fileBytes, apkMeta.signers, clientCertDer, algorithm);
    return { format, algorithm, sha256, digests: result.digests };
  }

  if (format === "detached") {
    return verifyDetachedOrKo(fileBytes, meta as SignedAttrsUploadMeta, format, algorithm);
  }

  if (format === "ko") {
    return verifyKo(fileBytes, meta as SignedAttrsUploadMeta, algorithm);
  }

  if (format === "pdf") {
    return verifyPdf(fileBytes, meta as SignedAttrsUploadMeta, algorithm);
  }

  if (format === "cat") {
    const catalogMeta = meta as SignedAttrsUploadMeta;
    const digest = verifyCatalogUpload(
      fileBytes,
      {
        signedAttrs: typeof catalogMeta.signedAttrs === "string" ? catalogMeta.signedAttrs : undefined,
      },
      algorithm,
    );
    return { format, algorithm, sha256, digests: [digest] };
  }

  if (format === "ooxml") {
    const ooxmlMeta = meta as SignedAttrsUploadMeta;
    const result = await verifyOoxmlUpload(
      fileBytes,
      {
        signedInfo: typeof ooxmlMeta.signedInfo === "string" ? ooxmlMeta.signedInfo : undefined,
      },
      algorithm,
    );
    return { format, algorithm, sha256, digests: [result.digest] };
  }

  if (format === "deb" || format === "rpm" || format === "appimage" || format === "flatpak") {
    return verifyOpenPgpPackage(fileBytes, meta as SignedAttrsUploadMeta, format, algorithm);
  }

  throw new SigningVerifyError("strict_format_unsupported", `严格模式暂不支持该格式：${format}`);
}
