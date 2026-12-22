import { SigningVerifyError } from "./error.ts";
import { verifyApkUpload, type ApkSignerMeta } from "./apk.ts";
import { verifyJarUpload } from "./jar.ts";
import { peAuthenticodeSha256, peSignedAttrsDigest } from "./pe.ts";
import { parseZipLayout } from "./zip.ts";
import { sha256HexFrom } from "./digest.ts";
import { base64Decode } from "../lib/pem.ts";
import { bytesCompare, concatBytes, derOctetString, derOid, derSequence, derSet } from "./der.ts";
import { verifyCatalogUpload } from "./cat.ts";
import { verifyOoxmlUpload } from "./ooxml.ts";
import { appimageDigestHex, debSignedData, rpmSignedData } from "./linuxpkg.ts";
import type { ArtifactFormat } from "../types.ts";

export { SigningVerifyError } from "./error.ts";
export { peAuthenticodeSha256, peSignedAttrsDigest } from "./pe.ts";
export { verifyJarUpload, buildJarSignedAttrsDigest } from "./jar.ts";
export { verifyApkUpload, apkChunkedContentDigest, locateApkLayout, parseSignedData } from "./apk.ts";
export { parseZipLayout, findEocd } from "./zip.ts";
export { sha256HexFrom, Sha256 } from "./digest.ts";
export { buildCatalogSignedAttrs, verifyCatalogUpload } from "./cat.ts";
export { canonicalizeXml, verifyOoxmlUpload } from "./ooxml.ts";
export { appimageDigestHex, debSignedData, rpmSignedData } from "./linuxpkg.ts";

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

/** 分离式 CMS（.p7s）、内核模块 .ko、PDF、.cat、Office、RPM/DEB/AppImage：从上传文件重算摘要 */
export interface SignedAttrsUploadMeta {
  format: "detached" | "ko" | "pdf" | "cat" | "ooxml" | "deb" | "rpm" | "appimage";
  algorithm?: string;
  signedAttrs?: string;
  /** Office 占位文档里的规范化 SignedInfo（可选核对） */
  signedInfo?: string;
  digest?: string;
  /** OpenPGP 签名（.sig/DEB/RPM/AppImage）：服务端按被签字节 + 签名尾部复算哈希 */
  openpgp?: {
    sigType?: number;
    hashAlgo?: number | string;
    hashedSubpackets?: string;
  };
}

export type UploadMeta = PeUploadMeta | JarUploadMeta | ApkUploadMeta | SignedAttrsUploadMeta;

export interface VerifiedUpload {
  format: ArtifactFormat;
  sha256: string;
  digests: string[];
}

const OID_ID_DATA = "1.2.840.113549.1.7.1";
const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";

export function buildDetachedSignedAttrs(fileSha256Hex: string): Uint8Array {
  const digest = new Uint8Array(32);
  for (let i = 0; i < 32; i++) digest[i] = parseInt(fileSha256Hex.slice(i * 2, i * 2 + 2), 16);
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

/** OpenPGP v4 签名尾部：被签数据 = 文件原文 + 尾部 */
export function buildOpenPgpSignatureTrailer(sigType: number, hashedSubpackets: Uint8Array): Uint8Array {
  const out = new Uint8Array(6 + hashedSubpackets.length + 6);
  out[0] = 4;
  out[1] = sigType & 0xff;
  out[2] = 1; // RSA
  out[3] = 8; // SHA-256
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

function openPgpTrailer(meta: SignedAttrsUploadMeta): { trailer: Uint8Array; sigType: number } {
  const info = meta.openpgp;
  if (!info || typeof info !== "object") {
    throw new SigningVerifyError("bad_request", "缺少 meta.openpgp");
  }
  const sigType = info.sigType === undefined ? 0 : Number(info.sigType);
  if (!Number.isInteger(sigType) || sigType < 0 || sigType > 255) {
    throw new SigningVerifyError("bad_request", "meta.openpgp.sigType 不合法");
  }
  const hashAlgo = info.hashAlgo === undefined ? 8 : info.hashAlgo;
  if (hashAlgo !== 8 && String(hashAlgo).toLowerCase() !== "sha256") {
    throw new SigningVerifyError("bad_algorithm", "OpenPGP 签名目前只支持 SHA-256");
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
  return { trailer: buildOpenPgpSignatureTrailer(sigType, hashed), sigType };
}

function verifyOpenPgpDetached(fileBytes: Uint8Array, meta: SignedAttrsUploadMeta): VerifiedUpload {
  const { trailer } = openPgpTrailer(meta);
  const sha256 = sha256HexFrom([fileBytes]);
  const digest = sha256HexFrom([fileBytes, trailer]);
  return { format: "detached", sha256, digests: [digest] };
}

/** DEB / RPM / AppImage：服务端从上传文件推导被签字节，再按 OpenPGP 尾部计算摘要 */
function verifyOpenPgpPackage(fileBytes: Uint8Array, meta: SignedAttrsUploadMeta, format: "deb" | "rpm" | "appimage"): VerifiedUpload {
  const { trailer } = openPgpTrailer(meta);
  const sha256 = sha256HexFrom([fileBytes]);
  if (format === "deb") {
    const signedData = debSignedData(fileBytes);
    return { format, sha256, digests: [sha256HexFrom([signedData, trailer])] };
  }
  if (format === "rpm") {
    const { header, pkg } = rpmSignedData(fileBytes);
    return {
      format,
      sha256,
      digests: [sha256HexFrom([header, trailer]), sha256HexFrom([pkg, trailer])],
    };
  }
  const digestText = appimageDigestHex(fileBytes);
  const ascii = new TextEncoder().encode(digestText);
  return { format, sha256, digests: [sha256HexFrom([ascii, trailer])] };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function verifyDetachedOrKo(fileBytes: Uint8Array, meta: SignedAttrsUploadMeta, format: "detached" | "ko"): VerifiedUpload {
  if (format === "detached" && meta.openpgp) {
    return verifyOpenPgpDetached(fileBytes, meta);
  }
  const sha256 = sha256HexFrom([fileBytes]);
  const submitted = decodeSignedAttrs(meta);
  const expected = buildDetachedSignedAttrs(sha256);
  if (!bytesEqual(submitted, expected)) {
    throw new SigningVerifyError(
      "signed_attrs_mismatch",
      "提交的 signedAttrs 与上传文件重算出的摘要不一致",
    );
  }
  return { format, sha256, digests: [sha256HexFrom([expected])] };
}

/**
 * 内核模块 .ko：按 scripts/sign-file 生成不带 signedAttrs 的 CMS，签名输入就是模块内容的 SHA-256。
 * 服务端从上传模块字节重算摘要，核对客户端可选提交的 digest 后直接返回该摘要。
 */
function verifyKo(fileBytes: Uint8Array, meta: SignedAttrsUploadMeta): VerifiedUpload {
  const sha256 = sha256HexFrom([fileBytes]);
  const declared = typeof meta.digest === "string" ? meta.digest.toLowerCase().replace(/^0x/, "") : "";
  if (declared && declared !== sha256) {
    throw new SigningVerifyError("digest_mismatch", "提交的模块摘要与上传文件重算结果不一致");
  }
  return { format: "ko", sha256, digests: [sha256] };
}

function verifyPdf(fileBytes: Uint8Array, meta: SignedAttrsUploadMeta): VerifiedUpload {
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
  const sha = sha256HexFrom([fileBytes.subarray(0, b), fileBytes.subarray(c)]);
  const submitted = decodeSignedAttrs(meta);
  const expected = buildDetachedSignedAttrs(sha);
  if (!bytesEqual(submitted, expected)) {
    throw new SigningVerifyError("signed_attrs_mismatch", "PDF ByteRange 摘要与提交的 signedAttrs 不一致");
  }
  return { format: "pdf", sha256: sha256HexFrom([fileBytes]), digests: [sha256HexFrom([expected])] };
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
  const algorithm = (meta as { algorithm?: unknown }).algorithm;
  if (typeof algorithm === "string" && algorithm.toLowerCase() !== "sha256") {
    throw new SigningVerifyError("bad_algorithm", "严格模式目前只支持 SHA-256");
  }
  if (fileBytes.length === 0) throw new SigningVerifyError("bad_request", "上传文件为空");

  const sha256 = sha256HexFrom([fileBytes]);

  if (format === "pe" || format === "efi" || format === "sys") {
    // 旧客户端只传 format=pe；新版 .efi / .sys 同样走 Authenticode
    const fileDigest = peAuthenticodeSha256(fileBytes);
    const declared = (meta as PeUploadMeta).digest;
    if (typeof declared === "string" && declared.toLowerCase() !== fileDigest) {
      throw new SigningVerifyError("pe_digest_mismatch", "提交的 Authenticode 摘要与上传文件重算结果不一致");
    }
    return { format, sha256, digests: [peSignedAttrsDigest(fileDigest)] };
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
    );
    return { format, sha256, digests: [digest] };
  }

  if (format === "apk") {
    const apkMeta = meta as ApkUploadMeta;
    const result = await verifyApkUpload(fileBytes, apkMeta.signers, clientCertDer);
    return { format, sha256, digests: result.digests };
  }

  if (format === "detached") {
    return verifyDetachedOrKo(fileBytes, meta as SignedAttrsUploadMeta, format);
  }

  if (format === "ko") {
    return verifyKo(fileBytes, meta as SignedAttrsUploadMeta);
  }

  if (format === "pdf") {
    return verifyPdf(fileBytes, meta as SignedAttrsUploadMeta);
  }

  if (format === "cat") {
    const catalogMeta = meta as SignedAttrsUploadMeta;
    const digest = verifyCatalogUpload(fileBytes, {
      signedAttrs: typeof catalogMeta.signedAttrs === "string" ? catalogMeta.signedAttrs : undefined,
    });
    return { format, sha256, digests: [digest] };
  }

  if (format === "ooxml") {
    const ooxmlMeta = meta as SignedAttrsUploadMeta;
    const result = await verifyOoxmlUpload(fileBytes, {
      signedInfo: typeof ooxmlMeta.signedInfo === "string" ? ooxmlMeta.signedInfo : undefined,
    });
    return { format, sha256, digests: [result.digest] };
  }

  if (format === "deb" || format === "rpm" || format === "appimage") {
    return verifyOpenPgpPackage(fileBytes, meta as SignedAttrsUploadMeta, format);
  }

  throw new SigningVerifyError("strict_format_unsupported", `严格模式暂不支持该格式：${format}`);
}
