/**
 * APK v2 / v3 严格校验：从上传的 APK 字节重算 1 MB 分块摘要，
 * 核对客户端提交的 signed data 里的 digest，再返回 signed data 的 SHA-256 供云端签名。
 */
import { SigningVerifyError } from "./error.ts";
import { base64Decode } from "../lib/pem.ts";
import { hashByteLength, hashHexFrom, hexToBytes, type HashAlgorithm } from "./digest.ts";
import { readU32, readU64, parseZipLayout } from "./zip.ts";

const APK_SIG_BLOCK_MAGIC = "APK Sig Block 42";
const ALG_RSA_PKCS1_SHA256 = 0x0103;
const ALG_RSA_PKCS1_SHA512 = 0x0104;
const ONE_MB = 1024 * 1024;

/** APK v2/v3 的 RSA PKCS#1 v1.5 签名算法 id 只有 SHA-256 与 SHA-512 两种 */
export function apkSignatureAlgorithmId(algorithm: HashAlgorithm): number {
  if (algorithm === "sha256") return ALG_RSA_PKCS1_SHA256;
  if (algorithm === "sha512") return ALG_RSA_PKCS1_SHA512;
  throw new SigningVerifyError("bad_algorithm", "APK v2/v3 签名仅支持 SHA-256 / SHA-512");
}

export interface ApkSignerMeta {
  scheme: "v2" | "v3";
  signedData: string;
  digest?: string;
}

export interface ParsedSignedData {
  digests: Map<number, Uint8Array>;
  certificates: Uint8Array[];
  minSdk?: number;
  maxSdk?: number;
}

export interface ApkLayout {
  eocdOffset: number;
  cdOffset: number;
  cdSize: number;
  /** 新签名块将插入的位置（去掉旧签名块后的中央目录偏移） */
  blockStart: number;
}

export function locateApkLayout(data: Uint8Array): ApkLayout {
  const zip = parseZipLayout(data);
  const { eocdOffset, cdOffset, cdSize } = zip;
  let blockStart = cdOffset;
  const magic = new TextEncoder().encode(APK_SIG_BLOCK_MAGIC);
  if (cdOffset >= 24 + 8) {
    let matches = true;
    for (let i = 0; i < 16; i++) {
      if (data[cdOffset - 16 + i] !== magic[i]) {
        matches = false;
        break;
      }
    }
    if (matches) {
      const sizeBottom = readU64(data, cdOffset - 24);
      const sizeTop = readU64(data, cdOffset - 8 - sizeBottom);
      if (sizeBottom !== sizeTop) {
        throw new SigningVerifyError("bad_apk", "已有 APK Signing Block 的大小字段不一致");
      }
      const start = cdOffset - (sizeBottom + 8);
      if (start < 0 || !Number.isSafeInteger(start)) {
        throw new SigningVerifyError("bad_apk", "已有 APK Signing Block 越界");
      }
      blockStart = start;
    }
  }
  if (!zip.entries.some((entry) => entry.name === "AndroidManifest.xml")) {
    throw new SigningVerifyError("bad_apk", "文件里没有 AndroidManifest.xml，不是有效的 APK");
  }
  return { eocdOffset, cdOffset, cdSize, blockStart };
}

function writeU32(target: Uint8Array, offset: number, value: number): void {
  target[offset] = value & 0xff;
  target[offset + 1] = (value >>> 8) & 0xff;
  target[offset + 2] = (value >>> 16) & 0xff;
  target[offset + 3] = (value >>> 24) & 0xff;
}

/** 按 Android 规范计算 sections 1/3/4 的分块摘要（1 MB 分块，0xa5/0x5a 前缀） */
export function apkChunkedContentDigest(data: Uint8Array, layout: ApkLayout, algorithm: HashAlgorithm = "sha256"): string {
  apkSignatureAlgorithmId(algorithm);
  const digestLength = hashByteLength(algorithm);
  const eocd = data.slice(layout.eocdOffset);
  // 计算摘要时 EOCD 里的中央目录偏移指向 APK Signing Block 起始位置
  writeU32(eocd, 16, layout.blockStart);
  const sections = [
    data.subarray(0, layout.blockStart),
    data.subarray(layout.cdOffset, layout.cdOffset + layout.cdSize),
    eocd,
  ];
  const chunkDigests: Uint8Array[] = [];
  for (const section of sections) {
    for (let offset = 0; offset < section.length; offset += ONE_MB) {
      const chunk = section.subarray(offset, Math.min(offset + ONE_MB, section.length));
      const prefixed = new Uint8Array(5 + chunk.length);
      prefixed[0] = 0xa5;
      writeU32(prefixed, 1, chunk.length);
      prefixed.set(chunk, 5);
      chunkDigests.push(hexToBytes(hashHexFrom(algorithm, [prefixed])));
    }
  }
  if (chunkDigests.length > 0xffffffff) {
    throw new SigningVerifyError("bad_apk", "APK 分块数量超出上限");
  }
  const top = new Uint8Array(5 + chunkDigests.length * digestLength);
  top[0] = 0x5a;
  writeU32(top, 1, chunkDigests.length);
  let cursor = 5;
  for (const digest of chunkDigests) {
    top.set(digest, cursor);
    cursor += digest.length;
  }
  return hashHexFrom(algorithm, [top]);
}


function readLengthPrefixed(data: Uint8Array, cursor: number): { value: Uint8Array; next: number } {
  if (cursor + 4 > data.length) throw new SigningVerifyError("bad_apk", "signed data 长度越界");
  const length = readU32(data, cursor);
  const start = cursor + 4;
  const end = start + length;
  if (end > data.length) throw new SigningVerifyError("bad_apk", "signed data 长度越界");
  return { value: data.subarray(start, end), next: end };
}

export function parseSignedData(signedData: Uint8Array, scheme: "v2" | "v3"): ParsedSignedData {
  let cursor = 0;
  const digestsList = readLengthPrefixed(signedData, cursor);
  cursor = digestsList.next;
  const digests = new Map<number, Uint8Array>();
  {
    const seq = digestsList.value;
    let inner = 0;
    while (inner < seq.length) {
      if (inner + 4 > seq.length) throw new SigningVerifyError("bad_apk", "digests 结构损坏");
      // 每个 digest 条目本身也是带长度前缀的：LP(algId + LP(digest))
      const entry = readLengthPrefixed(seq, inner);
      inner = entry.next;
      if (entry.value.length < 4) throw new SigningVerifyError("bad_apk", "digests 结构损坏");
      const algorithmId = readU32(entry.value, 0);
      const digest = readLengthPrefixed(entry.value, 4);
      if (digest.next !== entry.value.length) {
        throw new SigningVerifyError("bad_apk", "digest 条目尾部有多余数据");
      }
      digests.set(algorithmId, digest.value);
    }
  }

  const certsList = readLengthPrefixed(signedData, cursor);
  cursor = certsList.next;
  const certificates: Uint8Array[] = [];
  {
    const seq = certsList.value;
    let inner = 0;
    while (inner < seq.length) {
      const cert = readLengthPrefixed(seq, inner);
      certificates.push(cert.value);
      inner = cert.next;
    }
  }

  let minSdk: number | undefined;
  let maxSdk: number | undefined;
  if (scheme === "v3") {
    if (cursor + 8 > signedData.length) throw new SigningVerifyError("bad_apk", "v3 signed data 缺少 SDK 范围");
    minSdk = readU32(signedData, cursor);
    maxSdk = readU32(signedData, cursor + 4);
    cursor += 8;
  }

  const attrs = readLengthPrefixed(signedData, cursor);
  cursor = attrs.next;
  if (cursor !== signedData.length) {
    throw new SigningVerifyError("bad_apk", "signed data 尾部有多余数据");
  }
  return { digests, certificates, minSdk, maxSdk };
}

export interface ApkVerifyResult {
  digests: string[];
  contentDigest: string;
}

export async function verifyApkUpload(
  fileBytes: Uint8Array,
  signers: ApkSignerMeta[],
  clientCertDer: Uint8Array | null,
  algorithm: HashAlgorithm = "sha256",
): Promise<ApkVerifyResult> {
  const algorithmId = apkSignatureAlgorithmId(algorithm);
  const display = algorithm === "sha512" ? "SHA-512" : "SHA-256";
  if (!Array.isArray(signers) || signers.length === 0) {
    throw new SigningVerifyError("apk_bad_request", "缺少 APK 签名方案（v2 / v3）");
  }
  if (signers.length > 2) {
    throw new SigningVerifyError("apk_bad_request", "一次最多提交 v2 与 v3 两个签名");
  }
  const seen = new Set<string>();
  const layout = locateApkLayout(fileBytes);
  const contentDigest = apkChunkedContentDigest(fileBytes, layout, algorithm);
  const expectedContent = hexToBytes(contentDigest);
  const digestLength = hashByteLength(algorithm);

  const digests: string[] = [];
  for (const signer of signers) {
    if (signer.scheme !== "v2" && signer.scheme !== "v3") {
      throw new SigningVerifyError("apk_bad_request", "APK 签名方案只能是 v2 或 v3");
    }
    if (seen.has(signer.scheme)) {
      throw new SigningVerifyError("apk_bad_request", `重复的 APK 签名方案：${signer.scheme}`);
    }
    seen.add(signer.scheme);
    let signedData: Uint8Array;
    try {
      signedData = base64Decode(signer.signedData ?? "");
    } catch {
      throw new SigningVerifyError("apk_bad_request", `${signer.scheme} signed data 不是合法 base64`);
    }
    if (signedData.length === 0) {
      throw new SigningVerifyError("apk_bad_request", `${signer.scheme} signed data 为空`);
    }
    const parsed = parseSignedData(signedData, signer.scheme);
    const digest = parsed.digests.get(algorithmId);
    if (!digest) {
      throw new SigningVerifyError("apk_bad_algorithm", `${signer.scheme} 必须包含 RSA PKCS#1 v1.5 + ${display} 摘要`);
    }
    if (digest.length !== digestLength || !bytesEqual(digest, expectedContent)) {
      throw new SigningVerifyError("apk_digest_mismatch", `${signer.scheme} signed data 里的分块摘要与上传的 APK 不一致`);
    }
    if (parsed.certificates.length === 0) {
      throw new SigningVerifyError("apk_bad_request", `${signer.scheme} signed data 缺少签名证书`);
    }
    if (clientCertDer && !bytesEqual(parsed.certificates[0]!, clientCertDer)) {
      throw new SigningVerifyError("apk_cert_mismatch", `${signer.scheme} signed data 的证书与当前签名证书不一致`);
    }
    if (signer.scheme === "v3") {
      if ((parsed.minSdk ?? 0) > (parsed.maxSdk ?? 0)) {
        throw new SigningVerifyError("apk_bad_request", "v3 SDK 范围不合法");
      }
    }
    const signedDataDigest = hashHexFrom(algorithm, [signedData]);
    if (signer.digest && signer.digest.toLowerCase() !== signedDataDigest) {
      throw new SigningVerifyError("apk_signed_data_digest_mismatch", `${signer.scheme} 提交的摘要与 signed data 不一致`);
    }
    digests.push(signedDataDigest);
  }
  return { digests, contentDigest };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}
