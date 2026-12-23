/**
 * JAR 严格校验：MANIFEST.MF 条目摘要 ↔ ZIP 条目解压内容，SF 整体摘要 ↔ MANIFEST.MF，
 * 再复现客户端 signedAttrs 的 DER 编码得出真正送签的摘要。
 */
import { SigningVerifyError } from "./error.ts";
import { base64Decode } from "../lib/pem.ts";
import { bytesCompare, concatBytes, derOctetString, derOid, derSequence, derSet } from "./der.ts";
import { hashByteLength, hashHexFrom, hexToBytes, type HashAlgorithm } from "./digest.ts";
import { extractZipEntry, isDirectoryEntry, parseZipLayout } from "./zip.ts";

const OID_ID_DATA = "1.2.840.113549.1.7.1";
const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";

interface ManifestSection {
  attrs: Map<string, string>;
}

interface ParsedJarText {
  main: ManifestSection;
  sections: ManifestSection[];
}

function parseJarText(bytes: Uint8Array): ParsedJarText {
  const text = new TextDecoder("utf-8").decode(bytes);
  const rawLines = text.split(/\r?\n/);
  const logicalLines: string[] = [];
  for (const line of rawLines) {
    if (line.startsWith(" ") && logicalLines.length > 0) {
      logicalLines[logicalLines.length - 1] += line.slice(1);
    } else if (line.length === 0) {
      logicalLines.push("");
    } else {
      logicalLines.push(line);
    }
  }
  const sections: ManifestSection[] = [];
  let current = new Map<string, string>();
  let started = false;
  for (const line of logicalLines) {
    if (line === "") {
      if (started) {
        sections.push({ attrs: current });
        current = new Map();
        started = false;
      }
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    current.set(key, value);
    started = true;
  }
  if (started) sections.push({ attrs: current });
  if (sections.length === 0) throw new SigningVerifyError("bad_jar", "MANIFEST.MF 为空或格式不正确");
  return { main: sections[0]!, sections: sections.slice(1) };
}

/** JAR 规范里的算法名：SHA-1 写作 SHA1，其余写作 SHA-256 / SHA-384 / SHA-512 */
export function jarAlgorithmName(algorithm: HashAlgorithm): string {
  return algorithm === "sha1" ? "SHA1" : `SHA-${algorithm.slice(3)}`;
}

function digestAttrName(algorithm: HashAlgorithm): string {
  return `${jarAlgorithmName(algorithm).toLowerCase()}-digest`;
}

function manifestDigestAttrName(algorithm: HashAlgorithm): string {
  return `${jarAlgorithmName(algorithm).toLowerCase()}-digest-manifest`;
}

export function isJarSignatureEntry(name: string): boolean {
  const upper = name.toUpperCase();
  if (upper === "META-INF/MANIFEST.MF") return true;
  if (!upper.startsWith("META-INF/")) return false;
  const rest = upper.slice("META-INF/".length);
  if (rest.includes("/")) return false;
  if (rest.startsWith("SIG-")) return true;
  return rest.endsWith(".SF") || rest.endsWith(".RSA") || rest.endsWith(".DSA") || rest.endsWith(".EC");
}

export function buildJarSignedAttrsDigest(sfBytes: Uint8Array, algorithm: HashAlgorithm = "sha256"): string {
  // 取二进制摘要作为 messageDigest 属性值
  const sfDigest = hexToBytes(hashHexFrom(algorithm, [sfBytes]));
  const contentTypeAttr = derSequence(
    derOid(OID_CONTENT_TYPE),
    derSet(derOid(OID_ID_DATA)),
  );
  const messageDigestAttr = derSequence(
    derOid(OID_MESSAGE_DIGEST),
    derSet(derOctetString(sfDigest)),
  );
  const attrs = [contentTypeAttr, messageDigestAttr].sort(bytesCompare);
  const signedAttrs = derSet(concatBytes(...attrs));
  return hashHexFrom(algorithm, [signedAttrs]);
}

export async function verifyJarUpload(
  fileBytes: Uint8Array,
  manifestB64: string,
  sfB64: string,
  clientDigestHex: string,
  algorithm: HashAlgorithm = "sha256",
): Promise<string> {
  const display = jarAlgorithmName(algorithm);
  let manifestBytes: Uint8Array;
  let sfBytes: Uint8Array;
  try {
    manifestBytes = base64Decode(manifestB64);
    sfBytes = base64Decode(sfB64);
  } catch {
    throw new SigningVerifyError("jar_bad_request", "MANIFEST.MF 或 .SF 不是合法 base64");
  }
  if (manifestBytes.length === 0 || sfBytes.length === 0) {
    throw new SigningVerifyError("jar_bad_request", "缺少 MANIFEST.MF 或 .SF");
  }

  // SF 必须包含整个 MANIFEST.MF 的摘要
  const sfParsed = parseJarText(sfBytes);
  const manifestDigestAttr = sfParsed.main.attrs.get(manifestDigestAttrName(algorithm));
  if (!manifestDigestAttr) {
    throw new SigningVerifyError("jar_sf_invalid", `.SF 缺少 ${display}-Digest-Manifest`);
  }
  let expectedManifestDigest: Uint8Array;
  try {
    expectedManifestDigest = base64Decode(manifestDigestAttr);
  } catch {
    throw new SigningVerifyError("jar_sf_invalid", `.SF 的 ${display}-Digest-Manifest 不是合法 base64`);
  }
  const actualManifestHex = hashHexFrom(algorithm, [manifestBytes]);
  const expectedManifestHex = Array.from(expectedManifestDigest, (b) => b.toString(16).padStart(2, "0")).join("");
  if (actualManifestHex !== expectedManifestHex) {
    throw new SigningVerifyError("jar_sf_mismatch", ".SF 与 MANIFEST.MF 不匹配");
  }

  // 校验 MANIFEST 中每个受保护条目的摘要与 ZIP 解压内容一致
  const manifestParsed = parseJarText(manifestBytes);
  const sectionsByName = new Map<string, ManifestSection>();
  for (const section of manifestParsed.sections) {
    const name = section.attrs.get("name");
    if (name) sectionsByName.set(name, section);
  }
  const layout = parseZipLayout(fileBytes);
  const protectedEntries = layout.entries.filter((entry) => !isDirectoryEntry(entry) && !isJarSignatureEntry(entry.name));
  if (protectedEntries.length === 0) {
    throw new SigningVerifyError("jar_empty", "JAR 中没有可签名的条目");
  }
  for (const entry of protectedEntries) {
    const section = sectionsByName.get(entry.name);
    if (!section) {
      throw new SigningVerifyError("jar_manifest_incomplete", `MANIFEST.MF 缺少条目：${entry.name}`);
    }
    const value = section.attrs.get(digestAttrName(algorithm));
    if (!value) {
      throw new SigningVerifyError("jar_manifest_incomplete", `MANIFEST.MF 缺少 ${display}-Digest：${entry.name}`);
    }
    let expected: Uint8Array;
    try {
      expected = base64Decode(value);
    } catch {
      throw new SigningVerifyError("jar_manifest_invalid", `MANIFEST.MF 摘要不是合法 base64：${entry.name}`);
    }
    if (expected.length !== hashByteLength(algorithm)) {
      throw new SigningVerifyError("jar_manifest_invalid", `MANIFEST.MF 摘要长度不对：${entry.name}`);
    }
    const content = await extractZipEntry(fileBytes, entry);
    const actualHex = hashHexFrom(algorithm, [content]);
    const expectedHex = Array.from(expected, (b) => b.toString(16).padStart(2, "0")).join("");
    if (actualHex !== expectedHex) {
      throw new SigningVerifyError("jar_entry_mismatch", `条目内容与 MANIFEST.MF 摘要不一致：${entry.name}`);
    }
  }

  const digest = buildJarSignedAttrsDigest(sfBytes, algorithm);
  if (clientDigestHex && clientDigestHex.toLowerCase() !== digest) {
    throw new SigningVerifyError("jar_digest_mismatch", "提交的待签摘要与服务端重算结果不一致");
  }
  return digest;
}
