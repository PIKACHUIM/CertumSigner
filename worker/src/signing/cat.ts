/**
 * Windows 目录（.cat）严格模式校验：从上传的目录文件重新解析 CTL 并重建签名属性，
 * 与客户端提交的 signedAttrs 核对后返回其 SHA-256 作为服务端签名输入。
 */
import { SigningVerifyError } from "./error.ts";
import { bytesToHex, hashByteLength, hashHexFrom, hexToBytes, type HashAlgorithm } from "./digest.ts";
import { bytesCompare, concatBytes, derOctetString, derOid, derSequence, derSet } from "./der.ts";
import { base64Decode } from "../lib/pem.ts";

const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
const OID_SPC_SP_OPUS_INFO = "1.3.6.1.4.1.311.2.1.12";

interface Tlv {
  tag: number;
  start: number;
  content: number;
  end: number;
}

function readTlv(data: Uint8Array, offset: number, limit: number): Tlv {
  if (offset >= limit || limit > data.length) throw new SigningVerifyError("bad_cat", "目录文件 DER 结构不完整");
  const tag = data[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new SigningVerifyError("bad_cat", "目录文件含不支持的多字节 DER 标签");
  let pos = offset + 1;
  if (pos >= limit) throw new SigningVerifyError("bad_cat", "目录文件 DER 长度缺失");
  const first = data[pos++]!;
  let length = 0;
  if (first < 0x80) {
    length = first;
  } else {
    const count = first & 0x7f;
    if (count === 0 || count > 4 || pos + count > limit) throw new SigningVerifyError("bad_cat", "目录文件 DER 长度非法");
    for (let i = 0; i < count; i++) length = length * 256 + data[pos++]!;
  }
  if (length > limit - pos) throw new SigningVerifyError("bad_cat", "目录文件 DER 元素越界");
  return { tag, start: offset, content: pos, end: pos + length };
}

function children(data: Uint8Array, parent: Tlv): Tlv[] {
  const out: Tlv[] = [];
  let pos = parent.content;
  while (pos < parent.end) {
    const child = readTlv(data, pos, parent.end);
    out.push(child);
    pos = child.end;
  }
  return out;
}

function decodeOid(data: Uint8Array, tlv: Tlv): string {
  if (tlv.tag !== 0x06 || tlv.content >= tlv.end) return "";
  let pos = tlv.content;
  const initial = data[pos++]!;
  let first = Math.floor(initial / 40);
  if (first > 2) first = 2;
  const parts = [String(first), String(initial - first * 40)];
  let value = 0;
  let open = false;
  while (pos < tlv.end) {
    const byte = data[pos++]!;
    value = value * 128 + (byte & 0x7f);
    open = true;
    if ((byte & 0x80) === 0) {
      parts.push(String(value));
      value = 0;
      open = false;
    } else if (value > 0x1fffffff) {
      return "";
    }
  }
  if (open) return "";
  return parts.join(".");
}

/** 从目录文件提取 eContentType 与 CTL DER 字节 */
export function parseCatalogContent(data: Uint8Array): { contentTypeOid: string; ctl: Uint8Array } {
  const outer = readTlv(data, 0, data.length);
  if (outer.tag !== 0x30 || outer.end !== data.length) {
    throw new SigningVerifyError("bad_cat", "不是合法的目录文件（PKCS#7 结构不完整）");
  }
  const ci = children(data, outer);
  if (ci.length < 2 || ci[0]!.tag !== 0x06 || ci[1]!.tag !== 0xa0) {
    throw new SigningVerifyError("bad_cat", "目录文件不是 PKCS#7 ContentInfo");
  }
  if (decodeOid(data, ci[0]!) !== OID_SIGNED_DATA) {
    throw new SigningVerifyError("bad_cat", "目录文件不是 PKCS#7 SignedData");
  }
  const signedData = readTlv(data, ci[1]!.content, ci[1]!.end);
  if (signedData.tag !== 0x30 || signedData.end !== ci[1]!.end) {
    throw new SigningVerifyError("bad_cat", "目录文件的 SignedData 结构无效");
  }
  const sd = children(data, signedData);
  if (sd.length < 4 || sd[0]!.tag !== 0x02 || sd[1]!.tag !== 0x31 || sd[2]!.tag !== 0x30) {
    throw new SigningVerifyError("bad_cat", "目录文件的 SignedData 缺少必需字段");
  }
  const contentInfo = children(data, sd[2]!);
  if (contentInfo.length < 2 || contentInfo[0]!.tag !== 0x06 || contentInfo[1]!.tag !== 0xa0) {
    throw new SigningVerifyError("bad_cat", "目录文件缺少 eContent");
  }
  const contentTypeOid = decodeOid(data, contentInfo[0]!);
  if (!contentTypeOid) throw new SigningVerifyError("bad_cat", "目录文件的 eContentType 无效");

  const start = contentInfo[1]!.content;
  const end = contentInfo[1]!.end;
  if (start >= end) throw new SigningVerifyError("bad_cat", "目录文件内容为空");
  let ctl: Uint8Array;
  if (data[start] === 0x04) {
    const octets = readTlv(data, start, end);
    if (octets.tag !== 0x04 || octets.end !== end) throw new SigningVerifyError("bad_cat", "目录文件的 eContent 编码无效");
    ctl = data.subarray(octets.content, octets.end);
  } else {
    ctl = data.subarray(start, end);
  }
  const ctlTlv = readTlv(ctl, 0, ctl.length);
  if (ctlTlv.tag !== 0x30 || ctlTlv.end !== ctl.length) {
    throw new SigningVerifyError("bad_cat", "目录文件的 CTL 不是完整的 SEQUENCE");
  }
  return { contentTypeOid, ctl };
}

/** 按目录签名规则（contentType + messageDigest(CTL 内容) + SpcSpOpusInfo）重建 authenticatedAttributes */
export function buildCatalogSignedAttrs(
  data: Uint8Array,
  algorithm: HashAlgorithm = "sha256",
): { signedAttrs: Uint8Array; contentTypeOid: string } {
  const { contentTypeOid, ctl } = parseCatalogContent(data);
  const ctlTlv = readTlv(ctl, 0, ctl.length);
  const ctlBody = ctl.subarray(ctlTlv.content, ctlTlv.end);
  const digest = hashHexFrom(algorithm, [ctlBody]);
  const digestBytes = hexToBytes(digest);
  if (digestBytes.length !== hashByteLength(algorithm)) {
    throw new SigningVerifyError("bad_cat", "目录摘要长度异常");
  }

  const contentTypeAttr = derSequence(derOid(OID_CONTENT_TYPE), derSet(derOid(contentTypeOid)));
  const messageDigestAttr = derSequence(derOid(OID_MESSAGE_DIGEST), derSet(derOctetString(digestBytes)));
  const opusAttr = derSequence(derOid(OID_SPC_SP_OPUS_INFO), derSet(derSequence()));
  const attrs = [contentTypeAttr, messageDigestAttr, opusAttr].sort(bytesCompare);
  return { signedAttrs: derSet(concatBytes(...attrs)), contentTypeOid };
}

export function verifyCatalogUpload(
  fileBytes: Uint8Array,
  meta: { signedAttrs?: string },
  algorithm: HashAlgorithm = "sha256",
): string {
  const { signedAttrs: expected } = buildCatalogSignedAttrs(fileBytes, algorithm);
  if (typeof meta.signedAttrs === "string" && meta.signedAttrs.trim()) {
    let submitted: Uint8Array;
    try {
      submitted = base64Decode(meta.signedAttrs);
    } catch {
      throw new SigningVerifyError("bad_request", "meta.signedAttrs 不是合法 base64");
    }
    if (submitted.length !== expected.length) {
      throw new SigningVerifyError("signed_attrs_mismatch", "提交的目录签名属性与上传文件重算结果不一致");
    }
    let diff = 0;
    for (let i = 0; i < expected.length; i++) diff |= submitted[i]! ^ expected[i]!;
    if (diff !== 0) {
      throw new SigningVerifyError("signed_attrs_mismatch", "提交的目录签名属性与上传文件重算结果不一致");
    }
  }
  return hashHexFrom(algorithm, [expected]);
}

export interface CatalogMemberDigest {
  algorithm: HashAlgorithm;
  /** 目录成员记录的原始文件摘要（小写十六进制） */
  digest: string;
}

function decodeUtf16LeHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    const low = bytes[i]!;
    const high = bytes[i + 1]!;
    if (low === 0 && high === 0) break;
    if (high !== 0) throw new SigningVerifyError("bad_cat", "目录成员的哈希字符串编码无效");
    out += String.fromCharCode(low);
  }
  return out;
}

const DIGEST_OID_TO_ALGORITHM: Record<string, HashAlgorithm> = {
  "1.3.14.3.2.26": "sha1",
  "2.16.840.1.101.3.4.2.1": "sha256",
  "2.16.840.1.101.3.4.2.2": "sha384",
  "2.16.840.1.101.3.4.2.3": "sha512",
};

/**
 * 解析目录 CTL 中每个成员记录的原始文件摘要。
 * 严格模式签目录时服务端用它核对 meta.sourceSha256，确保查杀的是原始文件而不是 .cat 本身。
 */
export function extractCatalogMemberDigests(data: Uint8Array): CatalogMemberDigest[] {
  const { ctl } = parseCatalogContent(data);
  const ctlTlv = readTlv(ctl, 0, ctl.length);
  const parts = children(ctl, ctlTlv);
  let entries: Tlv | undefined;
  for (let i = 3; i < parts.length; i++) {
    const part = parts[i]!;
    if (part.tag !== 0x30) continue;
    const kids = children(ctl, part);
    if (kids.length === 0 || kids[0]!.tag !== 0x30) continue;
    const firstKids = children(ctl, kids[0]!);
    if (firstKids.length > 0 && firstKids[0]!.tag === 0x04) {
      entries = part;
      break;
    }
  }
  if (!entries) return [];

  const out: CatalogMemberDigest[] = [];
  for (const entry of children(ctl, entries)) {
    if (entry.tag !== 0x30) continue;
    const fields = children(ctl, entry);
    if (fields.length < 2 || fields[0]!.tag !== 0x04 || fields[1]!.tag !== 0x31) {
      throw new SigningVerifyError("bad_cat", "目录成员结构无效");
    }
    const rawHash = ctl.subarray(fields[0]!.content, fields[0]!.end);
    const algorithmForHexLength = (length: number): HashAlgorithm | null => {
      if (length === 40) return "sha1";
      if (length === 64) return "sha256";
      if (length === 96) return "sha384";
      if (length === 128) return "sha512";
      return null;
    };
    const algorithmForByteLength = (length: number): HashAlgorithm | null => {
      if (length === 20) return "sha1";
      if (length === 32) return "sha256";
      if (length === 48) return "sha384";
      if (length === 64) return "sha512";
      return null;
    };
    // 目录成员有两种写法：makecat/客户端生成的 UTF-16LE 十六进制字符串，以及系统新目录直接放的原始摘要字节
    let hashText: string;
    try {
      const decoded = decodeUtf16LeHex(rawHash);
      hashText = /^[0-9a-fA-F]+$/.test(decoded) && algorithmForHexLength(decoded.length) ? decoded : "";
    } catch {
      hashText = "";
    }
    let found: CatalogMemberDigest | null = null;
    if (hashText) {
      found = {
        algorithm: algorithmForHexLength(hashText.length)!,
        digest: hashText.toLowerCase(),
      };
    } else {
      const rawAlgorithm = algorithmForByteLength(rawHash.length);
      if (rawAlgorithm) found = { algorithm: rawAlgorithm, digest: bytesToHex(rawHash).toLowerCase() };
    }
    let attrApplied = false;
    for (const attr of children(ctl, fields[1]!)) {
      if (attrApplied || attr.tag !== 0x30) continue;
      const attrParts = children(ctl, attr);
      if (attrParts.length !== 2 || attrParts[0]!.tag !== 0x06 || attrParts[1]!.tag !== 0x31) continue;
      if (decodeOid(ctl, attrParts[0]!) !== "1.3.6.1.4.1.311.2.1.4") continue;
      for (const value of children(ctl, attrParts[1]!)) {
        if (value.tag !== 0x30) continue;
        const valueParts = children(ctl, value);
        if (valueParts.length < 2 || valueParts[0]!.tag !== 0x30 || valueParts[1]!.tag !== 0x30) continue;
        const digestParts = children(ctl, valueParts[1]!);
        if (digestParts.length < 2 || digestParts[0]!.tag !== 0x30 || digestParts[1]!.tag !== 0x04) continue;
        const algParts = children(ctl, digestParts[0]!);
        if (algParts.length === 0 || algParts[0]!.tag !== 0x06) continue;
        const algorithm = DIGEST_OID_TO_ALGORITHM[decodeOid(ctl, algParts[0]!)];
        if (!algorithm) continue;
        const attrDigest = bytesToHex(ctl.subarray(digestParts[1]!.content, digestParts[1]!.end)).toLowerCase();
        if (found && found.digest.toLowerCase() !== attrDigest) {
          throw new SigningVerifyError("bad_cat", "目录成员的哈希字符串与摘要属性不一致");
        }
        found = { algorithm, digest: attrDigest };
        attrApplied = true;
        break;
      }
    }
    if (!found) throw new SigningVerifyError("bad_cat", "目录成员缺少摘要属性");
    out.push(found);
  }
  return out;
}

/**
 * 严格模式签目录：查杀对象是目录成员记录的原始文件，而不是 .cat 自身。
 * 校验 meta.sourceSha256 必须覆盖目录里的每个成员摘要，返回需要查杀的 SHA-256 列表。
 */
export function resolveCatalogScanTargets(data: Uint8Array, declaredRaw: unknown): string[] {
  const members = extractCatalogMemberDigests(data);
  if (members.length === 0) {
    throw new SigningVerifyError("cat_empty", "目录里没有可校验的成员，无法核对原始文件查杀结果");
  }
  if (members.some((member) => member.algorithm !== "sha256")) {
    throw new SigningVerifyError(
      "cat_scan_source_unsupported",
      "目录成员不是 SHA-256 摘要，无法核对原始文件查杀结果，请用新版客户端重新生成 CAT",
    );
  }
  const declared = Array.isArray(declaredRaw)
    ? declaredRaw
        .filter((value): value is string => typeof value === "string")
        .map((value) => value.trim().toLowerCase())
        .filter((value) => /^[0-9a-f]{64}$/.test(value))
    : [];
  const memberSet = new Set(members.map((member) => member.digest.toLowerCase()));
  const declaredSet = new Set(declared);
  if (declaredSet.size === 0 || declaredSet.size !== memberSet.size || [...memberSet].some((digest) => !declaredSet.has(digest))) {
    throw new SigningVerifyError(
      "cat_sources_required",
      "严格模式签目录需要提供全部原始文件的 SHA-256（meta.sourceSha256）且与目录成员一致，请用新版客户端「生成 CAT」重新生成后再签名",
    );
  }
  return [...memberSet];
}
