/** 从上传的 PE 字节重算 Authenticode 摘要，规则与客户端 pe.cpp 一致 */
import { SigningVerifyError } from "./error.ts";
import { readU16, readU32 } from "./zip.ts";
import { Sha256, sha256HexFrom } from "./digest.ts";
import {
  bytesCompare,
  concatBytes,
  derContext,
  derNull,
  derOctetString,
  derOid,
  derSequence,
  derSet,
} from "./der.ts";

const OID_SHA256 = "2.16.840.1.101.3.4.2.1";
const OID_SPC_PE_IMAGE_DATA = "1.3.6.1.4.1.311.2.1.15";
const OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4";
const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * 复现客户端 spc::build + build_signed_attributes 的 DER 编码，
 * 得到真正送给云端签名的 SHA-256(authenticatedAttributes)。
 */
export function peSignedAttrsDigest(fileDigestHex: string): string {
  const fileDigest = hexToBytes(fileDigestHex);
  if (fileDigest.length !== 32) throw new SigningVerifyError("bad_pe", "PE 摘要长度异常");

  // SpcString ::= unicode [0] IMPLICIT BMPSTRING（空串）
  const spcString = new Uint8Array([0x80, 0x00]);
  // SpcLink ::= file [2] EXPLICIT SpcString
  const spcLink = derContext(2, spcString);
  // SpcPeImageData ::= SEQUENCE { flags BIT STRING, file [0] EXPLICIT SpcLink }
  const peImage = derSequence(new Uint8Array([0x03, 0x01, 0x00]), derContext(0, spcLink));
  // SpcAttributeTypeAndOptionalValue ::= SEQUENCE { type OID, value SEQUENCE }
  const attribute = derSequence(derOid(OID_SPC_PE_IMAGE_DATA), peImage);
  // DigestInfo ::= SEQUENCE { digestAlgorithm, digest OCTET STRING }
  const digestInfo = derSequence(derSequence(derOid(OID_SHA256), derNull()), derOctetString(fileDigest));
  // 客户端 messageDigest 算的是 SpcIndirectDataContent 的内容字节（不含外层 SEQUENCE 头）
  const contentBody = concatBytes(attribute, digestInfo);
  const contentDigest = hexToBytes(sha256HexFrom([contentBody]));

  const contentTypeAttr = derSequence(derOid(OID_CONTENT_TYPE), derSet(derOid(OID_SPC_INDIRECT_DATA)));
  const messageDigestAttr = derSequence(derOid(OID_MESSAGE_DIGEST), derSet(derOctetString(contentDigest)));
  const attrs = [contentTypeAttr, messageDigestAttr].sort(bytesCompare);
  return sha256HexFrom([derSet(concatBytes(...attrs))]);
}

export function peAuthenticodeSha256(data: Uint8Array): string {
  if (data.length < 0x40 || data[0] !== 0x4d || data[1] !== 0x5a) {
    throw new SigningVerifyError("bad_pe", "缺少 MZ 头，不是 Windows PE 文件");
  }
  const peOffset = readU32(data, 0x3c);
  if (peOffset + 24 > data.length) throw new SigningVerifyError("bad_pe", "PE 头偏移越界");
  if (
    data[peOffset] !== 0x50 ||
    data[peOffset + 1] !== 0x45 ||
    data[peOffset + 2] !== 0x00 ||
    data[peOffset + 3] !== 0x00
  ) {
    throw new SigningVerifyError("bad_pe", "缺少 PE 签名");
  }
  const coff = peOffset + 4;
  const optional = coff + 20;
  const optionalSize = readU16(data, coff + 16);
  if (optional + optionalSize > data.length) throw new SigningVerifyError("bad_pe", "可选头越界");
  const magic = readU16(data, optional);
  let dataDir: number;
  if (magic === 0x10b) dataDir = optional + 96;
  else if (magic === 0x20b) dataDir = optional + 112;
  else throw new SigningVerifyError("bad_pe", "未知的 PE 可选头格式");
  const checksumOffset = optional + 64;
  const securityDir = dataDir + 4 * 8;
  if (securityDir + 8 > optional + optionalSize) {
    throw new SigningVerifyError("bad_pe", "PE 没有证书表目录项");
  }
  let certStart = readU32(data, securityDir);
  // 未签名文件证书表偏移为 0（或越界）：摘要范围一直算到文件末尾，
  // 与客户端 pe.cpp 一致，再按 8 字节对齐补零。
  if (certStart === 0 || certStart >= data.length) certStart = data.length;
  const aligned = (certStart + 7) & ~7;

  const afterChecksum = checksumOffset + 4;
  const afterSecurity = securityDir + 8;
  if (afterChecksum > securityDir || afterSecurity > certStart) {
    throw new SigningVerifyError("bad_pe", "PE 头部区间异常，无法计算摘要");
  }
  const hash = new Sha256();
  hash.update(data.subarray(0, checksumOffset));
  hash.update(data.subarray(afterChecksum, securityDir));
  hash.update(data.subarray(afterSecurity, certStart));
  if (aligned > certStart) hash.update(new Uint8Array(aligned - certStart));
  const digest = hash.digest();
  let out = "";
  for (const byte of digest) out += byte.toString(16).padStart(2, "0");
  return out;
}
