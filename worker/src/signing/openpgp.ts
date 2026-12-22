/**
 * 最小的 OpenPGP v4 RSA 密钥解析与指纹计算。
 *
 * 仅用于导入 OpenPGP 私钥做原始 RSA 签名（RPM / DEB / AppImage / Flatpak 等包的
 * OpenPGP 分离签名由客户端按 RFC 4880 组装）。支持未加密的 RSA 私钥包；
 * 加密私钥会返回明确错误，不静默失败。
 */
import type { RsaPrivateKey } from "./rsa.ts";
import { base64Decode, base64Encode } from "../lib/pem.ts";
import { bytesToBigIntExport } from "./rsa.ts";

export interface OpenPgpKeyInfo {
  privateKey: RsaPrivateKey;
  fingerprint: string; // 40 位大写十六进制
  keyId: string; // 16 位大写十六进制
  publicKeyPacket: Uint8Array; // 公钥包 body（用于客户端验证/签名头）
  createdAt: number;
}

function readMpi(data: Uint8Array, offset: number): { value: bigint; next: number } {
  if (offset + 2 > data.length) throw new Error("OpenPGP MPI 长度越界");
  const bits = (data[offset]! << 8) | data[offset + 1]!;
  const bytes = Math.ceil(bits / 8);
  if (offset + 2 + bytes > data.length) throw new Error("OpenPGP MPI 数据越界");
  return { value: bytesToBigIntExport(data.subarray(offset + 2, offset + 2 + bytes)), next: offset + 2 + bytes };
}

interface Packet {
  tag: number;
  body: Uint8Array;
}

function parsePackets(data: Uint8Array): Packet[] {
  const packets: Packet[] = [];
  let offset = 0;
  while (offset < data.length) {
    const first = data[offset++]!;
    if ((first & 0x80) === 0) throw new Error("OpenPGP 数据包格式不正确");
    let tag: number;
    let length: number;
    if (first & 0x40) {
      // 新式数据包头（RFC 4880 §4.2.2）
      tag = first & 0x3f;
      if (offset >= data.length) throw new Error("OpenPGP 数据包长度缺失");
      length = data[offset++]!;
      if (length < 192) {
        // length 已就绪
      } else if (length < 224) {
        if (offset >= data.length) throw new Error("OpenPGP 数据包长度越界");
        length = ((length - 192) << 8) + data[offset++]! + 192;
      } else if (length === 255) {
        if (offset + 4 > data.length) throw new Error("OpenPGP 数据包长度越界");
        length = ((data[offset]! << 24) | (data[offset + 1]! << 16) | (data[offset + 2]! << 8) | data[offset + 3]!) >>> 0;
        offset += 4;
      } else {
        throw new Error("暂不支持 OpenPGP 部分长度数据包");
      }
    } else {
      // 旧式数据包头：GnuPG 导出的私钥常见这种格式
      tag = (first >> 2) & 0x0f;
      const lengthType = first & 0x03;
      if (lengthType === 0) {
        if (offset + 1 > data.length) throw new Error("OpenPGP 数据包长度越界");
        length = data[offset++]!;
      } else if (lengthType === 1) {
        if (offset + 2 > data.length) throw new Error("OpenPGP 数据包长度越界");
        length = (data[offset]! << 8) | data[offset + 1]!;
        offset += 2;
      } else if (lengthType === 2) {
        if (offset + 4 > data.length) throw new Error("OpenPGP 数据包长度越界");
        length = ((data[offset]! << 24) | (data[offset + 1]! << 16) | (data[offset + 2]! << 8) | data[offset + 3]!) >>> 0;
        offset += 4;
      } else {
        length = data.length - offset;
      }
    }
    if (offset + length > data.length) throw new Error("OpenPGP 数据包内容越界");
    packets.push({ tag, body: data.subarray(offset, offset + length) });
    offset += length;
  }
  return packets;
}

function dearmor(text: string): Uint8Array {
  const trimmed = text.trim();
  const match = /-----BEGIN PGP [A-Z ]+-----([\s\S]*?)-----END PGP [A-Z ]+-----/.exec(trimmed);
  if (!match) {
    // 也允许直接粘贴裸 base64（部分控制台导出工具）
    try {
      return base64Decode(trimmed);
    } catch {
      throw new Error("无法解析 OpenPGP 密钥（不是 ASCII Armor 或 base64）");
    }
  }
  const lines = match[1]!.split(/\r?\n/).map((line) => line.trim());
  const body: string[] = [];
  for (const line of lines) {
    if (!line) continue;
    if (line.startsWith("=")) continue; // CRC24
    body.push(line);
  }
  if (body.length === 0) throw new Error("OpenPGP 密钥内容为空");
  return base64Decode(body.join(""));
}

function parseRsaPublicBody(body: Uint8Array): { n: bigint; e: bigint; offset: number } {
  if (body.length < 7 || body[0] !== 4) throw new Error("只支持 OpenPGP v4 RSA 密钥");
  const algorithm = body[5]!;
  if (algorithm !== 1 && algorithm !== 2 && algorithm !== 3) {
    throw new Error("只支持 OpenPGP RSA 密钥（算法 1 / 2 / 3）");
  }
  let offset = 6;
  const n = readMpi(body, offset);
  offset = n.next;
  const e = readMpi(body, offset);
  return { n: n.value, e: e.value, offset: e.next };
}

function fingerprintOf(publicKeyPacket: Uint8Array): Promise<{ fingerprint: string; keyId: string }> {
  // RFC 4880 §12.2: SHA-1(0x99 || 2-byte length || public key packet body)
  const buf = new Uint8Array(3 + publicKeyPacket.length);
  buf[0] = 0x99;
  buf[1] = (publicKeyPacket.length >> 8) & 0xff;
  buf[2] = publicKeyPacket.length & 0xff;
  buf.set(publicKeyPacket, 3);
  return crypto.subtle.digest("SHA-1", buf).then((digest) => {
    const bytes = new Uint8Array(digest);
    let hex = "";
    for (const b of bytes) hex += b.toString(16).padStart(2, "0");
    const fp = hex.toUpperCase();
    return { fingerprint: fp, keyId: fp.slice(24) };
  });
}

export async function parseOpenPgpPrivateKey(armored: string): Promise<OpenPgpKeyInfo> {
  const packets = parsePackets(dearmor(armored));
  const secret = packets.find((packet) => packet.tag === 5 || packet.tag === 7);
  if (!secret) throw new Error("OpenPGP 私钥里找不到密钥数据包");
  const body = secret.body;
  const pub = parseRsaPublicBody(body);
  let offset = pub.offset;
  if (offset >= body.length) throw new Error("OpenPGP 私钥缺少 S2K 使用标记");
  const usage = body[offset++]!;
  if (usage !== 0) throw new Error("暂不支持带口令加密的 OpenPGP 私钥，请先导出未加密的私钥");
  const d = readMpi(body, offset);
  offset = d.next;
  const p = readMpi(body, offset);
  offset = p.next;
  const q = readMpi(body, offset);
  offset = q.next;
  const u = readMpi(body, offset);
  offset = u.next;
  if (offset + 2 <= body.length) {
    let sum = 0;
    for (let i = pub.offset; i < offset; i++) sum = (sum + body[i]!) & 0xffff;
    const stored = (body[offset]! << 8) | body[offset + 1]!;
    if (stored !== 0 && stored !== sum) throw new Error("OpenPGP 私钥校验和不匹配");
  }
  const publicKeyPacket = body.subarray(0, pub.offset);
  const fp = await fingerprintOf(publicKeyPacket);
  return {
    privateKey: { n: pub.n, e: pub.e, d: d.value, bits: pub.n.toString(2).length },
    fingerprint: fp.fingerprint,
    keyId: fp.keyId,
    publicKeyPacket,
    createdAt: (body[1]! << 24) | (body[2]! << 16) | (body[3]! << 8) | body[4]!,
  };
}

export interface OpenPgpPublicKey {
  n: bigint;
  e: bigint;
  fingerprint: string;
  keyId: string;
  publicKeyPacket: Uint8Array;
}

export async function parseOpenPgpPublicKey(armored: string): Promise<OpenPgpPublicKey> {
  const packets = parsePackets(dearmor(armored));
  const packet = packets.find((item) => item.tag === 6 || item.tag === 14);
  if (!packet) throw new Error("OpenPGP 公钥里找不到公钥数据包");
  const pub = parseRsaPublicBody(packet.body);
  const fp = await fingerprintOf(packet.body);
  return { n: pub.n, e: pub.e, fingerprint: fp.fingerprint, keyId: fp.keyId, publicKeyPacket: packet.body };
}

function crc24(bytes: Uint8Array): number {
  let crc = 0xb704ce;
  for (const byte of bytes) {
    crc ^= byte << 16;
    for (let i = 0; i < 8; i++) {
      crc <<= 1;
      if (crc & 0x1000000) crc ^= 0x1864cfb;
    }
  }
  return crc & 0xffffff;
}

function encodeNewPacketHeader(tag: number, length: number): Uint8Array {
  const head: number[] = [0xc0 | (tag & 0x3f)];
  if (length < 192) head.push(length);
  else if (length < 8384) {
    const adjusted = length - 192;
    head.push((adjusted >> 8) + 192, adjusted & 0xff);
  } else head.push(255, (length >>> 24) & 0xff, (length >>> 16) & 0xff, (length >>> 8) & 0xff, length & 0xff);
  return new Uint8Array(head);
}

/** 由公钥包 body 组装 ASCII Armor 公钥块（不依赖原 armor 里的其他包） */
export function buildPublicKeyArmor(publicKeyPacketBody: Uint8Array): string {
  const header = encodeNewPacketHeader(6, publicKeyPacketBody.length);
  const packet = new Uint8Array(header.length + publicKeyPacketBody.length);
  packet.set(header, 0);
  packet.set(publicKeyPacketBody, header.length);
  const raw = base64Encode(packet);
  const lines: string[] = [];
  for (let i = 0; i < raw.length; i += 64) lines.push(raw.slice(i, i + 64));
  const check = crc24(packet);
  const crcBytes = new Uint8Array([(check >> 16) & 0xff, (check >> 8) & 0xff, check & 0xff]);
  return [
    "-----BEGIN PGP PUBLIC KEY BLOCK-----",
    "",
    ...lines,
    "=" + base64Encode(crcBytes),
    "-----END PGP PUBLIC KEY BLOCK-----",
    "",
  ].join("\n");
}
