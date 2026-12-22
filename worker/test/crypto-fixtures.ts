import { createHash, createSign, generateKeyPairSync, type KeyObject } from "node:crypto";

export function derLength(length: number): Uint8Array {
  if (length < 0x80) return Uint8Array.of(length);
  const bytes: number[] = [];
  let value = length;
  while (value > 0) {
    bytes.unshift(value & 0xff);
    value >>= 8;
  }
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

export function derTlv(tag: number, content: Uint8Array): Uint8Array {
  const length = derLength(content.length);
  const out = new Uint8Array(1 + length.length + content.length);
  out[0] = tag;
  out.set(length, 1);
  out.set(content, 1 + length.length);
  return out;
}

export function derConcat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export const derSeq = (...parts: Uint8Array[]) => derTlv(0x30, derConcat(parts));
export const derSet = (...parts: Uint8Array[]) => derTlv(0x31, derConcat(parts));
export const derOctet = (data: Uint8Array) => derTlv(0x04, data);
export const derUtf8 = (text: string) => derTlv(0x0c, new TextEncoder().encode(text));

export function derOid(dotted: string): Uint8Array {
  const arcs = dotted.split(".").map(Number);
  const bytes: number[] = [arcs[0]! * 40 + arcs[1]!];
  for (const arc of arcs.slice(2)) {
    if (arc < 0x80) bytes.push(arc);
    else {
      const chunk: number[] = [];
      let value = arc;
      while (value > 0) {
        chunk.unshift(value & 0x7f);
        value >>= 7;
      }
      for (let i = 0; i < chunk.length - 1; i++) bytes.push(chunk[i]! | 0x80);
      bytes.push(chunk[chunk.length - 1]!);
    }
  }
  return derTlv(0x06, Uint8Array.from(bytes));
}

export function derBitString(data: Uint8Array): Uint8Array {
  return derTlv(0x03, derConcat([Uint8Array.of(0), data]));
}

function derIntegerFromBits(hex: string): Uint8Array {
  let bytes = hex.length % 2 ? "0" + hex : hex;
  // INTEGER 必须正数：最高位为 1 时补 0x00
  if (parseInt(bytes.slice(0, 2), 16) & 0x80) bytes = "00" + bytes;
  const data = new Uint8Array(bytes.length / 2);
  for (let i = 0; i < data.length; i++) data[i] = parseInt(bytes.slice(i * 2, i * 2 + 2), 16);
  return derTlv(0x02, data);
}

export interface TestRsaKey {
  privateKeyPem: string;
  publicKeyPem: string;
  privateKey: KeyObject;
  publicKey: KeyObject;
  modulusHex: string;
  exponent: number;
}

export function makeRsaKey(): TestRsaKey {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const jwk = privateKey.export({ format: "jwk" }) as Record<string, string>;
  const modulusHex = Buffer.from(jwk.n!, "base64url").toString("hex");
  const exponent = Number(Buffer.from(jwk.e!, "base64url").reduce((acc, byte) => (acc << 8n) | BigInt(byte), 0n));
  return { privateKeyPem, publicKeyPem, privateKey, publicKey, modulusHex, exponent };
}

export function buildSelfSignedCertPem(key: TestRsaKey): string {
  const algId = derSeq(
    derOid("1.2.840.113549.1.1.11"),
    derTlv(0x05, new Uint8Array()),
  );
  const name = derSeq(derSet(derSeq(derOid("2.5.4.3"), derUtf8("CertumSigner Test"))));
  const validity = derSeq(
    derTlv(0x17, new TextEncoder().encode("240101000000Z")),
    derTlv(0x17, new TextEncoder().encode("350101000000Z")),
  );
  const spki = key.publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const tbs = derSeq(
    derTlv(0xa0, derTlv(0x02, Uint8Array.of(2))), // version v3
    derIntegerFromBits("01"),
    algId,
    name,
    validity,
    name,
    new Uint8Array(spki),
  );
  const signer = createSign("sha256");
  signer.update(tbs);
  const signature = signer.sign(key.privateKey);
  const der = derSeq(tbs, algId, derBitString(new Uint8Array(signature)));
  const b64 = Buffer.from(der).toString("base64");
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
}

export function encodeMpi(value: bigint): Uint8Array {
  let hex = value.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  let bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  let bits = value === 0n ? 0 : value.toString(2).length;
  if (bytes.length === 0) bytes = Uint8Array.of(0);
  const out = new Uint8Array(2 + bytes.length);
  out[0] = (bits >> 8) & 0xff;
  out[1] = bits & 0xff;
  out.set(bytes, 2);
  return out;
}

export function newPacket(tag: number, body: Uint8Array): Uint8Array {
  const header: number[] = [0xc0 | tag];
  if (body.length < 192) header.push(body.length);
  else if (body.length < 8384) header.push(((body.length - 192) >> 8) + 192, (body.length - 192) & 0xff);
  else header.push(255, (body.length >>> 24) & 0xff, (body.length >>> 16) & 0xff, (body.length >>> 8) & 0xff, body.length & 0xff);
  return derConcat([Uint8Array.from(header), body]);
}

export function armor(label: string, data: Uint8Array): string {
  const b64 = Buffer.from(data).toString("base64");
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  return `-----BEGIN ${label}-----\n\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

/** 构造一个未加密的 OpenPGP v4 RSA 私钥（同时返回公钥 armor） */
export function buildOpenPgpKey(key: TestRsaKey): {
  privateArmored: string;
  publicArmored: string;
  fingerprint: string;
} {
  const created = 1700000000;
  const createdAt = Uint8Array.of((created >>> 24) & 0xff, (created >>> 16) & 0xff, (created >>> 8) & 0xff, created & 0xff);
  const n = BigInt("0x" + key.modulusHex);
  const e = BigInt(key.exponent);
  const pubBody = derConcat([
    Uint8Array.of(4),
    createdAt,
    Uint8Array.of(1),
    encodeMpi(n),
    encodeMpi(e),
  ]);
  // 私钥部分：d, p, q, u；这里只需要 n/e/d 能通过 RSA 验签，测试用自己生成的 p/q/u 太麻烦，
  // 直接用 Node 私钥导出 CRT 参数不可得，改为仅提供 d 不行（格式要求 p/q/u）。
  // 因此用 openssl 配套的 JWK 导出 d/p/q/dp/dq/qi。
  const jwk = key.privateKey.export({ format: "jwk" }) as Record<string, string>;
  const fromB64Url = (text: string) => BigInt("0x" + Buffer.from(text, "base64url").toString("hex"));
  const d = fromB64Url(jwk.d!);
  const p = fromB64Url(jwk.p!);
  const q = fromB64Url(jwk.q!);
  if (!jwk.p || !jwk.q) throw new Error("测试密钥缺少 CRT 参数");
  // u = p^-1 mod q
  const modInverse = (a: bigint, m: bigint): bigint => {
    let [oldR, r] = [a % m, m];
    let [oldS, s] = [1n, 0n];
    while (r !== 0n) {
      const quotient = oldR / r;
      [oldR, r] = [r, oldR - quotient * r];
      [oldS, s] = [s, oldS - quotient * s];
    }
    return ((oldS % m) + m) % m;
  };
  const u = modInverse(p, q);
  const secretBody = derConcat([
    pubBody,
    Uint8Array.of(0), // s2k usage = unencrypted
    encodeMpi(d),
    encodeMpi(p),
    encodeMpi(q),
    encodeMpi(u),
  ]);
  // checksum = sum(usage..最后一个 MPI) mod 65536
  const secretOffset = pubBody.length;
  let sum = 0;
  for (let i = secretOffset; i < secretBody.length; i++) sum = (sum + secretBody[i]!) & 0xffff;
  const secretPacketBody = derConcat([secretBody, Uint8Array.of((sum >> 8) & 0xff, sum & 0xff)]);
  const privateArmored = armor("PGP PRIVATE KEY BLOCK", newPacket(5, secretPacketBody));
  const publicArmored = armor("PGP PUBLIC KEY BLOCK", newPacket(6, pubBody));
  const fpInput = derConcat([Uint8Array.of(0x99, (pubBody.length >> 8) & 0xff, pubBody.length & 0xff), pubBody]);
  const fingerprint = createHash("sha1").update(fpInput).digest("hex").toUpperCase();
  return { privateArmored, publicArmored, fingerprint };
}
