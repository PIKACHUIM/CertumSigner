/**
 * 纯 JS 的 RSA PKCS#1 v1.5 摘要签名与密钥解析。
 *
 * Cloudflare Workers 的 WebCrypto 只能对「消息」做签名（内部再哈希），
 * 无法对客户端已经算好的摘要做原始签名；导入的 X.509 / OpenPGP 私钥需要
 * 直接对摘要签名，所以这里用 BigInt 做模幂运算，支持 2048 / 3072 / 4096 位 RSA。
 */
import { base64Decode, pemToDer } from "../lib/pem.ts";

export interface RsaPrivateKey {
  n: bigint;
  e: bigint;
  d: bigint;
  p?: bigint;
  q?: bigint;
  dp?: bigint;
  dq?: bigint;
  qi?: bigint;
  bits: number;
}

export interface RsaPublicKey {
  n: bigint;
  e: bigint;
  bits: number;
}

export interface Asn1Node {
  tag: number;
  content: Uint8Array;
  raw: Uint8Array;
  children: Asn1Node[];
}

function parseNode(data: Uint8Array, offset: number): { node: Asn1Node; next: number } {
  if (offset + 2 > data.length) throw new Error("ASN.1 数据不完整");
  const tag = data[offset]!;
  let cursor = offset + 1;
  let length = data[cursor++]!;
  if (length & 0x80) {
    const bytes = length & 0x7f;
    if (bytes === 0 || bytes > 4 || cursor + bytes > data.length) throw new Error("ASN.1 长度非法");
    length = 0;
    for (let i = 0; i < bytes; i++) length = length * 256 + data[cursor++]!;
  }
  if (cursor + length > data.length) throw new Error("ASN.1 内容越界");
  const content = data.subarray(cursor, cursor + length);
  const raw = data.subarray(offset, cursor + length);
  const node: Asn1Node = { tag, content, raw, children: [] };
  if (tag & 0x20) {
    let childOffset = 0;
    while (childOffset < content.length) {
      const parsed = parseNode(content, childOffset);
      node.children.push(parsed.node);
      childOffset = parsed.next;
    }
  }
  return { node, next: cursor + length };
}

export function parseAsn1(data: Uint8Array): Asn1Node {
  return parseNode(data, 0).node;
}

function expect(node: Asn1Node, tag: number, what: string): Asn1Node {
  if (node.tag !== tag) throw new Error(`${what} 的 ASN.1 标签不正确`);
  return node;
}

function nodeInteger(node: Asn1Node): bigint {
  if (node.tag !== 0x02 || node.content.length === 0) throw new Error("不是合法的 ASN.1 INTEGER");
  let hex = "";
  for (const byte of node.content) hex += byte.toString(16).padStart(2, "0");
  return BigInt(`0x${hex}`);
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex ? BigInt(`0x${hex}`) : 0n;
}

function bigIntToBytes(value: bigint, length: number): Uint8Array {
  let hex = value.toString(16);
  if (hex.length > length * 2) throw new Error("RSA 数值超出模长");
  hex = hex.padStart(length * 2, "0");
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    e >>= 1n;
    b = (b * b) % modulus;
  }
  return result;
}

function modInverse(value: bigint, modulus: bigint): bigint {
  let a = value % modulus;
  let b = modulus;
  let x = 1n;
  let y = 0n;
  while (b !== 0n) {
    const q = a / b;
    [a, b] = [b, a - q * b];
    [x, y] = [y, x - q * y];
  }
  if (a !== 1n) throw new Error("RSA 参数不是互质");
  return ((x % modulus) + modulus) % modulus;
}

function parseRsaPrivateDer(der: Uint8Array): RsaPrivateKey {
  const root = expect(parseAsn1(der), 0x30, "RSAPrivateKey");
  const items = root.children;
  if (items.length < 9) throw new Error("RSA 私钥字段不完整");
  const n = nodeInteger(items[1]!);
  const e = nodeInteger(items[2]!);
  const d = nodeInteger(items[3]!);
  const p = nodeInteger(items[4]!);
  const q = nodeInteger(items[5]!);
  const dp = nodeInteger(items[6]!);
  const dq = nodeInteger(items[7]!);
  const qi = nodeInteger(items[8]!);
  if (n <= 0n || e <= 0n || d <= 0n) throw new Error("RSA 私钥参数非法");
  return { n, e, d, p, q, dp, dq, qi, bits: n.toString(2).length };
}

export function parsePkcs8Rsa(der: Uint8Array): RsaPrivateKey {
  const root = expect(parseAsn1(der), 0x30, "PrivateKeyInfo");
  const items = root.children;
  if (items.length >= 3 && items[0]!.tag === 0x02 && items[1]!.tag === 0x30 && items[2]!.tag === 0x04) {
    // PKCS#8 PrivateKeyInfo：内层是 PKCS#1 RSAPrivateKey
    const alg = items[1]!;
    const oid = alg.children[0];
    const rsaOid = "2a864886f70d010101";
    let oidHex = "";
    if (oid && oid.tag === 0x06) for (const b of oid.content) oidHex += b.toString(16).padStart(2, "0");
    if (oidHex && oidHex !== rsaOid) throw new Error("只支持 RSA 私钥");
    return parseRsaPrivateDer(items[2]!.content);
  }
  return parseRsaPrivateDer(der);
}

export function parsePrivateKeyPem(pem: string): RsaPrivateKey {
  const clean = pem.trim();
  const der = extractPem(clean, ["PRIVATE KEY", "RSA PRIVATE KEY"]);
  if (!der) throw new Error("无法解析私钥 PEM");
  return parsePkcs8Rsa(der);
}

function extractPem(pem: string, labels: string[]): Uint8Array | null {
  for (const label of labels) {
    const match = new RegExp(`-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`).exec(pem);
    if (match?.[1]) {
      try {
        return base64Decode(match[1]);
      } catch {
        return null;
      }
    }
  }
  return null;
}

export function parseCertificatePem(pem: string): { der: Uint8Array; publicKey: RsaPublicKey } {
  const der = pemToDer(pem);
  if (!der) throw new Error("无法解析 X.509 证书 PEM");
  return { der, publicKey: parseCertificatePublicKey(der) };
}

export function parseCertificatePublicKey(der: Uint8Array): RsaPublicKey {
  const cert = expect(parseAsn1(der), 0x30, "Certificate");
  const tbs = expect(cert.children[0] ?? { tag: 0, content: new Uint8Array(), raw: new Uint8Array(), children: [] }, 0x30, "TBSCertificate");
  const items = tbs.children;
  const offset = items[0]?.tag === 0xa0 ? 1 : 0;
  const spki = items[offset + 5];
  if (!spki || spki.tag !== 0x30) throw new Error("证书缺少 SubjectPublicKeyInfo");
  const alg = spki.children[0];
  if (!alg || alg.tag !== 0x30) throw new Error("证书公钥算法缺失");
  const oidNode = alg.children[0];
  let oidHex = "";
  if (oidNode?.tag === 0x06) for (const b of oidNode.content) oidHex += b.toString(16).padStart(2, "0");
  if (oidHex !== "2a864886f70d010101") throw new Error("只支持 RSA 证书");
  const bitString = spki.children[1];
  if (!bitString || bitString.tag !== 0x03 || bitString.content.length < 2) throw new Error("证书公钥 BIT STRING 非法");
  const inner = parseAsn1(bitString.content.subarray(1));
  const seq = expect(inner, 0x30, "RSAPublicKey");
  if (seq.children.length < 2) throw new Error("RSA 公钥字段不完整");
  const n = nodeInteger(seq.children[0]!);
  const e = nodeInteger(seq.children[1]!);
  return { n, e, bits: n.toString(2).length };
}

const DIGEST_INFO: Record<string, string> = {
  sha1: "3021300906052b0e03021a05000414",
  sha256: "3031300d060960864801650304020105000420",
  sha384: "3041300d060960864801650304020205000430",
  sha512: "3051300d060960864801650304020305000440",
};

function digestInfo(digest: Uint8Array, algorithm: string): Uint8Array {
  const prefix = DIGEST_INFO[algorithm.toLowerCase()];
  if (!prefix) throw new Error(`不支持的摘要算法：${algorithm}`);
  const out = new Uint8Array(prefix.length / 2 + digest.length);
  for (let i = 0; i < prefix.length / 2; i++) out[i] = parseInt(prefix.slice(i * 2, i * 2 + 2), 16);
  out.set(digest, prefix.length / 2);
  return out;
}

function encodeMessage(info: Uint8Array, keyBits: number): Uint8Array {
  const k = Math.ceil(keyBits / 8);
  const paddingLength = k - info.length - 3;
  if (paddingLength < 8) throw new Error("RSA 密钥长度不足");
  const out = new Uint8Array(k);
  out[0] = 0x00;
  out[1] = 0x01;
  out.fill(0xff, 2, 2 + paddingLength);
  out[2 + paddingLength] = 0x00;
  out.set(info, 3 + paddingLength);
  return out;
}

export function rsaSignDigest(key: RsaPrivateKey, digest: Uint8Array, algorithm: string): Uint8Array {
  const expected = algorithm.toLowerCase() === "sha1" ? 20 : algorithm.toLowerCase() === "sha256" ? 32 : algorithm.toLowerCase() === "sha384" ? 48 : 64;
  if (digest.length !== expected) throw new Error("摘要长度与算法不匹配");
  const em = encodeMessage(digestInfo(digest, algorithm), key.bits);
  const m = bytesToBigInt(em);
  if (m >= key.n) throw new Error("RSA 消息超出模数");
  let signature: bigint;
  if (key.p && key.q && key.dp && key.dq && key.qi) {
    const m1 = modPow(m % key.p, key.dp, key.p);
    const m2 = modPow(m % key.q, key.dq, key.q);
    const h = (key.qi * (m1 - m2)) % key.p;
    const normalized = ((h % key.p) + key.p) % key.p;
    signature = m2 + key.q * normalized;
  } else {
    signature = modPow(m, key.d, key.n);
  }
  return bigIntToBytes(signature, Math.ceil(key.bits / 8));
}

export function rsaVerifyDigest(key: RsaPublicKey, digest: Uint8Array, signature: Uint8Array, algorithm: string): boolean {
  try {
    const expected = algorithm.toLowerCase() === "sha1" ? 20 : algorithm.toLowerCase() === "sha256" ? 32 : algorithm.toLowerCase() === "sha384" ? 48 : 64;
    if (digest.length !== expected) return false;
    const k = Math.ceil(key.bits / 8);
    if (signature.length !== k) return false;
    const s = bytesToBigInt(signature);
    if (s >= key.n) return false;
    const em = bigIntToBytes(modPow(s, key.e, key.n), k);
    const want = encodeMessage(digestInfo(digest, algorithm), key.bits);
    if (em.length !== want.length) return false;
    let diff = 0;
    for (let i = 0; i < em.length; i++) diff |= em[i]! ^ want[i]!;
    return diff === 0;
  } catch {
    return false;
  }
}

export function bytesToBigIntExport(bytes: Uint8Array): bigint {
  return bytesToBigInt(bytes);
}

export function bigIntToBytesExport(value: bigint, length: number): Uint8Array {
  return bigIntToBytes(value, length);
}

export { modPow, modInverse };
