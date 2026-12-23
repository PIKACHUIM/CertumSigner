/** 增量 SHA-256：PE 摘要需要跨区间拼接，WebCrypto 只能一次性算整块 */

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

export class Sha256 {
  private h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  private buffer = new Uint8Array(64);
  private bufferLength = 0;
  private totalLength = 0;
  private w = new Uint32Array(64);

  update(data: Uint8Array): this {
    this.totalLength += data.length;
    let offset = 0;
    if (this.bufferLength > 0) {
      const need = Math.min(64 - this.bufferLength, data.length);
      this.buffer.set(data.subarray(0, need), this.bufferLength);
      this.bufferLength += need;
      offset += need;
      if (this.bufferLength === 64) {
        this.compress(this.buffer, 0);
        this.bufferLength = 0;
      }
    }
    while (offset + 64 <= data.length) {
      this.compress(data, offset);
      offset += 64;
    }
    if (offset < data.length) {
      this.buffer.set(data.subarray(offset), 0);
      this.bufferLength = data.length - offset;
    }
    return this;
  }

  digest(): Uint8Array {
    const bitLength = this.totalLength * 8;
    const padLength = this.bufferLength < 56 ? 56 - this.bufferLength : 120 - this.bufferLength;
    const tail = new Uint8Array(padLength + 8);
    tail[0] = 0x80;
    const high = Math.floor(bitLength / 0x100000000);
    const low = bitLength >>> 0;
    const view = new DataView(tail.buffer);
    view.setUint32(padLength, high, false);
    view.setUint32(padLength + 4, low, false);
    this.update(tail.subarray(0, padLength + 8));
    // update() 改过 totalLength，但摘要已经按原长度填好尾部，这里不再使用 totalLength
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      out[i * 4] = (this.h[i]! >>> 24) & 0xff;
      out[i * 4 + 1] = (this.h[i]! >>> 16) & 0xff;
      out[i * 4 + 2] = (this.h[i]! >>> 8) & 0xff;
      out[i * 4 + 3] = this.h[i]! & 0xff;
    }
    return out;
  }

  private compress(block: Uint8Array, offset: number): void {
    const w = this.w;
    for (let i = 0; i < 16; i++) {
      const p = offset + i * 4;
      w[i] = ((block[p]! << 24) | (block[p + 1]! << 16) | (block[p + 2]! << 8) | block[p + 3]!) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15]!;
      const y = w[i - 2]!;
      const s0 = (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) >>> 0;
      const s1 = (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10)) >>> 0;
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = this.h[0]!;
    let b = this.h[1]!;
    let c = this.h[2]!;
    let d = this.h[3]!;
    let e = this.h[4]!;
    let f = this.h[5]!;
    let g = this.h[6]!;
    let h = this.h[7]!;
    for (let i = 0; i < 64; i++) {
      const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const t1 = (h + S1 + ch + K[i]! + w[i]!) >>> 0;
      const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const t2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    this.h[0] = (this.h[0]! + a) >>> 0;
    this.h[1] = (this.h[1]! + b) >>> 0;
    this.h[2] = (this.h[2]! + c) >>> 0;
    this.h[3] = (this.h[3]! + d) >>> 0;
    this.h[4] = (this.h[4]! + e) >>> 0;
    this.h[5] = (this.h[5]! + f) >>> 0;
    this.h[6] = (this.h[6]! + g) >>> 0;
    this.h[7] = (this.h[7]! + h) >>> 0;
  }
}

export function sha256HexFrom(parts: Uint8Array[], padTo8 = false): string {
  const hash = new Sha256();
  for (const part of parts) hash.update(part);
  if (padTo8) {
    const total = parts.reduce((sum, part) => sum + part.length, 0);
    const pad = (8 - (total % 8)) % 8;
    if (pad > 0) hash.update(new Uint8Array(pad));
  }
  const digest = hash.digest();
  return bytesToHex(digest);
}

export type HashAlgorithm = "sha1" | "sha256" | "sha384" | "sha512";

const HASH_NAMES: readonly HashAlgorithm[] = ["sha1", "sha256", "sha384", "sha512"];

export function normalizeHashAlgorithm(raw: unknown): HashAlgorithm | null {
  if (typeof raw !== "string") return null;
  const value = raw.trim().toLowerCase().replace(/[-_\s]/g, "");
  if (value === "sha1") return "sha1";
  if (value === "sha256") return "sha256";
  if (value === "sha384") return "sha384";
  if (value === "sha512") return "sha512";
  return null;
}

export function hashByteLength(algorithm: HashAlgorithm): number {
  return algorithm === "sha1" ? 20 : algorithm === "sha256" ? 32 : algorithm === "sha384" ? 48 : 64;
}

const HASH_OIDS: Record<HashAlgorithm, string> = {
  sha1: "1.3.14.3.2.26",
  sha256: "2.16.840.1.101.3.4.2.1",
  sha384: "2.16.840.1.101.3.4.2.2",
  sha512: "2.16.840.1.101.3.4.2.3",
};

export function hashOid(algorithm: HashAlgorithm): string {
  return HASH_OIDS[algorithm];
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const normalized = hex.trim().toLowerCase();
  if (normalized.length % 2 !== 0 || !/^[0-9a-f]*$/.test(normalized)) {
    throw new Error("invalid hex string");
  }
  const out = new Uint8Array(normalized.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(normalized.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export interface Hasher {
  update(data: Uint8Array): void;
  digest(): Uint8Array;
}

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

export class Sha1 implements Hasher {
  private h = new Uint32Array([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]);
  private buffer = new Uint8Array(64);
  private bufferLength = 0;
  private totalLength = 0;
  private w = new Uint32Array(80);

  update(data: Uint8Array): this {
    this.totalLength += data.length;
    let offset = 0;
    if (this.bufferLength > 0) {
      const need = Math.min(64 - this.bufferLength, data.length);
      this.buffer.set(data.subarray(0, need), this.bufferLength);
      this.bufferLength += need;
      offset += need;
      if (this.bufferLength === 64) {
        this.compress(this.buffer, 0);
        this.bufferLength = 0;
      }
    }
    while (offset + 64 <= data.length) {
      this.compress(data, offset);
      offset += 64;
    }
    if (offset < data.length) {
      this.buffer.set(data.subarray(offset), 0);
      this.bufferLength = data.length - offset;
    }
    return this;
  }

  digest(): Uint8Array {
    const bitLength = this.totalLength * 8;
    const padLength = this.bufferLength < 56 ? 56 - this.bufferLength : 120 - this.bufferLength;
    const tail = new Uint8Array(padLength + 8);
    tail[0] = 0x80;
    const high = Math.floor(bitLength / 0x100000000);
    const low = bitLength >>> 0;
    const view = new DataView(tail.buffer);
    view.setUint32(padLength, high, false);
    view.setUint32(padLength + 4, low, false);
    this.update(tail);
    const out = new Uint8Array(20);
    for (let i = 0; i < 5; i++) {
      out[i * 4] = (this.h[i]! >>> 24) & 0xff;
      out[i * 4 + 1] = (this.h[i]! >>> 16) & 0xff;
      out[i * 4 + 2] = (this.h[i]! >>> 8) & 0xff;
      out[i * 4 + 3] = this.h[i]! & 0xff;
    }
    return out;
  }

  private compress(block: Uint8Array, offset: number): void {
    const w = this.w;
    for (let i = 0; i < 16; i++) {
      const p = offset + i * 4;
      w[i] = ((block[p]! << 24) | (block[p + 1]! << 16) | (block[p + 2]! << 8) | block[p + 3]!) >>> 0;
    }
    for (let i = 16; i < 80; i++) {
      w[i] = (w[i - 3]! ^ w[i - 8]! ^ w[i - 14]! ^ w[i - 16]!) >>> 0;
      w[i] = ((w[i]! << 1) | (w[i]! >>> 31)) >>> 0;
    }
    let a = this.h[0]!;
    let b = this.h[1]!;
    let c = this.h[2]!;
    let d = this.h[3]!;
    let e = this.h[4]!;
    for (let i = 0; i < 80; i++) {
      let f: number;
      let k: number;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      const temp = (rotr32(a, 27) + f + e + k + w[i]!) >>> 0;
      e = d;
      d = c;
      c = rotr32(b, 2);
      b = a;
      a = temp;
    }
    this.h[0] = (this.h[0]! + a) >>> 0;
    this.h[1] = (this.h[1]! + b) >>> 0;
    this.h[2] = (this.h[2]! + c) >>> 0;
    this.h[3] = (this.h[3]! + d) >>> 0;
    this.h[4] = (this.h[4]! + e) >>> 0;
  }
}

// SHA-512/384 常量表拆成高 32 位与低 32 位，避免在热点循环里使用 BigInt
const K512 = new Uint32Array([
  0x428a2f98, 0xd728ae22, 0x71374491, 0x23ef65cd, 0xb5c0fbcf, 0xec4d3b2f, 0xe9b5dba5, 0x8189dbbc,
  0x3956c25b, 0xf348b538, 0x59f111f1, 0xb605d019, 0x923f82a4, 0xaf194f9b, 0xab1c5ed5, 0xda6d8118,
  0xd807aa98, 0xa3030242, 0x12835b01, 0x45706fbe, 0x243185be, 0x4ee4b28c, 0x550c7dc3, 0xd5ffb4e2,
  0x72be5d74, 0xf27b896f, 0x80deb1fe, 0x3b1696b1, 0x9bdc06a7, 0x25c71235, 0xc19bf174, 0xcf692694,
  0xe49b69c1, 0x9ef14ad2, 0xefbe4786, 0x384f25e3, 0x0fc19dc6, 0x8b8cd5b5, 0x240ca1cc, 0x77ac9c65,
  0x2de92c6f, 0x592b0275, 0x4a7484aa, 0x6ea6e483, 0x5cb0a9dc, 0xbd41fbd4, 0x76f988da, 0x831153b5,
  0x983e5152, 0xee66dfab, 0xa831c66d, 0x2db43210, 0xb00327c8, 0x98fb213f, 0xbf597fc7, 0xbeef0ee4,
  0xc6e00bf3, 0x3da88fc2, 0xd5a79147, 0x930aa725, 0x06ca6351, 0xe003826f, 0x14292967, 0x0a0e6e70,
  0x27b70a85, 0x46d22ffc, 0x2e1b2138, 0x5c26c926, 0x4d2c6dfc, 0x5ac42aed, 0x53380d13, 0x9d95b3df,
  0x650a7354, 0x8baf63de, 0x766a0abb, 0x3c77b2a8, 0x81c2c92e, 0x47edaee6, 0x92722c85, 0x1482353b,
  0xa2bfe8a1, 0x4cf10364, 0xa81a664b, 0xbc423001, 0xc24b8b70, 0xd0f89791, 0xc76c51a3, 0x0654be30,
  0xd192e819, 0xd6ef5218, 0xd6990624, 0x5565a910, 0xf40e3585, 0x5771202a, 0x106aa070, 0x32bbd1b8,
  0x19a4c116, 0xb8d2d0c8, 0x1e376c08, 0x5141ab53, 0x2748774c, 0xdf8eeb99, 0x34b0bcb5, 0xe19b48a8,
  0x391c0cb3, 0xc5c95a63, 0x4ed8aa4a, 0xe3418acb, 0x5b9cca4f, 0x7763e373, 0x682e6ff3, 0xd6b2b8a3,
  0x748f82ee, 0x5defb2fc, 0x78a5636f, 0x43172f60, 0x84c87814, 0xa1f0ab72, 0x8cc70208, 0x1a6439ec,
  0x90befffa, 0x23631e28, 0xa4506ceb, 0xde82bde9, 0xbef9a3f7, 0xb2c67915, 0xc67178f2, 0xe372532b,
  0xca273ece, 0xea26619c, 0xd186b8c7, 0x21c0c207, 0xeada7dd6, 0xcde0eb1e, 0xf57d4f7f, 0xee6ed178,
  0x06f067aa, 0x72176fba, 0x0a637dc5, 0xa2c898a6, 0x113f9804, 0xbef90dae, 0x1b710b35, 0x131c471b,
  0x28db77f5, 0x23047d84, 0x32caab7b, 0x40c72493, 0x3c9ebe0a, 0x15c9bebc, 0x431d67c4, 0x9c100d4c,
  0x4cc5d4be, 0xcb3e42b6, 0x597f299c, 0xfc657e2a, 0x5fcb6fab, 0x3ad6faec, 0x6c44198c, 0x4a475817,
]);

class Sha512Core implements Hasher {
  private h = new Uint32Array(16);
  private buffer = new Uint8Array(128);
  private bufferLength = 0;
  private totalLength = 0;
  private w = new Uint32Array(160);
  private readonly outLength: number;

  constructor(initial: number[], outLength: number) {
    this.h.set(initial);
    this.outLength = outLength;
  }

  update(data: Uint8Array): this {
    this.totalLength += data.length;
    let offset = 0;
    if (this.bufferLength > 0) {
      const need = Math.min(128 - this.bufferLength, data.length);
      this.buffer.set(data.subarray(0, need), this.bufferLength);
      this.bufferLength += need;
      offset += need;
      if (this.bufferLength === 128) {
        this.compress(this.buffer, 0);
        this.bufferLength = 0;
      }
    }
    while (offset + 128 <= data.length) {
      this.compress(data, offset);
      offset += 128;
    }
    if (offset < data.length) {
      this.buffer.set(data.subarray(offset), 0);
      this.bufferLength = data.length - offset;
    }
    return this;
  }

  digest(): Uint8Array {
    const padLength = this.bufferLength < 112 ? 112 - this.bufferLength : 240 - this.bufferLength;
    const tail = new Uint8Array(padLength + 16);
    tail[0] = 0x80;
    let bits = BigInt(this.totalLength) * 8n;
    for (let i = 15; i >= 8 && bits > 0n; i--) {
      tail[padLength + i] = Number(bits & 0xffn);
      bits >>= 8n;
    }
    this.update(tail);
    const words = this.outLength / 8;
    const out = new Uint8Array(this.outLength);
    for (let i = 0; i < words; i++) {
      out[i * 8] = (this.h[i * 2]! >>> 24) & 0xff;
      out[i * 8 + 1] = (this.h[i * 2]! >>> 16) & 0xff;
      out[i * 8 + 2] = (this.h[i * 2]! >>> 8) & 0xff;
      out[i * 8 + 3] = this.h[i * 2]! & 0xff;
      out[i * 8 + 4] = (this.h[i * 2 + 1]! >>> 24) & 0xff;
      out[i * 8 + 5] = (this.h[i * 2 + 1]! >>> 16) & 0xff;
      out[i * 8 + 6] = (this.h[i * 2 + 1]! >>> 8) & 0xff;
      out[i * 8 + 7] = this.h[i * 2 + 1]! & 0xff;
    }
    return out;
  }

  private compress(block: Uint8Array, offset: number): void {
    const w = this.w;
    for (let i = 0; i < 16; i++) {
      const p = offset + i * 8;
      w[i * 2] = ((block[p]! << 24) | (block[p + 1]! << 16) | (block[p + 2]! << 8) | block[p + 3]!) >>> 0;
      w[i * 2 + 1] =
        ((block[p + 4]! << 24) | (block[p + 5]! << 16) | (block[p + 6]! << 8) | block[p + 7]!) >>> 0;
    }
    for (let i = 16; i < 80; i++) {
      // sigma0(w[i-15]) = rotr(1) ^ rotr(8) ^ shr(7)
      const x0h = w[(i - 15) * 2]!;
      const x0l = w[(i - 15) * 2 + 1]!;
      const s0h = (((x0h >>> 1) | (x0l << 31)) ^ ((x0h >>> 8) | (x0l << 24)) ^ (x0h >>> 7)) >>> 0;
      const s0l = (((x0l >>> 1) | (x0h << 31)) ^ ((x0l >>> 8) | (x0h << 24)) ^ ((x0l >>> 7) | (x0h << 25))) >>> 0;
      // sigma1(w[i-2]) = rotr(19) ^ rotr(61) ^ shr(6)
      const x1h = w[(i - 2) * 2]!;
      const x1l = w[(i - 2) * 2 + 1]!;
      const s1h =
        (((x1h >>> 19) | (x1l << 13)) ^
        ((x1l >>> 29) | (x1h << 3)) ^
        (x1h >>> 6)) >>> 0;
      const s1l =
        (((x1l >>> 19) | (x1h << 13)) ^
        ((x1h >>> 29) | (x1l << 3)) ^
        ((x1l >>> 6) | (x1h << 26))) >>> 0;
      // w[i] = w[i-16] + s0 + w[i-7] + s1
      let lo = (w[(i - 16) * 2 + 1]! + s0l) >>> 0;
      let carry = lo < w[(i - 16) * 2 + 1]! ? 1 : 0;
      let hi = (w[(i - 16) * 2]! + s0h + carry) >>> 0;
      const prevLo = lo;
      lo = (lo + w[(i - 7) * 2 + 1]!) >>> 0;
      carry = lo < prevLo ? 1 : 0;
      hi = (hi + w[(i - 7) * 2]! + carry) >>> 0;
      const prevLo2 = lo;
      lo = (lo + s1l) >>> 0;
      carry = lo < prevLo2 ? 1 : 0;
      hi = (hi + s1h + carry) >>> 0;
      w[i * 2] = hi;
      w[i * 2 + 1] = lo;
    }

    let ah = this.h[0]!, al = this.h[1]!;
    let bh = this.h[2]!, bl = this.h[3]!;
    let ch = this.h[4]!, cl = this.h[5]!;
    let dh = this.h[6]!, dl = this.h[7]!;
    let eh = this.h[8]!, el = this.h[9]!;
    let fh = this.h[10]!, fl = this.h[11]!;
    let gh = this.h[12]!, gl = this.h[13]!;
    let hh = this.h[14]!, hl = this.h[15]!;

    for (let i = 0; i < 80; i++) {
      // Sigma1(e) = rotr(14) ^ rotr(18) ^ rotr(41)
      const S1h = (((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23))) >>> 0;
      const S1l = (((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23))) >>> 0;
      const chh = ((eh & fh) ^ (~eh & gh)) >>> 0;
      const chl = ((el & fl) ^ (~el & gl)) >>> 0;
      // t1 = h + Sigma1(e) + Ch(e,f,g) + K[i] + W[i]
      let t1l = (hl + S1l) >>> 0;
      let carry = t1l < hl ? 1 : 0;
      let t1h = (hh + S1h + carry) >>> 0;
      let prev = t1l;
      t1l = (t1l + chl) >>> 0;
      carry = t1l < prev ? 1 : 0;
      t1h = (t1h + chh + carry) >>> 0;
      prev = t1l;
      t1l = (t1l + K512[i * 2 + 1]!) >>> 0;
      carry = t1l < prev ? 1 : 0;
      t1h = (t1h + K512[i * 2]! + carry) >>> 0;
      prev = t1l;
      t1l = (t1l + w[i * 2 + 1]!) >>> 0;
      carry = t1l < prev ? 1 : 0;
      t1h = (t1h + w[i * 2]! + carry) >>> 0;

      // Sigma0(a) = rotr(28) ^ rotr(34) ^ rotr(39)
      const S0h = (((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25))) >>> 0;
      const S0l = (((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25))) >>> 0;
      const majh = ((ah & bh) ^ (ah & ch) ^ (bh & ch)) >>> 0;
      const majl = ((al & bl) ^ (al & cl) ^ (bl & cl)) >>> 0;
      let t2l = (S0l + majl) >>> 0;
      let carry2 = t2l < S0l ? 1 : 0;
      const t2h = (S0h + majh + carry2) >>> 0;

      hh = gh; hl = gl;
      gh = fh; gl = fl;
      fh = eh; fl = el;
      // e = d + t1
      el = (dl + t1l) >>> 0;
      let ecarry = el < dl ? 1 : 0;
      eh = (dh + t1h + ecarry) >>> 0;
      dh = ch; dl = cl;
      ch = bh; cl = bl;
      bh = ah; bl = al;
      // a = t1 + t2
      al = (t1l + t2l) >>> 0;
      let acarry = al < t1l ? 1 : 0;
      ah = (t1h + t2h + acarry) >>> 0;
    }

    const addState = (idx: number, vh: number, vl: number) => {
      const lo = (this.h[idx * 2 + 1]! + vl) >>> 0;
      const carry = lo < this.h[idx * 2 + 1]! ? 1 : 0;
      this.h[idx * 2] = (this.h[idx * 2]! + vh + carry) >>> 0;
      this.h[idx * 2 + 1] = lo;
    };
    addState(0, ah, al);
    addState(1, bh, bl);
    addState(2, ch, cl);
    addState(3, dh, dl);
    addState(4, eh, el);
    addState(5, fh, fl);
    addState(6, gh, gl);
    addState(7, hh, hl);
  }
}

export class Sha384 extends Sha512Core {
  constructor() {
    super(
      [
        0xcbbb9d5d, 0xc1059ed8, 0x629a292a, 0x367cd507, 0x9159015a, 0x3070dd17, 0x152fecd8, 0xf70e5939,
        0x67332667, 0xffc00b31, 0x8eb44a87, 0x68581511, 0xdb0c2e0d, 0x64f98fa7, 0x47b5481d, 0xbefa4fa4,
      ],
      48,
    );
  }
}

export class Sha512 extends Sha512Core {
  constructor() {
    super(
      [
        0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, 0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
        0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f, 0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179,
      ],
      64,
    );
  }
}

export function createHasher(algorithm: HashAlgorithm): Hasher {
  switch (algorithm) {
    case "sha1":
      return new Sha1();
    case "sha256":
      return new Sha256();
    case "sha384":
      return new Sha384();
    case "sha512":
      return new Sha512();
  }
}

export function hashHexFrom(algorithm: HashAlgorithm, parts: Uint8Array[], padTo8 = false): string {
  const hash = createHasher(algorithm);
  for (const part of parts) hash.update(part);
  if (padTo8) {
    const total = parts.reduce((sum, part) => sum + part.length, 0);
    const pad = (8 - (total % 8)) % 8;
    if (pad > 0) hash.update(new Uint8Array(pad));
  }
  return bytesToHex(hash.digest());
}

export function isHashAlgorithm(value: string): value is HashAlgorithm {
  return (HASH_NAMES as readonly string[]).includes(value);
}
