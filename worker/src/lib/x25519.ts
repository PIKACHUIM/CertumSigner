/**
 * X25519（RFC 7748）纯 JS 实现，用于 Worker 与代理签名客户端之间的 ECDH 鉴权。
 * 不依赖 WebCrypto 是否启用 X25519，Workers / Node 测试环境行为一致。
 */

const P = (1n << 255n) - 19n;
const A24 = 121665n;

function mod(value: bigint): bigint {
  const result = value % P;
  return result >= 0n ? result : result + P;
}

function decodeLittleEndian(bytes: Uint8Array): bigint {
  let value = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) value = (value << 8n) | BigInt(bytes[i]!);
  return value;
}

function encodeLittleEndian(value: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = value;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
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

function cswap(swap: bigint, a: bigint, b: bigint): [bigint, bigint] {
  return swap === 1n ? [b, a] : [a, b];
}

export function x25519(scalar: Uint8Array, point: Uint8Array): Uint8Array {
  if (scalar.length !== 32 || point.length !== 32) throw new Error("X25519 密钥必须是 32 字节");
  const k = new Uint8Array(scalar);
  k[0] = (k[0]! & 248) & 0xff;
  k[31] = ((k[31]! & 127) | 64) & 0xff;
  const x1 = decodeLittleEndian(point) & ((1n << 255n) - 1n);
  let x2 = 1n;
  let z2 = 0n;
  let x3 = x1;
  let z3 = 1n;
  let swap = 0n;
  for (let t = 254; t >= 0; t--) {
    const bit = BigInt((k[t >> 3]! >> (t & 7)) & 1);
    swap ^= bit;
    [x2, x3] = cswap(swap, x2, x3);
    [z2, z3] = cswap(swap, z2, z3);
    swap = bit;
    const A = mod(x2 + z2);
    const AA = mod(A * A);
    const B = mod(x2 - z2);
    const BB = mod(B * B);
    const E = mod(AA - BB);
    const C = mod(x3 + z3);
    const D = mod(x3 - z3);
    const DA = mod(D * A);
    const CB = mod(C * B);
    const sum = mod(DA + CB);
    const diff = mod(DA - CB);
    x3 = mod(sum * sum);
    z3 = mod(x1 * mod(diff * diff));
    x2 = mod(AA * BB);
    z2 = mod(E * mod(AA + mod(A24 * E)));
  }
  [x2, x3] = cswap(swap, x2, x3);
  [z2, z3] = cswap(swap, z2, z3);
  const result = mod(x2 * modPow(z2, P - 2n, P));
  return encodeLittleEndian(result);
}

const BASEPOINT = new Uint8Array(32);
BASEPOINT[0] = 9;

export function x25519PublicKey(privateKey: Uint8Array): Uint8Array {
  return x25519(privateKey, BASEPOINT);
}
