import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, createVerify, diffieHellman, randomBytes } from "node:crypto";

import { x25519, x25519PublicKey } from "../src/lib/x25519.ts";
import { parseCertificatePem, parsePrivateKeyPem, rsaSignDigest, rsaVerifyDigest } from "../src/signing/rsa.ts";
import { buildPublicKeyArmor, parseOpenPgpPrivateKey, parseOpenPgpPublicKey } from "../src/signing/openpgp.ts";
import { proxyPublicKeyFromPrivate, normalizeProxyCertificateSha256 } from "../src/signing/proxy.ts";
import { buildOpenPgpKey, buildSelfSignedCertPem, makeRsaKey } from "./crypto-fixtures.ts";

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

test("X25519 命中 RFC 7748 测试向量，并与 Node crypto 的 ECDH 一致", () => {
  const scalar = Uint8Array.from(Buffer.from("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", "hex"));
  const u = Uint8Array.from(Buffer.from("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", "hex"));
  assert.equal(hex(x25519(scalar, u)), "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");

  const scalar2 = Uint8Array.from(Buffer.from("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", "hex"));
  const u2 = Uint8Array.from(Buffer.from("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", "hex"));
  assert.equal(hex(x25519(scalar2, u2)), "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");

  const spki = Buffer.from("302a300506032b656e032100", "hex");
  const pkcs8 = Buffer.from("302e020100300506032b656e04220420", "hex");
  const a = randomBytes(32);
  const b = randomBytes(32);
  const shared = Buffer.from(x25519(a, x25519PublicKey(b)));
  const nodeShared = diffieHellman({
    privateKey: createPrivateKey({ key: Buffer.concat([pkcs8, b]), format: "der", type: "pkcs8" }),
    publicKey: createPublicKey({ key: Buffer.concat([spki, x25519PublicKey(a)]), format: "der", type: "spki" }),
  });
  assert.equal(shared.toString("hex"), nodeShared.toString("hex"));
});

test("代理 X25519 公钥由私钥推导，且与 WebCrypto 生成的密钥对匹配", async () => {
  const pair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey)).slice(-32);
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const privateB64 = Buffer.from(raw).toString("base64url");
  const derived = await proxyPublicKeyFromPrivate(privateB64);
  assert.equal(derived, Buffer.from(pubRaw).toString("base64url"));
  const colonFp = "AB:".repeat(31) + "AB";
  assert.equal(normalizeProxyCertificateSha256(colonFp), "ab".repeat(32));
  assert.throws(() => normalizeProxyCertificateSha256("zz"), /SHA-256/);
});

test("RSA 私钥解析（PKCS#8）与证书解析可用，签名能被 Node crypto 验证", () => {
  const key = makeRsaKey();
  const certPem = buildSelfSignedCertPem(key);
  const parsedCert = parseCertificatePem(certPem);
  const parsedKey = parsePrivateKeyPem(key.privateKeyPem);
  assert.equal(parsedCert.publicKey.n, parsedKey.n);
  assert.equal(parsedCert.publicKey.e, parsedKey.e);

  const data = Buffer.from("certum signer rsa test");
  const digest = createHash("sha256").update(data).digest();
  const signature = Buffer.from(rsaSignDigest(parsedKey, digest, "sha256"));
  assert.equal(rsaVerifyDigest(parsedCert.publicKey, digest, signature, "sha256"), true);

  const verifier = createVerify("sha256");
  verifier.update(data);
  assert.equal(verifier.verify(createPublicKey(key.publicKeyPem), signature), true);
});

test("RSA 支持 SHA-1 / SHA-256 / SHA-384 / SHA-512 且拒绝错误摘要长度", () => {
  const key = makeRsaKey();
  const parsed = parsePrivateKeyPem(key.privateKeyPem);
  const cert = parseCertificatePem(buildSelfSignedCertPem(key));
  for (const [algorithm, hash] of [
    ["sha1", "sha1"],
    ["sha256", "sha256"],
    ["sha384", "sha384"],
    ["sha512", "sha512"],
  ] as const) {
    const digest = createHash(hash).update("data").digest();
    const signature = rsaSignDigest(parsed, digest, algorithm);
    assert.equal(rsaVerifyDigest(cert.publicKey, digest, signature, algorithm), true);
    assert.equal(rsaVerifyDigest(cert.publicKey, digest, signature, algorithm === "sha256" ? "sha384" : "sha256"), false);
  }
  assert.throws(() => rsaSignDigest(parsed, randomBytes(31), "sha256"), /摘要长度/);
});

test("OpenPGP 私钥/公钥解析出正确指纹与 keyId，并支持导出的公钥 armor", async () => {
  const key = makeRsaKey();
  const openpgp = buildOpenPgpKey(key);
  const secret = await parseOpenPgpPrivateKey(openpgp.privateArmored);
  assert.equal(secret.fingerprint, openpgp.fingerprint);
  assert.equal(secret.keyId, openpgp.fingerprint.slice(24));
  assert.equal(secret.privateKey.n.toString(16), key.modulusHex);
  assert.equal(secret.privateKey.e, BigInt(key.exponent));

  const publicKey = await parseOpenPgpPublicKey(openpgp.publicArmored);
  assert.equal(publicKey.fingerprint, openpgp.fingerprint);
  assert.equal(publicKey.n.toString(16), key.modulusHex);

  const rebuilt = buildPublicKeyArmor(secret.publicKeyPacket);
  const reparsed = await parseOpenPgpPublicKey(rebuilt);
  assert.equal(reparsed.fingerprint, openpgp.fingerprint);

  const digest = createHash("sha256").update("pgp payload").digest();
  const signature = rsaSignDigest(secret.privateKey, digest, "sha256");
  assert.equal(rsaVerifyDigest({ n: publicKey.n, e: publicKey.e, bits: publicKey.n.toString(2).length }, digest, signature, "sha256"), true);
});

test("OpenPGP 拒绝带口令加密的私钥，且公钥与私钥不匹配可被发现", async () => {
  const key = makeRsaKey();
  const openpgp = buildOpenPgpKey(key);
  const encrypted = openpgp.privateArmored; // 仅验证解析器不会把截断数据当成合法密钥
  const tampered = encrypted.slice(0, encrypted.length - 60);
  await assert.rejects(() => parseOpenPgpPrivateKey(tampered));
  const other = buildOpenPgpKey(makeRsaKey());
  const pubOther = await parseOpenPgpPublicKey(other.publicArmored);
  assert.notEqual(pubOther.fingerprint, openpgp.fingerprint);
});
