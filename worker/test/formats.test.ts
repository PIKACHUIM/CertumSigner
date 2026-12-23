import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes } from "node:crypto";

import type { CredentialRecord, Env } from "../src/types.ts";
import { buildDetachedSignedAttrs, buildOpenPgpSignatureTrailer, verifyUploadedArtifact } from "../src/signing/index.ts";
import { buildSelfSignedCertPem, makeRsaKey } from "./crypto-fixtures.ts";
import { x25519, x25519PublicKey } from "../src/lib/x25519.ts";
import { rsaSignDigest, parsePrivateKeyPem } from "../src/signing/rsa.ts";
import { fetchProxyCertificate } from "../src/signing/proxy.ts";
import { signDigestsWithCredential } from "../src/signing/identity.ts";

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

function concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function buildPdf(): { bytes: Uint8Array; signedSha: string; b: number; c: number } {
  const encoder = new TextEncoder();
  const prefix = encoder.encode("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n4 0 obj\n<< /Type /Sig /Contents <");
  const placeholder = new Uint8Array(64).fill(0x30); // 32 字节占位（hex 字符 '0'）
  const suffixFor = (b: number, c: number, d: number) =>
    encoder.encode(
      `> /ByteRange [0 ${String(b).padStart(10, "0")} ${String(c).padStart(10, "0")} ${String(d).padStart(10, "0")} ] >>\nendobj\n%%EOF\n`,
    );
  const b = prefix.length - 1; // '<' 的偏移
  const c = b + 1 + placeholder.length + 1; // '>' 之后
  const suffixLength = suffixFor(b, c, 0).length - 1; // 去掉开头的 '>'
  const total = c + suffixLength;
  const suffix = suffixFor(b, c, suffixLength);
  assert.equal(c + suffixLength, total);
  const bytes = concat([prefix, placeholder, suffix]);
  const digestInput = concat([bytes.subarray(0, b), bytes.subarray(c)]);
  return { bytes, signedSha: sha256Hex(digestInput), b, c };
}

test("分离式 CMS 与 .ko 严格校验：signedAttrs 必须与上传文件摘要一致", async () => {
  const file = new TextEncoder().encode("module payload bytes");
  const sha = sha256Hex(file);
  const signedAttrs = buildDetachedSignedAttrs(sha);
  const meta = { format: "detached", algorithm: "sha256", signedAttrs: b64(signedAttrs) };
  const verified = await verifyUploadedArtifact(meta, file, null);
  assert.equal(verified.format, "detached");
  assert.equal(verified.digests[0], sha256Hex(signedAttrs));

  const ko = await verifyUploadedArtifact({ format: "ko", algorithm: "sha256", digest: sha } as never, file, null);
  assert.equal(ko.format, "ko");
  assert.equal(ko.digests[0], sha);
  await assert.rejects(
    () => verifyUploadedArtifact({ format: "ko", algorithm: "sha256", digest: "00".repeat(32) } as never, file, null),
    /不一致/,
  );

  const tampered = new TextEncoder().encode("module payload bytex");
  await assert.rejects(() => verifyUploadedArtifact(meta, tampered, null), /不一致/);
  await assert.rejects(
    () => verifyUploadedArtifact({ ...meta, signedAttrs: "not-base64!!" }, file, null),
    /base64/,
  );

  // OpenPGP 分离签名（.sig）：SHA-256(文件 + v4 签名尾部)
  const hashed = new Uint8Array([0x05, 0x02, 0x69, 0x00, 0x00, 0x01]);
  const pgp = await verifyUploadedArtifact(
    { format: "detached", algorithm: "sha256", openpgp: { sigType: 1, hashAlgo: 8, hashedSubpackets: b64(hashed) } },
    file,
    null,
  );
  assert.equal(pgp.format, "detached");
  assert.equal(pgp.sha256, sha);
  assert.equal(pgp.digests[0], sha256Hex(concat([file, buildOpenPgpSignatureTrailer(1, hashed)])));
  await assert.rejects(
    () =>
      verifyUploadedArtifact(
        { format: "detached", algorithm: "sha256", openpgp: { sigType: 1, hashAlgo: "sha1", hashedSubpackets: "AA==" } },
        file,
        null,
      ),
    /不一致/,
  );
  await assert.rejects(
    () =>
      verifyUploadedArtifact(
        { format: "detached", algorithm: "sha256", openpgp: { sigType: 1, hashAlgo: "md5", hashedSubpackets: "AA==" } },
        file,
        null,
      ),
    /仅支持/,
  );
});

test("PDF 严格校验：按 /ByteRange 挖空 /Contents 后重算摘要", async () => {
  const { bytes, signedSha, b, c } = buildPdf();
  const signedAttrs = buildDetachedSignedAttrs(signedSha);
  const meta = { format: "pdf", algorithm: "sha256", signedAttrs: b64(signedAttrs) };
  const verified = await verifyUploadedArtifact(meta, bytes, null);
  assert.equal(verified.format, "pdf");
  assert.equal(verified.digests[0], sha256Hex(signedAttrs));

  // 修改签名占位区（ByteRange 之外）不影响被签内容
  const placeholderChanged = new Uint8Array(bytes);
  placeholderChanged[b + 2] = 0x41;
  const ok = await verifyUploadedArtifact(meta, placeholderChanged, null);
  assert.equal(ok.format, "pdf");

  // 修改正文会失配
  const tampered = new Uint8Array(bytes);
  tampered[2] ^= 0x01;
  await assert.rejects(() => verifyUploadedArtifact(meta, tampered, null), /不一致/);

  // 缺少 ByteRange 或区间非法被拒绝
  const noRange = new TextEncoder().encode("%PDF-1.7\nno byte range here\n");
  await assert.rejects(() => verifyUploadedArtifact(meta, noRange, null), /ByteRange/);

  const badRange = new Uint8Array(bytes);
  const text = Buffer.from(badRange).toString("latin1");
  const replaced = text.replace(/\/ByteRange \[0 (\d+)/, (_m, bStr: string) => `/ByteRange [5 ${bStr}`);
  await assert.rejects(
    () => verifyUploadedArtifact(meta, new TextEncoder().encode(replaced), null),
    /ByteRange/,
  );
  assert.ok(c > b);
});

function proxyKey(): { privateRaw: Uint8Array; publicB64: string } {
  const privateRaw = randomBytes(32);
  return { privateRaw, publicB64: Buffer.from(x25519PublicKey(privateRaw)).toString("base64url") };
}

function hmacHex(key: Uint8Array, text: string): string {
  return createHmac("sha256", Buffer.from(key)).update(text).digest("hex");
}

function deriveShared(proxyPrivate: Uint8Array, clientPublic: Uint8Array): Uint8Array {
  const shared = x25519(proxyPrivate, clientPublic);
  const material = Buffer.concat([Buffer.from("CertumSigner-Proxy-v1\0", "utf8"), Buffer.from(shared)]);
  return createHash("sha256").update(material).digest();
}

test("代理签名：ECDH + HMAC 双向校验、证书指纹固定，并端到端返回可用签名", async () => {
  const key = makeRsaKey();
  const certPem = buildSelfSignedCertPem(key);
  const certDer = Buffer.from(certPem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
  const fingerprint = sha256Hex(certDer);
  const proxy = proxyKey();
  const parsedKey = parsePrivateKeyPem(key.privateKeyPem);

  const store = new Map<string, string>();
  const env = {
    CERTUM_KV: {
      async get(k: string, type?: string) {
        const raw = store.get(k);
        return raw === undefined ? null : type === "json" ? JSON.parse(raw) : raw;
      },
      async put(k: string, v: string) {
        store.set(k, v);
      },
      async delete(k: string) {
        store.delete(k);
      },
    },
  } as unknown as Env;

  const cred: CredentialRecord = {
    id: "cred_proxy01",
    label: "代理",
    kind: "proxy",
    usage: "code",
    email: "",
    otpUri: "",
    proxyUrl: "https://proxy.test",
    proxyPublicKey: proxy.publicB64,
    proxyCertificateSha256: fingerprint,
    enabled: true,
    createdAt: Date.now(),
    createdBy: "admin",
  };

  let seen = 0;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    seen++;
    const url = new URL(String(input));
    const headers = new Headers(init?.headers);
    const clientPub = Buffer.from(headers.get("x-cs-public")!, "base64url");
    const keyMaterial = deriveShared(proxy.privateRaw, clientPub);
    const body = (init?.body as string | undefined) ?? "";
    const canonical = `${init?.method}\n${url.pathname}\n${headers.get("x-cs-timestamp")}\n${headers.get("x-cs-nonce")}\n${body}`;
    assert.equal(headers.get("x-cs-signature"), hmacHex(keyMaterial, canonical));

    let payload: Record<string, unknown>;
    if (url.pathname === "/certificate") {
      payload = { ok: true, certificate: { pem: certPem, chain: [], serial: "01" } };
    } else if (url.pathname === "/sign") {
      const request = JSON.parse(body) as { algorithm: string; hashes: string[] };
      const signatures = request.hashes.map((digest) =>
        hex(rsaSignDigest(parsedKey, Buffer.from(digest, "hex"), request.algorithm)),
      );
      payload = { ok: true, signatures };
    } else {
      return new Response(JSON.stringify({ ok: false, error: { message: "not found" } }), { status: 404 });
    }
    const text = JSON.stringify(payload);
    return new Response(text, {
      status: 200,
      headers: { "content-type": "application/json", "x-cs-signature": hmacHex(keyMaterial, text) },
    });
  }) as typeof fetch;

  try {
    const cert = await fetchProxyCertificate(env, cred, true);
    assert.equal(cert.pem, certPem);
    assert.equal(cert.fingerprint256, fingerprint);

    const digest = randomBytes(32);
    const { signatures, identity } = await signDigestsWithCredential(env, cred, [digest.toString("hex")], "sha256");
    assert.equal(identity.kind, "proxy");
    assert.equal(signatures.length, 1);
    assert.equal(seen, 2);

    const wrong = { ...cred, proxyCertificateSha256: "00".repeat(32) };
    await assert.rejects(() => fetchProxyCertificate(env, wrong, true), /不一致/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("代理响应缺少签名头或签名错误会被拒绝", async () => {
  const proxy = proxyKey();
  const env = { CERTUM_KV: { async get() { return null; }, async put() {}, async delete() {} } } as unknown as Env;
  const cred: CredentialRecord = {
    id: "cred_proxy02",
    label: "代理",
    kind: "proxy",
    usage: "code",
    email: "",
    otpUri: "",
    proxyUrl: "https://proxy.test",
    proxyPublicKey: proxy.publicB64,
    proxyCertificateSha256: "00".repeat(32),
    enabled: true,
    createdAt: Date.now(),
    createdBy: "admin",
  };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response(JSON.stringify({ ok: true }), { status: 200 })) as typeof fetch;
  try {
    await assert.rejects(() => fetchProxyCertificate(env, cred, true), /签名头/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
