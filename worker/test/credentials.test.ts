import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import type { CredentialRecord, Env } from "../src/types.ts";
import {
  PROXY_CERT_PREFIX,
  createCredential,
  credentialDirectUpload,
  credentialKind,
  credentialStrictSigning,
  credentialUsage,
  deleteCredential,
  getCredential,
  updateCredential,
} from "../src/store/credentials.ts";
import { assertUsageForFormat, formatAllowsKind, resolveIdentity, serializeIdentity, signDigestsWithCredential } from "../src/signing/identity.ts";
import { rsaVerifyDigest } from "../src/signing/rsa.ts";
import { buildOpenPgpKey, buildSelfSignedCertPem, makeRsaKey } from "./crypto-fixtures.ts";

function memoryKV() {
  const store = new Map<string, string>();
  return {
    store,
    async get(key: string, type?: string) {
      const raw = store.get(key);
      if (raw === undefined) return null;
      return type === "json" ? JSON.parse(raw) : raw;
    },
    async put(key: string, value: string) {
      store.set(key, value);
    },
    async delete(key: string) {
      store.delete(key);
    },
    async list(options?: { prefix?: string }) {
      const prefix = options?.prefix ?? "";
      return {
        keys: [...store.keys()].filter((key) => key.startsWith(prefix)).map((name) => ({ name })),
        list_complete: true,
      };
    },
  };
}

function makeEnv() {
  const kv = memoryKV();
  return { env: { CERTUM_KV: kv } as unknown as Env, kv };
}

test("旧凭据缺少 kind/usage 时按云端 code 凭据处理", () => {
  assert.equal(credentialKind({} as CredentialRecord), "certum");
  assert.equal(credentialUsage({} as CredentialRecord), "code");
  assert.equal(credentialKind({ kind: "x509" }), "x509");
  assert.equal(credentialUsage({ usage: "document" }), "document");
});

test("导入 X.509 凭据校验证书与私钥匹配，并可直接本地 RSA 签名", async () => {
  const { env } = makeEnv();
  const key = makeRsaKey();
  const certPem = buildSelfSignedCertPem(key);
  const created = await createCredential(env, {
    kind: "x509",
    usage: "document",
    label: "文档证书",
    x509CertPem: certPem,
    x509PrivateKeyPem: key.privateKeyPem,
    createdBy: "admin",
  });
  assert.equal(created.kind, "x509");
  assert.equal(created.usage, "document");
  assert.equal(created.x509PrivateKeyPem, key.privateKeyPem.trim());

  const identity = await resolveIdentity(env, created);
  assert.equal(identity.kind, "x509");
  assert.equal(identity.usage, "document");
  assert.match(identity.fingerprint256, /^[0-9a-f]{64}$/);
  const serialized = serializeIdentity(identity);
  assert.equal(serialized.kind, "x509");

  const digest = createHash("sha256").update("document bytes").digest();
  const { signatures } = await signDigestsWithCredential(env, created, [digest.toString("hex")], "sha256");
  assert.equal(signatures.length, 1);
  const { parseCertificatePem } = await import("../src/signing/rsa.ts");
  const publicKey = parseCertificatePem(certPem).publicKey;
  assert.equal(rsaVerifyDigest(publicKey, digest, Buffer.from(signatures[0]!, "hex"), "sha256"), true);

  const other = makeRsaKey();
  await assert.rejects(
    () =>
      createCredential(env, {
        kind: "x509",
        label: "不匹配",
        x509CertPem: certPem,
        x509PrivateKeyPem: other.privateKeyPem,
        createdBy: "admin",
      }),
    /不匹配/,
  );
});

test("导入 OpenPGP 凭据只需私钥即可推导公钥，并可本地签名", async () => {
  const { env } = makeEnv();
  const key = makeRsaKey();
  const openpgp = buildOpenPgpKey(key);
  const created = await createCredential(env, {
    kind: "openpgp",
    usage: "digest",
    label: "包签名",
    openpgpPrivateKey: openpgp.privateArmored,
    createdBy: "admin",
  });
  assert.equal(created.kind, "openpgp");
  assert.match(created.openpgpPublicKey ?? "", /BEGIN PGP PUBLIC KEY BLOCK/);

  const identity = await resolveIdentity(env, created);
  assert.equal(identity.kind, "openpgp");
  assert.equal(identity.openpgp?.fingerprint, openpgp.fingerprint);
  assert.equal(identity.openpgp?.keyId, openpgp.fingerprint.slice(24));
  assert.ok(identity.openpgp?.publicKeyPacket);

  const digest = createHash("sha256").update("rpm header+payload").digest();
  const { signatures } = await signDigestsWithCredential(env, created, [digest.toString("hex")], "sha256");
  const signature = Buffer.from(signatures[0]!, "hex");
  const n = BigInt("0x" + key.modulusHex);
  assert.equal(rsaVerifyDigest({ n, e: BigInt(key.exponent), bits: n.toString(2).length }, digest, signature, "sha256"), true);
});

test("代理凭据校验 HTTPS 地址、X25519 公钥长度和证书 SHA-256，并在更新时清缓存", async () => {
  const { env, kv } = makeEnv();
  const publicKey = Buffer.alloc(32, 7).toString("base64url");
  const fingerprint = "ab".repeat(32);
  await assert.rejects(
    () =>
      createCredential(env, {
        kind: "proxy",
        label: "代理",
        proxyUrl: "http://127.0.0.1:8443",
        proxyPublicKey: publicKey,
        proxyCertificateSha256: fingerprint,
        createdBy: "admin",
      }),
    /HTTPS/,
  );
  await assert.rejects(
    () =>
      createCredential(env, {
        kind: "proxy",
        label: "代理",
        proxyUrl: "https://proxy.example.com",
        proxyPublicKey: "short",
        proxyCertificateSha256: fingerprint,
        createdBy: "admin",
      }),
    /X25519/,
  );

  const created = await createCredential(env, {
    kind: "proxy",
    usage: "code",
    label: "公司电脑",
    proxyUrl: "https://proxy.example.com/",
    proxyPublicKey: publicKey,
    proxyCertificateSha256: fingerprint.toUpperCase(),
    createdBy: "admin",
  });
  assert.equal(created.proxyUrl, "https://proxy.example.com");
  assert.equal(created.proxyCertificateSha256, fingerprint);

  kv.store.set(`${PROXY_CERT_PREFIX}${created.id}`, "{}");
  await updateCredential(env, created.id, { usage: "kernel", proxyCertificateSha256: fingerprint });
  assert.equal(kv.store.has(`${PROXY_CERT_PREFIX}${created.id}`), false);
  assert.equal((await getCredential(env, created.id))?.usage, "kernel");

  await deleteCredential(env, created.id);
  assert.equal(await getCredential(env, created.id), null);
});

test("证书用途与签名格式、凭据类型匹配", () => {
  const x509 = { kind: "x509", usage: "document" } as CredentialRecord;
  const openpgp = { kind: "openpgp", usage: "digest" } as CredentialRecord;
  assert.equal(formatAllowsKind("rpm", "openpgp"), true);
  assert.equal(formatAllowsKind("rpm", "x509"), false);
  assert.equal(formatAllowsKind("pdf", "openpgp"), false);
  assert.equal(formatAllowsKind("detached", "openpgp"), true);
  assert.equal(formatAllowsKind("detached", "x509"), true);

  assert.doesNotThrow(() => assertUsageForFormat(x509, "pdf"));
  assert.doesNotThrow(() => assertUsageForFormat(x509, "ooxml"));
  assert.throws(() => assertUsageForFormat(x509, "pe"), /不能用于 pe/);
  assert.doesNotThrow(() => assertUsageForFormat(openpgp, "rpm"));
  assert.doesNotThrow(() => assertUsageForFormat(openpgp, "deb"));
  assert.doesNotThrow(() => assertUsageForFormat(openpgp, "detached"));

  const codeX509 = { kind: "x509", usage: "code" } as CredentialRecord;
  assert.throws(() => assertUsageForFormat(codeX509, "rpm"), /OpenPGP/);
  assert.throws(() => assertUsageForFormat(openpgp, "pe"), /X\.509/);

  const kernel = { kind: "certum", usage: "kernel" } as CredentialRecord;
  assert.doesNotThrow(() => assertUsageForFormat(kernel, "ko"));
  assert.doesNotThrow(() => assertUsageForFormat(kernel, "efi"));
  assert.throws(() => assertUsageForFormat(kernel, "sys"), /不能用于 sys/);

  const cross = { kind: "certum", usage: "kernel_cross" } as CredentialRecord;
  assert.doesNotThrow(() => assertUsageForFormat(cross, "sys"));
  assert.doesNotThrow(() => assertUsageForFormat(cross, "cat"));

  // .cat 与分离式签名无视证书用途；ignoreUsage 可跳过用途检查
  const code = { kind: "certum", usage: "code" } as CredentialRecord;
  assert.doesNotThrow(() => assertUsageForFormat(code, "cat"));
  assert.doesNotThrow(() => assertUsageForFormat(code, "sys")); // WHQL 普通代码签名可签 .sys
  assert.doesNotThrow(() => assertUsageForFormat(code, "detached"));
  assert.throws(() => assertUsageForFormat(code, "pdf"), /不能用于 pdf/);
  assert.doesNotThrow(() => assertUsageForFormat(code, "pdf", { ignoreUsage: true }));
  assert.throws(() => assertUsageForFormat(openpgp, "cat"), /X\.509/);

  // 多选用途：同时勾选代码与内核后，PE 与 .ko 都可签
  const multi = { kind: "certum", usages: ["code", "kernel"] } as CredentialRecord;
  assert.doesNotThrow(() => assertUsageForFormat(multi, "pe"));
  assert.doesNotThrow(() => assertUsageForFormat(multi, "ko"));
  assert.throws(() => assertUsageForFormat(multi, "pdf"), /不能用于 pdf/);
  // 旧的 kernel_cross 归并到 code
  const legacy = { kind: "certum", usage: "kernel_cross" } as unknown as CredentialRecord;
  assert.doesNotThrow(() => assertUsageForFormat(legacy, "sys"));
});

test("严格签名模式与直传按凭据保存，新凭据默认严格且不允许直传", async () => {
  const { env } = makeEnv();
  const key = makeRsaKey();
  const base = {
    kind: "x509" as const,
    label: "模式测试",
    x509CertPem: buildSelfSignedCertPem(key),
    x509PrivateKeyPem: key.privateKeyPem,
    createdBy: "admin",
  };

  const created = await createCredential(env, base);
  assert.equal(credentialStrictSigning(created), true, "新凭据默认开启严格模式");
  assert.equal(credentialDirectUpload(created), false, "新凭据默认不允许直传");

  // 只勾直传：自动退出严格模式
  await updateCredential(env, created.id, { directUpload: true });
  let current = await getCredential(env, created.id);
  assert.equal(credentialStrictSigning(current!), false);
  assert.equal(credentialDirectUpload(current!), true);

  // 重新开启严格模式：关闭直传
  await updateCredential(env, created.id, { strictSigning: true });
  current = await getCredential(env, created.id);
  assert.equal(credentialStrictSigning(current!), true);
  assert.equal(credentialDirectUpload(current!), false);

  // 同时传两个 true：严格模式优先；同时传两个 false：非严格且不直传
  const both = await createCredential(env, { ...base, strictSigning: true, directUpload: true });
  assert.equal(credentialStrictSigning(both), true);
  assert.equal(credentialDirectUpload(both), false);
  const neither = await createCredential(env, { ...base, strictSigning: false, directUpload: false });
  assert.equal(credentialStrictSigning(neither), false);
  assert.equal(credentialDirectUpload(neither), false);

  // 旧记录没有这两个字段：按默认严格模式、不允许直传处理
  assert.equal(credentialStrictSigning({} as CredentialRecord), true);
  assert.equal(credentialDirectUpload({} as CredentialRecord), false);
});
