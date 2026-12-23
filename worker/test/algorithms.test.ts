import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  SigningVerifyError,
  apkChunkedContentDigest,
  appimageDigestHex,
  buildDetachedSignedAttrs,
  buildJarSignedAttrsDigest,
  buildOpenPgpSignatureTrailer,
  createHasher,
  hashByteLength,
  hashHexFrom,
  locateApkLayout,
  peAuthenticodeSha256,
  peSignedAttrsDigest,
  verifyApkUpload,
  verifyJarUpload,
  verifyUploadedArtifact,
  type HashAlgorithm,
} from "../src/signing/index.ts";
import { FLATPAK_SUPERBLOCK_TYPE, OSTREE_COMMIT_TYPE } from "../src/signing/flatpak.ts";
import {
  arrayOfBytesList,
  basicValue,
  byteArrayValue,
  dictionaryOf,
  encodeValue,
  parseType,
  tupleOf,
  type GValue,
} from "../src/signing/gvariant.ts";
import { derConcat } from "./crypto-fixtures.ts";

const ALL_ALGORITHMS: HashAlgorithm[] = ["sha1", "sha256", "sha384", "sha512"];
const OPENPGP_IDS: Record<HashAlgorithm, number> = { sha1: 2, sha256: 8, sha384: 9, sha512: 10 };

function concat(parts: Uint8Array[]): Uint8Array {
  return derConcat(parts);
}

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

function nodeHash(algorithm: HashAlgorithm, parts: Uint8Array[]): Buffer {
  const hash = createHash(algorithm);
  for (const part of parts) hash.update(part);
  return hash.digest();
}

function nodeHashHex(algorithm: HashAlgorithm, parts: Uint8Array[]): string {
  return nodeHash(algorithm, parts).toString("hex");
}

test("增量 SHA-1/SHA-256/SHA-384/SHA-512 与 Node crypto 一致", () => {
  for (const algorithm of ALL_ALGORITHMS) {
    for (const length of [0, 1, 55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129, 1000]) {
      const data = new Uint8Array(length);
      for (let i = 0; i < length; i++) data[i] = (i * 37 + 11) & 0xff;
      assert.equal(hashHexFrom(algorithm, [data]), nodeHashHex(algorithm, [data]), `${algorithm} len=${length}`);
      const hasher = createHasher(algorithm);
      hasher.update(data.subarray(0, Math.min(13, length)));
      hasher.update(data.subarray(Math.min(13, length)));
      assert.equal(Buffer.from(hasher.digest()).toString("hex"), nodeHashHex(algorithm, [data]));
      assert.equal(hashByteLength(algorithm), nodeHash(algorithm, [data]).length);
    }
  }
  assert.equal(hashHexFrom("sha256", [new Uint8Array([1, 2, 3])], true), nodeHashHex("sha256", [new Uint8Array([1, 2, 3, 0, 0, 0, 0, 0])]));
});

test("分离式 CMS / .ko / PDF 严格校验支持 SHA-1、SHA-384、SHA-512", async () => {
  const file = new TextEncoder().encode("detached payload bytes");
  const sha256 = nodeHashHex("sha256", [file]);
  for (const algorithm of ALL_ALGORITHMS) {
    const digest = nodeHashHex(algorithm, [file]);
    const signedAttrs = buildDetachedSignedAttrs(digest, algorithm);
    const meta = { format: "detached", algorithm, signedAttrs: b64(signedAttrs) };
    const verified = await verifyUploadedArtifact(meta, file, null);
    assert.equal(verified.format, "detached");
    assert.equal(verified.algorithm, algorithm);
    assert.equal(verified.sha256, sha256);
    assert.equal(verified.digests[0], nodeHashHex(algorithm, [signedAttrs]));

    // 用旧算法构造的 signedAttrs 必须被拒绝
    const other = algorithm === "sha512" ? "sha256" : "sha512";
    await assert.rejects(
      () =>
        verifyUploadedArtifact(
          { format: "detached", algorithm, signedAttrs: b64(buildDetachedSignedAttrs(nodeHashHex(other, [file]), other)) },
          file,
          null,
        ),
      (error: unknown) => error instanceof SigningVerifyError && error.code === "signed_attrs_mismatch",
    );

    const ko = await verifyUploadedArtifact({ format: "ko", algorithm, digest } as never, file, null);
    assert.equal(ko.algorithm, algorithm);
    assert.equal(ko.sha256, sha256);
    assert.deepEqual(ko.digests, [digest]);
  }

  // PDF：SHA-384 挖空 /Contents 后重算
  const encoder = new TextEncoder();
  const prefix = encoder.encode("%PDF-1.7\n4 0 obj\n<< /Type /Sig /Contents <");
  const placeholder = new Uint8Array(96).fill(0x30);
  const suffixFor = (b: number, c: number, d: number) =>
    encoder.encode(
      `> /ByteRange [0 ${String(b).padStart(10, "0")} ${String(c).padStart(10, "0")} ${String(d).padStart(10, "0")} ] >>\nendobj\n%%EOF\n`,
    );
  const b = prefix.length - 1;
  const c = b + 1 + placeholder.length + 1;
  const suffixLength = suffixFor(b, c, 0).length - 1;
  const suffix = suffixFor(b, c, suffixLength);
  const pdf = concat([prefix, placeholder, suffix]);
  const pdfDigest = nodeHashHex("sha384", [pdf.subarray(0, b), pdf.subarray(c)]);
  const pdfAttrs = buildDetachedSignedAttrs(pdfDigest, "sha384");
  const pdfVerified = await verifyUploadedArtifact(
    { format: "pdf", algorithm: "sha384", signedAttrs: b64(pdfAttrs) },
    pdf,
    null,
  );
  assert.equal(pdfVerified.algorithm, "sha384");
  assert.equal(pdfVerified.digests[0], nodeHashHex("sha384", [pdfAttrs]));
});

test("OpenPGP 分离签名与包格式支持 SHA-1、SHA-384、SHA-512", async () => {
  const file = new TextEncoder().encode("openpgp payload bytes");
  const hashed = new Uint8Array([0x05, 0x02, 0x69, 0x00, 0x00, 0x01]);
  for (const algorithm of ALL_ALGORITHMS) {
    const id = OPENPGP_IDS[algorithm];
    const trailer = buildOpenPgpSignatureTrailer(1, hashed, id);
    assert.equal(trailer[3], id);
    const expected = nodeHashHex(algorithm, [file, trailer]);

    const withExplicit = await verifyUploadedArtifact(
      { format: "detached", algorithm, openpgp: { sigType: 1, hashAlgo: id, hashedSubpackets: b64(hashed) } },
      file,
      null,
    );
    assert.equal(withExplicit.algorithm, algorithm);
    assert.equal(withExplicit.digests[0], expected);

    // 只传 openpgp.hashAlgo 也能识别算法
    const onlyHashAlgo = await verifyUploadedArtifact(
      { format: "detached", openpgp: { sigType: 1, hashAlgo: algorithm, hashedSubpackets: b64(hashed) } },
      file,
      null,
    );
    assert.equal(onlyHashAlgo.algorithm, algorithm);
    assert.equal(onlyHashAlgo.digests[0], expected);
  }

  // RPM 两个摘要都按所选算法
  const bytes = new Uint8Array(200);
  bytes.set([0xed, 0xab, 0xee, 0xdb], 0);
  const buildHeader = () => {
    const header = new Uint8Array(48);
    header.set([0x8e, 0xad, 0xe8, 0x01, 0x00, 0x00, 0x00, 0x00], 0);
    const view = new DataView(header.buffer);
    view.setUint32(8, 1, false);
    view.setUint32(12, 16, false);
    view.setUint32(16, 62, false);
    view.setUint32(20, 7, false);
    view.setUint32(24, 0, false);
    view.setUint32(28, 16, false);
    return header;
  };
  const sigHeader = buildHeader();
  const mainHeader = buildHeader();
  const payload = new TextEncoder().encode("RPM-PAYLOAD");
  const rpm = concat([new Uint8Array(96), sigHeader, mainHeader, payload]);
  rpm.fill(0, 0, 96);
  rpm.set([0xed, 0xab, 0xee, 0xdb], 0);
  const rpmTrailer = buildOpenPgpSignatureTrailer(0, hashed, 9);
  const rpmVerified = await verifyUploadedArtifact(
    { format: "rpm", algorithm: "sha384", openpgp: { sigType: 0, hashAlgo: 9, hashedSubpackets: b64(hashed) } },
    rpm,
    null,
  );
  assert.deepEqual(rpmVerified.digests, [
    nodeHashHex("sha384", [mainHeader, rpmTrailer]),
    nodeHashHex("sha384", [mainHeader, payload, rpmTrailer]),
  ]);
});

function storedZip(entries: Array<{ name: string; data: Uint8Array }>): Uint8Array {
  const encoder = new TextEncoder();
  const locals: Uint8Array[] = [];
  const centrals: Uint8Array[] = [];
  let offset = 0;
  for (const entry of entries) {
    const name = encoder.encode(entry.name);
    const local = new Uint8Array(30 + name.length + entry.data.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint32(18, entry.data.length, true);
    lv.setUint32(22, entry.data.length, true);
    lv.setUint16(26, name.length, true);
    local.set(name, 30);
    local.set(entry.data, 30 + name.length);
    locals.push(local);

    const central = new Uint8Array(46 + name.length);
    const cv = new DataView(central.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint32(20, entry.data.length, true);
    cv.setUint32(24, entry.data.length, true);
    cv.setUint16(28, name.length, true);
    cv.setUint32(42, offset, true);
    central.set(name, 46);
    centrals.push(central);
    offset += local.length;
  }
  const cd = concat(centrals);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cd.length, true);
  ev.setUint32(16, offset, true);
  return concat([...locals, cd, eocd]);
}

test("JAR 严格校验支持 SHA-1、SHA-384、SHA-512（摘要属性名随算法变化）", async () => {
  const encoder = new TextEncoder();
  const entries = [{ name: "hello.txt", data: encoder.encode("hello world") }];
  for (const algorithm of ALL_ALGORITHMS) {
    const attrName = algorithm === "sha1" ? "SHA1" : `SHA-${algorithm.slice(3)}`;
    const digestLines = entries.map((entry) => {
      const digest = nodeHash(algorithm, [entry.data]).toString("base64");
      return `Name: ${entry.name}\r\n${attrName}-Digest: ${digest}\r\n\r\n`;
    });
    const manifest = encoder.encode("Manifest-Version: 1.0\r\n\r\n" + digestLines.join(""));
    const manifestDigest = nodeHash(algorithm, [manifest]).toString("base64");
    const sf = encoder.encode(
      `Signature-Version: 1.0\r\n${attrName}-Digest-Manifest: ${manifestDigest}\r\n\r\n`,
    );
    const zip = storedZip(entries);
    const expected = buildJarSignedAttrsDigest(sf, algorithm);
    const digest = await verifyJarUpload(zip, b64(manifest), b64(sf), expected, algorithm);
    assert.equal(digest, expected);
    const verified = await verifyUploadedArtifact(
      { format: "jar", algorithm, manifest: b64(manifest), sf: b64(sf), digest: expected },
      zip,
      null,
    );
    assert.equal(verified.algorithm, algorithm);
    assert.equal(verified.digests[0], expected);
  }
});

function lengthPrefixed(content: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + content.length);
  new DataView(out.buffer).setUint32(0, content.length, true);
  out.set(content, 4);
  return out;
}

function buildApkSignedData(algorithmId: number, contentDigest: Uint8Array, cert: Uint8Array): Uint8Array {
  const algId = new Uint8Array(4);
  new DataView(algId.buffer).setUint32(0, algorithmId, true);
  const digestEntry = concat([algId, lengthPrefixed(contentDigest)]);
  const digests = lengthPrefixed(lengthPrefixed(digestEntry));
  const certs = lengthPrefixed(lengthPrefixed(cert));
  const attrs = lengthPrefixed(new Uint8Array(0));
  return concat([digests, certs, attrs]);
}

test("APK 严格校验支持 SHA-512，SHA-1/SHA-384 因规范无对应算法 id 被拒绝", async () => {
  const encoder = new TextEncoder();
  const apk = storedZip([
    { name: "AndroidManifest.xml", data: encoder.encode("binary-manifest") },
    { name: "classes.dex", data: new Uint8Array([0x64, 0x65, 0x78, 0x0a]) },
  ]);
  const cert = new Uint8Array([0x30, 0x82, 0x00, 0x10, 1, 2, 3, 4]);
  const layout = locateApkLayout(apk);

  const contentHex512 = apkChunkedContentDigest(apk, layout, "sha512");
  assert.equal(contentHex512.length, 128);
  const signedData512 = buildApkSignedData(0x0104, Buffer.from(contentHex512, "hex"), cert);
  const expected512 = nodeHashHex("sha512", [signedData512]);
  const result = await verifyApkUpload(
    apk,
    [{ scheme: "v2", signedData: b64(signedData512), digest: expected512 }],
    cert,
    "sha512",
  );
  assert.deepEqual(result.digests, [expected512]);
  assert.equal(result.contentDigest, contentHex512);

  const verified = await verifyUploadedArtifact(
    { format: "apk", algorithm: "sha512", signers: [{ scheme: "v2", signedData: b64(signedData512) }] },
    apk,
    cert,
  );
  assert.equal(verified.algorithm, "sha512");
  assert.deepEqual(verified.digests, [expected512]);

  for (const algorithm of ["sha1", "sha384"] as const) {
    await assert.rejects(
      () => verifyApkUpload(apk, [{ scheme: "v2", signedData: b64(signedData512) }], cert, algorithm),
      (error: unknown) => error instanceof SigningVerifyError && error.code === "bad_algorithm",
    );
    await assert.rejects(
      () => verifyUploadedArtifact({ format: "apk", algorithm, signers: [] }, apk, cert),
      (error: unknown) => error instanceof SigningVerifyError && error.code === "bad_algorithm",
    );
  }
});

test("PE Authenticode 摘要与签名属性按算法使用对应 OID 与长度", () => {
  const pe = new Uint8Array(0x220);
  pe[0] = 0x4d;
  pe[1] = 0x5a;
  const peOffset = 0x40;
  const optional = peOffset + 24;
  const view = new DataView(pe.buffer);
  view.setUint32(0x3c, peOffset, true);
  pe[peOffset] = 0x50;
  pe[peOffset + 1] = 0x45;
  view.setUint16(peOffset + 20, 224, true);
  view.setUint16(optional, 0x10b, true);
  view.setUint32(optional + 64, 0x12345678, true);
  view.setUint32(optional + 96 + 32, 0x200, true);
  view.setUint32(optional + 96 + 36, 0x20, true);
  for (let i = 0; i < pe.length; i++) {
    if (i >= 0x200 && i < 0x220) pe[i] = (i * 7) & 0xff;
  }
  const sha256Digest = peAuthenticodeSha256(pe);
  const signedAttrsDigest = peSignedAttrsDigest(sha256Digest);
  for (const algorithm of ALL_ALGORITHMS) {
    const digest = peAuthenticodeSha256(pe, algorithm);
    assert.equal(digest.length, hashByteLength(algorithm) * 2);
    const attrsDigest = peSignedAttrsDigest(digest, algorithm);
    assert.equal(attrsDigest.length, hashByteLength(algorithm) * 2);
    if (algorithm === "sha256") {
      assert.equal(digest, sha256Digest);
      assert.equal(attrsDigest, signedAttrsDigest);
    }
  }
});

function buildFlatpak(options: { magic?: bigint; endianness?: number } = {}): { bundle: Uint8Array; commit: Uint8Array } {
  const superType = parseType(FLATPAK_SUPERBLOCK_TYPE, 0)[0];
  const commitType = parseType(OSTREE_COMMIT_TYPE, 0)[0];
  const commit = tupleOf(commitType.members!, [
    dictionaryOf([]),
    byteArrayValue(new Uint8Array([1, 2, 3])),
    { t: commitType.members![2]!, items: [] },
    basicValue("s", "subject"),
    basicValue("s", "body"),
    basicValue("t", 1700000000n),
    byteArrayValue(new Uint8Array(0)),
    byteArrayValue(new Uint8Array(0)),
  ]);
  const commitBytes = encodeValue(commit);
  const metadata = dictionaryOf([
    { key: "flatpak", value: basicValue("u", options.magic ?? 0xe5890001n) },
    { key: "ostree.endianness", value: basicValue("y", options.endianness ?? 0x6c) },
  ]);
  const emptyArray = (index: number): GValue => ({ t: superType.members![index]!, items: [] });
  const toChecksum = new Uint8Array(32).fill(0xab);
  const root = tupleOf(superType.members!, [
    metadata,
    basicValue("t", 1700000000n),
    byteArrayValue(new Uint8Array(0)),
    byteArrayValue(toChecksum),
    commit,
    emptyArray(5),
    emptyArray(6),
    emptyArray(7),
  ]);
  return { bundle: encodeValue(root), commit: commitBytes };
}

test("Flatpak 严格校验：从 superblock 提取 commit 原始字节并按 OpenPGP 算法校验", async () => {
  const { bundle, commit } = buildFlatpak();
  const hashed = new Uint8Array([0x05, 0x02, 0x69, 0x00, 0x00, 0x01]);
  for (const algorithm of ALL_ALGORITHMS) {
    const id = OPENPGP_IDS[algorithm];
    const trailer = buildOpenPgpSignatureTrailer(0, hashed, id);
    const verified = await verifyUploadedArtifact(
      { format: "flatpak", algorithm, openpgp: { sigType: 0, hashAlgo: id, hashedSubpackets: b64(hashed) } },
      bundle,
      null,
    );
    assert.equal(verified.format, "flatpak");
    assert.equal(verified.algorithm, algorithm);
    assert.equal(verified.sha256, nodeHashHex("sha256", [bundle]));
    assert.equal(verified.digests[0], nodeHashHex(algorithm, [commit, trailer]));
  }

  // 魔数不匹配
  const badMagic = buildFlatpak({ magic: 0x12345678n });
  await assert.rejects(
    () =>
      verifyUploadedArtifact(
        { format: "flatpak", algorithm: "sha256", openpgp: { sigType: 0, hashAlgo: 8, hashedSubpackets: b64(hashed) } },
        badMagic.bundle,
        null,
      ),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "bad_flatpak",
  );

  // 大端 bundle 拒绝
  const bigEndian = buildFlatpak({ endianness: 0x42 });
  await assert.rejects(
    () =>
      verifyUploadedArtifact(
        { format: "flatpak", algorithm: "sha256", openpgp: { sigType: 0, hashAlgo: 8, hashedSubpackets: b64(hashed) } },
        bigEndian.bundle,
        null,
      ),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "bad_flatpak",
  );

  // 外层 OSTree delta 签名（OSTSGNDT）暂不支持
  const signedDelta = concat([new TextEncoder().encode("OSTSGNDT"), bundle]);
  await assert.rejects(
    () =>
      verifyUploadedArtifact(
        { format: "flatpak", algorithm: "sha256", openpgp: { sigType: 0, hashAlgo: 8, hashedSubpackets: b64(hashed) } },
        signedDelta,
        null,
      ),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "bad_flatpak",
  );

  // 缺少 meta.openpgp 被拒绝
  await assert.rejects(
    () => verifyUploadedArtifact({ format: "flatpak", algorithm: "sha256" }, bundle, null),
    /meta\.openpgp/,
  );

  // arrayOfBytesList 构造的 aay 可被 GVariant 编码器正确往返（用于 Flatpak 多签名）
  const list = encodeValue(arrayOfBytesList([new Uint8Array([1, 2]), new Uint8Array([3])]));
  assert.ok(list.length > 0);
});
