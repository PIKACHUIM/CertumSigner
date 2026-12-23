import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { deflateRawSync } from "node:zlib";

import {
  Sha256,
  SigningVerifyError,
  apkChunkedContentDigest,
  buildJarSignedAttrsDigest,
  locateApkLayout,
  parseSignedData,
  parseZipLayout,
  peAuthenticodeSha256,
  peSignedAttrsDigest,
  sha256HexFrom,
  verifyApkUpload,
  verifyJarUpload,
  verifyUploadedArtifact,
} from "../src/signing/index.ts";
import { extractZipEntry } from "../src/signing/zip.ts";

function sha256Hex(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function writeU16(target: Uint8Array, offset: number, value: number): void {
  target[offset] = value & 0xff;
  target[offset + 1] = (value >>> 8) & 0xff;
}

function writeU32(target: Uint8Array, offset: number, value: number): void {
  target[offset] = value & 0xff;
  target[offset + 1] = (value >>> 8) & 0xff;
  target[offset + 2] = (value >>> 16) & 0xff;
  target[offset + 3] = (value >>> 24) & 0xff;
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

interface ZipTestEntry {
  name: string;
  data: Uint8Array;
  deflate?: boolean;
}

function buildZip(entries: ZipTestEntry[]): Uint8Array {
  const encoder = new TextEncoder();
  const locals: Uint8Array[] = [];
  const centrals: Uint8Array[] = [];
  let offset = 0;
  for (const entry of entries) {
    const name = encoder.encode(entry.name);
    const method = entry.deflate ? 8 : 0;
    const compressed = entry.deflate ? new Uint8Array(deflateRawSync(entry.data)) : entry.data;

    const local = new Uint8Array(30 + name.length + compressed.length);
    writeU32(local, 0, 0x04034b50);
    writeU16(local, 4, 20);
    writeU16(local, 8, method);
    writeU32(local, 14, 0);
    writeU32(local, 18, compressed.length);
    writeU32(local, 22, entry.data.length);
    writeU16(local, 26, name.length);
    local.set(name, 30);
    local.set(compressed, 30 + name.length);
    locals.push(local);

    const central = new Uint8Array(46 + name.length);
    writeU32(central, 0, 0x02014b50);
    writeU16(central, 4, 20);
    writeU16(central, 6, 20);
    writeU16(central, 10, method);
    writeU32(central, 16, 0);
    writeU32(central, 20, compressed.length);
    writeU32(central, 24, entry.data.length);
    writeU16(central, 28, name.length);
    writeU32(central, 42, offset);
    central.set(name, 46);
    centrals.push(central);

    offset += local.length;
  }
  const cdOffset = offset;
  const cd = concat(centrals);
  const eocd = new Uint8Array(22);
  writeU32(eocd, 0, 0x06054b50);
  writeU16(eocd, 8, entries.length);
  writeU16(eocd, 10, entries.length);
  writeU32(eocd, 12, cd.length);
  writeU32(eocd, 16, cdOffset);
  return concat([...locals, cd, eocd]);
}

function buildPe(options: { certTableOffset?: number; certTableSize?: number; totalSize?: number } = {}): Uint8Array {
  const peOffset = 0x40;
  const optional = peOffset + 4 + 20;
  const optionalSize = 224;
  const dataDir = optional + 96;
  const securityDir = dataDir + 4 * 8;
  const certTableOffset = options.certTableOffset ?? 0x200;
  const certTableSize = options.certTableSize ?? 0x20;
  const totalSize = options.totalSize ?? 0x220;

  const bytes = new Uint8Array(totalSize);
  bytes[0] = 0x4d;
  bytes[1] = 0x5a;
  writeU32(bytes, 0x3c, peOffset);
  bytes[peOffset] = 0x50;
  bytes[peOffset + 1] = 0x45;
  writeU16(bytes, peOffset + 4, 0x14c);
  writeU16(bytes, peOffset + 4 + 16, optionalSize);
  writeU16(bytes, optional, 0x10b);
  writeU32(bytes, optional + 64, 0x12345678);
  writeU32(bytes, securityDir, certTableOffset);
  writeU32(bytes, securityDir + 4, certTableSize);
  for (let i = 0; i < totalSize; i++) {
    if (i >= peOffset && i < peOffset + 4) continue;
    if (i >= 0x220 && i < totalSize) bytes[i] = (i * 7) & 0xff;
  }
  return bytes;
}

test("增量 SHA-256 与 Node crypto 一致", () => {
  const lengths = [0, 1, 55, 56, 57, 63, 64, 65, 127, 128, 1000];
  for (const length of lengths) {
    const data = new Uint8Array(length);
    for (let i = 0; i < length; i++) data[i] = (i * 31 + 7) & 0xff;
    assert.equal(sha256HexFrom([data]), sha256Hex(data));

    const hash = new Sha256();
    hash.update(data.subarray(0, Math.min(7, length)));
    hash.update(data.subarray(Math.min(7, length), Math.min(70, length)));
    hash.update(data.subarray(Math.min(70, length)));
    const digest = hash.digest();
    const hex = Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
    assert.equal(hex, sha256Hex(data));
  }
  const padded = sha256HexFrom([new Uint8Array([1, 2, 3])], true);
  const expected = sha256Hex(new Uint8Array([1, 2, 3, 0, 0, 0, 0, 0]));
  assert.equal(padded, expected);
});

test("PE Authenticode 摘要：跳过校验和/证书表目录/cert table，并把对齐补零计入", () => {
  const certTableOffset = 0x203; // 未按 8 字节对齐，对齐到 0x208
  const bytes = buildPe({ certTableOffset, certTableSize: 0x20, totalSize: 0x230 });
  const peOffset = 0x40;
  const optional = peOffset + 24;
  const checksum = optional + 64;
  const securityDir = optional + 96 + 32;

  const expected = createHash("sha256");
  expected.update(bytes.subarray(0, checksum));
  expected.update(bytes.subarray(checksum + 4, securityDir));
  expected.update(bytes.subarray(securityDir + 8, certTableOffset));
  expected.update(new Uint8Array(0x208 - certTableOffset));
  assert.equal(peAuthenticodeSha256(bytes), expected.digest("hex"));

  // 证书表内容本身不进入摘要，但补零区固定计入
  const signedBytes = bytes.slice();
  signedBytes[0x210] = 0xaa;
  assert.equal(peAuthenticodeSha256(signedBytes), peAuthenticodeSha256(bytes));

  assert.throws(() => peAuthenticodeSha256(new Uint8Array([1, 2, 3])), SigningVerifyError);
});

test("PE Authenticode 摘要：未签名文件（证书表偏移为 0）哈希到文件末尾并对齐补零", () => {
  const bytes = buildPe({ certTableOffset: 0, certTableSize: 0, totalSize: 0x225 });
  const peOffset = 0x40;
  const optional = peOffset + 24;
  const checksum = optional + 64;
  const securityDir = optional + 96 + 32;

  const expected = createHash("sha256");
  expected.update(bytes.subarray(0, checksum));
  expected.update(bytes.subarray(checksum + 4, securityDir));
  expected.update(bytes.subarray(securityDir + 8, bytes.length));
  expected.update(new Uint8Array(0x228 - bytes.length));
  assert.equal(peAuthenticodeSha256(bytes), expected.digest("hex"));
});

test("ZIP 读取：支持 stored 与 deflate 条目", async () => {
  const text = new TextEncoder().encode("hello jar entry");
  const zip = buildZip([
    { name: "a.txt", data: text, deflate: true },
    { name: "b.txt", data: new Uint8Array([1, 2, 3]) },
  ]);
  const layout = parseZipLayout(zip);
  assert.equal(layout.entries.length, 2);
  assert.equal(layout.entries[0]!.name, "a.txt");
  assert.equal(layout.entries[0]!.method, 8);
  assert.equal(layout.entries[1]!.name, "b.txt");
  assert.equal(layout.entries[1]!.method, 0);
  const extracted = await extractZipEntry(zip, layout.entries[0]!);
  assert.deepEqual(Array.from(extracted), Array.from(text));
  assert.deepEqual(Array.from(await extractZipEntry(zip, layout.entries[1]!)), [1, 2, 3]);
});

function makeJarFixture() {
  const encoder = new TextEncoder();
  const entries = [
    { name: "hello.txt", data: encoder.encode("hello world"), deflate: true },
    { name: "dir/inner.txt", data: encoder.encode("inner content") },
  ];
  const digestLines = entries.map((entry) => {
    const b64 = createHash("sha256").update(entry.data).digest("base64");
    return `Name: ${entry.name}\r\nSHA-256-Digest: ${b64}\r\n\r\n`;
  });
  const manifestText =
    "Manifest-Version: 1.0\r\nCreated-By: CertumSigner\r\n\r\n" + digestLines.join("");
  const manifest = encoder.encode(manifestText);
  const manifestDigest = createHash("sha256").update(manifest).digest("base64");
  const sfText =
    "Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: " +
    manifestDigest +
    "\r\nCreated-By: CertumSigner\r\n\r\n";
  const sf = encoder.encode(sfText);
  const zip = buildZip(entries);
  return { manifest, sf, zip };
}

function base64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

test("JAR 校验：MANIFEST/SF 与 ZIP 内容一致时返回 signedAttrs 摘要", async () => {
  const fixture = makeJarFixture();
  const expected = buildJarSignedAttrsDigest(fixture.sf);
  const digest = await verifyJarUpload(
    fixture.zip,
    base64(fixture.manifest),
    base64(fixture.sf),
    expected,
  );
  assert.equal(digest, expected);
  assert.match(digest, /^[0-9a-f]{64}$/);

  await assert.rejects(
    verifyJarUpload(fixture.zip, base64(fixture.manifest), base64(fixture.sf), "0".repeat(64)),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "jar_digest_mismatch",
  );
});

test("JAR 校验：篡改 ZIP 内容、MANIFEST 或 SF 都会被拒绝", async () => {
  const fixture = makeJarFixture();
  const tamperedZip = fixture.zip.slice();
  const needle = new TextEncoder().encode("inner content");
  const offset = Buffer.from(tamperedZip).indexOf(Buffer.from(needle));
  assert.ok(offset >= 0);
  tamperedZip[offset] = 0x49;
  await assert.rejects(
    verifyJarUpload(tamperedZip, base64(fixture.manifest), base64(fixture.sf), ""),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "jar_entry_mismatch",
  );

  const badSf = new TextEncoder().encode(
    "Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: " + base64(new Uint8Array(32)) + "\r\n\r\n",
  );
  await assert.rejects(
    verifyJarUpload(fixture.zip, base64(fixture.manifest), base64(badSf), ""),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "jar_sf_mismatch",
  );

  const badManifest = new TextEncoder().encode("Manifest-Version: 1.0\r\n\r\n");
  const badManifestDigest = createHash("sha256").update(badManifest).digest("base64");
  const matchingSf = new TextEncoder().encode(
    "Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: " + badManifestDigest + "\r\n\r\n",
  );
  await assert.rejects(
    verifyJarUpload(fixture.zip, base64(badManifest), base64(matchingSf), ""),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "jar_manifest_incomplete",
  );
});

function lengthPrefixed(content: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + content.length);
  writeU32(out, 0, content.length);
  out.set(content, 4);
  return out;
}

function buildSignedData(options: {
  scheme: "v2" | "v3";
  contentDigest: Uint8Array;
  cert: Uint8Array;
  minSdk?: number;
  maxSdk?: number;
}): Uint8Array {
  const digestEntry = concat([new Uint8Array([0x03, 0x01, 0x00, 0x00]), lengthPrefixed(options.contentDigest)]);
  // digests 序列的每个条目本身也带一层长度前缀
  const digests = lengthPrefixed(lengthPrefixed(digestEntry));
  const certs = lengthPrefixed(lengthPrefixed(options.cert));
  const attrs = lengthPrefixed(new Uint8Array(0));
  if (options.scheme === "v3") {
    const sdk = new Uint8Array(8);
    writeU32(sdk, 0, options.minSdk ?? 24);
    writeU32(sdk, 4, options.maxSdk ?? 0x7fffffff);
    return concat([digests, certs, sdk, attrs]);
  }
  return concat([digests, certs, attrs]);
}

test("APK v2/v3：校验分块摘要与证书，返回 signedData 摘要", async () => {
  const encoder = new TextEncoder();
  const manifestBytes = encoder.encode("binary-manifest");
  const apk = buildZip([
    { name: "AndroidManifest.xml", data: manifestBytes, deflate: true },
    { name: "classes.dex", data: new Uint8Array([0x64, 0x65, 0x78, 0x0a]), deflate: true },
  ]);
  const layout = locateApkLayout(apk);
  assert.equal(layout.blockStart, layout.cdOffset);
  const contentHex = apkChunkedContentDigest(apk, layout);
  const contentDigest = Buffer.from(contentHex, "hex");
  const cert = new Uint8Array([0x30, 0x82, 0x00, 0x10, 1, 2, 3, 4]);

  const v2SignedData = buildSignedData({ scheme: "v2", contentDigest, cert });
  const v3SignedData = buildSignedData({ scheme: "v3", contentDigest, cert, minSdk: 24, maxSdk: 34 });
  const v2Digest = sha256Hex(v2SignedData);
  const v3Digest = sha256Hex(v3SignedData);

  const result = await verifyApkUpload(
    apk,
    [
      { scheme: "v2", signedData: base64(v2SignedData), digest: v2Digest },
      { scheme: "v3", signedData: base64(v3SignedData), digest: v3Digest },
    ],
    cert,
  );
  assert.deepEqual(result.digests, [v2Digest, v3Digest]);
  assert.equal(result.contentDigest, contentHex);

  const parsedV3 = parseSignedData(v3SignedData, "v3");
  assert.equal(parsedV3.minSdk, 24);
  assert.equal(parsedV3.maxSdk, 34);

  // 摘要不符
  const wrongContent = buildSignedData({
    scheme: "v2",
    contentDigest: new Uint8Array(32),
    cert,
  });
  await assert.rejects(
    verifyApkUpload(apk, [{ scheme: "v2", signedData: base64(wrongContent) }], cert),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "apk_digest_mismatch",
  );

  // 证书与当前签名证书不一致
  await assert.rejects(
    verifyApkUpload(apk, [{ scheme: "v2", signedData: base64(v2SignedData) }], new Uint8Array([9])),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "apk_cert_mismatch",
  );

  // 重复方案
  await assert.rejects(
    verifyApkUpload(apk, [
      { scheme: "v2", signedData: base64(v2SignedData) },
      { scheme: "v2", signedData: base64(v2SignedData) },
    ]),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "apk_bad_request",
  );

  // 不是 APK
  await assert.rejects(
    verifyApkUpload(buildZip([{ name: "x.txt", data: encoder.encode("x") }]), [
      { scheme: "v2", signedData: base64(v2SignedData) },
    ]),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "bad_apk",
  );
});

function manualPeSignedAttrsDigest(fileDigest: Uint8Array): string {
  // 独立按客户端 spc.cpp / der.cpp 的字节布局拼一遍，核对 Worker 复现结果
  const attribute = Buffer.from("3017" + "060a2b06010401823702010f" + "3009" + "030100" + "a004a2028000", "hex");
  const digestInfo = Buffer.concat([
    Buffer.from("3031" + "300d06096086480165030402010500" + "0420", "hex"),
    Buffer.from(fileDigest),
  ]);
  const contentDigest = createHash("sha256").update(Buffer.concat([attribute, digestInfo])).digest();
  const contentTypeAttr = Buffer.from("3019" + "06092a864886f70d010903" + "310c060a2b060104018237020104", "hex");
  const messageDigestAttr = Buffer.concat([
    Buffer.from("302f" + "06092a864886f70d010904" + "31220420", "hex"),
    contentDigest,
  ]);
  const signedAttrs = Buffer.concat([Buffer.from("314c", "hex"), contentTypeAttr, messageDigestAttr]);
  return createHash("sha256").update(signedAttrs).digest("hex");
}

test("PE 严格模式签名摘要 = 客户端 authenticatedAttributes 的 SHA-256", () => {
  const pe = buildPe();
  const fileDigestHex = peAuthenticodeSha256(pe);
  const expected = manualPeSignedAttrsDigest(Buffer.from(fileDigestHex, "hex"));
  assert.equal(peSignedAttrsDigest(fileDigestHex), expected);
});

test("verifyUploadedArtifact 按格式分发并拒绝声明的不符摘要", async () => {
  const pe = buildPe();
  const peDigest = peAuthenticodeSha256(pe);
  const verifiedPe = await verifyUploadedArtifact({ format: "pe", digest: peDigest }, pe, null);
  assert.equal(verifiedPe.format, "pe");
  assert.deepEqual(verifiedPe.digests, [manualPeSignedAttrsDigest(Buffer.from(peDigest, "hex"))]);
  assert.equal(verifiedPe.sha256, sha256Hex(pe));
  await assert.rejects(
    verifyUploadedArtifact({ format: "pe", digest: "0".repeat(64) }, pe, null),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "pe_digest_mismatch",
  );

  const fixture = makeJarFixture();
  const jarDigest = await verifyUploadedArtifact(
    {
      format: "jar",
      manifest: base64(fixture.manifest),
      sf: base64(fixture.sf),
      digest: buildJarSignedAttrsDigest(fixture.sf),
    },
    fixture.zip,
    null,
  );
  assert.equal(jarDigest.format, "jar");
  assert.equal(jarDigest.sha256, sha256Hex(fixture.zip));

  const peSha512 = await verifyUploadedArtifact({ format: "pe", algorithm: "sha512" } as never, pe, null);
  assert.equal(peSha512.algorithm, "sha512");
  assert.notEqual(peSha512.digests[0], verifiedPe.digests[0]);
  await assert.rejects(
    verifyUploadedArtifact({ format: "pe", algorithm: "md5" } as never, pe, null),
    (error: unknown) => error instanceof SigningVerifyError && error.code === "bad_algorithm",
  );
});
