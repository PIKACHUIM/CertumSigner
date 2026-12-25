import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  appimageDigestHex,
  buildCatalogSignedAttrs,
  buildDetachedSignedAttrs,
  buildOpenPgpSignatureTrailer,
  extractCatalogMemberDigests,
  resolveCatalogScanTargets,
  verifyUploadedArtifact,
} from "../src/signing/index.ts";
import { derConcat, derOctet, derOid, derSeq, derSet, derTlv } from "./crypto-fixtures.ts";

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

function concat(parts: Uint8Array[]): Uint8Array {
  return derConcat(parts);
}

function derContext(index: number, content: Uint8Array): Uint8Array {
  return derTlv(0xa0 | index, content);
}

function buildCatalog(): { bytes: Uint8Array; contentTypeOid: string; ctlBody: Uint8Array } {
  const contentTypeOid = "1.3.6.1.4.1.311.10.1";
  const ctlBody = derSeq(derTlv(0x02, Uint8Array.of(1))).subarray(2);
  const ctl = derSeq(ctlBody);
  const contentInfo = derSeq(derOid(contentTypeOid), derContext(0, ctl));
  const signedData = derSeq(
    derTlv(0x02, Uint8Array.of(1)),
    derSet(),
    contentInfo,
    derSet(),
  );
  const bytes = derSeq(derOid("1.2.840.113549.1.7.2"), derContext(0, signedData));
  return { bytes, contentTypeOid, ctlBody };
}

function buildCatalogWithMembers(members: string[], digestOid = "2.16.840.1.101.3.4.2.1"): Uint8Array {
  const entries = members.map((hex) => {
    const utf16 = new Uint8Array(hex.length * 2 + 2);
    for (let i = 0; i < hex.length; i++) utf16[i * 2] = hex.charCodeAt(i);
    const digest = Uint8Array.from(Buffer.from(hex, "hex"));
    const spc = derSeq(
      derSeq(
        derOid("1.3.6.1.4.1.311.2.1.25"),
        derTlv(0xa2, derTlv(0x80, new Uint8Array())),
      ),
      derSeq(
        derSeq(derOid(digestOid), derTlv(0x05, new Uint8Array())),
        derOctet(digest),
      ),
    );
    const attr = derSeq(derOid("1.3.6.1.4.1.311.2.1.4"), derSet(spc));
    return derSeq(derOctet(utf16), derSet(attr));
  });
  const ctl = derSeq(
    derSeq(derOid("1.3.6.1.4.1.311.12.1.1")),
    derOctet(new Uint8Array(16)),
    derTlv(0x17, new TextEncoder().encode("260101000000Z")),
    derSeq(derOid("1.3.6.1.4.1.311.12.1.2"), derTlv(0x05, new Uint8Array())),
    derSeq(...entries),
  );
  const contentTypeOid = "1.3.6.1.4.1.311.10.1";
  const contentInfo = derSeq(derOid(contentTypeOid), derContext(0, ctl));
  const signedData = derSeq(
    derTlv(0x02, Uint8Array.of(1)),
    derSet(),
    contentInfo,
    derSet(),
  );
  return derSeq(derOid("1.2.840.113549.1.7.2"), derContext(0, signedData));
}

test("目录 .cat 严格模式：从 CTL 提取成员 SHA-256 并绑定原始文件查杀目标", async () => {
  const first = "11".repeat(32);
  const second = "22".repeat(32);
  const catalog = buildCatalogWithMembers([first, second]);
  const digests = extractCatalogMemberDigests(catalog);
  assert.deepEqual(digests, [
    { algorithm: "sha256", digest: first },
    { algorithm: "sha256", digest: second },
  ]);
  assert.deepEqual(resolveCatalogScanTargets(catalog, [second, first]).sort(), [first, second]);
  // 少传、多传或与目录成员不一致都拒绝
  assert.throws(
    () => resolveCatalogScanTargets(catalog, [first]),
    (error: unknown) => (error as { code?: string }).code === "cat_sources_required",
  );
  assert.throws(
    () => resolveCatalogScanTargets(catalog, [first, "33".repeat(32)]),
    (error: unknown) => (error as { code?: string }).code === "cat_sources_required",
  );
  // 非 SHA-256 目录成员不能绑定原始文件查杀结果
  const sha1Catalog = buildCatalogWithMembers(["ab".repeat(20)], "1.3.14.3.2.26");
  assert.throws(
    () => resolveCatalogScanTargets(sha1Catalog, ["ab".repeat(32)]),
    (error: unknown) => (error as { code?: string }).code === "cat_scan_source_unsupported",
  );
  assert.equal(resolveCatalogScanTargets(catalog, [first, second]).length, 2);
  assert.deepEqual(extractCatalogMemberDigests(buildCatalog().bytes), []);
});

test("目录 .cat 严格校验：从上传文件重建签名属性并核对提交值", async () => {
  const { bytes, contentTypeOid, ctlBody } = buildCatalog();
  const expected = buildCatalogSignedAttrs(bytes).signedAttrs;
  const meta = { format: "cat", algorithm: "sha256", signedAttrs: b64(expected) };
  const verified = await verifyUploadedArtifact(meta, bytes, null);
  assert.equal(verified.format, "cat");
  assert.equal(verified.sha256, sha256Hex(bytes));
  assert.deepEqual(verified.digests, [sha256Hex(expected)]);

  // 独立按目录签名规则拼一次，确认服务端实现与预期一致
  const contentTypeAttr = derSeq(derOid("1.2.840.113549.1.9.3"), derSet(derOid(contentTypeOid)));
  const digest = new Uint8Array(createHash("sha256").update(ctlBody).digest());
  const messageDigestAttr = derSeq(derOid("1.2.840.113549.1.9.4"), derSet(derOctet(digest)));
  const opusAttr = derSeq(derOid("1.3.6.1.4.1.311.2.1.12"), derSet(derSeq()));
  const manual = derSet(
    ...([contentTypeAttr, messageDigestAttr, opusAttr] as Uint8Array[]).sort((a, b) =>
      Buffer.compare(Buffer.from(a), Buffer.from(b)),
    ),
  );
  assert.deepEqual(Buffer.from(expected), Buffer.from(manual));

  await assert.rejects(
    () => verifyUploadedArtifact({ ...meta, signedAttrs: b64(new Uint8Array(expected.length)) }, bytes, null),
    (error: unknown) => (error as { code?: string }).code === "signed_attrs_mismatch",
  );
  const tampered = new Uint8Array(bytes);
  const ctlIdx = Buffer.from(tampered).indexOf(Buffer.from([0x30, 0x03, 0x02, 0x01, 0x01]));
  assert.ok(ctlIdx >= 0);
  tampered[ctlIdx + 4] ^= 0x01;
  await assert.rejects(
    () => verifyUploadedArtifact(meta, tampered, null),
    (error: unknown) => (error as { code?: string }).code === "signed_attrs_mismatch",
  );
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
    lv.setUint16(8, 0, true);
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

test("Office OOXML 严格校验：从签名部件规范化 SignedInfo 后计算摘要", async () => {
  const signedInfoCanonical =
    '<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">' +
    '<CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></CanonicalizationMethod>' +
    '<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>' +
    '<Reference Type="http://www.w3.org/2000/09/xmldsig#Object" URI="#idPackageObject">' +
    '<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>' +
    "<DigestValue>ABCD</DigestValue></Reference></SignedInfo>";
  const signatureXml =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="SignatureIdValue">' +
    "<SignedInfo>" +
    '<CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315" />' +
    '<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />' +
    '<Reference URI="#idPackageObject" Type="http://www.w3.org/2000/09/xmldsig#Object">' +
    '<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" />' +
    "<DigestValue>ABCD</DigestValue></Reference></SignedInfo>" +
    "<SignatureValue>AAAA</SignatureValue>" +
    '<Object Id="idPackageObject"></Object></Signature>';
  const encoder = new TextEncoder();
  const docx = storedZip([
    { name: "[Content_Types].xml", data: encoder.encode("<Types></Types>") },
    { name: "_xmlsignatures/sig1.xml", data: encoder.encode(signatureXml) },
  ]);
  const meta = {
    format: "ooxml",
    algorithm: "sha256",
    signedInfo: b64(encoder.encode(signedInfoCanonical)),
  };
  const verified = await verifyUploadedArtifact(meta, docx, null);
  assert.equal(verified.format, "ooxml");
  assert.equal(verified.sha256, sha256Hex(docx));
  assert.deepEqual(verified.digests, [sha256Hex(encoder.encode(signedInfoCanonical))]);

  await assert.rejects(
    () => verifyUploadedArtifact({ ...meta, signedInfo: b64(encoder.encode("<SignedInfo/>")) }, docx, null),
    (error: unknown) => (error as { code?: string }).code === "signed_attrs_mismatch",
  );
  const noSig = storedZip([{ name: "[Content_Types].xml", data: encoder.encode("<Types></Types>") }]);
  await assert.rejects(() => verifyUploadedArtifact({ format: "ooxml" }, noSig, null), /sig1\.xml/);
});

function arMember(name: string, data: Uint8Array): Uint8Array {
  const header = new Uint8Array(60);
  header.fill(0x20);
  const encoder = new TextEncoder();
  const write = (text: string, offset: number, width: number) => header.set(encoder.encode(text).subarray(0, width), offset);
  write(name, 0, 16);
  write("0", 16, 12);
  write("0", 28, 6);
  write("0", 34, 6);
  write("100644", 40, 8);
  write(String(data.length), 48, 10);
  header[58] = 0x60;
  header[59] = 0x0a;
  const pad = data.length % 2 === 0 ? new Uint8Array(0) : new Uint8Array([0x0a]);
  return concat([header, data, pad]);
}

test("DEB 严格校验：从 ar 成员重算被签数据并排除 _gpg* 成员", async () => {
  const encoder = new TextEncoder();
  const debianBinary = encoder.encode("2.0\n");
  const control = encoder.encode("CONTROL-DATA");
  const payload = encoder.encode("DATA-PAYLOAD");
  const oldSig = encoder.encode("-----BEGIN PGP SIGNATURE-----OLD");
  const deb = concat([
    encoder.encode("!<arch>\n"),
    arMember("debian-binary", debianBinary),
    arMember("_gpgorigin", oldSig),
    arMember("control.tar.gz", control),
    arMember("data.tar.gz", payload),
  ]);
  const hashed = new Uint8Array([0x05, 0x02, 0x69, 0x00, 0x00, 0x01]);
  const expected = sha256Hex(concat([debianBinary, control, payload, buildOpenPgpSignatureTrailer(0, hashed)]));
  const verified = await verifyUploadedArtifact(
    { format: "deb", algorithm: "sha256", openpgp: { sigType: 0, hashAlgo: 8, hashedSubpackets: b64(hashed) } },
    deb,
    null,
  );
  assert.equal(verified.format, "deb");
  assert.equal(verified.sha256, sha256Hex(deb));
  assert.deepEqual(verified.digests, [expected]);

  // 修改旧 _gpgorigin 成员不影响被签数据，修改 control 会改变摘要
  const withOtherOldSig = new Uint8Array(deb);
  const idx = Buffer.from(withOtherOldSig).indexOf("OLD");
  withOtherOldSig[idx] = 0x58;
  const again = await verifyUploadedArtifact(
    { format: "deb", algorithm: "sha256", openpgp: { sigType: 0, hashAlgo: 8, hashedSubpackets: b64(hashed) } },
    withOtherOldSig,
    null,
  );
  assert.equal(again.digests[0], expected);

  const tampered = new Uint8Array(deb);
  const ctrlIdx = Buffer.from(tampered).indexOf("CONTROL-DATA");
  tampered[ctrlIdx] ^= 0x01;
  const changed = await verifyUploadedArtifact(
    { format: "deb", algorithm: "sha256", openpgp: { sigType: 0, hashAlgo: 8, hashedSubpackets: b64(hashed) } },
    tampered,
    null,
  );
  assert.notEqual(changed.digests[0], expected);
});

function rpmHeader(): Uint8Array {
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
}

function buildRpm(payload: string): { bytes: Uint8Array; mainHeader: Uint8Array; payload: Uint8Array } {
  const encoder = new TextEncoder();
  const lead = new Uint8Array(96);
  lead.set([0xed, 0xab, 0xee, 0xdb], 0);
  const sigHeader = rpmHeader();
  const mainHeader = rpmHeader();
  const payloadBytes = encoder.encode(payload);
  return { bytes: concat([lead, sigHeader, mainHeader, payloadBytes]), mainHeader, payload: payloadBytes };
}

test("RPM 严格校验：返回主头与主头+payload 两个签名摘要", async () => {
  const { bytes, mainHeader, payload } = buildRpm("RPM-PAYLOAD");
  const hashed = new Uint8Array([0x05, 0x02, 0x69, 0x00, 0x00, 0x01]);
  const trailer = buildOpenPgpSignatureTrailer(0, hashed);
  const verified = await verifyUploadedArtifact(
    { format: "rpm", algorithm: "sha256", openpgp: { sigType: 0, hashAlgo: 8, hashedSubpackets: b64(hashed) } },
    bytes,
    null,
  );
  assert.equal(verified.format, "rpm");
  assert.equal(verified.sha256, sha256Hex(bytes));
  assert.deepEqual(verified.digests, [
    sha256Hex(concat([mainHeader, trailer])),
    sha256Hex(concat([mainHeader, payload, trailer])),
  ]);

  const changed = buildRpm("RPM-PAYLOAX");
  const changedRes = await verifyUploadedArtifact(
    { format: "rpm", algorithm: "sha256", openpgp: { sigType: 0, hashAlgo: 8, hashedSubpackets: b64(hashed) } },
    changed.bytes,
    null,
  );
  assert.equal(changedRes.digests[0], verified.digests[0], "payload 变化不影响主头签名摘要");
  assert.notEqual(changedRes.digests[1], verified.digests[1], "payload 变化影响整包签名摘要");

  await assert.rejects(
    () => verifyUploadedArtifact({ format: "rpm", algorithm: "sha256" }, bytes, null),
    /meta\.openpgp/,
  );
});

function buildAppImage(): { bytes: Uint8Array; strTab: Uint8Array; sigOffset: number } {
  const encoder = new TextEncoder();
  const strTab = encoder.encode("\0.shstrtab\0.sha256_sig\0.sig_key\0");
  const nameShstr = 1;
  const nameSig = Buffer.from(strTab).indexOf(".sha256_sig");
  const nameKey = Buffer.from(strTab).indexOf(".sig_key");
  const dataOffset = 64;
  const strOffset = dataOffset;
  const sigOffset = 128;
  const sigSize = 32;
  const keyOffset = 192;
  const keySize = 32;
  const shoff = 256;
  const bytes = new Uint8Array(shoff + 4 * 64);
  bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  bytes[8] = 0x41;
  bytes[9] = 0x49;
  bytes[10] = 2;
  const view = new DataView(bytes.buffer);
  view.setBigUint64(0x28, BigInt(shoff), true);
  view.setUint16(0x3a, 64, true);
  view.setUint16(0x3c, 4, true);
  view.setUint16(0x3e, 1, true);
  bytes.set(strTab, strOffset);
  bytes.fill(0xaa, sigOffset, sigOffset + sigSize);
  bytes.fill(0xbb, keyOffset, keyOffset + keySize);

  const setSection = (index: number, name: number, offset: number, size: number) => {
    const base = shoff + index * 64;
    view.setUint32(base, name, true);
    view.setBigUint64(base + 24, BigInt(offset), true);
    view.setBigUint64(base + 32, BigInt(size), true);
  };
  setSection(1, nameShstr, strOffset, strTab.length);
  setSection(2, nameSig, sigOffset, sigSize);
  setSection(3, nameKey, keyOffset, keySize);
  return { bytes, strTab, sigOffset };
}

test("AppImage 严格校验：清零 .sha256_sig/.sig_key 段后按文本模式 OpenPGP 摘要", async () => {
  const { bytes, sigOffset } = buildAppImage();
  const expectedHex = appimageDigestHex(bytes);
  assert.equal(expectedHex.length, 64);
  const zeroed = new Uint8Array(bytes);
  zeroed.fill(0, sigOffset, sigOffset + 32);
  zeroed.fill(0, 192, 224);
  assert.equal(expectedHex, sha256Hex(zeroed));

  const hashed = new Uint8Array([0x05, 0x02, 0x69, 0x00, 0x00, 0x01]);
  const expected = sha256Hex(
    concat([new TextEncoder().encode(expectedHex), buildOpenPgpSignatureTrailer(1, hashed)]),
  );
  const verified = await verifyUploadedArtifact(
    { format: "appimage", algorithm: "sha256", openpgp: { sigType: 1, hashAlgo: 8, hashedSubpackets: b64(hashed) } },
    bytes,
    null,
  );
  assert.equal(verified.format, "appimage");
  assert.equal(verified.sha256, sha256Hex(bytes));
  assert.deepEqual(verified.digests, [expected]);

  // 改动签名占位段不改变 AppImage 摘要
  const sigChanged = new Uint8Array(bytes);
  sigChanged[sigOffset] = 0x01;
  assert.equal(appimageDigestHex(sigChanged), expectedHex);

  // 缺少 .sha256_sig 段被拒绝
  const noSig = new Uint8Array(bytes);
  const noSigView = new DataView(noSig.buffer);
  noSigView.setUint16(0x3c, 2, true);
  await assert.rejects(() => verifyUploadedArtifact(
    { format: "appimage", algorithm: "sha256", openpgp: { sigType: 1, hashedSubpackets: b64(hashed) } },
    noSig,
    null,
  ), /\.sha256_sig/);
});
