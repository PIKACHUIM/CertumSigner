/**
 * Linux 包格式（DEB / RPM / AppImage）严格模式解析：
 * 只从上传文件字节推导出被签名的数据，不依赖客户端声明。
 */
import { SigningVerifyError } from "./error.ts";
import { hashHexFrom, type HashAlgorithm } from "./digest.ts";

function trimSpace(value: string): string {
  return value.replace(/^ +| +$/g, "");
}

/** 解析 ar 归档（.deb）：取除 _gpg* 成员外所有成员数据按顺序拼接 */
export function debSignedData(file: Uint8Array): Uint8Array {
  const magic = "!<arch>\n";
  if (file.length < 8) throw new SigningVerifyError("bad_deb", "不是合法的 .deb（缺少 ar 魔数）");
  for (let i = 0; i < magic.length; i++) {
    if (file[i] !== magic.charCodeAt(i)) throw new SigningVerifyError("bad_deb", "不是合法的 .deb（缺少 ar 魔数）");
  }
  const decoder = new TextDecoder("latin1");
  const parts: Uint8Array[] = [];
  let pos = 8;
  while (pos < file.length) {
    if (pos + 60 > file.length) throw new SigningVerifyError("bad_deb", "ar 成员头不完整");
    if (file[pos + 58] !== 0x60 || file[pos + 59] !== 0x0a) {
      throw new SigningVerifyError("bad_deb", "ar 成员头格式不正确");
    }
    const header = decoder.decode(file.subarray(pos, pos + 60));
    const sizeText = trimSpace(header.slice(48, 58)).trim();
    if (!/^\d+$/.test(sizeText)) throw new SigningVerifyError("bad_deb", "ar 成员长度不合法");
    const size = Number(sizeText);
    if (!Number.isSafeInteger(size) || size < 0) throw new SigningVerifyError("bad_deb", "ar 成员长度不合法");
    const dataStart = pos + 60;
    if (dataStart + size > file.length) throw new SigningVerifyError("bad_deb", "ar 成员数据越界");
    let name = trimSpace(header.slice(0, 16));
    if (name.length > 1 && name.endsWith("/") && name !== "//") name = name.slice(0, -1);
    if (!name.startsWith("_gpg")) parts.push(file.subarray(dataStart, dataStart + size));
    pos = dataStart + size;
    if (size % 2 !== 0 && pos < file.length) pos++;
  }
  if (parts.length === 0) throw new SigningVerifyError("bad_deb", "ar 归档为空");
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function parseRpmHeader(file: Uint8Array, offset: number): { size: number } {
  if (offset + 16 > file.length) throw new SigningVerifyError("bad_rpm", "RPM 头不完整");
  const magic = [0x8e, 0xad, 0xe8, 0x01, 0x00, 0x00, 0x00, 0x00];
  for (let i = 0; i < 8; i++) {
    if (file[offset + i] !== magic[i]) throw new SigningVerifyError("bad_rpm", "RPM 头魔数不正确");
  }
  const view = new DataView(file.buffer, file.byteOffset, file.byteLength);
  const nindex = view.getUint32(offset + 8, false);
  const hsize = view.getUint32(offset + 12, false);
  if (nindex === 0 || nindex > 10000) throw new SigningVerifyError("bad_rpm", "RPM 头长度不合法");
  const headerEnd = offset + 16 + nindex * 16 + hsize;
  if (headerEnd > file.length) throw new SigningVerifyError("bad_rpm", "RPM 头越界");
  return { size: headerEnd - offset };
}

/** 解析 RPM：返回主头（RSAHEADER 签名输入）与主头 + payload（PGP 签名输入） */
export function rpmSignedData(file: Uint8Array): { header: Uint8Array; pkg: Uint8Array } {
  if (file.length < 96 + 16) throw new SigningVerifyError("bad_rpm", "不是合法的 RPM（缺少 lead）");
  if (file[0] !== 0xed || file[1] !== 0xab || file[2] !== 0xee || file[3] !== 0xdb) {
    throw new SigningVerifyError("bad_rpm", "不是合法的 RPM（缺少 lead 魔数）");
  }
  const sig = parseRpmHeader(file, 96);
  const pad = (8 - (sig.size % 8)) % 8;
  const mainOff = 96 + sig.size + pad;
  const main = parseRpmHeader(file, mainOff);
  const header = file.subarray(mainOff, mainOff + main.size);
  const pkg = file.subarray(mainOff);
  return { header, pkg };
}

/** 解析 AppImage Type 2 的 ELF 节表，返回 .sha256_sig / .sig_key 段并按全 0 重算摘要 */
export function appimageDigestHex(file: Uint8Array, algorithm: HashAlgorithm = "sha256"): string {
  if (file.length < 64) throw new SigningVerifyError("bad_appimage", "不是 ELF 可执行文件");
  if (file[0] !== 0x7f || file[1] !== 0x45 || file[2] !== 0x4c || file[3] !== 0x46) {
    throw new SigningVerifyError("bad_appimage", "不是 ELF 可执行文件");
  }
  if (file[8] !== 0x41 || file[9] !== 0x49 || file[10] !== 0x02) {
    throw new SigningVerifyError("bad_appimage", "只支持 AppImage Type 2（偏移 8 处缺少 AI\\x02 魔数）");
  }
  const elfClass = file[4]!;
  if (file[5] !== 1) throw new SigningVerifyError("bad_appimage", "只支持小端 ELF 的 AppImage");
  const view = new DataView(file.buffer, file.byteOffset, file.byteLength);
  const u16 = (off: number) => view.getUint16(off, true);
  const u32 = (off: number) => view.getUint32(off, true);
  const u64 = (off: number) => {
    if (elfClass === 2) return Number(view.getBigUint64(off, true));
    return view.getUint32(off, true);
  };
  let shoff = 0;
  let shentsize = 0;
  let shnum = 0;
  let shstrndx = 0;
  if (elfClass === 2) {
    shoff = u64(0x28);
    shentsize = u16(0x3a);
    shnum = u16(0x3c);
    shstrndx = u16(0x3e);
  } else if (elfClass === 1) {
    shoff = u32(0x20);
    shentsize = u16(0x2e);
    shnum = u16(0x30);
    shstrndx = u16(0x32);
  } else {
    throw new SigningVerifyError("bad_appimage", "不支持的 ELF 类型");
  }
  if (shnum === 0 || shentsize < (elfClass === 2 ? 64 : 40) || shstrndx >= shnum) {
    throw new SigningVerifyError("bad_appimage", "ELF 节表无效（AppImage 可能已 strip）");
  }
  if (shoff + shentsize * shnum > file.length) throw new SigningVerifyError("bad_appimage", "ELF 节表越界");
  const headerAt = (index: number) => shoff + shentsize * index;
  const strOff = u64(headerAt(shstrndx) + (elfClass === 2 ? 24 : 16));
  const strSize = u64(headerAt(shstrndx) + (elfClass === 2 ? 32 : 20));
  if (strOff + strSize > file.length) throw new SigningVerifyError("bad_appimage", "ELF 字符串表越界");
  const str = file.subarray(strOff, strOff + strSize);

  let sigOffset = -1;
  let sigSize = 0;
  let keyOffset = -1;
  let keySize = 0;
  for (let i = 0; i < shnum; i++) {
    const p = headerAt(i);
    const nameOff = u32(p);
    if (nameOff >= strSize) continue;
    let end = nameOff;
    while (end < strSize && str[end] !== 0) end++;
    const name = new TextDecoder("latin1").decode(str.subarray(nameOff, end));
    const offset = u64(p + (elfClass === 2 ? 24 : 16));
    const size = u64(p + (elfClass === 2 ? 32 : 20));
    if (name === ".sha256_sig") {
      if (offset + size > file.length || size === 0) {
        throw new SigningVerifyError("bad_appimage", ".sha256_sig 段范围不合法");
      }
      sigOffset = offset;
      sigSize = size;
    } else if (name === ".sig_key") {
      if (offset + size <= file.length && size > 0) {
        keyOffset = offset;
        keySize = size;
      }
    }
  }
  if (sigOffset < 0 || sigSize === 0) {
    throw new SigningVerifyError("bad_appimage", "AppImage 缺少 .sha256_sig 段（runtime 不支持内嵌签名）");
  }
  const ranges: Array<[number, number]> = [[sigOffset, sigOffset + sigSize]];
  if (keyOffset >= 0 && keySize > 0) ranges.push([keyOffset, keyOffset + keySize]);
  ranges.sort((a, b) => a[0] - b[0]);

  const parts: Uint8Array[] = [];
  let cursor = 0;
  for (const [start, end] of ranges) {
    if (start > cursor) parts.push(file.subarray(cursor, start));
    const from = Math.max(start, cursor);
    if (end > from) {
      parts.push(new Uint8Array(end - from));
      cursor = Math.max(cursor, end);
    }
  }
  if (cursor < file.length) parts.push(file.subarray(cursor));
  return hashHexFrom(algorithm, parts);
}
