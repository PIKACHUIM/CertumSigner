/** 读取 ZIP（JAR / APK 校验只用读取和解压，不在这里改包） */
import { SigningVerifyError } from "./error.ts";
import { sha256HexFrom } from "./digest.ts";

export interface ZipEntry {
  name: string;
  method: number;
  flags: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
  dataOffset: number;
}

export interface ZipLayout {
  entries: ZipEntry[];
  eocdOffset: number;
  cdOffset: number;
  cdSize: number;
}

export function readU16(data: Uint8Array, offset: number): number {
  return data[offset]! | (data[offset + 1]! << 8);
}

export function readU32(data: Uint8Array, offset: number): number {
  return (data[offset]! | (data[offset + 1]! << 8) | (data[offset + 2]! << 16) | (data[offset + 3]! << 24)) >>> 0;
}

export function readU64(data: Uint8Array, offset: number): number {
  return readU32(data, offset) + readU32(data, offset + 4) * 0x100000000;
}

export function findEocd(data: Uint8Array): number {
  const min = Math.max(0, data.length - 22 - 0xffff);
  for (let pos = data.length - 22; pos >= min; pos--) {
    if (data[pos] === 0x50 && data[pos + 1] === 0x4b && data[pos + 2] === 0x05 && data[pos + 3] === 0x06) {
      const commentLength = readU16(data, pos + 20);
      if (pos + 22 + commentLength === data.length) return pos;
    }
  }
  throw new SigningVerifyError("bad_zip", "不是有效的 ZIP 文件（找不到 EOCD）");
}

export function parseZipLayout(data: Uint8Array): ZipLayout {
  if (data.length < 22) throw new SigningVerifyError("bad_zip", "ZIP 文件过短");
  const eocdOffset = findEocd(data);
  const diskNumber = readU16(data, eocdOffset + 4);
  const cdDisk = readU16(data, eocdOffset + 6);
  const entriesOnDisk = readU16(data, eocdOffset + 8);
  const totalEntries = readU16(data, eocdOffset + 10);
  const cdSize = readU32(data, eocdOffset + 12);
  const cdOffset = readU32(data, eocdOffset + 16);
  if (diskNumber !== 0 || cdDisk !== 0 || entriesOnDisk !== totalEntries) {
    throw new SigningVerifyError("bad_zip", "不支持分卷 ZIP");
  }
  if (
    totalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff ||
    (eocdOffset >= 20 && readU32(data, eocdOffset - 20) === 0x07064b50)
  ) {
    throw new SigningVerifyError("zip64_unsupported", "暂不支持 ZIP64 归档");
  }
  if (cdOffset + cdSize > data.length || cdOffset > eocdOffset) {
    throw new SigningVerifyError("bad_zip", "ZIP 中央目录越界");
  }

  const entries: ZipEntry[] = [];
  let cursor = cdOffset;
  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > cdOffset + cdSize || readU32(data, cursor) !== 0x02014b50) {
      throw new SigningVerifyError("bad_zip", "ZIP 中央目录记录损坏");
    }
    const flags = readU16(data, cursor + 8);
    const method = readU16(data, cursor + 10);
    const crc32 = readU32(data, cursor + 16);
    const compressedSize = readU32(data, cursor + 20);
    const uncompressedSize = readU32(data, cursor + 24);
    const nameLength = readU16(data, cursor + 28);
    const extraLength = readU16(data, cursor + 30);
    const commentLength = readU16(data, cursor + 32);
    const localHeaderOffset = readU32(data, cursor + 42);
    const nameBytes = data.subarray(cursor + 46, cursor + 46 + nameLength);
    const name = new TextDecoder("utf-8").decode(nameBytes);
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
      throw new SigningVerifyError("zip64_unsupported", "暂不支持 ZIP64 归档");
    }
    if (localHeaderOffset + 30 > data.length || readU32(data, localHeaderOffset) !== 0x04034b50) {
      throw new SigningVerifyError("bad_zip", "ZIP 本地文件头损坏");
    }
    const localNameLength = readU16(data, localHeaderOffset + 26);
    const localExtraLength = readU16(data, localHeaderOffset + 28);
    const dataOffset = localHeaderOffset + 30 + localNameLength + localExtraLength;
    if (dataOffset + compressedSize > data.length) {
      throw new SigningVerifyError("bad_zip", "ZIP 条目数据越界");
    }
    entries.push({
      name,
      method,
      flags,
      crc32,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
      dataOffset,
    });
    cursor += 46 + nameLength + extraLength + commentLength;
  }
  return { entries, eocdOffset, cdOffset, cdSize };
}

const MAX_UNCOMPRESSED_ENTRY = 256 * 1024 * 1024;

export async function inflateRaw(data: Uint8Array, maxBytes = MAX_UNCOMPRESSED_ENTRY): Promise<Uint8Array> {
  const chunk = data.slice().buffer as ArrayBuffer;
  const stream = new Blob([chunk]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new SigningVerifyError("zip_bomb", "条目解压后过大，已中止校验");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of chunks) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export async function extractZipEntry(data: Uint8Array, entry: ZipEntry): Promise<Uint8Array> {
  const raw = data.subarray(entry.dataOffset, entry.dataOffset + entry.compressedSize);
  if (entry.method === 0) return raw.slice();
  if (entry.method === 8) {
    if (entry.uncompressedSize > MAX_UNCOMPRESSED_ENTRY) {
      throw new SigningVerifyError("zip_bomb", `条目声明解压后过大：${entry.name}`);
    }
    try {
      const out = await inflateRaw(raw, Math.max(entry.uncompressedSize, MAX_UNCOMPRESSED_ENTRY));
      if (out.length !== entry.uncompressedSize) {
        throw new SigningVerifyError("bad_zip", `条目解压后长度不符：${entry.name}`);
      }
      return out;
    } catch (error) {
      if (error instanceof SigningVerifyError) throw error;
      throw new SigningVerifyError("bad_zip", `条目解压失败：${entry.name}`);
    }
  }
  throw new SigningVerifyError("bad_zip", `不支持的 ZIP 压缩方式 ${entry.method}：${entry.name}`);
}

/** 计算条目的解压后 SHA-256（十六进制） */
export async function entryContentSha256(data: Uint8Array, entry: ZipEntry): Promise<string> {
  const content = await extractZipEntry(data, entry);
  return sha256HexFrom([content]);
}

export function isDirectoryEntry(entry: ZipEntry): boolean {
  return entry.name.endsWith("/");
}
