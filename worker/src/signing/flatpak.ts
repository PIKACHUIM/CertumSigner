/**
 * Flatpak 单文件 bundle（OSTree static-delta superblock）解析：
 * 从上传的 .flatpak 字节里提取 commit 的原始序列化字节，供 OpenPGP 签名校验。
 */
import { SigningVerifyError } from "./error.ts";
import { findDictEntry, parseType, parseValue, type GValue, type GType } from "./gvariant.ts";

export const OSTREE_COMMIT_TYPE = "(a{sv}aya(say)sstayay)";
export const FLATPAK_SUPERBLOCK_TYPE = `(a{sv}tayay${OSTREE_COMMIT_TYPE}aya(uayttay)a(yaytt))`;

const signedDeltaMagic = new TextEncoder().encode("OSTSGNDT");

let cachedSuperblockType: GType | null = null;

function superblockType(): GType {
  if (!cachedSuperblockType) cachedSuperblockType = parseType(FLATPAK_SUPERBLOCK_TYPE, 0)[0];
  return cachedSuperblockType;
}

export interface FlatpakBundle {
  root: GValue;
  metadata: GValue;
  fromChecksum: Uint8Array;
  toChecksum: Uint8Array;
  commit: Uint8Array;
}

export function parseFlatpakBundle(file: Uint8Array): FlatpakBundle {
  if (file.length >= signedDeltaMagic.length) {
    let isSignedDelta = true;
    for (let i = 0; i < signedDeltaMagic.length; i++) {
      if (file[i] !== signedDeltaMagic[i]) {
        isSignedDelta = false;
        break;
      }
    }
    if (isSignedDelta) {
      throw new SigningVerifyError("bad_flatpak", "暂不支持已带 OSTree delta 签名的 Flatpak bundle");
    }
  }
  let root: GValue;
  try {
    root = parseValue(superblockType(), file);
  } catch (error) {
    throw new SigningVerifyError("bad_flatpak", `不是合法的 Flatpak bundle：${error instanceof Error ? error.message : String(error)}`);
  }
  const members = root.members ?? [];
  if (members.length !== 8) throw new SigningVerifyError("bad_flatpak", "Flatpak superblock 结构不完整");
  const metadata = members[0]!;
  const magic = findDictEntry(metadata, "flatpak");
  if (!magic) throw new SigningVerifyError("bad_flatpak", "Flatpak bundle 缺少 flatpak 魔数键");
  const magicValue = magic.members![1]!.child!;
  if (magicValue.t.kind !== "basic" || magicValue.t.code !== "u" || magicValue.value !== 0xe5890001n) {
    throw new SigningVerifyError("bad_flatpak", "不是合法的 Flatpak bundle（魔数不匹配，或为大端字节序）");
  }
  const endian = findDictEntry(metadata, "ostree.endianness");
  if (endian) {
    const endianValue = endian.members![1]!.child!;
    if (endianValue.value !== 0x6c) {
      throw new SigningVerifyError("bad_flatpak", "只支持小端字节序的 Flatpak bundle");
    }
  }
  const fromChecksum = members[2]!.bytes ?? new Uint8Array(0);
  if (fromChecksum.length !== 0 && fromChecksum.length !== 32) {
    throw new SigningVerifyError("bad_flatpak", "Flatpak bundle 的 from checksum 长度异常");
  }
  const toChecksum = members[3]!.bytes ?? new Uint8Array(0);
  if (toChecksum.length !== 32) throw new SigningVerifyError("bad_flatpak", "Flatpak bundle 的 commit checksum 长度异常");
  const commit = members[4]!.raw;
  if (!commit || commit.length === 0) throw new SigningVerifyError("bad_flatpak", "Flatpak bundle 缺少 commit 对象");
  return { root, metadata, fromChecksum, toChecksum, commit };
}

export function flatpakCommitBytes(file: Uint8Array): Uint8Array {
  return parseFlatpakBundle(file).commit;
}
