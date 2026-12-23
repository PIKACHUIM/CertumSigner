/**
 * 最小 GVariant 序列化/反序列化（小端主机序），用于读写 Flatpak bundle 的
 * OSTree static-delta superblock 与 commit 元数据字典（a{sv} / v / ay / aay / tuple）。
 */
export interface GType {
  kind: "basic" | "array" | "tuple";
  code?: string;
  element?: GType;
  members?: GType[];
  dict?: boolean;
}

export interface GValue {
  t: GType;
  raw?: Uint8Array;
  value?: bigint | number | boolean | string;
  doubleBytes?: Uint8Array;
  bytes?: Uint8Array;
  items?: GValue[];
  members?: GValue[];
  child?: GValue;
}

export function parseType(text: string, pos = 0): [GType, number] {
  const c = text[pos];
  if (!c) throw new Error("GVariant 类型字符串不完整");
  if ("bynqiuxthdsogv".includes(c)) {
    return [{ kind: "basic", code: c }, pos + 1];
  }
  if (c === "a") {
    const [element, next] = parseType(text, pos + 1);
    return [{ kind: "array", element }, next];
  }
  if (c === "(" || c === "{") {
    const close = c === "(" ? ")" : "}";
    const members: GType[] = [];
    let p = pos + 1;
    while (text[p] !== close) {
      if (!text[p]) throw new Error("GVariant 类型字符串缺少闭合括号");
      const [member, next] = parseType(text, p);
      members.push(member);
      p = next;
    }
    return [{ kind: "tuple", members, dict: c === "{" }, p + 1];
  }
  throw new Error(`GVariant 不支持的类型：${c}`);
}

export function typeToString(t: GType): string {
  if (t.kind === "basic") return t.code!;
  if (t.kind === "array") return "a" + typeToString(t.element!);
  const open = t.dict ? "{" : "(";
  const close = t.dict ? "}" : ")";
  return open + t.members!.map(typeToString).join("") + close;
}

export function fixedSize(t: GType): number {
  if (t.kind === "basic") {
    switch (t.code) {
      case "b":
      case "y":
        return 1;
      case "n":
      case "q":
        return 2;
      case "i":
      case "u":
      case "h":
        return 4;
      case "x":
      case "t":
      case "d":
        return 8;
      default:
        return 0;
    }
  }
  if (t.kind === "array") return 0;
  const members = t.members ?? [];
  if (members.length === 0) return 1;
  let pos = 0;
  const align = alignment(t);
  for (const member of members) {
    const ma = alignment(member);
    pos += (-pos) & (ma - 1);
    const fs = fixedSize(member);
    if (!fs) return 0;
    pos += fs;
  }
  pos += (-pos) & (align - 1);
  return pos;
}

export function alignment(t: GType): number {
  if (t.kind === "basic") {
    switch (t.code) {
      case "b":
      case "y":
      case "s":
      case "o":
      case "g":
        return 1;
      case "n":
      case "q":
        return 2;
      case "i":
      case "u":
      case "h":
        return 4;
      case "x":
      case "t":
      case "d":
      case "v":
        return 8;
      default:
        throw new Error(`GVariant 不支持的类型：${t.code}`);
    }
  }
  if (t.kind === "array") return alignment(t.element!);
  let max = 1;
  for (const member of t.members ?? []) max = Math.max(max, alignment(member));
  return max;
}

function getOffsetSize(size: number): number {
  if (size > 0xffffffff) return 8;
  if (size > 0xffff) return 4;
  if (size > 0xff) return 2;
  if (size > 0) return 1;
  return 0;
}

function calcTotalSize(bodySize: number, offsets: number): number {
  if (bodySize + offsets <= 0xff) return bodySize + offsets;
  if (bodySize + 2 * offsets <= 0xffff) return bodySize + 2 * offsets;
  if (bodySize + 4 * offsets <= 0xffffffff) return bodySize + 4 * offsets;
  return bodySize + 8 * offsets;
}

const textDecoder = new TextDecoder("utf-8");
const textEncoder = new TextEncoder();

function readLE(data: Uint8Array, pos: number, size: number): number {
  let value = 0;
  let factor = 1;
  for (let i = 0; i < size; i++) {
    value += data[pos + i]! * factor;
    factor *= 256;
  }
  return value;
}

function writeLE(data: Uint8Array, pos: number, size: number, value: number): void {
  let v = value;
  for (let i = 0; i < size; i++) {
    data[pos + i] = v & 0xff;
    v = Math.floor(v / 256);
  }
}

function padToAlign(pos: number, align: number): number {
  return pos + ((-pos) & (align - 1));
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function parseValue(t: GType, data: Uint8Array): GValue {
  if (t.kind === "basic") {
    const code = t.code!;
    if (code === "b") return { t, value: data[0] !== 0, raw: data };
    if (code === "y") return { t, value: data[0]!, raw: data };
    if (code === "n" || code === "q" || code === "i" || code === "u" || code === "h" || code === "x" || code === "t") {
      let v = 0n;
      for (let i = data.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(data[i]!);
      if (code === "n" && v >= 0x8000n) v -= 0x10000n;
      if ((code === "i" || code === "h") && v >= 0x80000000n) v -= 0x100000000n;
      if (code === "x" && v >= 0x8000000000000000n) v -= 0x10000000000000000n;
      return { t, value: v, raw: data };
    }
    if (code === "d") return { t, doubleBytes: data.slice(), raw: data };
    if (code === "s" || code === "o" || code === "g") {
      if (data.length === 0 || data[data.length - 1] !== 0) throw new Error("GVariant 字符串缺少结尾 NUL");
      return { t, value: textDecoder.decode(data.subarray(0, data.length - 1)), raw: data };
    }
    if (code === "v") {
      let sep = data.length - 1;
      while (sep >= 0 && data[sep] !== 0) sep--;
      if (sep < 0) throw new Error("GVariant variant 缺少分隔符");
      const typeText = textDecoder.decode(data.subarray(sep + 1));
      const [childType, next] = parseType(typeText, 0);
      if (next !== typeText.length) throw new Error("GVariant variant 类型字符串尾部有多余内容");
      return { t, child: parseValue(childType, data.subarray(0, sep)), raw: data };
    }
    throw new Error(`GVariant 不支持的基础类型：${code}`);
  }
  if (t.kind === "array") {
    const element = t.element!;
    if (element.kind === "basic" && element.code === "y") {
      return { t, bytes: data, raw: data };
    }
    const efs = fixedSize(element);
    if (efs) {
      if (data.length % efs !== 0) throw new Error("GVariant 定长数组长度不匹配");
      const items: GValue[] = [];
      for (let i = 0; i < data.length / efs; i++) {
        items.push(parseValue(element, data.subarray(i * efs, (i + 1) * efs)));
      }
      return { t, items, raw: data };
    }
    if (data.length === 0) return { t, items: [], raw: data };
    const os = getOffsetSize(data.length);
    const lastEnd = readLE(data, data.length - os, os);
    if (lastEnd > data.length || (data.length - lastEnd) % os !== 0) {
      throw new Error("GVariant 数组偏移表损坏");
    }
    const count = (data.length - lastEnd) / os;
    if (count === 0 || calcTotalSize(lastEnd, count) !== data.length) {
      throw new Error("GVariant 数组偏移表不是规范格式");
    }
    const align = alignment(element);
    const items: GValue[] = [];
    let pos = 0;
    for (let i = 0; i < count; i++) {
      pos = padToAlign(pos, align);
      const end = readLE(data, lastEnd + i * os, os);
      if (end < pos || end > lastEnd) throw new Error("GVariant 数组元素偏移越界");
      items.push(parseValue(element, data.subarray(pos, end)));
      pos = end;
    }
    if (pos !== lastEnd) throw new Error("GVariant 数组尾部有多余数据");
    return { t, items, raw: data };
  }
  const membersTypes = t.members ?? [];
  if (membersTypes.length === 0) return { t, members: [], raw: data };
  const offsetIndex: Array<number | null> = [];
  let offsetCount = 0;
  for (let i = 0; i < membersTypes.length; i++) {
    const m = membersTypes[i]!;
    if (fixedSize(m) || i === membersTypes.length - 1) {
      offsetIndex.push(null);
    } else {
      offsetIndex.push(offsetCount++);
    }
  }
  const os = offsetCount > 0 ? getOffsetSize(data.length) : 0;
  const bodyEnd = data.length - offsetCount * os;
  const members: GValue[] = [];
  let pos = 0;
  for (let i = 0; i < membersTypes.length; i++) {
    const m = membersTypes[i]!;
    pos = padToAlign(pos, alignment(m));
    const fs = fixedSize(m);
    let end: number;
    if (fs) {
      end = pos + fs;
    } else if (i === membersTypes.length - 1) {
      end = bodyEnd;
    } else {
      const idx = offsetIndex[i]!;
      end = readLE(data, data.length - (idx + 1) * os, os);
    }
    if (end < pos || end > bodyEnd) throw new Error("GVariant tuple 成员偏移越界");
    members.push(parseValue(m, data.subarray(pos, end)));
    pos = end;
  }
  if (pos !== bodyEnd) throw new Error("GVariant tuple 尾部有多余数据");
  return { t, members, raw: data };
}

export function encodeValue(v: GValue): Uint8Array {
  if (v.raw) return v.raw;
  const t = v.t;
  if (t.kind === "basic") {
    const code = t.code!;
    if (code === "b") return Uint8Array.of(v.value ? 1 : 0);
    if (code === "y") return Uint8Array.of(Number(v.value));
    if (code === "n" || code === "q" || code === "i" || code === "u" || code === "h" || code === "x" || code === "t") {
      const size = fixedSize(t);
      const out = new Uint8Array(size);
      let x = BigInt(v.value as bigint | number);
      if (x < 0n) x += 1n << BigInt(size * 8);
      for (let i = 0; i < size; i++) {
        out[i] = Number(x & 0xffn);
        x >>= 8n;
      }
      return out;
    }
    if (code === "d") return (v.doubleBytes ?? new Uint8Array(8)).slice();
    if (code === "s" || code === "o" || code === "g") {
      const bytes = textEncoder.encode(String(v.value ?? ""));
      const out = new Uint8Array(bytes.length + 1);
      out.set(bytes, 0);
      return out;
    }
    if (code === "v") {
      const child = v.child!;
      const childBytes = encodeValue(child);
      const typeBytes = textEncoder.encode(typeToString(child.t));
      const out = new Uint8Array(childBytes.length + 1 + typeBytes.length);
      out.set(childBytes, 0);
      out[childBytes.length] = 0;
      out.set(typeBytes, childBytes.length + 1);
      return out;
    }
    throw new Error(`GVariant 不支持的基础类型：${code}`);
  }
  if (t.kind === "array") {
    const element = t.element!;
    if (element.kind === "basic" && element.code === "y") {
      return (v.bytes ?? new Uint8Array(0)).slice();
    }
    const items = v.items ?? [];
    const efs = fixedSize(element);
    if (efs) {
      const out = new Uint8Array(efs * items.length);
      for (let i = 0; i < items.length; i++) out.set(encodeValue(items[i]!), i * efs);
      return out;
    }
    if (items.length === 0) return new Uint8Array(0);
    const align = alignment(element);
    const parts: Uint8Array[] = [];
    const ends: number[] = [];
    let pos = 0;
    for (const item of items) {
      const pad = (-pos) & (align - 1);
      if (pad) {
        parts.push(new Uint8Array(pad));
        pos += pad;
      }
      const encoded = encodeValue(item);
      parts.push(encoded);
      pos += encoded.length;
      ends.push(pos);
    }
    const total = calcTotalSize(pos, items.length);
    const os = getOffsetSize(total);
    const out = new Uint8Array(total);
    let cursor = 0;
    for (const part of parts) {
      out.set(part, cursor);
      cursor += part.length;
    }
    let offsetPos = total - os * items.length;
    for (const end of ends) {
      writeLE(out, offsetPos, os, end);
      offsetPos += os;
    }
    return out;
  }
  const membersTypes = t.members ?? [];
  const members = v.members ?? [];
  const children = members.map(encodeValue);
  const mfs = membersTypes.map(fixedSize);
  let offsetCount = 0;
  for (let i = 0; i < membersTypes.length; i++) {
    if (!mfs[i] && i !== membersTypes.length - 1) offsetCount++;
  }
  let pos = 0;
  const positions: number[] = [];
  for (let i = 0; i < membersTypes.length; i++) {
    pos = padToAlign(pos, alignment(membersTypes[i]!));
    positions.push(pos);
    pos += children[i]!.length;
  }
  const fs = fixedSize(t);
  if (fs) {
    const out = new Uint8Array(fs);
    for (let i = 0; i < children.length; i++) out.set(children[i]!, positions[i]!);
    return out;
  }
  const total = calcTotalSize(pos, offsetCount);
  const os = getOffsetSize(total);
  const out = new Uint8Array(total);
  for (let i = 0; i < children.length; i++) out.set(children[i]!, positions[i]!);
  let slot = total - os;
  for (let i = 0; i < membersTypes.length; i++) {
    if (!mfs[i] && i !== membersTypes.length - 1) {
      writeLE(out, slot, os, positions[i]! + children[i]!.length);
      slot -= os;
    }
  }
  return out;
}

// ---- 构造辅助（测试与 Flatpak 改写） ----

export function basicType(code: string): GType {
  return { kind: "basic", code };
}

export function basicValue(code: string, value: bigint | number | boolean | string): GValue {
  return { t: basicType(code), value };
}

export function byteArrayValue(bytes: Uint8Array): GValue {
  return { t: { kind: "array", element: basicType("y") }, bytes };
}

export function stringValue(text: string): GValue {
  return basicValue("s", text);
}

export function variantOf(child: GValue): GValue {
  return { t: basicType("v"), child };
}

export function tupleOf(types: GType[], members: GValue[]): GValue {
  return { t: { kind: "tuple", members: types }, members };
}

export function dictEntryOf(key: string, value: GValue): GValue {
  return {
    t: { kind: "tuple", members: [basicType("s"), basicType("v")], dict: true },
    members: [stringValue(key), variantOf(value)],
  };
}

export function dictionaryOf(entries: Array<{ key: string; value: GValue }>): GValue {
  return {
    t: {
      kind: "array",
      element: { kind: "tuple", members: [basicType("s"), basicType("v")], dict: true },
    },
    items: entries.map((entry) => dictEntryOf(entry.key, entry.value)),
  };
}

export function arrayOfBytesList(list: Uint8Array[]): GValue {
  return {
    t: { kind: "array", element: { kind: "array", element: basicType("y") } },
    items: list.map((bytes) => byteArrayValue(bytes)),
  };
}

export function isDictEntry(v: GValue): boolean {
  return v.t.kind === "tuple" && v.t.dict === true && (v.members?.length ?? 0) === 2;
}

export function dictKey(v: GValue): string {
  return String(v.members?.[0]?.value ?? "");
}

export function dictValue(v: GValue): GValue {
  return v.members![1]!.child!;
}

export function findDictEntry(dict: GValue, key: string): GValue | undefined {
  if (dict.t.kind !== "array") return undefined;
  for (const item of dict.items ?? []) {
    if (isDictEntry(item) && dictKey(item) === key) return item;
  }
  return undefined;
}

export { bytesEqual };
