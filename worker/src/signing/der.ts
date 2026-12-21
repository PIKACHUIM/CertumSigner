/** 只用于复现客户端 PKCS#7 里的 authenticatedAttributes DER 编码 */

function encodeLength(length: number): number[] {
  if (length < 0x80) return [length];
  const bytes: number[] = [];
  let value = length;
  while (value > 0) {
    bytes.unshift(value & 0xff);
    value >>>= 8;
  }
  return [0x80 | bytes.length, ...bytes];
}

function tlv(tag: number, content: number[]): Uint8Array {
  return new Uint8Array([tag, ...encodeLength(content.length), ...content]);
}

export function derSequence(...items: Uint8Array[]): Uint8Array {
  return tlv(0x30, items.flatMap((item) => Array.from(item)));
}

export function derSet(content: Uint8Array): Uint8Array {
  return tlv(0x31, Array.from(content));
}

export function derOid(dotted: string): Uint8Array {
  const arcs = dotted.split(".").map((part) => Number(part));
  const body: number[] = [];
  const append = (value: number) => {
    const stack: number[] = [];
    do {
      stack.unshift(value & 0x7f);
      value = Math.floor(value / 128);
    } while (value > 0);
    for (let i = 0; i < stack.length; i++) {
      body.push(i === stack.length - 1 ? stack[i]! : stack[i]! | 0x80);
    }
  };
  append((arcs[0] ?? 0) * 40 + (arcs[1] ?? 0));
  for (let i = 2; i < arcs.length; i++) append(arcs[i]!);
  return tlv(0x06, body);
}

export function derOctetString(content: Uint8Array): Uint8Array {
  return tlv(0x04, Array.from(content));
}

export function derNull(): Uint8Array {
  return new Uint8Array([0x05, 0x00]);
}

/** [n] EXPLICIT / constructed */
export function derContext(index: number, content: Uint8Array): Uint8Array {
  return tlv(0xA0 | (index & 0x1F), Array.from(content));
}

export function bytesCompare(a: Uint8Array, b: Uint8Array): number {
  const length = Math.min(a.length, b.length);
  for (let i = 0; i < length; i++) {
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
