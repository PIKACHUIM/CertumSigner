/**
 * Office Open XML（.docx/.xlsx/.pptx）严格模式校验：
 * 客户端上传带占位签名部件的文档，服务端从上传 ZIP 里取出 _xmlsignatures/sig1.xml，
 * 按 C14N 1.0 规范化 SignedInfo 并按所选摘要算法计算哈希作为签名输入，客户端不能伪造 meta 摘要。
 */
import { SigningVerifyError } from "./error.ts";
import { hashHexFrom, type HashAlgorithm } from "./digest.ts";
import { extractZipEntry, parseZipLayout } from "./zip.ts";
import { base64Decode } from "../lib/pem.ts";

const DS_NS = "http://www.w3.org/2000/09/xmldsig#";

interface XmlAttr {
  prefix: string;
  local: string;
  nsUri: string;
  value: string;
}

interface XmlNode {
  kind: "element" | "text" | "comment" | "pi";
  qname: string;
  prefix: string;
  local: string;
  nsUri: string;
  text: string;
  attrs: XmlAttr[];
  inScope: Map<string, string>;
  children: XmlNode[];
}

function decodeEntities(value: string): string {
  if (!value.includes("&")) return value;
  return value.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[A-Za-z]+);/g, (match, entity: string) => {
    if (entity === "amp") return "&";
    if (entity === "lt") return "<";
    if (entity === "gt") return ">";
    if (entity === "quot") return '"';
    if (entity === "apos") return "'";
    if (entity.startsWith("#x")) {
      const cp = parseInt(entity.slice(2), 16);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : match;
    }
    if (entity.startsWith("#")) {
      const cp = parseInt(entity.slice(1), 10);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : match;
    }
    return match;
  });
}

function escapeText(input: string): string {
  let out = "";
  for (const ch of input) {
    if (ch === "&") out += "&amp;";
    else if (ch === "<") out += "&lt;";
    else if (ch === ">") out += "&gt;";
    else if (ch === "\r") out += "&#xD;";
    else out += ch;
  }
  return out;
}

function escapeAttr(input: string): string {
  let out = "";
  for (const ch of input) {
    if (ch === "&") out += "&amp;";
    else if (ch === "<") out += "&lt;";
    else if (ch === '"') out += "&quot;";
    else if (ch === "\t") out += "&#x9;";
    else if (ch === "\n") out += "&#xA;";
    else if (ch === "\r") out += "&#xD;";
    else out += ch;
  }
  return out;
}

function parseXml(xml: string): XmlNode {
  let pos = xml.charCodeAt(0) === 0xfeff ? 1 : 0;
  let root: XmlNode | null = null;
  const stack: XmlNode[] = [];
  const pushNode = (node: XmlNode) => {
    if (stack.length > 0) stack[stack.length - 1]!.children.push(node);
    else if (node.kind === "element" && !root) root = node;
  };
  const parseName = (): string => {
    const start = pos;
    while (pos < xml.length && !/[\s/>=]/.test(xml[pos]!)) pos++;
    if (pos === start) throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 解析失败");
    return xml.slice(start, pos);
  };

  while (pos < xml.length) {
    const lt = xml.indexOf("<", pos);
    if (lt < 0) {
      const trailing = xml.slice(pos);
      if (stack.length > 0 && trailing.trim()) {
        pushNode({
          kind: "text",
          qname: "",
          prefix: "",
          local: "",
          nsUri: "",
          text: decodeEntities(trailing),
          attrs: [],
          inScope: new Map(),
          children: [],
        });
      }
      break;
    }
    if (lt > pos && stack.length > 0) {
      pushNode({
        kind: "text",
        qname: "",
        prefix: "",
        local: "",
        nsUri: "",
        text: decodeEntities(xml.slice(pos, lt)),
        attrs: [],
        inScope: new Map(),
        children: [],
      });
    }
    pos = lt;
    if (xml.startsWith("<!--", pos)) {
      const end = xml.indexOf("-->", pos + 4);
      if (end < 0) throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 注释未闭合");
      pos = end + 3;
      continue;
    }
    if (xml.startsWith("<![CDATA[", pos)) {
      const end = xml.indexOf("]]>", pos + 9);
      if (end < 0) throw new SigningVerifyError("bad_ooxml", "Office 签名 XML CDATA 未闭合");
      if (stack.length > 0) {
        pushNode({
          kind: "text",
          qname: "",
          prefix: "",
          local: "",
          nsUri: "",
          text: xml.slice(pos + 9, end),
          attrs: [],
          inScope: new Map(),
          children: [],
        });
      }
      pos = end + 3;
      continue;
    }
    if (xml.startsWith("<?", pos)) {
      const end = xml.indexOf("?>", pos + 2);
      if (end < 0) throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 处理指令未闭合");
      pushNode({
        kind: "pi",
        qname: "",
        prefix: "",
        local: "",
        nsUri: "",
        text: "",
        attrs: [],
        inScope: new Map(),
        children: [],
      });
      pos = end + 2;
      continue;
    }
    if (xml.startsWith("<!", pos)) {
      const end = xml.indexOf(">", pos + 2);
      if (end < 0) throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 声明未闭合");
      pos = end + 1;
      continue;
    }
    if (xml.startsWith("</", pos)) {
      pos += 2;
      const name = parseName();
      const close = xml.indexOf(">", pos);
      if (close < 0) throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 闭合标签无效");
      const current = stack.pop();
      if (!current || current.qname !== name) {
        throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 标签不匹配");
      }
      pos = close + 1;
      continue;
    }

    pos++;
    const qname = parseName();
    const parentScope = stack.length > 0 ? stack[stack.length - 1]!.inScope : new Map<string, string>();
    const scope = new Map(parentScope);
    const rawAttrs: Array<[string, string]> = [];
    let selfClosing = false;
    while (pos < xml.length) {
      while (pos < xml.length && /\s/.test(xml[pos]!)) pos++;
      if (xml[pos] === "/") {
        selfClosing = true;
        pos++;
        if (xml[pos] !== ">") throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 自闭合标签无效");
        pos++;
        break;
      }
      if (xml[pos] === ">") {
        pos++;
        break;
      }
      const attrName = parseName();
      while (pos < xml.length && /\s/.test(xml[pos]!)) pos++;
      if (xml[pos] !== "=") throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 属性缺少等号");
      pos++;
      while (pos < xml.length && /\s/.test(xml[pos]!)) pos++;
      const quote = xml[pos];
      if (quote !== '"' && quote !== "'") throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 属性缺少引号");
      pos++;
      const end = xml.indexOf(quote, pos);
      if (end < 0) throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 属性未闭合");
      const value = decodeEntities(xml.slice(pos, end));
      pos = end + 1;
      if (attrName === "xmlns") scope.set("", value);
      else if (attrName.startsWith("xmlns:")) scope.set(attrName.slice(6), value);
      else rawAttrs.push([attrName, value]);
    }
    const colon = qname.indexOf(":");
    const prefix = colon >= 0 ? qname.slice(0, colon) : "";
    const local = colon >= 0 ? qname.slice(colon + 1) : qname;
    const nsUri = scope.get(prefix) ?? "";
    const attrs: XmlAttr[] = rawAttrs.map(([name, value]) => {
      const idx = name.indexOf(":");
      const attrPrefix = idx >= 0 ? name.slice(0, idx) : "";
      return {
        prefix: attrPrefix,
        local: idx >= 0 ? name.slice(idx + 1) : name,
        nsUri: attrPrefix ? (scope.get(attrPrefix) ?? "") : "",
        value,
      };
    });
    const node: XmlNode = {
      kind: "element",
      qname,
      prefix,
      local,
      nsUri,
      text: "",
      attrs,
      inScope: scope,
      children: [],
    };
    pushNode(node);
    if (!selfClosing) stack.push(node);
  }
  if (stack.length > 0) throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 未闭合");
  if (!root) throw new SigningVerifyError("bad_ooxml", "Office 签名 XML 为空");
  return root;
}

function c14nNode(node: XmlNode, rendered: Map<string, string>, out: string[]): void {
  if (node.kind === "text") {
    out.push(escapeText(node.text));
    return;
  }
  if (node.kind === "comment") return;
  if (node.kind === "pi") {
    out.push(`<?${node.qname}${node.text ? ` ${node.text}` : ""}?>`);
    return;
  }
  const qname = node.prefix ? `${node.prefix}:${node.local}` : node.local;
  out.push("<", qname);
  const state = new Map(rendered);
  const defUri = node.inScope.get("") ?? "";
  const renderedDef = state.get("") ?? "";
  if (defUri) {
    if (renderedDef !== defUri) {
      out.push(' xmlns="', escapeAttr(defUri), '"');
    }
    state.set("", defUri);
  } else if (renderedDef) {
    out.push(' xmlns=""');
    state.set("", "");
  }
  for (const key of [...node.inScope.keys()].sort()) {
    if (!key) continue;
    const uri = node.inScope.get(key) ?? "";
    if (!uri) continue;
    if (state.get(key) === uri) continue;
    out.push(` xmlns:${key}="`, escapeAttr(uri), '"');
    state.set(key, uri);
  }
  const attrs = node.attrs.slice().sort((a, b) => {
    if (a.nsUri !== b.nsUri) return a.nsUri < b.nsUri ? -1 : 1;
    if (a.local !== b.local) return a.local < b.local ? -1 : 1;
    return 0;
  });
  for (const attr of attrs) {
    out.push(" ", attr.prefix ? `${attr.prefix}:${attr.local}` : attr.local, '="', escapeAttr(attr.value), '"');
  }
  out.push(">");
  for (const child of node.children) c14nNode(child, state, out);
  out.push("</", qname, ">");
}

export function canonicalizeXml(node: XmlNode): string {
  const out: string[] = [];
  c14nNode(node, new Map(), out);
  return out.join("");
}

function findChild(node: XmlNode, local: string, nsUri: string): XmlNode | null {
  for (const child of node.children) {
    if (child.kind !== "element") continue;
    if (child.local !== local) continue;
    if (nsUri && child.nsUri !== nsUri) continue;
    return child;
  }
  return null;
}

function findZipEntry(fileBytes: Uint8Array, wanted: string) {
  const layout = parseZipLayout(fileBytes);
  const target = wanted.toLowerCase();
  for (const entry of layout.entries) {
    const name = entry.name.replace(/^\/+/, "").toLowerCase();
    if (name === target) return entry;
  }
  return null;
}

export async function verifyOoxmlUpload(
  fileBytes: Uint8Array,
  meta: { signedInfo?: string },
  algorithm: HashAlgorithm = "sha256",
): Promise<{ digest: string }> {
  const entry = findZipEntry(fileBytes, "_xmlsignatures/sig1.xml");
  if (!entry) throw new SigningVerifyError("bad_ooxml", "Office 文档缺少签名部件 _xmlsignatures/sig1.xml");
  const xmlBytes = await extractZipEntry(fileBytes, entry);
  let xml = new TextDecoder("utf-8").decode(xmlBytes);
  if (xml.charCodeAt(0) === 0xfeff) xml = xml.slice(1);
  if (!xml.trim()) throw new SigningVerifyError("bad_ooxml", "Office 签名部件为空");
  const root = parseXml(xml);
  if (root.local !== "Signature" || root.nsUri !== DS_NS) {
    throw new SigningVerifyError("bad_ooxml", "Office 签名部件根元素不是 XMLDSIG Signature");
  }
  const signedInfo = findChild(root, "SignedInfo", DS_NS);
  if (!signedInfo) throw new SigningVerifyError("bad_ooxml", "Office 签名缺少 SignedInfo");
  const canonical = canonicalizeXml(signedInfo);
  const canonicalBytes = new TextEncoder().encode(canonical);
  if (typeof meta.signedInfo === "string" && meta.signedInfo.trim()) {
    let submitted: Uint8Array;
    try {
      submitted = base64Decode(meta.signedInfo);
    } catch {
      throw new SigningVerifyError("bad_request", "meta.signedInfo 不是合法 base64");
    }
    if (submitted.length !== canonicalBytes.length) {
      throw new SigningVerifyError("signed_attrs_mismatch", "提交的 SignedInfo 与上传文档重算结果不一致");
    }
    let diff = 0;
    for (let i = 0; i < submitted.length; i++) diff |= submitted[i]! ^ canonicalBytes[i]!;
    if (diff !== 0) {
      throw new SigningVerifyError("signed_attrs_mismatch", "提交的 SignedInfo 与上传文档重算结果不一致");
    }
  }
  return { digest: hashHexFrom(algorithm, [canonicalBytes]) };
}
