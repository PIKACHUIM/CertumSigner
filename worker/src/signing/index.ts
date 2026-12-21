import { SigningVerifyError } from "./error.ts";
import { verifyApkUpload, type ApkSignerMeta } from "./apk.ts";
import { verifyJarUpload } from "./jar.ts";
import { peAuthenticodeSha256, peSignedAttrsDigest } from "./pe.ts";
import { parseZipLayout } from "./zip.ts";
import { sha256HexFrom } from "./digest.ts";

export { SigningVerifyError } from "./error.ts";
export { peAuthenticodeSha256, peSignedAttrsDigest } from "./pe.ts";
export { verifyJarUpload, buildJarSignedAttrsDigest } from "./jar.ts";
export { verifyApkUpload, apkChunkedContentDigest, locateApkLayout, parseSignedData } from "./apk.ts";
export { parseZipLayout, findEocd } from "./zip.ts";
export { sha256HexFrom, Sha256 } from "./digest.ts";

export type ArtifactFormat = "pe" | "jar" | "apk";

export interface PeUploadMeta {
  format: "pe";
  algorithm?: string;
  digest?: string;
}

export interface JarUploadMeta {
  format: "jar";
  algorithm?: string;
  manifest: string;
  sf: string;
  digest?: string;
}

export interface ApkUploadMeta {
  format: "apk";
  algorithm?: string;
  signers: ApkSignerMeta[];
}

export type UploadMeta = PeUploadMeta | JarUploadMeta | ApkUploadMeta;

export interface VerifiedUpload {
  format: ArtifactFormat;
  sha256: string;
  digests: string[];
}

function normalizeFormat(raw: unknown): ArtifactFormat {
  if (raw === "pe" || raw === "jar" || raw === "apk") return raw;
  throw new SigningVerifyError("bad_format", "format 只能是 pe / jar / apk");
}

/**
 * 只接受服务端从上传字节重算出的摘要；客户端附带 digest 仅用于核对，
 * 不一致直接拒绝（对应方案 2 的校验）。
 */
export async function verifyUploadedArtifact(
  meta: UploadMeta,
  fileBytes: Uint8Array,
  clientCertDer: Uint8Array | null,
): Promise<VerifiedUpload> {
  if (!meta || typeof meta !== "object") {
    throw new SigningVerifyError("bad_request", "缺少 meta");
  }
  const format = normalizeFormat((meta as { format?: unknown }).format);
  const algorithm = (meta as { algorithm?: unknown }).algorithm;
  if (typeof algorithm === "string" && algorithm.toLowerCase() !== "sha256") {
    throw new SigningVerifyError("bad_algorithm", "严格模式目前只支持 SHA-256");
  }
  if (fileBytes.length === 0) throw new SigningVerifyError("bad_request", "上传文件为空");

  const sha256 = sha256HexFrom([fileBytes]);

  if (meta.format === "pe") {
    const fileDigest = peAuthenticodeSha256(fileBytes);
    const declared = (meta as PeUploadMeta).digest;
    if (typeof declared === "string" && declared.toLowerCase() !== fileDigest) {
      throw new SigningVerifyError("pe_digest_mismatch", "提交的 Authenticode 摘要与上传文件重算结果不一致");
    }
    // 真正送签的是 authenticatedAttributes 的摘要，同样由服务端从文件推导
    return { format, sha256, digests: [peSignedAttrsDigest(fileDigest)] };
  }

  if (meta.format === "jar") {
    const jarMeta = meta as JarUploadMeta;
    // 必须是合法 ZIP/JAR，防止把任意字节伪装成 JAR
    parseZipLayout(fileBytes);
    const digest = await verifyJarUpload(
      fileBytes,
      typeof jarMeta.manifest === "string" ? jarMeta.manifest : "",
      typeof jarMeta.sf === "string" ? jarMeta.sf : "",
      typeof jarMeta.digest === "string" ? jarMeta.digest : "",
    );
    return { format, sha256, digests: [digest] };
  }

  const apkMeta = meta as ApkUploadMeta;
  const result = await verifyApkUpload(fileBytes, apkMeta.signers, clientCertDer);
  return { format, sha256, digests: result.digests };
}
