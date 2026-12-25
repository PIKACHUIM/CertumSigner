/**
 * 桌面客户端用的 JSON 接口：邮箱 + 密码登录 → 选择/新建 API Key。
 *
 * 客户端只在首次登录时用这些接口拿 Key，之后签名直接走 /v1/*（Bearer csk_…），
 * 所以这里的会话 token 复用了用户门户的会话（sid.hmac），可以随时在 KV 里吊销。
 */
import { Hono } from "hono";
import type { Context } from "hono";
import type { ApiKeyRecord, CredentialRecord, Env, UserRecord, UserSessionRecord } from "../types";
import { authenticateUser, getUser, userExpired } from "../store/users";
import {
  credentialKind,
  credentialUsage,
  credentialUsages,
  getCredential,
  getCredentialDailyUsage,
  getCredentialTotalUsage,
  listCredentials,
} from "../store/credentials";
import {
  createApiKey,
  createApiKeyFromHash,
  deleteApiKey,
  findApiKeyById,
  getDailyUsage,
  getUserDailyUsage,
  getUserTotalUsage,
  listKeysOfUser,
  rotateApiKey,
  rotateApiKeyToHash,
} from "../store/keys";
import { verifyPassword } from "../lib/passwords";
import { createUserSession, readUserSession, revokeUserSession } from "../store/user-sessions";
import { captchaAllowed, createCaptcha, verifyCaptcha } from "../lib/captcha";
import { MAX_KEYS_PER_USER, keyLimitReached } from "../lib/limits";
import { takeRateLimit } from "../lib/ratelimit";
import { readSettings } from "../store/settings";

export type ClientEnv = {
  Bindings: Env;
  Variables: { clientSession: UserSessionRecord; clientUser: UserRecord };
};

const TTL_MS = 7 * 24 * 60 * 60 * 1000;
const FAIL_WINDOW_MS = 10 * 60 * 1000;
const MAX_FAILURES = 8;

interface KeyView {
  id: string;
  name: string;
  prefix: string;
  credentialId: string;
  /** 绑定的证书名字，客户端直接显示在 Key 卡片上 */
  credentialLabel: string;
  /** 这套证书是否仍分配给当前账号；false 时这把 Key 已经签不了 */
  credentialAssigned: boolean;
  /** 绑定证书的用途（多选）：code / document / digest / kernel */
  usage: string;
  usages: string[];
  enabled: boolean;
  dailyQuota: number;
  /** Key 总共可签名次数；0 = 不限 */
  totalQuota: number;
  usedToday: number;
  totalSigns: number;
  createdAt: number;
}

interface CredentialView {
  id: string;
  label: string;
  email: string;
  kind: string;
  usage: string;
  usages: string[];
  dailyQuota: number;
  totalQuota: number;
  usedToday: number;
  usedTotal: number;
}

interface UserQuotaView {
  dailyQuota: number;
  dailyUsed: number;
  totalQuota: number;
  totalUsed: number;
}

/** 老客户端读 `user.username`，这里用邮箱填同一个值 */
function userView(record: UserRecord) {
  return { id: record.id, email: record.email, username: record.email, expiresAt: record.expiresAt ?? 0 };
}

function keyView(
  record: ApiKeyRecord,
  credentialLabel = "",
  credentialAssigned = true,
  usage = "code",
  usedToday = 0,
  usages: string[] = [],
): KeyView {
  const list = usages.length > 0 ? usages : [usage];
  return {
    id: record.id,
    name: record.name,
    prefix: record.prefix,
    credentialId: record.credentialId,
    credentialLabel,
    credentialAssigned,
    usage: list[0] ?? "code",
    usages: list,
    enabled: record.enabled,
    dailyQuota: record.dailyQuota,
    totalQuota: record.totalQuota ?? 0,
    usedToday,
    totalSigns: record.totalSigns ?? 0,
    createdAt: record.createdAt,
  };
}

/** 列表里的 Key 带上证书名、用途、分配状态与今日用量：证书被撤销后，客户端能直接标出来 */
async function keyViews(
  env: Env,
  keys: ApiKeyRecord[],
  credentials: CredentialRecord[],
  assignedIds: string[],
): Promise<KeyView[]> {
  const byId = new Map(credentials.map((cred) => [cred.id, cred]));
  return Promise.all(
    keys.map(async (key) => {
      const cred = byId.get(key.credentialId);
      const usedToday = await getDailyUsage(env, key.id);
      const usages = cred ? credentialUsages(cred) : [];
      return keyView(
        key,
        cred ? cred.label || cred.email : "",
        assignedIds.includes(key.credentialId),
        usages[0] ?? "code",
        usedToday,
        usages,
      );
    }),
  );
}

async function credentialViews(
  env: Env,
  credentials: CredentialRecord[],
  assignedIds: string[],
): Promise<CredentialView[]> {
  return Promise.all(
    credentials
      .filter((cred) => assignedIds.includes(cred.id))
      .map(async (cred): Promise<CredentialView> => {
        const usages = credentialUsages(cred);
        return {
          id: cred.id,
          label: cred.label,
          email: cred.email,
          kind: credentialKind(cred),
          usage: usages[0] ?? credentialUsage(cred),
          usages,
          dailyQuota: cred.dailyQuota ?? 0,
          totalQuota: cred.totalQuota ?? 0,
          usedToday: await getCredentialDailyUsage(env, cred.id),
          usedTotal: await getCredentialTotalUsage(env, cred.id),
        };
      }),
  );
}

/** 用户级额度视图：已用 / 总计 / 剩余由客户端根据 quota - used 计算 */
async function userQuotaView(env: Env, account: UserRecord): Promise<UserQuotaView> {
  const [dailyUsed, totalUsed] = await Promise.all([
    getUserDailyUsage(env, account.id),
    getUserTotalUsage(env, account.id, account.totalUsedBase ?? 0),
  ]);
  return {
    dailyQuota: account.dailyQuota,
    dailyUsed,
    totalQuota: account.totalQuota ?? 0,
    totalUsed,
  };
}

/** 新建 / 换发 Key 前必须再核对一次账号密码（本机可勾选记住密码，但服务端始终要校验） */
async function requirePassword(
  c: Context<ClientEnv>,
  account: UserRecord,
  body: Record<string, string>,
): Promise<Response | null> {
  const password = body.password ?? "";
  if (!password) return fail(c, 400, "password_required", "请输入账号密码以确认此操作");
  if (!(await verifyPassword(password, account.passwordHash))) {
    return fail(c, 403, "bad_password", "账号密码不正确");
  }
  return null;
}

function fail(c: Context<ClientEnv>, status: 400 | 401 | 403 | 404 | 429 | 500, code: string, message: string, extra?: Record<string, unknown>): Response {
  return c.json({ ok: false, error: { code, message }, ...extra }, status);
}

function clientIp(c: Context<ClientEnv>): string {
  // 只信 Cloudflare 注入的 cf-connecting-ip：x-forwarded-for 的第一跳是请求方能随便写的，
  // 拿它分桶等于给攻击者一个「换 IP 就重置失败计数」的开关。
  return c.req.header("cf-connecting-ip") ?? c.req.header("x-real-ip") ?? "unknown";
}

async function bumpFailure(env: Env, ip: string): Promise<void> {
  const key = `clientfail:${ip}`;
  const now = Date.now();
  const raw = await env.CERTUM_KV.get<{ count: number; firstAt: number }>(key, "json");
  const bucket = raw && now - raw.firstAt < FAIL_WINDOW_MS ? raw : { count: 0, firstAt: now };
  bucket.count += 1;
  await env.CERTUM_KV.put(key, JSON.stringify(bucket), { expirationTtl: Math.floor(FAIL_WINDOW_MS / 1000) });
}

async function failureCount(env: Env, ip: string): Promise<number> {
  const raw = await env.CERTUM_KV.get<{ count: number; firstAt: number }>(`clientfail:${ip}`, "json");
  if (!raw) return 0;
  return Date.now() - raw.firstAt < FAIL_WINDOW_MS ? raw.count : 0;
}

/** 请求体：JSON 或表单都接受，桌面端用 JSON，浏览器调试用表单 */
async function readBody(c: Context<ClientEnv>): Promise<Record<string, string>> {
  const type = c.req.header("content-type") ?? "";
  if (type.includes("application/json")) {
    const data = await c.req.json<Record<string, unknown>>().catch(() => null);
    const out: Record<string, string> = {};
    for (const [key, value] of Object.entries(data ?? {})) {
      if (typeof value === "string") out[key] = value.trim();
      else if (typeof value === "number") out[key] = String(value);
    }
    return out;
  }
  const body = await c.req.parseBody().catch(() => ({}) as Record<string, unknown>);
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(body)) {
    if (typeof value === "string") out[key] = value.trim();
  }
  return out;
}

function bearer(c: Context<ClientEnv>): string {
  const header = c.req.header("authorization") ?? "";
  if (header.toLowerCase().startsWith("bearer ")) return header.slice(7).trim();
  return c.req.header("x-session")?.trim() ?? "";
}

export const clientApi = new Hono<ClientEnv>();

/* -------------------------------- 验证码 --------------------------------- */

/** 桌面端专用的验证码视图：始终是 4 位数字图形码，不用 Turnstile */
async function captchaPayload(env: Env) {
  const captcha = await createCaptcha(env);
  return {
    id: captcha.id,
    svg: captcha.svg,
    /** 直接丢给能渲染图片的控件用 */
    dataUrl: `data:image/svg+xml;base64,${btoa(captcha.svg)}`,
    digits: 4,
  };
}

/** 登录前取一张验证码；开启验证码时客户端应当先调这个接口 */
clientApi.get("/captcha", async (c) => {
  const ip = clientIp(c);
  if (!(await captchaAllowed(c.env, ip))) {
    return c.json({ ok: false, error: { code: "too_many", message: "验证码请求过于频繁" } }, 429);
  }
  c.header("cache-control", "no-store");
  return c.json({ ok: true, ...(await captchaPayload(c.env)) });
});

/* --------------------------------- 登录 ---------------------------------- */

clientApi.post("/login", async (c) => {
  const ip = clientIp(c);
  if ((await failureCount(c.env, ip)) >= MAX_FAILURES) {
    return fail(c, 429, "too_many_attempts", "尝试次数过多，请 10 分钟后再试");
  }

  const body = await readBody(c);
  // 登录名就是邮箱；username 只为兼容 v1.1.1 及更早的桌面客户端
  const email = body.email ?? body.username ?? "";
  const password = body.password ?? "";

  // 客户端登录固定用数字图形码：Turnstile 挂在桌面端不现实
  const settings = await readSettings(c.env);
  if (settings.captchaMode !== "off") {
    const passed = await verifyCaptcha(c.env, body.captchaId ?? "", body.captcha ?? "");
    if (!passed) {
      await bumpFailure(c.env, ip);
      const code = body.captcha && body.captchaId ? "captcha_invalid" : "captcha_required";
      return c.json(
        {
          ok: false,
          error: {
            code,
            message: code === "captcha_invalid" ? "验证码不正确或已过期，请用返回的新验证码重试" : "请先获取并输入验证码",
          },
          captcha: await captchaPayload(c.env),
        },
        401,
      );
    }
  }

  if (!email || !password) {
    return fail(c, 400, "missing_fields", "请填写邮箱和密码");
  }

  const account = await authenticateUser(c.env, email, password);
  if (!account) {
    await bumpFailure(c.env, ip);
    return fail(c, 401, "bad_credentials", "邮箱或密码错误");
  }

  await c.env.CERTUM_KV.delete(`clientfail:${ip}`);
  const { record, cookie } = await createUserSession(c.env, account.id, TTL_MS);

  const [keys, credentials] = await Promise.all([
    listKeysOfUser(c.env, account.id),
    listCredentials(c.env),
  ]);

  return c.json({
    ok: true,
    token: cookie,
    expiresAt: record.expiresAt,
    user: userView(account),
    quota: await userQuotaView(c.env, account),
    credentials: await credentialViews(c.env, credentials, account.credentialIds),
    keys: await keyViews(c.env, keys, credentials, account.credentialIds),
  });
});

/* -------------------------------- 会话校验 ------------------------------- */

const secure = new Hono<ClientEnv>();

secure.use("*", async (c, next) => {
  const token = bearer(c);
  const session = await readUserSession(c.env, token);
  if (!session) return fail(c, 401, "unauthorized", "会话已失效，请重新登录");

  const account = await getUser(c.env, session.userId);
  if (!account || !account.enabled || userExpired(account)) {
    await revokeUserSession(c.env, token);
    return fail(c, 403, "account_unavailable", "账号已停用或已过期");
  }

  c.set("clientSession", session);
  c.set("clientUser", account);
  await next();
});

secure.get("/session", async (c) => {
  const account = c.get("clientUser");
  const session = c.get("clientSession");
  const [keys, credentials] = await Promise.all([
    listKeysOfUser(c.env, account.id),
    listCredentials(c.env),
  ]);

  return c.json({
    ok: true,
    expiresAt: session.expiresAt,
    user: userView(account),
    quota: await userQuotaView(c.env, account),
    credentials: await credentialViews(c.env, credentials, account.credentialIds),
    keys: await keyViews(c.env, keys, credentials, account.credentialIds),
  });
});

secure.post("/logout", async (c) => {
  await revokeUserSession(c.env, bearer(c));
  return c.json({ ok: true });
});

/* --------------------------------- Key ---------------------------------- */

secure.get("/keys", async (c) => {
  const account = c.get("clientUser");
  const [keys, credentials] = await Promise.all([
    listKeysOfUser(c.env, account.id),
    listCredentials(c.env),
  ]);
  return c.json({
    ok: true,
    quota: await userQuotaView(c.env, account),
    credentials: await credentialViews(c.env, credentials, account.credentialIds),
    keys: await keyViews(c.env, keys, credentials, account.credentialIds),
  });
});

secure.post("/keys", async (c) => {
  const account = c.get("clientUser");
  const body = await readBody(c);
  const denied = await requirePassword(c, account, body);
  if (denied) return denied;

  const credentialId = body.credentialId ?? "";
  if (!credentialId) return fail(c, 400, "credential_required", "请选择证书凭据");
  if (!account.credentialIds.includes(credentialId)) {
    return fail(c, 403, "credential_not_assigned", "这套证书没有分配给你");
  }

  const owned = await listKeysOfUser(c.env, account.id);
  if (keyLimitReached(owned.length)) {
    return fail(c, 429, "too_many_keys", `每个账号最多 ${MAX_KEYS_PER_USER} 把 Key，请先删掉不用的`);
  }
  const rate = await takeRateLimit(c.env, `keynew:${account.id}`, 10, 60);
  if (!rate.allowed) return fail(c, 429, "rate_limited", "创建 Key 过于频繁，请稍后再试");

  const name = body.name || "我的 Key";
  const localHash = body.hash ?? "";
  const localPrefix = body.prefix ?? "";

  try {
    const cred = await getCredential(c.env, credentialId);
    const label = cred?.label ?? "";
    const usages = cred ? credentialUsages(cred) : ["code" as const];
    const usage = usages[0] ?? "code";
    // Key 级额度只能由管理员设置：用户自建一律不限，避免自己建把额度限制绕过去
    if (localHash) {
      const record = await createApiKeyFromHash(c.env, {
        name,
        dailyQuota: 0,
        createdBy: account.id,
        userId: account.id,
        credentialId,
        hash: localHash,
        prefix: localPrefix,
      });
      return c.json({ ok: true, key: keyView(record, label, true, usage, 0, usages) });
    }

    const created = await createApiKey(c.env, {
      name,
      dailyQuota: 0,
      createdBy: account.id,
      userId: account.id,
      credentialId,
    });
    return c.json({
      ok: true,
      plaintext: created.plaintext,
      key: keyView(created.record, label, true, usage, 0, usages),
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return fail(c, 400, "create_failed", message);
  }
});

/** 选择已有 Key：换发新明文（旧值立即失效），否则客户端拿不到可用的 Key */
secure.post("/keys/:id/reveal", async (c) => {
  const account = c.get("clientUser");
  const id = c.req.param("id");
  const record = await findApiKeyById(c.env, id);
  if (!record || record.userId !== account.id) {
    return fail(c, 404, "key_not_found", "找不到该 Key");
  }
  if (!record.enabled) return fail(c, 403, "key_disabled", "该 Key 已停用");
  // 换发也是一次重新绑定：证书不归这个人了就不允许再换发
  if (!account.credentialIds.includes(record.credentialId)) {
    const credential = await getCredential(c.env, record.credentialId);
    return fail(
      c,
      403,
      "credential_not_assigned",
      `这把 Key 绑定的证书${credential ? `「${credential.label}」` : ""}已不再分配给你，请联系管理员重新分配`,
    );
  }

  const body = await readBody(c);
  const denied = await requirePassword(c, account, body);
  if (denied) return denied;
  const localHash = body.hash ?? "";
  const localPrefix = body.prefix ?? "";

  try {
    const cred = await getCredential(c.env, record.credentialId);
    const label = cred?.label ?? "";
    const usages = cred ? credentialUsages(cred) : ["code" as const];
    const usage = usages[0] ?? "code";
    // 新版客户端：新明文也在本地生成，服务端只接收哈希
    if (localHash) {
      const rotated = await rotateApiKeyToHash(c.env, id, localHash, localPrefix);
      if (!rotated) return fail(c, 404, "key_not_found", "找不到该 Key");
      return c.json({ ok: true, key: keyView(rotated, label, true, usage, 0, usages) });
    }

    const rotated = await rotateApiKey(c.env, id);
    if (!rotated) return fail(c, 404, "key_not_found", "找不到该 Key");
    return c.json({ ok: true, plaintext: rotated.plaintext, key: keyView(rotated.record, label, true, usage, 0, usages) });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return fail(c, 400, "rotate_failed", message);
  }
});

/** 删除平台上的 Key（只允许删自己的）；本机副本由客户端自己清掉 */
secure.delete("/keys/:id", async (c) => {
  const account = c.get("clientUser");
  const record = await findApiKeyById(c.env, c.req.param("id"));
  if (!record || record.userId !== account.id) {
    return fail(c, 404, "key_not_found", "找不到该 Key");
  }
  await deleteApiKey(c.env, record.id);
  return c.json({ ok: true });
});

clientApi.route("/", secure);
