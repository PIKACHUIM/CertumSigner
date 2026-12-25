/**
 * 管理后台：概览 / 用户 / Certum 凭据 / API Key / 签名记录，多页面。
 * 表单全部带 CSRF token；会话放 KV，可吊销。
 */
import { Hono } from "hono";
import type { Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { AdminSessionRecord, ApiKeyRecord, CertUsage, CredentialRecord, Env, UserRecord } from "../types";
import { CertumError } from "../certum/errors";
import { getCardFor, getSessionFor, invalidateSessionFor, peekCard, peekSession, refreshCardFor } from "../certum/session";
import { constantTimeEqual } from "../lib/encoding";
import { issueCaptcha, verifyCaptchaFor } from "../lib/captcha";
import { mailConfigured } from "../lib/mail";
import { ADMIN_COOKIE, createAdminSession, readAdminSession, revokeAdminSession, revokeAllAdminSessions } from "../store/admin";
import {
  ADMIN_PASSWORD_MIN,
  adminAuthState,
  checkAdminCredentials,
  createAdminAccount,
  setAdminPassword,
  touchAdminLogin,
} from "../store/admin-account";
import { readSettings, writeSettings } from "../store/settings";
import { readConfig, writeConfig } from "../store/config";
import {
  createApiKey,
  deleteApiKey,
  deleteKeysOfUser,
  findApiKeyById,
  getDailyUsage,
  getUserDailyUsage,
  getUserTotalUsage,
  listApiKeys,
  listKeysOfUser,
  rotateApiKey,
  setApiKeyEnabled,
  updateApiKey,
} from "../store/keys";
import {
  clampScanRisk,
  createCredential,
  CRED_CARD_PREFIX,
  credentialCacheImpact,
  credentialKind,
  deleteCredential,
  getCredential,
  getCredentialDailyUsage,
  getCredentialTotalUsage,
  listCredentials,
  normalizeCertUsage,
  normalizeCredentialKind,
  normalizeScanMode,
  setCredentialEnabled,
  updateCredential,
} from "../store/credentials";
import {
  createUser,
  deleteUser,
  detachCredentialFromUsers,
  getUser,
  listUsers,
  setUserEnabled,
  updateUser,
} from "../store/users";
import { readRecentLogs, readStats } from "../store/stats";
import { localizeError, translator } from "../ui/i18n";
import type { Translate } from "../ui/i18n";
import { readPrefs } from "../ui/prefs";
import {
  adminCredentialsPage,
  adminDashboardPage,
  adminKeysPage,
  adminLoginPage,
  adminLogsPage,
  adminSettingsPage,
  adminSetupPage,
  adminUserPage,
  adminUsersPage,
  type CredentialStatus,
} from "../ui/admin-pages";

export type AdminEnv = {
  Bindings: Env;
  Variables: { adminSession: AdminSessionRecord };
};

const TTL_MS = 12 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 10 * 60 * 1000;
const LOGIN_MAX_FAILURES = 8;

/** 每个页面都要的语言/主题上下文；self 带上查询串，切换偏好后跳回原处 */
function pageContext(c: Context<AdminEnv>) {
  const prefs = readPrefs(c);
  const url = new URL(c.req.url);
  return { prefs, t: translator(prefs.lang), self: url.pathname + url.search };
}

/** 表单校验失败时按当前语言回显 */
function csrfFail(c: Context<AdminEnv>): Response {
  return c.html(`<h1>${translator(readPrefs(c).lang)("msg.csrf")}</h1>`, 403);
}

/** 表单处理里用的短别名：tr(c)("msg.xxx") */
function tr(c: Context<AdminEnv>): Translate {
  return translator(readPrefs(c).lang);
}

type FormValue = string | string[];

function isSecureRequest(c: Context<AdminEnv>): boolean {
  return new URL(c.req.url).protocol === "https:";
}

async function readForm(c: Context<AdminEnv>): Promise<Record<string, FormValue>> {
  const body = await c.req.parseBody();
  const out: Record<string, FormValue> = {};
  for (const [key, value] of Object.entries(body)) {
    if (typeof value === "string") out[key] = value;
    else if (Array.isArray(value)) out[key] = value.filter((item): item is string => typeof item === "string");
  }
  return out;
}

function one(form: Record<string, FormValue>, name: string): string {
  const value = form[name];
  return typeof value === "string" ? value.trim() : "";
}

function many(form: Record<string, FormValue>, name: string): string[] {
  const value = form[name];
  if (Array.isArray(value)) return value.map((item) => item.trim()).filter(Boolean);
  return typeof value === "string" && value.trim() ? [value.trim()] : [];
}

async function checkCsrf(c: Context<AdminEnv>, form: Record<string, FormValue>): Promise<boolean> {
  const session = c.get("adminSession");
  const token = one(form, "csrf");
  return !!session && constantTimeEqual(token, session.csrf);
}

function clientIp(c: Context<AdminEnv>): string {
  return c.req.header("cf-connecting-ip") ?? "unknown";
}

async function bumpLoginFailure(env: Env, scope: string, ip: string): Promise<number> {
  const key = `${scope}fail:${ip}`;
  const raw = await env.CERTUM_KV.get<{ count: number; firstAt: number }>(key, "json");
  const now = Date.now();
  const bucket = raw && now - raw.firstAt < LOGIN_WINDOW_MS ? raw : { count: 0, firstAt: now };
  bucket.count += 1;
  await env.CERTUM_KV.put(key, JSON.stringify(bucket), { expirationTtl: Math.floor(LOGIN_WINDOW_MS / 1000) });
  return bucket.count;
}

async function loginFailures(env: Env, scope: string, ip: string): Promise<number> {
  const raw = await env.CERTUM_KV.get<{ count: number; firstAt: number }>(`${scope}fail:${ip}`, "json");
  if (!raw) return 0;
  return Date.now() - raw.firstAt < LOGIN_WINDOW_MS ? raw.count : 0;
}

/** 解析 datetime-local（按 UTC 解释） */
function parseWhen(raw: string): number | undefined | null {
  const text = raw.trim();
  if (!text) return undefined;
  const normalized = text.length === 16 ? `${text}:00Z` : `${text}Z`;
  const ms = Date.parse(normalized);
  return Number.isFinite(ms) ? ms : null;
}

function backWith(c: Context<AdminEnv>, path: string, kind: "ok" | "error", message: string): Response {
  return c.redirect(`${path}?${kind}=${encodeURIComponent(message)}`);
}

async function credentialStatuses(env: Env, credentials: CredentialRecord[]): Promise<Record<string, CredentialStatus>> {
  const out: Record<string, CredentialStatus> = {};
  for (const cred of credentials) {
    if (credentialKind(cred) !== "certum") {
      out[cred.id] = {};
      continue;
    }
    const session = await peekSession(env, cred);
    const card = await peekCard(env, cred);
    out[cred.id] = {
      sessionExpiresAt: session?.expiresAt,
      cardSerial: card?.serial,
      cardFingerprint1: card?.fingerprint1,
    };
  }
  return out;
}

/** 新建 Key 后把明文和整条记录一起暂存：KV 的 list 是最终一致的，列表里可能还看不到它 */
interface RevealedKey {
  plaintext: string;
  key: ApiKeyRecord;
}

async function consumeReveal(c: Context<AdminEnv>): Promise<RevealedKey | undefined> {
  const id = new URL(c.req.url).searchParams.get("reveal");
  if (!id) return undefined;
  const raw = await c.env.CERTUM_KV.get(`reveal:${id}`);
  if (!raw) return undefined;
  await c.env.CERTUM_KV.delete(`reveal:${id}`);
  try {
    return JSON.parse(raw) as RevealedKey;
  } catch {
    return undefined;
  }
}

/** 刚建的 Key 先塞进列表，避免用户刷新半天看不到 */
function withRevealedKey(keys: ApiKeyRecord[], revealed?: RevealedKey): ApiKeyRecord[] {
  if (!revealed || keys.some((key) => key.id === revealed.key.id)) return keys;
  return [revealed.key, ...keys];
}

function queryMessages(c: Context<AdminEnv>): { notice?: string; error?: string } {
  const url = new URL(c.req.url);
  return {
    notice: url.searchParams.get("ok") ?? undefined,
    error: url.searchParams.get("error") ?? undefined,
  };
}

export const admin = new Hono<AdminEnv>();

/* ------------------------------ 初始化管理员 ------------------------------ */

admin.get("/admin/setup", async (c) => {
  const state = await adminAuthState(c.env);
  // 已经初始化过就没必要再暴露这个页面
  if (state.mode !== "unconfigured") return c.redirect("/admin/login");
  const context = pageContext(c);
  return c.html(adminSetupPage({ prefs: context.prefs, t: context.t, self: context.self }));
});

admin.post("/admin/setup", async (c) => {
  const context = pageContext(c);
  const { t } = context;
  if ((await adminAuthState(c.env)).mode !== "unconfigured") return c.redirect("/admin/login");

  const form = await readForm(c);
  const username = one(form, "username");
  const password = one(form, "password");
  const confirm = one(form, "confirm");
  const render = (error: string, status: 400 | 500 = 400) =>
    c.html(adminSetupPage({ ...context, self: "/admin/setup", error, username }), status);

  if (!/^[A-Za-z0-9_.-]{3,32}$/.test(username)) return render(t("setup.errUser"));
  if (password.length < ADMIN_PASSWORD_MIN) return render(t("setup.errShort"));
  if (password !== confirm) return render(t("setup.errMismatch"));

  try {
    await createAdminAccount(c.env, { username, password });
  } catch (error) {
    return render(localizeError(t, error instanceof Error ? error.message : String(error)), 500);
  }

  const { cookie } = await createAdminSession(c.env, TTL_MS);
  setCookie(c, ADMIN_COOKIE, cookie, {
    httpOnly: true,
    secure: isSecureRequest(c),
    sameSite: "Lax",
    path: "/",
    maxAge: Math.floor(TTL_MS / 1000),
  });
  return c.redirect(`/admin?ok=${encodeURIComponent(t("setup.done"))}`);
});

admin.get("/admin/login", async (c) => {
  const state = await adminAuthState(c.env);
  if (state.mode === "unconfigured") return c.redirect("/admin/setup");
  const existing = await readAdminSession(c.env, getCookie(c, ADMIN_COOKIE));
  if (existing) return c.redirect("/admin");
  const context = pageContext(c);
  const settings = await readSettings(c.env);
  return c.html(
    adminLoginPage({
      prefs: context.prefs,
      t: context.t,
      self: context.self,
      useUsername: state.mode === "account",
      captcha: await issueCaptcha(c.env, settings.captchaMode),
    }),
  );
});

admin.post("/admin/login", async (c) => {
  const context = pageContext(c);
  const { t } = context;
  const settings = await readSettings(c.env);
  const state = await adminAuthState(c.env);
  if (state.mode === "unconfigured") return c.redirect("/admin/setup");

  // 验证码是一次性的：任何失败页都要重新生成一张
  const loginPage = async (error?: string, status: 401 | 429 = 401, username = "") =>
    c.html(
      adminLoginPage({
        prefs: context.prefs,
        t,
        self: "/admin/login",
        error,
        username,
        useUsername: state.mode === "account",
        captcha: await issueCaptcha(c.env, settings.captchaMode),
      }),
      status,
    );

  const ip = clientIp(c);
  if ((await loginFailures(c.env, "admin", ip)) >= LOGIN_MAX_FAILURES) {
    return loginPage(t("login.errTooMany"), 429);
  }

  const form = await readForm(c);
  const captchaOk = await verifyCaptchaFor(c.env, settings.captchaMode, {
    id: one(form, "captchaId"),
    answer: one(form, "captcha"),
    token: one(form, "cf-turnstile-response"),
    ip,
  });
  if (!captchaOk) {
    await bumpLoginFailure(c.env, "admin", ip);
    return loginPage(t("login.errCaptcha"), 401, one(form, "username"));
  }

  const username = one(form, "username");
  const password = one(form, "password");

  if (!(await checkAdminCredentials(c.env, username, password))) {
    await bumpLoginFailure(c.env, "admin", ip);
    return loginPage(t("login.errBadPassword"), 401, username);
  }

  await c.env.CERTUM_KV.delete(`adminfail:${ip}`);
  if (state.account) await touchAdminLogin(c.env, state.account);
  const { cookie } = await createAdminSession(c.env, TTL_MS);
  setCookie(c, ADMIN_COOKIE, cookie, {
    httpOnly: true,
    secure: isSecureRequest(c),
    sameSite: "Lax",
    path: "/",
    maxAge: Math.floor(TTL_MS / 1000),
  });
  return c.redirect("/admin");
});

const secure = new Hono<AdminEnv>();

secure.use("*", async (c, next) => {
  const record = await readAdminSession(c.env, getCookie(c, ADMIN_COOKIE));
  if (!record) {
    if (c.req.method === "GET") {
      // 还没初始化就直接去建账号，少一次跳转
      const state = await adminAuthState(c.env);
      return c.redirect(state.mode === "unconfigured" ? "/admin/setup" : "/admin/login");
    }
    return c.json({ ok: false, error: { code: "unauthorized", message: "会话已失效，请重新登录" } }, 401);
  }
  if (record.expiresAt < Date.now()) {
    if (c.req.method === "GET") return c.redirect("/admin/login");
    return c.json({ ok: false, error: { code: "expired", message: "会话已过期" } }, 401);
  }
  c.set("adminSession", record);
  await next();
});

secure.get("/", async (c) => {
  // 新建 Key 的明文只在密钥列表里展示一次，概览页不重复消费这条记录
  const revealId = new URL(c.req.url).searchParams.get("reveal");
  if (revealId) return c.redirect(`/admin/keys?reveal=${encodeURIComponent(revealId)}`);

  const [users, credentials, keys, stats, logs] = await Promise.all([
    listUsers(c.env),
    listCredentials(c.env),
    listApiKeys(c.env),
    readStats(c.env, 7),
    readRecentLogs(c.env, 20),
  ]);
  const messages = queryMessages(c);
  const ctx = pageContext(c);

  return c.html(
    adminDashboardPage({
      ...ctx,
      ...messages,
      csrf: c.get("adminSession").csrf,
      users,
      credentials,
      keys,
      statuses: await credentialStatuses(c.env, credentials),
      stats,
      logs,
      userName: new Map(users.map((user) => [user.id, user.email])),
      credName: new Map(credentials.map((cred) => [cred.id, cred.label])),
    }),
  );
});

secure.post("/logout", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);

  await revokeAdminSession(c.env, getCookie(c, ADMIN_COOKIE));
  deleteCookie(c, ADMIN_COOKIE, { path: "/" });
  return c.redirect("/admin/login");
});

/* ---------------------------------- 用户 ---------------------------------- */

secure.get("/users", async (c) => {
  const [users, credentials, keys] = await Promise.all([listUsers(c.env), listCredentials(c.env), listApiKeys(c.env)]);
  const keyCounts: Record<string, number> = {};
  for (const key of keys) {
    if (key.userId) keyCounts[key.userId] = (keyCounts[key.userId] ?? 0) + 1;
  }
  const userUsage: Record<string, { daily: number; total: number }> = {};
  for (const user of users) {
    userUsage[user.id] = {
      daily: await getUserDailyUsage(c.env, user.id),
      total: await getUserTotalUsage(c.env, user.id, user.totalUsedBase ?? 0),
    };
  }
  return c.html(
    adminUsersPage({
      ...pageContext(c),
      ...queryMessages(c),
      csrf: c.get("adminSession").csrf,
      users,
      credentials,
      keyCounts,
      userUsage,
    }),
  );
});

secure.post("/users", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);

  try {
    const expiresAt = parseWhen(one(form, "expiresAt"));
    if (expiresAt === null) throw new Error(tr(c)("msg.badExpiry"));
    const user = await createUser(c.env, {
      email: one(form, "email"),
      password: one(form, "password"),
      expiresAt: expiresAt ?? undefined,
      credentialIds: many(form, "credentialIds"),
      dailyQuota: Number(one(form, "dailyQuota") || "0") || 0,
      totalQuota: Number(one(form, "totalQuota") || "0") || 0,
      createdBy: c.get("adminSession").id,
    });
    return backWith(c, "/admin/users", "ok", tr(c)("msg.userCreated", { name: user.email }));
  } catch (error) {
    return backWith(c, "/admin/users", "error", localizeError(tr(c), error instanceof Error ? error.message : String(error)));
  }
});

secure.get("/users/:id", async (c) => {
  const user = await getUser(c.env, c.req.param("id"));
  if (!user) return backWith(c, "/admin/users", "error", tr(c)("msg.notFoundUser"));
  const [credentials, keys, stats, revealed] = await Promise.all([
    listCredentials(c.env),
    listKeysOfUser(c.env, user.id),
    readStats(c.env, 1),
    consumeReveal(c),
  ]);
  const keyUsage: Record<string, number> = {};
  for (const key of keys) keyUsage[key.id] = await getDailyUsage(c.env, key.id);
  const userDailyUsed = await getUserDailyUsage(c.env, user.id);
  return c.html(
    adminUserPage({
      ...pageContext(c),
      ...queryMessages(c),
      csrf: c.get("adminSession").csrf,
      user,
      credentials,
      keys: withRevealedKey(keys, revealed),
      keyUsage,
      userDailyUsed,
      stats: { total: stats.total },
      revealedKey: revealed?.plaintext,
    }),
  );
});

secure.post("/users/:id/toggle", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);
  const enabled = one(form, "enabled") === "1";
  const ok = await setUserEnabled(c.env, c.req.param("id"), enabled);
  return backWith(c, `/admin/users/${c.req.param("id")}`, ok ? "ok" : "error", ok ? (enabled ? tr(c)("msg.enabled") : tr(c)("msg.disabled")) : tr(c)("msg.notFoundUser"));
});

/** 把「累计已用」清零：记下当前总量作为基准，不删除任何日志 */
secure.post("/users/:id/reset-total", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);
  const id = c.req.param("id");
  const user = await getUser(c.env, id);
  if (!user) return backWith(c, `/admin/users/${id}`, "error", tr(c)("msg.notFoundUser"));

  const keys = await listKeysOfUser(c.env, id);
  const used = keys.reduce((sum, key) => sum + (Number.isFinite(key.totalSigns) ? key.totalSigns : 0), 0);
  const ok = await updateUser(c.env, id, { totalUsedBase: used });
  return backWith(
    c,
    `/admin/users/${id}`,
    ok ? "ok" : "error",
    ok ? tr(c)("msg.totalReset", { n: used }) : tr(c)("msg.notFoundUser"),
  );
});

secure.post("/users/:id/update", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);

  const expiresRaw = one(form, "expiresAt");
  const expiresAt = parseWhen(expiresRaw);
  if (expiresAt === null) return backWith(c, `/admin/users/${c.req.param("id")}`, "error", tr(c)("msg.badExpiry"));

  try {
    const credentialIds = many(form, "credentialIds");
    const ok = await updateUser(c.env, c.req.param("id"), {
      expiresAt: expiresAt === undefined ? null : expiresAt,
      credentialIds,
      password: one(form, "password") || undefined,
      email: one(form, "email"),
      // 管理员改邮箱视为已核验，避免把用户锁在验证邮件之外
      emailVerified: true,
      dailyQuota: Number(one(form, "dailyQuota") || "0") || 0,
      // 旧页面没有这个字段时保持原值，别让保存一次就把总限额清零
      totalQuota: form["totalQuota"] !== undefined ? Number(one(form, "totalQuota") || "0") || 0 : undefined,
    });
    // 撤掉证书后这些 Key 立刻签不了，保存时就把受影响的把数报出来，别等用户来问
    let message = ok ? tr(c)("msg.saved") : tr(c)("msg.notFoundUser");
    if (ok) {
      const keys = await listKeysOfUser(c.env, c.req.param("id"));
      const orphaned = keys.filter((key) => !credentialIds.includes(key.credentialId)).length;
      if (orphaned) message = tr(c)("users.savedWithRevoked", { n: orphaned });
    }
    return backWith(c, `/admin/users/${c.req.param("id")}`, ok ? "ok" : "error", message);
  } catch (error) {
    return backWith(c, `/admin/users/${c.req.param("id")}`, "error", localizeError(tr(c), error instanceof Error ? error.message : String(error)));
  }
});

secure.post("/users/:id/delete", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);
  const id = c.req.param("id");
  const revoked = await deleteKeysOfUser(c.env, id);
  const ok = await deleteUser(c.env, id);
  return backWith(c, "/admin/users", ok ? "ok" : "error", ok ? tr(c)("msg.userDeleted", { n: revoked }) : tr(c)("msg.notFoundUser"));
});

/* --------------------------------- 凭据 ---------------------------------- */

secure.get("/credentials", async (c) => {
  const credentials = await listCredentials(c.env);
  const credUsage: Record<string, { daily: number; total: number }> = {};
  for (const cred of credentials) {
    credUsage[cred.id] = {
      daily: await getCredentialDailyUsage(c.env, cred.id),
      total: await getCredentialTotalUsage(c.env, cred.id),
    };
  }
  return c.html(
    adminCredentialsPage({
      ...pageContext(c),
      ...queryMessages(c),
      csrf: c.get("adminSession").csrf,
      credentials,
      statuses: await credentialStatuses(c.env, credentials),
      credUsage,
    }),
  );
});

secure.post("/credentials", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);

  try {
    const signingForm = form["signingModeForm"] !== undefined;
    const usages =
      form["usagesForm"] !== undefined
        ? (many(form, "usages") as CertUsage[])
        : ([normalizeCertUsage(one(form, "usage"))] as CertUsage[]);
    const cred = await createCredential(c.env, {
      kind: normalizeCredentialKind(one(form, "kind")),
      usage: usages[0],
      usages,
      label: one(form, "label"),
      email: one(form, "email"),
      otp: one(form, "otp"),
      certificateSha1: one(form, "certificateSha1") || undefined,
      x509CertPem: one(form, "x509CertPem"),
      x509ChainPem: one(form, "x509ChainPem"),
      x509PrivateKeyPem: one(form, "x509PrivateKeyPem"),
      openpgpPublicKey: one(form, "openpgpPublicKey"),
      openpgpPrivateKey: one(form, "openpgpPrivateKey"),
      proxyUrl: one(form, "proxyUrl"),
      proxyPublicKey: one(form, "proxyPublicKey"),
      proxyCertificateSha256: one(form, "proxyCertificateSha256"),
      scanMode: normalizeScanMode(one(form, "scanMode")),
      scanMaxRisk: clampScanRisk(one(form, "scanMaxRisk")),
      strictSigning: signingForm ? one(form, "strictSigning") === "1" : undefined,
      directUpload: signingForm ? one(form, "directUpload") === "1" : undefined,
      dailyQuota: form["dailyQuota"] !== undefined ? Number(one(form, "dailyQuota") || "0") || 0 : undefined,
      totalQuota: form["totalQuota"] !== undefined ? Number(one(form, "totalQuota") || "0") || 0 : undefined,
      createdBy: c.get("adminSession").id,
    });
    return backWith(c, "/admin/credentials", "ok", tr(c)("msg.credSaved", { name: cred.label }));
  } catch (error) {
    return backWith(c, "/admin/credentials", "error", localizeError(tr(c), error instanceof Error ? error.message : String(error)));
  }
});

secure.post("/credentials/:id/update", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);

  const id = c.req.param("id");
  const existing = await getCredential(c.env, id);
  if (!existing) return backWith(c, "/admin/credentials", "error", tr(c)("msg.notFoundCred"));

  try {
    const kind = credentialKind(existing);
    const signingForm = form["signingModeForm"] !== undefined;
    const usages =
      form["usagesForm"] !== undefined
        ? (many(form, "usages") as CertUsage[])
        : form["usage"] !== undefined
          ? ([normalizeCertUsage(one(form, "usage"))] as CertUsage[])
          : undefined;
    const patch = {
      label: one(form, "label") || undefined,
      usage: usages?.[0],
      usages,
      email: one(form, "email") || undefined,
      otp: one(form, "otp") || undefined,
      // 空字符串表示「清掉证书指纹」，与「没提交」区分开
      certificateSha1: one(form, "certificateSha1"),
      x509CertPem: kind === "x509" ? one(form, "x509CertPem") : undefined,
      x509ChainPem: kind === "x509" ? one(form, "x509ChainPem") : undefined,
      x509PrivateKeyPem: kind === "x509" ? one(form, "x509PrivateKeyPem") : undefined,
      openpgpPublicKey: kind === "openpgp" ? one(form, "openpgpPublicKey") : undefined,
      openpgpPrivateKey: kind === "openpgp" ? one(form, "openpgpPrivateKey") : undefined,
      proxyUrl: kind === "proxy" ? one(form, "proxyUrl") : undefined,
      proxyPublicKey: kind === "proxy" ? one(form, "proxyPublicKey") : undefined,
      proxyCertificateSha256: kind === "proxy" ? one(form, "proxyCertificateSha256") : undefined,
      // 老页面没有这两个字段时保持原值，避免保存一次就把查杀关掉
      scanMode: form["scanMode"] !== undefined ? normalizeScanMode(one(form, "scanMode")) : undefined,
      scanMaxRisk: form["scanMaxRisk"] !== undefined ? clampScanRisk(one(form, "scanMaxRisk")) : undefined,
      strictSigning: signingForm ? one(form, "strictSigning") === "1" : undefined,
      directUpload: signingForm ? one(form, "directUpload") === "1" : undefined,
      // 旧页面没有配额字段时保持原值，避免保存一次就把限额清零
      dailyQuota: form["dailyQuota"] !== undefined ? Number(one(form, "dailyQuota") || "0") || 0 : undefined,
      totalQuota: form["totalQuota"] !== undefined ? Number(one(form, "totalQuota") || "0") || 0 : undefined,
    };
    const ok = await updateCredential(c.env, id, patch);
    if (ok) {
      // 换账号或换证书后，旧的 Certum 会话/卡片缓存必须立刻作废
      const impact = credentialCacheImpact(existing, patch);
      if (impact.session) await invalidateSessionFor(c.env, existing);
      if (impact.card) await c.env.CERTUM_KV.delete(`${CRED_CARD_PREFIX}${id}`);
    }
    return backWith(c, "/admin/credentials", ok ? "ok" : "error", ok ? tr(c)("msg.credUpdated", { name: existing.label }) : tr(c)("msg.notFoundCred"));
  } catch (error) {
    return backWith(c, "/admin/credentials", "error", localizeError(tr(c), error instanceof Error ? error.message : String(error)));
  }
});

secure.post("/credentials/:id/toggle", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);
  const enabled = one(form, "enabled") === "1";
  const ok = await setCredentialEnabled(c.env, c.req.param("id"), enabled);
  return backWith(c, "/admin/credentials", ok ? "ok" : "error", ok ? (enabled ? tr(c)("msg.credEnabled") : tr(c)("msg.credDisabled")) : tr(c)("msg.notFoundCred"));
});

secure.post("/credentials/:id/delete", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);
  const id = c.req.param("id");
  const cred = await getCredential(c.env, id);
  if (!cred) return backWith(c, "/admin/credentials", "error", tr(c)("msg.notFoundCred"));
  await detachCredentialFromUsers(c.env, id);
  await deleteCredential(c.env, id);
  return backWith(c, "/admin/credentials", "ok", tr(c)("msg.credDeleted", { name: cred.label }));
});

secure.post("/credentials/:id/login", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);
  const cred = await getCredential(c.env, c.req.param("id"));
  if (!cred) return backWith(c, "/admin/credentials", "error", tr(c)("msg.notFoundCred"));
  if (credentialKind(cred) !== "certum") {
    return backWith(c, "/admin/credentials", "error", tr(c)("msg.credOnlyCertum"));
  }

  try {
    const session = await getSessionFor(c.env, cred, { force: true });
    await getCardFor(c.env, cred);
    return backWith(c, "/admin/credentials", "ok", tr(c)("msg.credLoginOk", { email: session.email, expiry: new Date(session.expiresAt).toISOString() }));
  } catch (error) {
    cred.lastError = error instanceof Error ? error.message : String(error);
    await c.env.CERTUM_KV.put(`cred:${cred.id}`, JSON.stringify(cred));
    return backWith(c, "/admin/credentials", "error", tr(c)("msg.credLoginFail", { error: cred.lastError }));
  }
});

secure.post("/credentials/:id/certificate", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);
  const cred = await getCredential(c.env, c.req.param("id"));
  if (!cred) return backWith(c, "/admin/credentials", "error", tr(c)("msg.notFoundCred"));
  if (credentialKind(cred) !== "certum") {
    return backWith(c, "/admin/credentials", "error", tr(c)("msg.credOnlyCertum"));
  }

  try {
    const card = await refreshCardFor(c.env, cred);
    return backWith(c, "/admin/credentials", "ok", tr(c)("msg.certRefreshed", { serial: card.serial }));
  } catch (error) {
    const message = error instanceof CertumError ? error.message : String(error);
    return backWith(c, "/admin/credentials", "error", tr(c)("msg.certRefreshFail", { error: message }));
  }
});

/* ---------------------------------- Key ---------------------------------- */

secure.get("/keys", async (c) => {
  const [keys, users, credentials, revealed] = await Promise.all([
    listApiKeys(c.env),
    listUsers(c.env),
    listCredentials(c.env),
    consumeReveal(c),
  ]);
  const keyUsage: Record<string, number> = {};
  for (const key of keys) keyUsage[key.id] = await getDailyUsage(c.env, key.id);
  return c.html(
    adminKeysPage({
      ...pageContext(c),
      ...queryMessages(c),
      csrf: c.get("adminSession").csrf,
      keys: withRevealedKey(keys, revealed),
      keyUsage,
      users,
      credentials,
      revealedKey: revealed?.plaintext,
    }),
  );
});

secure.post("/keys", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);

  const backPath = one(form, "userId") ? `/admin/users/${one(form, "userId")}` : "/admin/keys";

  try {
    const credentialId = one(form, "credentialId");
    if (!credentialId) throw new Error(tr(c)("msg.pickCred"));
    const credential = await getCredential(c.env, credentialId);
    if (!credential) throw new Error(tr(c)("msg.notFoundCred"));

    const userId = one(form, "userId") || undefined;
    if (userId) {
      const owner = await getUser(c.env, userId);
      if (!owner) throw new Error(tr(c)("msg.notFoundUser"));
      if (!owner.credentialIds.includes(credentialId)) throw new Error(tr(c)("msg.ownerNoCred"));
    }

    const quota = Number(one(form, "dailyQuota") || "0");
    const totalQuota = Number(one(form, "totalQuota") || "0");
    const created = await createApiKey(c.env, {
      name: one(form, "name") || tr(c)("msg.untitled"),
      dailyQuota: Number.isFinite(quota) ? quota : 0,
      totalQuota: Number.isFinite(totalQuota) ? totalQuota : 0,
      createdBy: c.get("adminSession").id,
      userId,
      credentialId,
    });

    const revealId = crypto.randomUUID();
    await c.env.CERTUM_KV.put(`reveal:${revealId}`, JSON.stringify({ plaintext: created.plaintext, key: created.record }), {
      expirationTtl: 300,
    });
    return c.redirect(`${backPath}?reveal=${revealId}`);
  } catch (error) {
    return backWith(c, backPath, "error", localizeError(tr(c), error instanceof Error ? error.message : String(error)));
  }
});

secure.post("/keys/:id/toggle", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);
  const enabled = one(form, "enabled") === "1";
  const ok = await setApiKeyEnabled(c.env, c.req.param("id"), enabled);
  return backWith(c, "/admin/keys", ok ? "ok" : "error", ok ? (enabled ? tr(c)("msg.keyEnabled") : tr(c)("msg.keyDisabled")) : tr(c)("msg.notFoundKey"));
});

/** 编辑 Key：名称、限额、归属用户、绑定凭据；Key 明文不可改，只能换发 */
secure.post("/keys/:id/update", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);

  const id = c.req.param("id");
  const key = await findApiKeyById(c.env, id);
  if (!key) return backWith(c, "/admin/keys", "error", tr(c)("msg.notFoundKey"));

  // 从用户详情页提交的表单回到用户详情页
  const backTo = one(form, "backTo");
  const backPath = /^\/admin\/users\/[A-Za-z0-9_-]+$/.test(backTo) ? backTo : "/admin/keys";

  try {
    const credentialId = one(form, "credentialId") || key.credentialId;
    if (!(await getCredential(c.env, credentialId))) throw new Error(tr(c)("msg.notFoundCred"));

    const userId = one(form, "userId") || null;
    if (userId) {
      const owner = await getUser(c.env, userId);
      if (!owner) throw new Error(tr(c)("msg.notFoundUser"));
      if (!owner.credentialIds.includes(credentialId)) throw new Error(tr(c)("msg.ownerNoCred"));
    }

    const quota = Number(one(form, "dailyQuota") || "0");
    const totalQuota = Number(one(form, "totalQuota") || "0");
    // 换归属用户时旧明文必须立刻失效：否则上一个持有者还能继续签名、并把额度记到新账号头上
    const ownerChanged = userId !== (key.userId ?? null);
    const ok = await updateApiKey(c.env, id, {
      name: one(form, "name") || key.name,
      dailyQuota: Number.isFinite(quota) ? quota : 0,
      // 旧页面没有这个字段时保持原值，避免保存一次就把总限额清零
      totalQuota:
        form["totalQuota"] !== undefined ? (Number.isFinite(totalQuota) ? totalQuota : 0) : undefined,
      userId,
      credentialId,
    });
    if (!ok) return backWith(c, backPath, "error", tr(c)("msg.notFoundKey"));

    if (ownerChanged) {
      const rotated = await rotateApiKey(c.env, id);
      if (!rotated) return backWith(c, backPath, "error", tr(c)("msg.notFoundKey"));
      const revealId = crypto.randomUUID();
      await c.env.CERTUM_KV.put(
        `reveal:${revealId}`,
        JSON.stringify({ plaintext: rotated.plaintext, key: rotated.record }),
        { expirationTtl: 300 },
      );
      return c.redirect(
        `${backPath}?reveal=${revealId}&ok=${encodeURIComponent(tr(c)("msg.keyOwnerRotated"))}`,
      );
    }
    return backWith(c, backPath, "ok", tr(c)("msg.keyUpdated"));
  } catch (error) {
    return backWith(c, backPath, "error", localizeError(tr(c), error instanceof Error ? error.message : String(error)));
  }
});

secure.post("/keys/:id/delete", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);
  const ok = await deleteApiKey(c.env, c.req.param("id"));
  return backWith(c, "/admin/keys", ok ? "ok" : "error", ok ? tr(c)("msg.keyDeleted") : tr(c)("msg.notFoundKey"));
});

/* -------------------------------- 系统设置 -------------------------------- */

secure.get("/settings", async (c) => {
  const [settings, state, config] = await Promise.all([
    readSettings(c.env),
    adminAuthState(c.env),
    readConfig(c.env),
  ]);
  return c.html(
    adminSettingsPage({
      ...pageContext(c),
      ...queryMessages(c),
      csrf: c.get("adminSession").csrf,
      settings,
      // 密钥不回传给浏览器，页面只显示「已配置/未配置」
      config: { ...config, resendApiKey: "", turnstileSecretKey: "", scanApiKey: "" },
      hasResendApiKey: !!config.resendApiKey,
      hasTurnstileSecret: !!config.turnstileSecretKey,
      hasScanApiKey: !!config.scanApiKey,
      mailReady: (await mailConfigured(c.env)),
      adminUsername: state.account?.username,
    }),
  );
});

secure.post("/settings", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);

  const on = (name: string) => one(form, name) === "1";
  const fail = (message: string) => backWith(c, "/admin/settings", "error", message);
  const current = await readConfig(c.env);

  const publicBaseUrl = one(form, "publicBaseUrl");
  const certumApiBase = one(form, "certumApiBase");
  const tsaUpstream = one(form, "tsaUpstream");
  const scanBaseUrl = one(form, "scanBaseUrl");
  const urls: Array<[string, string]> = [
    [publicBaseUrl, tr(c)("settings.publicBaseUrl")],
    [certumApiBase, tr(c)("settings.certumApiBase")],
    [tsaUpstream, tr(c)("settings.tsaUpstream")],
    [scanBaseUrl, tr(c)("settings.scanBaseUrl")],
  ];
  for (const [value, label] of urls) {
    if (value && !/^https?:\/\/[^\s]+$/i.test(value)) return fail(tr(c)("settings.badUrl", { name: label }));
  }
  const certumChainPem = one(form, "certumChainPem");
  if (certumChainPem && !certumChainPem.includes("BEGIN CERTIFICATE")) return fail(tr(c)("settings.badPem"));

  // 验证码：新表单是「勾选框 + 类型单选」；captchaMode 只为兼容还开着旧设置页的浏览器
  const legacyMode = one(form, "captchaMode");
  const needsCaptcha = legacyMode ? legacyMode !== "off" : on("loginCaptcha");
  const useTurnstile = one(form, "captchaProvider") === "turnstile" || legacyMode === "turnstile";
  await writeSettings(c.env, {
    captchaMode: needsCaptcha ? (useTurnstile ? "turnstile" : "svg") : "off",
    registerEnabled: on("registerEnabled"),
    resetEnabled: on("resetEnabled"),
    emailCaptcha: on("emailCaptcha"),
  });
  const scanProviderRaw = one(form, "scanProvider");
  const scanProvider =
    scanProviderRaw === "metadefender" ? "metadefender" : scanProviderRaw === "virustotal" ? "virustotal" : undefined;
  const scanMaxRaw = one(form, "scanMaxUploadMb");
  const scanCacheRaw = one(form, "scanCacheMinutes");

  await writeConfig(c.env, {
    publicBaseUrl,
    certumApiBase,
    tsaUpstream,
    scanBaseUrl,
    ...(scanProvider ? { scanProvider } : {}),
    ...(scanMaxRaw ? { scanMaxUploadMb: Number(scanMaxRaw) } : {}),
    ...(scanCacheRaw ? { scanCacheMinutes: Number(scanCacheRaw) } : {}),
    resendFrom: one(form, "resendFrom"),
    turnstileSiteKey: one(form, "turnstileSiteKey"),
    certumChainPem,
    logSignatures: on("logSignatures"),
    ...(on("clearScanApiKey")
      ? { scanApiKey: "" }
      : one(form, "scanApiKey").trim()
        ? { scanApiKey: one(form, "scanApiKey").trim() }
        : {}),
    ...(on("clearResendApiKey")
      ? { resendApiKey: "" }
      : one(form, "resendApiKey").trim()
        ? { resendApiKey: one(form, "resendApiKey").trim() }
        : {}),
    ...(on("clearTurnstileSecret")
      ? { turnstileSecretKey: "" }
      : one(form, "turnstileSecretKey").trim()
        ? { turnstileSecretKey: one(form, "turnstileSecretKey").trim() }
        : {}),
  });
  return backWith(c, "/admin/settings", "ok", tr(c)("settings.saved"));
});

secure.post("/settings/password", async (c) => {
  const form = await readForm(c);
  if (!(await checkCsrf(c, form))) return csrfFail(c);

  const state = await adminAuthState(c.env);
  if (state.mode !== "account" || !state.account) {
    return backWith(c, "/admin/settings", "error", tr(c)("settings.passwordNotReady"));
  }

  const current = one(form, "current");
  const next = one(form, "next");
  const confirm = one(form, "confirm");

  if (!(await checkAdminCredentials(c.env, state.account.username, current))) {
    return backWith(c, "/admin/settings", "error", tr(c)("settings.passwordWrong"));
  }
  if (next.length < ADMIN_PASSWORD_MIN) {
    return backWith(c, "/admin/settings", "error", tr(c)("settings.passwordShort"));
  }
  if (next !== confirm) {
    return backWith(c, "/admin/settings", "error", tr(c)("settings.passwordMismatch"));
  }

  await setAdminPassword(c.env, next);
  // 旧会话全部作废，再给当前浏览器发一张新的，避免「改了密码但旧 cookie 还能用」
  await revokeAllAdminSessions(c.env);
  const { cookie } = await createAdminSession(c.env, TTL_MS);
  setCookie(c, ADMIN_COOKIE, cookie, {
    httpOnly: true,
    secure: isSecureRequest(c),
    sameSite: "Lax",
    path: "/",
    maxAge: Math.floor(TTL_MS / 1000),
  });
  return backWith(c, "/admin/settings", "ok", tr(c)("settings.passwordChanged"));
});

/* --------------------------------- 日志/API -------------------------------- */

secure.get("/logs", async (c) => {
  const [logs, users, credentials] = await Promise.all([
    readRecentLogs(c.env, 100),
    listUsers(c.env),
    listCredentials(c.env),
  ]);
  return c.html(
    adminLogsPage({
      ...pageContext(c),
      ...queryMessages(c),
      csrf: c.get("adminSession").csrf,
      logs,
      userName: new Map(users.map((user) => [user.id, user.email])),
      credName: new Map(credentials.map((cred) => [cred.id, cred.label])),
    }),
  );
});

secure.get("/api/stats", async (c) => {
  const [stats, keys, users, credentials] = await Promise.all([
    readStats(c.env, 7),
    listApiKeys(c.env),
    listUsers(c.env),
    listCredentials(c.env),
  ]);
  return c.json({
    ok: true,
    stats,
    counts: { users: users.length, credentials: credentials.length, keys: keys.length },
    keys: keys.map((key: ApiKeyRecord) => ({
      id: key.id,
      name: key.name,
      prefix: key.prefix,
      enabled: key.enabled,
      dailyQuota: key.dailyQuota,
      totalQuota: key.totalQuota ?? 0,
      totalSigns: key.totalSigns,
      lastUsedAt: key.lastUsedAt ?? null,
      userId: key.userId ?? null,
      credentialId: key.credentialId,
    })),
  });
});

admin.route("/admin", secure);
