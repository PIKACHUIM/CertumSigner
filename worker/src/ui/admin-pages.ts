/** 管理后台页面 */
import type { ApiKeyRecord, CredentialRecord, SignLogRecord, StatsBucket, UserRecord } from "../types";
import type { Translate } from "./i18n";
import type { Prefs } from "./prefs";
import {
  captchaField,
  detailModal,
  emptyRow,
  escapeHtml,
  fmtDateInput,
  fmtTime,
  formModal,
  loginShell,
  navIcon,
  pill,
  quotaBar,
  quotaUsageText,
  revealBanner,
  shell,
  statCard,
  type CaptchaView,
  type NavItem,
} from "./layout.ts";
import type { SystemSettings } from "../store/settings";
import type { RuntimeConfig } from "../store/config";
import { totalUsed } from "../lib/quota.ts";
import {
  credentialDirectUpload,
  credentialKind,
  credentialStrictSigning,
  credentialUsages,
} from "../store/credentials.ts";

export interface CredentialStatus {
  sessionExpiresAt?: number;
  cardSerial?: string;
  cardFingerprint1?: string;
}

const FORMAT_LABELS: Record<string, string> = {
  pe: "PE",
  jar: "JAR",
  apk: "APK",
  pdf: "PDF",
  ooxml: "Office",
  detached: "Detached",
  ko: "KO",
  efi: "EFI",
  sys: "SYS",
  cat: "CAT",
  rpm: "RPM",
  deb: "DEB",
  appimage: "AppImage",
  flatpak: "Flatpak",
};

function formatLabel(format?: string): string {
  if (!format) return "—";
  return FORMAT_LABELS[format] ?? format.toUpperCase();
}

function resultPill(log: SignLogRecord, t: Translate): string {
  if (log.ok) return pill(t("common.success"), "ok");
  const reason = log.error || t("common.failure");
  return `<span title="${escapeHtml(reason)}">${pill(t("common.failure"), "bad")}</span>`;
}

function credentialInfo(cred: CredentialRecord, t: Translate): { kindLabel: string; usageLabel: string } {
  const kind = credentialKind(cred);
  const usages = credentialUsages(cred);
  const kindLabel = t(`cred.kind.${kind}` as Parameters<Translate>[0]);
  const usageLabel = usages.length
    ? usages.map((item) => t(`cred.usage.${item}` as Parameters<Translate>[0])).join(" / ")
    : "—";
  return { kindLabel, usageLabel };
}

function certOptionsHtml(credentials: CredentialRecord[], selectedId: string, t: Translate): string {
  return credentials
    .map((cred) => {
      const info = credentialInfo(cred, t);
      return `<option value="${escapeHtml(cred.id)}"${cred.id === selectedId ? " selected" : ""}
        data-kind="${escapeHtml(info.kindLabel)}" data-usage="${escapeHtml(info.usageLabel)}">${escapeHtml(
          cred.label,
        )}${cred.email ? ` · ${escapeHtml(cred.email)}` : ""}</option>`;
    })
    .join("");
}

function certInfoBox(
  cred: CredentialRecord | undefined,
  t: Translate,
  title: string,
): string {
  const info = cred ? credentialInfo(cred, t) : { kindLabel: "—", usageLabel: "—" };
  return `<div class="field">
    <div class="field__label">${escapeHtml(title)}</div>
    <div class="cert-info__box" data-cert-info
      data-kind-title="${escapeHtml(t("cred.kind"))}" data-usage-title="${escapeHtml(t("cred.usage"))}">
      <div><b>${escapeHtml(t("cred.kind"))}：</b>${escapeHtml(info.kindLabel)}</div>
      <div><b>${escapeHtml(t("cred.usage"))}：</b>${escapeHtml(info.usageLabel)}</div>
    </div>
  </div>`;
}

export interface AdminNavData {
  csrf: string;
  notice?: string;
  error?: string;
  prefs: Prefs;
  t: Translate;
  /** 当前路径（含查询串），偏好切换后跳回这里 */
  self: string;
}

function nav(t: Translate): NavItem[] {
  return [
    { href: "/admin", label: t("nav.overview"), icon: navIcon("overview") },
    { href: "/admin/users", label: t("nav.users"), icon: navIcon("users") },
    { href: "/admin/credentials", label: t("nav.credentials"), icon: navIcon("credentials") },
    { href: "/admin/keys", label: t("nav.keys"), icon: navIcon("keys") },
    { href: "/admin/logs", label: t("nav.logs"), icon: navIcon("logs") },
    { href: "/admin/settings", label: t("nav.settings"), icon: navIcon("settings") },
  ];
}

function page(active: string, title: string, subtitle: string, data: AdminNavData, body: string): string {
  return shell({
    title,
    subtitle,
    active,
    self: data.self,
    nav: nav(data.t),
    csrf: data.csrf,
    userLabel: data.t("chrome.admin"),
    prefs: data.prefs,
    t: data.t,
    notice: data.notice,
    error: data.error,
    body,
  });
}

export function adminLoginPage(data: {
  prefs: Prefs;
  t: Translate;
  self: string;
  error?: string;
  notice?: string;
  captcha?: CaptchaView;
  /** KV 里存的是「用户名 + 密码」，登录页要显示用户名输入框 */
  useUsername?: boolean;
  username?: string;
}): string {
  const { t } = data;
  const show = escapeHtml(t("login.show"));
  const hide = escapeHtml(t("login.hide"));
  const usernameField = data.useUsername
    ? `<label class="auth__field">${escapeHtml(t("login.username"))}
      <input type="text" name="username" autocomplete="username" value="${escapeHtml(data.username ?? "")}" required autofocus>
    </label>`
    : "";
  return loginShell({
    title: t("login.adminTitle"),
    subtitle: t("login.adminSubtitle"),
    action: "/admin/login",
    prefs: data.prefs,
    t,
    self: data.self,
    error: data.error,
    notice: data.notice,
    captcha: data.captcha,
    body: `${usernameField}<label class="auth__field">${escapeHtml(t("login.password"))}
      <div class="auth__box">
        <input type="password" name="password" autocomplete="current-password" ${
          data.useUsername ? "" : "autofocus "
        }required>
        <button type="button" class="auth__peek" data-peek data-show="${show}" data-hide="${hide}">${show}</button>
      </div>
    </label>
    ${data.captcha ? captchaField(data.captcha, t) : ""}
    <button class="btn btn--primary auth__submit" type="submit">
      <span>${escapeHtml(t("login.submit"))}</span><span class="arrow">→</span>
    </button>
    <div class="auth__links"><span>${escapeHtml(t("login.toUser"))} <a href="/user/login">${escapeHtml(
      t("login.userLink"),
    )}</a></span><a href="/">${escapeHtml(t("login.backHome"))}</a></div>`,
  });
}

export function adminSetupPage(data: {
  prefs: Prefs;
  t: Translate;
  self: string;
  error?: string;
  username?: string;
}): string {
  const { t } = data;
  const show = escapeHtml(t("login.show"));
  const hide = escapeHtml(t("login.hide"));
  return loginShell({
    title: t("setup.title"),
    subtitle: t("setup.subtitle"),
    action: "/admin/setup",
    prefs: data.prefs,
    t,
    self: data.self,
    error: data.error,
    body: `<label class="auth__field">${escapeHtml(t("setup.username"))}
      <input type="text" name="username" autocomplete="username" value="${escapeHtml(
        data.username ?? "admin",
      )}" minlength="3" maxlength="32" required autofocus>
    </label>
    <label class="auth__field">${escapeHtml(t("setup.password"))}
      <div class="auth__box">
        <input type="password" name="password" autocomplete="new-password" minlength="10" required>
        <button type="button" class="auth__peek" data-peek data-show="${show}" data-hide="${hide}">${show}</button>
      </div>
    </label>
    <label class="auth__field">${escapeHtml(t("setup.confirm"))}
      <div class="auth__box">
        <input type="password" name="confirm" autocomplete="new-password" minlength="10" required>
        <button type="button" class="auth__peek" data-peek data-show="${show}" data-hide="${hide}">${show}</button>
      </div>
    </label>
    <p class="small muted" style="margin:0">${escapeHtml(t("setup.hint"))}</p>
    <button class="btn btn--primary auth__submit" type="submit">
      <span>${escapeHtml(t("setup.submit"))}</span><span class="arrow">→</span>
    </button>
    <div class="auth__links"><span>${escapeHtml(t("setup.retryHint"))}</span><a href="/">${escapeHtml(
      t("login.backHome"),
    )}</a></div>`,
  });
}

/* -------------------------------- 概览 ---------------------------------- */

export interface DashboardData extends AdminNavData {
  users: UserRecord[];
  credentials: CredentialRecord[];
  keys: ApiKeyRecord[];
  statuses: Record<string, CredentialStatus>;
  stats: { total: StatsBucket; today: StatsBucket };
  logs: SignLogRecord[];
  userName: Map<string, string>;
  credName: Map<string, string>;
}

export function adminDashboardPage(data: DashboardData): string {
  const { t } = data;
  const enabledCreds = data.credentials.filter((item) => item.enabled).length;
  const enabledUsers = data.users.filter((item) => item.enabled).length;
  const enabledKeys = data.keys.filter((item) => item.enabled).length;

  const credentialRows = data.credentials
    .map((cred) => {
      const status = data.statuses[cred.id] ?? {};
      return `<tr>
        <td><strong>${escapeHtml(cred.label)}</strong><div class="small muted hide-xs">${escapeHtml(cred.email)}</div></td>
        <td>${cred.enabled ? pill(t("common.enabled"), "ok") : pill(t("common.disabled"), "bad")}</td>
        <td class="small mono hide-xs">${
          cred.certificateSha1 ? escapeHtml(cred.certificateSha1.slice(0, 16) + "…") : escapeHtml(t("cred.firstCard"))
        }</td>
        <td class="small">${
          status.sessionExpiresAt ? fmtTime(status.sessionExpiresAt) : `<span class="muted">${escapeHtml(t("cred.notLoggedIn"))}</span>`
        }</td>
        <td class="small mono hide-xs">${status.cardSerial ? escapeHtml(status.cardSerial) : "—"}</td>
      </tr>`;
    })
    .join("");

  const recent = data.logs.slice(0, 8);
  const logRows = recent
    .map((log) => {
      const id = logDialogId(log);
      return `<tr>
        <td class="small">${fmtTime(log.at)}</td>
        <td class="small hide-xs">${escapeHtml(log.keyName)}</td>
        <td class="small">${
          log.userId ? escapeHtml(data.userName.get(log.userId) ?? t("keys.deletedUser")) : escapeHtml(t("common.platform"))
        }</td>
        <td class="small hide-xs">${log.algorithm.toUpperCase()} × ${log.count}</td>
        <td>${resultPill(log, t)}</td>
        <td class="small muted hide-xs">${log.durationMs} ms</td>
        <td><div class="row"><button class="btn btn--sm btn--ghost" type="button" data-open="${id}">${escapeHtml(
          t("common.detail"),
        )}</button></div></td>
      </tr>`;
    })
    .join("");

  return page(
    "/admin",
    t("overview.title"),
    t("overview.subtitle"),
    data,
    `<div class="grid cols-4" style="margin-bottom:16px">
      ${statCard(
        t("overview.todayRequests"),
        data.stats.today.requests,
        t("overview.okFail", { ok: data.stats.today.ok, fail: data.stats.today.fail }),
      )}
      ${statCard(t("overview.todaySignatures"), data.stats.today.signatures, t("overview.cloudSigns"))}
      ${statCard(
        t("overview.users"),
        `${enabledUsers}/${data.users.length}`,
        t("overview.onOff", { on: enabledUsers, total: data.users.length }),
      )}
      ${statCard(
        t("overview.keys"),
        `${enabledKeys}/${data.keys.length}`,
        t("overview.onOff", { on: enabledKeys, total: data.keys.length }),
      )}
    </div>
    <div class="grid cols-2">
      <div class="card">
        <h2>${escapeHtml(t("overview.credentialCard"))} <span class="pill pill--muted">${enabledCreds}/${data.credentials.length}</span></h2>
        <p class="hint">${escapeHtml(t("overview.credentialHint"))}</p>
        <div class="table-wrap">
          <table class="table">
            <thead><tr><th>${escapeHtml(t("cred.label"))}</th><th>${escapeHtml(t("common.status"))}</th><th class="hide-xs">${escapeHtml(t("cred.certSha1"))}</th><th>${escapeHtml(t("cred.session"))}</th><th class="hide-xs">${escapeHtml(t("cred.card"))}</th></tr></thead>
            <tbody>${credentialRows || emptyRow(5, t("overview.noCred"))}</tbody>
          </table>
        </div>
      </div>
      <div class="card">
        <h2>${escapeHtml(t("overview.recentSigns"))}</h2>
        <p class="hint">${escapeHtml(t("overview.recentHint"))}</p>
        <div class="table-wrap">
          <table class="table">
            <thead><tr><th>${escapeHtml(t("logs.time"))}</th><th class="hide-xs">Key</th><th>${escapeHtml(
              t("logs.user"),
            )}</th><th class="hide-xs">${escapeHtml(t("logs.algorithm"))}</th><th>${escapeHtml(t("logs.result"))}</th><th class="hide-xs">${escapeHtml(t("logs.duration"))}</th><th></th></tr></thead>
            <tbody>${logRows || emptyRow(7, t("logs.empty"))}</tbody>
          </table>
        </div>
        <div class="row row--end" style="margin-top:12px">
          <a class="btn btn--ghost btn--sm" href="/admin/logs">${escapeHtml(t("overview.viewAll"))}</a>
          <a class="btn btn--ghost btn--sm" href="/admin/users">${escapeHtml(t("overview.manageUsers"))}</a>
        </div>
      </div>
    </div>
    ${recent.map((log) => logDetailDialog(log, data)).join("")}`,
  );
}

/* -------------------------------- 用户 ---------------------------------- */

export interface UsersPageData extends AdminNavData {
  users: UserRecord[];
  credentials: CredentialRecord[];
  keyCounts: Record<string, number>;
  /** 每个用户的今日 / 累计已用签名数 */
  userUsage?: Record<string, { daily: number; total: number }>;
}

function credentialChecks(credentials: CredentialRecord[], selected: string[], t: Translate): string {
  return credentials
    .map(
      (cred) => `<label><input type="checkbox" name="credentialIds" value="${escapeHtml(cred.id)}" ${
        selected.includes(cred.id) ? "checked" : ""
      }> ${escapeHtml(cred.label)} <span class="muted small">${escapeHtml(cred.email)}</span></label>`,
    )
    .join("");
}

export function adminUsersPage(data: UsersPageData): string {
  const { t } = data;
  const rows = data.users
    .map((user) => {
      const expired = !!user.expiresAt && user.expiresAt <= Date.now();
      const status = !user.enabled
        ? pill(t("common.disabled"), "bad")
        : expired
          ? pill(t("common.expired"), "warn")
          : pill(t("common.normal"), "ok");
      return `<tr>
        <td><strong>${escapeHtml(user.email)}</strong><div class="small muted mono hide-xs">${escapeHtml(user.id)}</div></td>
        <td>${status}</td>
        <td class="small">${user.expiresAt ? fmtTime(user.expiresAt) : escapeHtml(t("common.forever"))}</td>
        <td class="small hide-xs">${escapeHtml(t("common.items", { n: user.credentialIds.length }))}</td>
        <td class="small"><div class="quota-stack">
          ${quotaBar(data.userUsage?.[user.id]?.daily ?? 0, user.dailyQuota, t, t("common.daily"))}
          ${quotaBar(data.userUsage?.[user.id]?.total ?? 0, user.totalQuota ?? 0, t, t("common.total"))}
        </div></td>
        <td class="small">${data.keyCounts[user.id] ?? 0}</td>
        <td class="small muted hide-xs">${user.lastLoginAt ? fmtTime(user.lastLoginAt) : escapeHtml(t("common.never"))}</td>
        <td><div class="actions-inline">
          <a class="btn btn--sm" href="/admin/users/${escapeHtml(user.id)}">${escapeHtml(t("common.edit"))}</a>
          <form class="inline" method="post" action="/admin/users/${escapeHtml(user.id)}/toggle">
            <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
            <input type="hidden" name="enabled" value="${user.enabled ? "0" : "1"}">
            <button class="btn btn--sm btn--ghost" type="submit">${escapeHtml(
              user.enabled ? t("common.disable") : t("common.enable"),
            )}</button>
          </form>
        </div></td>
      </tr>`;
    })
    .join("");

  const dialog = formModal({
    id: "dlg-user-new",
    title: t("users.new"),
    hint: t("users.hint"),
    action: "/admin/users",
    csrf: data.csrf,
    submit: t("users.create"),
    cancel: t("common.cancel"),
    body: `<div class="form-grid">
      <label class="field wide">${escapeHtml(t("users.email"))}
        <input type="email" name="email" autocomplete="off" placeholder="user@example.com" required>
      </label>
      <label class="field">${escapeHtml(t("users.password"))}
        <input type="password" name="password" autocomplete="new-password" required>
      </label>
      <label class="field">${escapeHtml(t("users.expiresField"))}
        <input type="datetime-local" name="expiresAt">
      </label>
      <label class="field">${escapeHtml(t("users.quotaField"))}
        <input type="number" name="dailyQuota" min="0" value="0">
      </label>
      <label class="field">${escapeHtml(t("users.totalQuotaField"))}
        <input type="number" name="totalQuota" min="0" value="0">
      </label>
      <div class="field wide">${escapeHtml(t("users.assign"))}
        <div class="checks">${credentialChecks(data.credentials, [], t) || `<span class="small muted">${escapeHtml(
          t("users.noCredits"),
        )}</span>`}</div>
      </div>
    </div>`,
  });

  return page(
    "/admin/users",
    t("users.title"),
    t("users.subtitle"),
    data,
    `<div class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:6px">
        <h2 style="margin:0">${escapeHtml(t("users.list"))}</h2>
        <button class="btn btn--primary btn--sm" type="button" data-open="dlg-user-new">＋ ${escapeHtml(
          t("users.new"),
        )}</button>
      </div>
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>${escapeHtml(t("users.user"))}</th><th>${escapeHtml(t("common.status"))}</th><th>${escapeHtml(
            t("users.expires"),
          )}</th><th class="hide-xs">${escapeHtml(t("users.certs"))}</th><th class="hide-xs">${escapeHtml(t("users.quota"))}</th><th>${escapeHtml(
            t("users.keys"),
          )}</th><th class="hide-xs">${escapeHtml(t("users.lastLogin"))}</th><th></th></tr></thead>
          <tbody>${rows || emptyRow(8, t("users.empty"))}</tbody>
        </table>
      </div>
    </div>
    ${dialog}`,
  );
}

export interface UserDetailData extends AdminNavData {
  user: UserRecord;
  credentials: CredentialRecord[];
  keys: ApiKeyRecord[];
  /** 该用户今日已用签名数（所有 Key 合计） */
  userDailyUsed?: number;
  /** 每把 Key 今日已用签名数 */
  keyUsage?: Record<string, number>;
  stats: { total: StatsBucket };
  revealedKey?: string;
}

export function adminUserPage(data: UserDetailData): string {
  const { t, user } = data;
  const expired = !!user.expiresAt && user.expiresAt <= Date.now();
  const usedTotal = totalUsed(
    data.keys.map((key) => key.totalSigns),
    user.totalUsedBase ?? 0,
  );
  const totalQuota = user.totalQuota ?? 0;

  const keyRows = data.keys
    .map(
      (key) => {
        const revoked = !user.credentialIds.includes(key.credentialId);
        const revokedPill = revoked
          ? ` <span title="${escapeHtml(t("keys.credRevokedHint"))}">${pill(t("keys.credRevoked"), "warn")}</span>`
          : "";
        return `<tr>
        <td><strong>${escapeHtml(key.name)}</strong><div class="small muted mono">${escapeHtml(key.prefix)}…</div></td>
        <td>${key.enabled ? pill(t("common.enabled"), "ok") : pill(t("common.disabled"), "bad")}${revokedPill}</td>
        <td class="small"><div class="quota-stack">
          ${quotaBar(data.keyUsage?.[key.id] ?? 0, key.dailyQuota, t, t("common.daily"))}
          ${quotaBar(key.totalSigns, key.totalQuota ?? 0, t, t("common.total"))}
        </div></td>
        <td class="small muted nowrap">${key.lastUsedAt ? fmtTime(key.lastUsedAt) : escapeHtml(t("common.never"))}</td>
        <td><div class="actions-inline">
          <button class="btn btn--sm" type="button" data-open="keyedit-${escapeHtml(key.id)}">${escapeHtml(
            t("keys.edit"),
          )}</button>
          <form class="inline" method="post" action="/admin/keys/${escapeHtml(key.id)}/toggle">
            <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
            <input type="hidden" name="enabled" value="${key.enabled ? "0" : "1"}">
            <button class="btn btn--sm btn--ghost" type="submit">${escapeHtml(
              key.enabled ? t("common.disable") : t("common.enable"),
            )}</button>
          </form>
          <form class="inline" method="post" action="/admin/keys/${escapeHtml(key.id)}/delete"
            onsubmit="return confirm('${escapeHtml(t("confirm.deleteKey"))}')">
            <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
            <button class="btn btn--sm btn--danger" type="submit">${escapeHtml(t("common.delete"))}</button>
          </form>
        </div></td>
      </tr>`;
      },
    )
    .join("");

  const assigned = data.credentials.filter((cred) => user.credentialIds.includes(cred.id));
  const credentialOptions = assigned
    .map((cred) => {
      const info = credentialInfo(cred, t);
      return `<option value="${escapeHtml(cred.id)}" data-kind="${escapeHtml(info.kindLabel)}" data-usage="${escapeHtml(
        info.usageLabel,
      )}">${escapeHtml(cred.label)}${cred.email ? ` · ${escapeHtml(cred.email)}` : ""}</option>`;
    })
    .join("");

  const editDialog = formModal({
    id: "dlg-user-edit",
    title: t("users.editUser"),
    action: `/admin/users/${user.id}/update`,
    csrf: data.csrf,
    submit: t("common.save"),
    cancel: t("common.cancel"),
    body: `<div class="form-grid">
      <label class="field wide">${escapeHtml(t("users.email"))}
        <input type="email" name="email" autocomplete="off" value="${escapeHtml(user.email)}" required>
      </label>
      <label class="field wide">${escapeHtml(t("users.expiresField"))}
        <input type="datetime-local" name="expiresAt" value="${fmtDateInput(user.expiresAt)}">
      </label>
      <label class="field wide">${escapeHtml(t("users.quotaField"))}
        <input type="number" name="dailyQuota" min="0" value="${user.dailyQuota}">
      </label>
      <label class="field wide">${escapeHtml(t("users.totalQuotaField"))}
        <input type="number" name="totalQuota" min="0" value="${totalQuota}">
        <span class="small muted">${escapeHtml(t("users.usedTotal", { n: usedTotal }))} · ${escapeHtml(
          t("users.totalQuotaHint"),
        )}</span>
      </label>
      <label class="field wide">${escapeHtml(t("users.resetPassword"))}
        <input type="password" name="password" autocomplete="new-password" placeholder="${escapeHtml(
          t("users.resetHint"),
        )}">
      </label>
      <div class="field wide">${escapeHtml(t("users.assign"))}
        <div class="checks">${credentialChecks(data.credentials, user.credentialIds, t) || `<span class="small muted">${escapeHtml(
          t("cred.empty"),
        )}</span>`}</div>
      </div>
    </div>`,
  });

  const keyDialog = formModal({
    id: "dlg-key-new",
    title: t("users.createFor"),
    action: "/admin/keys",
    csrf: data.csrf,
    submit: t("keys.create"),
    cancel: t("common.cancel"),
    body: `<input type="hidden" name="userId" value="${escapeHtml(user.id)}">
      <div class="form-grid">
        <label class="field">${escapeHtml(t("keys.name"))}<input type="text" name="name" placeholder="CI" required></label>
        <label class="field">${escapeHtml(t("keys.quota"))}<input type="number" name="dailyQuota" min="0" value="0"></label>
        <label class="field">${escapeHtml(t("keys.totalQuota"))}<input type="number" name="totalQuota" min="0" value="0"></label>
        <label class="field">${escapeHtml(t("keys.cert"))}
          <select name="credentialId" data-cert-select required>${
            credentialOptions || `<option value="">${escapeHtml(t("users.noCredits"))}</option>`
          }</select>
        </label>
        ${certInfoBox(assigned[0], t, t("keys.certInfo"))}
      </div>`,
  });

  const keyEditDialogs = data.keys
    .map((key) => {
      const certOptions = certOptionsHtml(assigned, key.credentialId, t);
      const current = assigned.find((cred) => cred.id === key.credentialId);
      return formModal({
        id: `keyedit-${key.id}`,
        title: t("keys.editTitle"),
        // 证书已撤销时，下拉里只剩还分配着的证书，先提醒一句，别让人以为保存一下就能恢复
        hint: user.credentialIds.includes(key.credentialId)
          ? t("keys.editHint")
          : `${t("keys.editHint")} ${t("keys.credRevokedHint")}`,
        action: `/admin/keys/${key.id}/update`,
        csrf: data.csrf,
        submit: t("common.save"),
        cancel: t("common.cancel"),
        body: `<input type="hidden" name="backTo" value="/admin/users/${escapeHtml(user.id)}">
          <input type="hidden" name="userId" value="${escapeHtml(user.id)}">
          <div class="form-grid">
            <label class="field wide">${escapeHtml(t("keys.prefix"))}
              <input type="text" value="${escapeHtml(key.prefix)}…" readonly>
            </label>
            <label class="field">${escapeHtml(t("keys.name"))}
              <input type="text" name="name" value="${escapeHtml(key.name)}" maxlength="64" required>
            </label>
            <label class="field">${escapeHtml(t("keys.owner"))}
              <input type="text" value="${escapeHtml(user.email)}" readonly>
            </label>
            <label class="field">${escapeHtml(t("keys.quota"))}
              <input type="number" name="dailyQuota" min="0" value="${key.dailyQuota}">
            </label>
            <label class="field">${escapeHtml(t("keys.totalQuota"))}
              <input type="number" name="totalQuota" min="0" value="${key.totalQuota ?? 0}">
            </label>
            <label class="field">${escapeHtml(t("keys.cert"))}
              <select name="credentialId" data-cert-select required>${
                certOptions || `<option value="">${escapeHtml(t("users.noCredits"))}</option>`
              }</select>
            </label>
            ${certInfoBox(current, t, t("keys.certInfo"))}
          </div>`,
      });
    })
    .join("");

  return page(
    "/admin/users",
    t("users.detailTitle", { name: user.email }),
    t("users.detailSubtitle"),
    data,
    `${data.revealedKey ? revealBanner(data.revealedKey, t) : ""}
    <div class="card" style="margin-bottom:16px">
      <div class="row" style="justify-content:space-between;margin-bottom:14px">
        <h2 style="margin:0">${escapeHtml(t("users.basic"))}</h2>
        <button class="btn btn--sm" type="button" data-open="dlg-user-edit">${escapeHtml(t("users.editUser"))}</button>
      </div>
      <div class="info-grid">
        <div class="info-item"><span class="k">${escapeHtml(t("users.userId"))}</span><span class="v mono">${escapeHtml(user.id)}</span></div>
        <div class="info-item"><span class="k">${escapeHtml(t("users.email"))}</span><span class="v">${escapeHtml(user.email)} ${
          user.emailVerified ? pill(t("users.emailVerified"), "ok") : pill(t("users.emailUnverified"), "warn")
        }</span></div>
        <div class="info-item"><span class="k">${escapeHtml(t("common.status"))}</span><span class="v">${
          !user.enabled
            ? pill(t("common.disabled"), "bad")
            : expired
              ? pill(t("common.expired"), "warn")
              : pill(t("common.normal"), "ok")
        }</span></div>
        <div class="info-item"><span class="k">${escapeHtml(t("users.expires"))}</span><span class="v">${
          user.expiresAt ? fmtTime(user.expiresAt) : escapeHtml(t("common.forever"))
        }</span></div>
        <div class="info-item"><span class="k">${escapeHtml(t("users.createdAt"))}</span><span class="v">${fmtTime(user.createdAt)}</span></div>
        <div class="info-item"><span class="k">${escapeHtml(t("users.lastLogin"))}</span><span class="v">${
          user.lastLoginAt ? fmtTime(user.lastLoginAt) : escapeHtml(t("common.never"))
        }</span></div>
        <div class="info-item"><span class="k">${escapeHtml(t("users.totalCalls"))}</span><span class="v">${escapeHtml(
          t("common.count", { n: data.stats.total.requests }),
        )}</span></div>
        <div class="info-item"><span class="k">${escapeHtml(t("users.quota"))}</span><span class="v"><div class="quota-stack">
          ${quotaBar(data.userDailyUsed ?? 0, user.dailyQuota, t, t("common.daily"))}
          ${quotaBar(usedTotal, totalQuota, t, t("common.total"))}
        </div></span></div>
        <div class="info-item"><span class="k">${escapeHtml(t("users.certs"))}</span><span class="v">${
          assigned.length
            ? assigned.map((cred) => escapeHtml(cred.label)).join("、")
            : `<span class="muted">${escapeHtml(t("users.noCredits"))}</span>`
        }</span></div>
      </div>
      <div class="row" style="margin-top:16px">
        <form class="inline" method="post" action="/admin/users/${escapeHtml(user.id)}/reset-total"
          onsubmit="return confirm('${escapeHtml(t("confirm.resetTotal"))}')">
          <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
          <button class="btn btn--sm btn--ghost" type="submit">${escapeHtml(t("users.resetTotal"))}</button>
        </form>
        <form class="inline" method="post" action="/admin/users/${escapeHtml(user.id)}/toggle">
          <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
          <input type="hidden" name="enabled" value="${user.enabled ? "0" : "1"}">
          <button class="btn btn--sm" type="submit">${escapeHtml(
            user.enabled ? t("users.toggleOff") : t("users.toggleOn"),
          )}</button>
        </form>
        <form class="inline" method="post" action="/admin/users/${escapeHtml(user.id)}/delete"
          onsubmit="return confirm('${escapeHtml(t("confirm.deleteUser"))}')">
          <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
          <button class="btn btn--sm btn--danger" type="submit">${escapeHtml(t("users.deleteUser"))}</button>
        </form>
      </div>
    </div>

    <div class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:10px">
        <h2 style="margin:0">${escapeHtml(t("users.theirKeys"))}</h2>
        <button class="btn btn--primary btn--sm" type="button" data-open="dlg-key-new">＋ ${escapeHtml(
          t("users.createFor"),
        )}</button>
      </div>
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>${escapeHtml(t("keys.name"))}</th><th>${escapeHtml(t("common.status"))}</th><th>${escapeHtml(
            t("users.quota"),
          )}</th><th>${escapeHtml(t("users.lastUsed"))}</th><th></th></tr></thead>
          <tbody>${keyRows || emptyRow(5, t("users.noKeys"))}</tbody>
        </table>
      </div>
    </div>
    ${editDialog}${keyDialog}${keyEditDialogs}`,
  );
}

/* -------------------------------- 凭据 ---------------------------------- */

export interface CredentialsPageData extends AdminNavData {
  credentials: CredentialRecord[];
  statuses: Record<string, CredentialStatus>;
  /** 每套凭据的每日 / 累计已用签名数 */
  credUsage?: Record<string, { daily: number; total: number }>;
}

export function adminCredentialsPage(data: CredentialsPageData): string {
  const { t } = data;

  const rows = data.credentials
    .map((cred) => {
      const status = data.statuses[cred.id] ?? {};
      const kind = cred.kind ?? "certum";
      const usages = credentialUsages(cred);
      const isCertum = kind === "certum";
      const scanMode = cred.scanMode ?? "off";
      const scanText =
        scanMode === "off"
          ? t("cred.scanOff")
          : `${t(scanMode === "auto" ? "cred.scanAuto" : "cred.scanManual")} · ${t("cred.scanMaxRiskShort", {
              n: cred.scanMaxRisk ?? 0,
            })}`;
      const kindLabel = t(`cred.kind.${kind}` as Parameters<Translate>[0]);
      const usageLabel = usages
        .map((item) => t(`cred.usage.${item}` as Parameters<Translate>[0]))
        .join(" / ");
      const strictMode = credentialStrictSigning(cred);
      const directMode = credentialDirectUpload(cred);
      const modeLabel = strictMode
        ? t("cred.strictShort")
        : directMode
          ? t("cred.directShort")
          : t("cred.nonStrictShort");
      let detail = "";
      if (kind === "proxy") {
        detail = `${t("cred.proxyTarget")}: ${cred.proxyUrl ?? ""} · SHA-256 ${(cred.proxyCertificateSha256 ?? "").slice(0, 16)}…`;
      } else if (kind === "openpgp") {
        detail = t("cred.openpgpKey");
      } else if (kind === "x509") {
        detail = t("cred.x509CertLabel");
      }
      const certCell = isCertum
        ? cred.certificateSha1
          ? `<span title="${escapeHtml(cred.certificateSha1)}">${escapeHtml(cred.certificateSha1.slice(0, 12))}…</span>`
          : `<span class="muted">${escapeHtml(t("cred.firstCard"))}</span>`
        : `<span class="muted">—</span>`;
      const usageStats = data.credUsage?.[cred.id] ?? { daily: 0, total: 0 };
      const sessionCell = !isCertum
        ? `<span class="muted">${escapeHtml(t("cred.noSession"))}</span>`
        : status.sessionExpiresAt
          ? fmtTime(status.sessionExpiresAt)
          : `<span class="muted">${escapeHtml(t("cred.notLoggedIn"))}</span>`;
      return `<tr>
        <td><strong>${escapeHtml(cred.label)}</strong>${cred.email ? `<div class="small muted">${escapeHtml(cred.email)}</div>` : ""}
          <div class="badge-row">${pill(kindLabel, "muted")} ${pill(usageLabel, "muted")} ${pill(modeLabel, strictMode ? "ok" : "muted")}</div>
          ${detail ? `<div class="small muted">${escapeHtml(detail)}</div>` : ""}
          <div class="small">${scanMode === "off" ? `<span class="muted">${escapeHtml(scanText)}</span>` : pill(scanText, "muted")}</div>
          ${cred.lastError ? `<div class="small" style="color:var(--bad)">${escapeHtml(cred.lastError.slice(0, 90))}</div>` : ""}</td>
        <td class="small mono hide-xs nowrap">${certCell}</td>
        <td>${cred.enabled ? pill(t("common.enabled"), "ok") : pill(t("common.disabled"), "bad")}</td>
        <td class="small"><div class="quota-stack">
          ${quotaBar(usageStats.daily, cred.dailyQuota ?? 0, t, t("common.daily"))}
          ${quotaBar(usageStats.total, cred.totalQuota ?? 0, t, t("common.total"))}
        </div></td>
        <td class="small"><div class="cell-stack">
          <span class="nowrap">${sessionCell}</span>
          <span class="mono muted nowrap">${status.cardSerial ? escapeHtml(status.cardSerial) : "—"}</span>
        </div></td>
        <td><div class="actions-inline">
          <button class="btn btn--sm" type="button" data-open="dlg-cred-${escapeHtml(cred.id)}">${escapeHtml(
            t("common.edit"),
          )}</button>
          ${
            isCertum
              ? `<form class="inline" method="post" action="/admin/credentials/${escapeHtml(cred.id)}/login">
            <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
            <button class="btn btn--sm btn--ghost" type="submit">${escapeHtml(t("cred.testLogin"))}</button>
          </form>
          <form class="inline" method="post" action="/admin/credentials/${escapeHtml(cred.id)}/certificate">
            <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
            <button class="btn btn--sm btn--ghost" type="submit">${escapeHtml(t("cred.refreshCert"))}</button>
          </form>`
              : ""
          }
          <form class="inline" method="post" action="/admin/credentials/${escapeHtml(cred.id)}/toggle">
            <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
            <input type="hidden" name="enabled" value="${cred.enabled ? "0" : "1"}">
            <button class="btn btn--sm btn--ghost" type="submit">${escapeHtml(
              cred.enabled ? t("common.disable") : t("common.enable"),
            )}</button>
          </form>
          <form class="inline" method="post" action="/admin/credentials/${escapeHtml(cred.id)}/delete"
            onsubmit="return confirm('${escapeHtml(t("confirm.deleteCredential"))}')">
            <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
            <button class="btn btn--sm btn--danger" type="submit">${escapeHtml(t("common.delete"))}</button>
          </form>
        </div></td>
      </tr>`;
    })
    .join("");

  const kindOption = (value: string, selected: string) =>
    `<option value="${value}"${value === selected ? " selected" : ""}>${escapeHtml(
      t(`cred.kind.${value}` as Parameters<Translate>[0]),
    )}</option>`;
  const usageChecks = (selected: string[]) =>
    ["code", "document", "digest", "kernel"]
      .map(
        (value) =>
          `<label><input type="checkbox" name="usages" value="${value}" ${
            selected.includes(value) ? "checked" : ""
          }> ${escapeHtml(t(`cred.usage.${value}` as Parameters<Translate>[0]))}</label>`,
      )
      .join("");

  /** 凭据弹窗统一字段：标题 + 说明气泡 + 控件，避免大段说明文字把网格撑歪 */
  const field = (
    prefix: string,
    name: string,
    label: string,
    control: string,
    options: { hint?: string; wide?: boolean; kind?: string } = {},
  ): string => {
    const id = `${prefix}-${name}`;
    const kindAttr = options.kind ? ` data-kind="${options.kind}"` : "";
    return `<div class="field${options.wide ? " wide" : ""}"${kindAttr}>
      <div class="field__label"><label for="${escapeHtml(id)}">${escapeHtml(label)}</label>${
        options.hint ? hintTip(t, options.hint) : ""
      }</div>
      ${control.replaceAll("__ID__", escapeHtml(id))}
    </div>`;
  };

  const signingModeField = (strict: boolean, direct: boolean) => `<div class="field wide">
    <div class="field__label"><span>${escapeHtml(t("cred.signingMode"))}</span></div>
    <div class="toggle-grid">
      ${toggle(t, "strictSigning", t("cred.strictSigning"), t("cred.strictSigningHint"), strict)}
      ${toggle(t, "directUpload", t("cred.directUpload"), t("cred.directUploadHint"), direct)}
    </div>
  </div>`;

  const scanFields = (prefix: string, mode: string, risk: number) => `
    ${field(
      prefix,
      "scanMode",
      t("cred.scanMode"),
      `<select id="__ID__" name="scanMode">
        <option value="off" ${mode === "off" ? "selected" : ""}>${escapeHtml(t("cred.scanOff"))}</option>
        <option value="manual" ${mode === "manual" ? "selected" : ""}>${escapeHtml(t("cred.scanManual"))}</option>
        <option value="auto" ${mode === "auto" ? "selected" : ""}>${escapeHtml(t("cred.scanAuto"))}</option>
      </select>`,
      { hint: t("cred.scanModeHint") },
    )}
    ${field(
      prefix,
      "scanMaxRisk",
      t("cred.scanMaxRisk"),
      `<input id="__ID__" type="number" name="scanMaxRisk" min="0" max="100" step="1" value="${risk}">`,
      { hint: t("cred.scanMaxRiskHint") },
    )}`;

  const createDialog = formModal({
    id: "dlg-cred-new",
    title: t("cred.new"),
    hint: t("cred.kindHint"),
    action: "/admin/credentials",
    csrf: data.csrf,
    submit: t("common.save"),
    cancel: t("common.cancel"),
    wide: true,
    body: `<div class="form-grid">
      <input type="hidden" name="signingModeForm" value="1">
      ${field("cred-new", "label", t("cred.labelField"), `<input id="__ID__" type="text" name="label" placeholder="prod">`)}
      ${field(
        "cred-new",
        "kind",
        t("cred.kind"),
        `<select id="__ID__" name="kind" data-kind-select>${kindOption("certum", "certum")}${kindOption(
          "x509",
          "x509",
        )}${kindOption("openpgp", "openpgp")}${kindOption("proxy", "proxy")}</select>`,
      )}
      ${field(
        "cred-new",
        "usages",
        t("cred.usage"),
        `<input type="hidden" name="usagesForm" value="1"><div class="checks checks--cols">${usageChecks(["code"])}</div>`,
        { wide: true },
      )}
      ${field("cred-new", "dailyQuota", t("cred.dailyQuotaField"), `<input id="__ID__" type="number" name="dailyQuota" min="0" value="0">`)}
      ${field("cred-new", "totalQuota", t("cred.totalQuotaField"), `<input id="__ID__" type="number" name="totalQuota" min="0" value="0">`)}
      ${field("cred-new", "email", t("cred.email"), `<input id="__ID__" type="text" name="email" placeholder="you@example.com">`, { kind: "certum" })}
      ${field(
        "cred-new",
        "certificateSha1",
        t("cred.sha1Field"),
        `<input id="__ID__" type="text" name="certificateSha1" placeholder="${escapeHtml(t("cred.sha1Hint"))}">`,
        { kind: "certum", hint: t("cred.sha1Tip") },
      )}
      ${field(
        "cred-new",
        "otp",
        t("cred.otp"),
        `<textarea id="__ID__" name="otp" rows="2" placeholder="otpauth://totp/Certum:you@example.com?secret=…&algorithm=SHA256"></textarea>`,
        { kind: "certum", wide: true, hint: t("cred.otpHint") },
      )}
      ${field("cred-new", "x509CertPem", t("cred.x509Cert"), `<textarea id="__ID__" name="x509CertPem" rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea>`, { kind: "x509", wide: true })}
      ${field("cred-new", "x509ChainPem", t("cred.x509Chain"), `<textarea id="__ID__" name="x509ChainPem" rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea>`, { kind: "x509", wide: true })}
      ${field("cred-new", "x509PrivateKeyPem", t("cred.x509Key"), `<textarea id="__ID__" name="x509PrivateKeyPem" rows="3" placeholder="-----BEGIN PRIVATE KEY-----"></textarea>`, { kind: "x509", wide: true, hint: t("cred.x509Hint") })}
      ${field("cred-new", "openpgpPrivateKey", t("cred.openpgpPrivate"), `<textarea id="__ID__" name="openpgpPrivateKey" rows="3" placeholder="-----BEGIN PGP PRIVATE KEY BLOCK-----"></textarea>`, { kind: "openpgp", wide: true, hint: t("cred.openpgpHint") })}
      ${field("cred-new", "openpgpPublicKey", t("cred.openpgpPublic"), `<textarea id="__ID__" name="openpgpPublicKey" rows="3" placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"></textarea>`, { kind: "openpgp", wide: true })}
      ${field("cred-new", "proxyUrl", t("cred.proxyUrl"), `<input id="__ID__" type="text" name="proxyUrl" placeholder="https://192.168.1.10:8443">`, { kind: "proxy", wide: true, hint: t("cred.proxyHint") })}
      ${field("cred-new", "proxyPublicKey", t("cred.proxyPublicKey"), `<input id="__ID__" type="text" name="proxyPublicKey" placeholder="43-char base64url">`, { kind: "proxy" })}
      ${field("cred-new", "proxyCertificateSha256", t("cred.proxyCertSha"), `<input id="__ID__" type="text" name="proxyCertificateSha256" placeholder="64 hex chars">`, { kind: "proxy" })}
      ${scanFields("cred-new", "off", 0)}
      ${signingModeField(true, false)}
    </div>`,
  });

  const editDialogs = data.credentials
    .map((cred) => {
      const kind = credentialKind(cred);
      const usages = credentialUsages(cred);
      const kindLabel = t(`cred.kind.${kind}` as Parameters<Translate>[0]);
      const prefix = `cred-${cred.id}`;
      let kindFields = "";
      if (kind === "certum") {
        kindFields = `${field(prefix, "email", t("cred.email"), `<input id="__ID__" type="text" name="email" value="${escapeHtml(cred.email)}">`)}
          ${field(
            prefix,
            "certificateSha1",
            t("cred.sha1Field"),
            `<input id="__ID__" type="text" name="certificateSha1" value="${escapeHtml(cred.certificateSha1 ?? "")}" placeholder="${escapeHtml(t("cred.sha1Hint"))}">`,
            { hint: t("cred.sha1Tip") },
          )}
          ${field(prefix, "otp", t("cred.otp"), `<textarea id="__ID__" name="otp" rows="2" placeholder="${escapeHtml(t("cred.otpKeep"))}"></textarea>`, { wide: true, hint: t("cred.otpHint") })}`;
      } else if (kind === "x509") {
        kindFields = `${field(prefix, "x509CertPem", t("cred.x509Cert"), `<textarea id="__ID__" name="x509CertPem" rows="3" placeholder="${escapeHtml(t("cred.secretKeep"))}"></textarea>`, { wide: true })}
          ${field(prefix, "x509ChainPem", t("cred.x509Chain"), `<textarea id="__ID__" name="x509ChainPem" rows="3" placeholder="${escapeHtml(t("cred.secretKeep"))}"></textarea>`, { wide: true })}
          ${field(prefix, "x509PrivateKeyPem", t("cred.x509Key"), `<textarea id="__ID__" name="x509PrivateKeyPem" rows="3" placeholder="${escapeHtml(t("cred.secretKeep"))}"></textarea>`, { wide: true, hint: t("cred.x509Hint") })}`;
      } else if (kind === "openpgp") {
        kindFields = `${field(prefix, "openpgpPrivateKey", t("cred.openpgpPrivate"), `<textarea id="__ID__" name="openpgpPrivateKey" rows="3" placeholder="${escapeHtml(t("cred.secretKeep"))}"></textarea>`, { wide: true, hint: t("cred.openpgpHint") })}
          ${field(prefix, "openpgpPublicKey", t("cred.openpgpPublic"), `<textarea id="__ID__" name="openpgpPublicKey" rows="3" placeholder="${escapeHtml(t("cred.secretKeep"))}"></textarea>`, { wide: true })}`;
      } else {
        kindFields = `${field(prefix, "proxyUrl", t("cred.proxyUrl"), `<input id="__ID__" type="text" name="proxyUrl" value="${escapeHtml(cred.proxyUrl ?? "")}">`, { wide: true, hint: t("cred.proxyHint") })}
          ${field(prefix, "proxyPublicKey", t("cred.proxyPublicKey"), `<input id="__ID__" type="text" name="proxyPublicKey" value="${escapeHtml(cred.proxyPublicKey ?? "")}">`)}
          ${field(prefix, "proxyCertificateSha256", t("cred.proxyCertSha"), `<input id="__ID__" type="text" name="proxyCertificateSha256" value="${escapeHtml(cred.proxyCertificateSha256 ?? "")}">`)}`;
      }
      return formModal({
        id: `dlg-cred-${cred.id}`,
        title: t("cred.editTitle", { name: cred.label }),
        hint: kind === "certum" ? t("cred.otpKeep") : t("cred.secretKeep"),
        action: `/admin/credentials/${cred.id}/update`,
        csrf: data.csrf,
        submit: t("common.save"),
        cancel: t("common.cancel"),
        wide: true,
        body: `<div class="form-grid">
          <input type="hidden" name="signingModeForm" value="1">
          ${field(prefix, "label", t("cred.labelField"), `<input id="__ID__" type="text" name="label" value="${escapeHtml(cred.label)}">`)}
          ${field(prefix, "kind", t("cred.kind"), `<input id="__ID__" type="text" value="${escapeHtml(kindLabel)}" readonly>`)}
          ${field(
            prefix,
            "usages",
            t("cred.usage"),
            `<input type="hidden" name="usagesForm" value="1"><div class="checks checks--cols">${usageChecks(usages)}</div>`,
            { wide: true },
          )}
          ${field(prefix, "dailyQuota", t("cred.dailyQuotaField"), `<input id="__ID__" type="number" name="dailyQuota" min="0" value="${cred.dailyQuota ?? 0}">`)}
          ${field(prefix, "totalQuota", t("cred.totalQuotaField"), `<input id="__ID__" type="number" name="totalQuota" min="0" value="${cred.totalQuota ?? 0}">`)}
          ${kindFields}
          ${scanFields(prefix, cred.scanMode ?? "off", cred.scanMaxRisk ?? 0)}
          ${signingModeField(credentialStrictSigning(cred), credentialDirectUpload(cred))}
        </div>`,
      });
    })
    .join("");

  return page(
    "/admin/credentials",
    t("cred.title"),
    t("cred.subtitle"),
    data,
    `<div class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:6px">
        <h2 style="margin:0">${escapeHtml(t("cred.list"))}</h2>
        <div class="row">
          <button class="btn btn--primary btn--sm" type="button" data-open="dlg-cred-new">＋ ${escapeHtml(
            t("cred.new"),
          )}</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>${escapeHtml(t("cred.label"))}</th><th class="hide-xs">${escapeHtml(t("cred.certSha1"))}</th><th>${escapeHtml(
            t("common.status"),
          )}</th><th>${escapeHtml(t("cred.quota"))}</th><th>${escapeHtml(t("cred.sessionCard"))}</th><th></th></tr></thead>
          <tbody>${rows || emptyRow(6, t("cred.empty"))}</tbody>
        </table>
      </div>
    </div>
    ${createDialog}${editDialogs}`,
  );
}

/* -------------------------------- 密钥 ---------------------------------- */

export interface KeysPageData extends AdminNavData {
  keys: ApiKeyRecord[];
  users: UserRecord[];
  credentials: CredentialRecord[];
  /** 每把 Key 今日已用签名数 */
  keyUsage?: Record<string, number>;
  revealedKey?: string;
}

export function adminKeysPage(data: KeysPageData): string {
  const { t } = data;
  const userName = new Map(data.users.map((user) => [user.id, user.email]));
  const credName = new Map(data.credentials.map((cred) => [cred.id, cred.label]));
  const owners = new Map(data.users.map((user) => [user.id, user]));

  const rows = data.keys
    .map(
      (key) => {
        // 平台密钥不校验分配；用户密钥一旦证书被撤销，签名会被 /v1 直接拒绝
        const owner = key.userId ? owners.get(key.userId) : undefined;
        const revoked = !!key.userId && !!owner && !owner.credentialIds.includes(key.credentialId);
        const revokedPill = revoked
          ? `<div><span title="${escapeHtml(t("keys.credRevokedHint"))}">${pill(t("keys.credRevoked"), "warn")}</span></div>`
          : "";
        return `<tr>
        <td><strong>${escapeHtml(key.name)}</strong><div class="small muted mono">${escapeHtml(key.prefix)}…</div></td>
        <td class="small">${
          key.userId
            ? escapeHtml(userName.get(key.userId) ?? t("keys.deletedUser"))
            : `<span class="muted">${escapeHtml(t("keys.platformKey"))}</span>`
        }</td>
        <td class="small hide-xs">${escapeHtml(
          key.credentialId ? credName.get(key.credentialId) ?? t("keys.deletedCred") : t("keys.defaultCred"),
        )}${revokedPill}</td>
        <td>${key.enabled ? pill(t("common.enabled"), "ok") : pill(t("common.disabled"), "bad")}</td>
        <td class="small"><div class="quota-stack">
          ${quotaBar(data.keyUsage?.[key.id] ?? 0, key.dailyQuota, t, t("common.daily"))}
          ${quotaBar(key.totalSigns, key.totalQuota ?? 0, t, t("common.total"))}
        </div></td>
        <td class="small muted hide-xs nowrap">${key.lastUsedAt ? fmtTime(key.lastUsedAt) : escapeHtml(t("common.never"))}</td>
        <td><div class="actions-inline">
          <button class="btn btn--sm" type="button" data-open="keyedit-${escapeHtml(key.id)}">${escapeHtml(
            t("keys.edit"),
          )}</button>
          <form class="inline" method="post" action="/admin/keys/${escapeHtml(key.id)}/toggle">
            <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
            <input type="hidden" name="enabled" value="${key.enabled ? "0" : "1"}">
            <button class="btn btn--sm btn--ghost" type="submit">${escapeHtml(
              key.enabled ? t("common.disable") : t("common.enable"),
            )}</button>
          </form>
          <form class="inline" method="post" action="/admin/keys/${escapeHtml(key.id)}/delete"
            onsubmit="return confirm('${escapeHtml(t("confirm.deleteKey"))}')">
            <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
            <button class="btn btn--sm btn--danger" type="submit">${escapeHtml(t("common.delete"))}</button>
          </form>
        </div></td>
      </tr>`;
      },
    )
    .join("");

  const userOptions = data.users
    .map((user) => `<option value="${escapeHtml(user.id)}">${escapeHtml(user.email)}</option>`)
    .join("");
  const defaultCred = data.credentials[0];

  const dialog = formModal({
    id: "dlg-key-new",
    title: t("keys.new"),
    action: "/admin/keys",
    csrf: data.csrf,
    submit: t("keys.create"),
    cancel: t("common.cancel"),
    body: `<div class="form-grid">
      <label class="field">${escapeHtml(t("keys.name"))}<input type="text" name="name" placeholder="release" required></label>
      <label class="field">${escapeHtml(t("keys.ownerField"))}
        <select name="userId"><option value="">${escapeHtml(t("keys.platformKey"))}</option>${userOptions}</select>
      </label>
      <label class="field">${escapeHtml(t("keys.quota"))}<input type="number" name="dailyQuota" min="0" value="0"></label>
      <label class="field">${escapeHtml(t("keys.totalQuota"))}<input type="number" name="totalQuota" min="0" value="0"></label>
      <label class="field">${escapeHtml(t("keys.cert"))}
        <select name="credentialId" data-cert-select required>${
          certOptionsHtml(data.credentials, defaultCred?.id ?? "", t) ||
          `<option value="">${escapeHtml(t("keys.noCred"))}</option>`
        }</select>
      </label>
      ${certInfoBox(defaultCred, t, t("keys.certInfo"))}
    </div>`,
  });

  const editDialogs = data.keys
    .map((key) => {
      const ownerOptions = [`<option value="">${escapeHtml(t("keys.platformKey"))}</option>`]
        .concat(
          data.users.map(
            (user) =>
              `<option value="${escapeHtml(user.id)}"${user.id === key.userId ? " selected" : ""}>${escapeHtml(
                user.email,
              )}</option>`,
          ),
        )
        .join("");
      const certOptions = certOptionsHtml(data.credentials, key.credentialId, t);
      const current = data.credentials.find((cred) => cred.id === key.credentialId);
      return formModal({
        id: `keyedit-${key.id}`,
        title: t("keys.editTitle"),
        hint: t("keys.editHint"),
        action: `/admin/keys/${key.id}/update`,
        csrf: data.csrf,
        submit: t("common.save"),
        cancel: t("common.cancel"),
        body: `<div class="form-grid">
          <label class="field wide">${escapeHtml(t("keys.prefix"))}
            <input type="text" value="${escapeHtml(key.prefix)}…" readonly>
          </label>
          <label class="field">${escapeHtml(t("keys.name"))}
            <input type="text" name="name" value="${escapeHtml(key.name)}" maxlength="64" required>
          </label>
          <label class="field">${escapeHtml(t("keys.ownerField"))}
            <select name="userId">${ownerOptions}</select>
          </label>
          <label class="field">${escapeHtml(t("keys.quota"))}
            <input type="number" name="dailyQuota" min="0" value="${key.dailyQuota}">
          </label>
          <label class="field">${escapeHtml(t("keys.totalQuota"))}
            <input type="number" name="totalQuota" min="0" value="${key.totalQuota ?? 0}">
          </label>
          <label class="field">${escapeHtml(t("keys.cert"))}
            <select name="credentialId" data-cert-select required>${
              certOptions || `<option value="">${escapeHtml(t("keys.noCred"))}</option>`
            }</select>
          </label>
          ${certInfoBox(current, t, t("keys.certInfo"))}
          <div class="field wide small muted">${escapeHtml(t("keys.ownerChangeHint"))}</div>
        </div>`,
      });
    })
    .join("");

  return page(
    "/admin/keys",
    t("keys.title"),
    t("keys.subtitle"),
    data,
    `${data.revealedKey ? revealBanner(data.revealedKey, t) : ""}
    <div class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:6px">
        <h2 style="margin:0">${escapeHtml(t("keys.all"))}</h2>
        <button class="btn btn--primary btn--sm" type="button" data-open="dlg-key-new">＋ ${escapeHtml(
          t("keys.new"),
        )}</button>
      </div>
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>${escapeHtml(t("keys.name"))}</th><th>${escapeHtml(t("keys.owner"))}</th><th class="hide-xs">${escapeHtml(
            t("keys.cert"),
          )}</th><th>${escapeHtml(t("common.status"))}</th><th>${escapeHtml(t("users.quota"))}</th><th class="hide-xs">${escapeHtml(
            t("users.lastUsed"),
          )}</th><th></th></tr></thead>
          <tbody>${rows || emptyRow(7, t("keys.empty"))}</tbody>
        </table>
      </div>
    </div>
    ${dialog}${editDialogs}`,
  );
}

/* ------------------------------ 签名记录 -------------------------------- */

export interface LogsPageData extends AdminNavData {
  logs: SignLogRecord[];
  userName: Map<string, string>;
  credName: Map<string, string>;
}

/** 弹窗 id 只能含字母数字 */
function logDialogId(log: SignLogRecord): string {
  return `log-${log.id.replace(/[^A-Za-z0-9]/g, "")}`;
}

function logDetailDialog(log: SignLogRecord, data: { t: Translate; userName: Map<string, string>; credName: Map<string, string> }): string {
  const { t } = data;
  const rows: Array<[string, string]> = [
    [t("logs.requestId"), `<span class="mono">${escapeHtml(log.id)}</span>`],
    [t("logs.time"), escapeHtml(fmtTime(log.at))],
    [t("logs.key"), `${escapeHtml(log.keyName)} <span class="mono muted">${escapeHtml(log.keyId)}</span>`],
    [
      t("logs.user"),
      log.userId
        ? `${escapeHtml(data.userName.get(log.userId) ?? t("keys.deletedUser"))} <span class="mono muted">${escapeHtml(
            log.userId,
          )}</span>`
        : escapeHtml(t("common.platform")),
    ],
    [
      t("logs.credential"),
      escapeHtml(log.credentialId ? data.credName.get(log.credentialId) ?? t("keys.deletedCred") : "—"),
    ],
    ...(log.scanSha256
      ? ([
          [t("logs.scan"), `${log.scanRisk ?? 0} · ${log.scanProvider ?? ""}`],
          [t("logs.scanSha"), `<span class="mono">${escapeHtml(log.scanSha256)}</span>`],
        ] as Array<[string, string]>)
      : []),
    [t("logs.algorithm"), escapeHtml(log.algorithm.toUpperCase())],
    [t("logs.format"), escapeHtml(formatLabel(log.format))],
    [t("logs.file"), log.fileName ? escapeHtml(log.fileName) : "—"],
    [t("logs.digest"), `<span class="mono">${escapeHtml(log.digestPrefix)}…</span>`],
    [t("logs.digestCount"), escapeHtml(String(log.count))],
    [t("logs.result"), resultPill(log, t)],
    [t("logs.duration"), `${log.durationMs} ms`],
    [t("logs.ip"), `<span class="mono">${escapeHtml(log.ip || "—")}</span>`],
    [t("logs.userAgent"), escapeHtml(log.userAgent || "—")],
    [t("logs.errorInfo"), log.error ? `<span style="color:var(--bad)">${escapeHtml(log.error)}</span>` : "—"],
  ];
  return detailModal({ id: logDialogId(log), title: t("logs.detailTitle"), rows, close: t("common.close") });
}

export function adminLogsPage(data: LogsPageData): string {
  const { t } = data;
  const rows = data.logs
    .map((log) => {
      const id = logDialogId(log);
      const fileName = log.fileName || "—";
      return `<tr>
        <td class="small nowrap">${fmtTime(log.at)}</td>
        <td class="small nowrap">${escapeHtml(log.keyName)}</td>
        <td class="small hide-xs">${
          log.userId ? escapeHtml(data.userName.get(log.userId) ?? t("keys.deletedUser")) : escapeHtml(t("common.platform"))
        }</td>
        <td class="small nowrap">${log.algorithm.toUpperCase()} × ${log.count}</td>
        <td class="small hide-xs nowrap">${escapeHtml(formatLabel(log.format))}</td>
        <td class="small"><span class="file-name" title="${escapeHtml(fileName)}">${escapeHtml(fileName)}</span></td>
        <td>${resultPill(log, t)}</td>
        <td class="small muted hide-xs nowrap">${log.durationMs} ms</td>
        <td><div class="actions-inline"><button class="btn btn--sm btn--ghost" type="button" data-open="${id}">${escapeHtml(
          t("common.detail"),
        )}</button></div></td>
      </tr>`;
    })
    .join("");

  return page(
    "/admin/logs",
    t("logs.title"),
    t("logs.subtitle"),
    data,
    `<div class="card">
      <p class="hint" style="margin:0 0 12px">${escapeHtml(t("overview.recentHint"))}</p>
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>${escapeHtml(t("logs.time"))}</th><th>Key</th><th class="hide-xs">${escapeHtml(
            t("logs.user"),
          )}</th><th>${escapeHtml(t("logs.algorithm"))}</th><th class="hide-xs">${escapeHtml(
            t("logs.format"),
          )}</th><th>${escapeHtml(t("logs.file"))}</th><th>${escapeHtml(t("logs.result"))}</th><th class="hide-xs">${escapeHtml(
            t("logs.duration"),
          )}</th><th></th></tr></thead>
          <tbody>${rows || emptyRow(9, t("logs.empty"))}</tbody>
        </table>
      </div>
    </div>
    ${data.logs.map((log) => logDetailDialog(log, data)).join("")}`,
  );
}

/* -------------------------------- 系统设置 -------------------------------- */

export interface SettingsPageData extends AdminNavData {
  settings: SystemSettings;
  config: RuntimeConfig;
  /** 只暴露「有没有填过」，密钥本身不回传 */
  hasResendApiKey: boolean;
  hasTurnstileSecret: boolean;
  hasScanApiKey: boolean;
  mailReady: boolean;
  adminUsername?: string;
}

const INFO_ICON =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><circle cx="12" cy="7.6" r="1.1" fill="currentColor" stroke="none"/></svg>';

/** 说明图标：点击后展开气泡，避免设置页被大段说明文字撑满 */
function hintTip(t: Translate, text: string): string {
  if (!text) return "";
  const label = escapeHtml(t("settings.tip"));
  return `<details class="tip">
    <summary aria-label="${label}" title="${label}">${INFO_ICON}</summary>
    <div class="tip__body">${escapeHtml(text)}</div>
  </details>`;
}

function settingField(
  t: Translate,
  options: {
    name: string;
    label: string;
    hint: string;
    control: (id: string) => string;
    wide?: boolean;
  },
): string {
  const id = `set-${options.name}`;
  return `<div class="field${options.wide ? " wide" : ""}">
    <div class="field__label"><label for="${escapeHtml(id)}">${escapeHtml(options.label)}</label>${hintTip(t, options.hint)}</div>
    ${options.control(id)}
  </div>`;
}

function toggle(t: Translate, name: string, label: string, hint: string, checked: boolean): string {
  return `<div class="check-row">
    <div class="checks">
      <label><input type="checkbox" name="${escapeHtml(name)}" value="1" ${checked ? "checked" : ""}> ${escapeHtml(label)}</label>
    </div>
    ${hintTip(t, hint)}
  </div>`;
}

export function adminSettingsPage(data: SettingsPageData): string {
  const { t, settings, config } = data;
  const emailTip = `${t("settings.emailHint")}\n\n${data.mailReady ? t("settings.mailReadyHint") : t("settings.mailMissing")}`;
  const scanTip = `${t("settings.scanHint")}\n\n${t("settings.scanTerms")}`;
  const mailPill = data.mailReady ? pill(t("settings.mailReady"), "ok") : pill(t("settings.mailOff"), "warn");
  const scanPill = data.hasScanApiKey ? pill(t("settings.scanReady"), "ok") : pill(t("settings.scanOff"), "warn");

  return page(
    "/admin/settings",
    t("settings.title"),
    t("settings.subtitle"),
    data,
    `<form method="post" action="/admin/settings">
      <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
      <div class="grid cols-2" style="margin-bottom:16px">
        <div class="card">
          <h2>${escapeHtml(t("settings.accounts"))}</h2>
          ${toggle(t, "loginCaptcha", t("settings.loginCaptcha"), t("settings.loginCaptchaHint"), settings.captchaMode !== "off")}
          <div class="field" style="margin-bottom:14px">
            <div class="field__label"><span>${escapeHtml(t("settings.captchaType"))}</span>${hintTip(t, t("settings.captchaTypeHint"))}</div>
            <div class="checks checks--inline">
              <label><input type="radio" name="captchaProvider" value="svg" ${
                settings.captchaMode === "turnstile" ? "" : "checked"
              }> ${escapeHtml(t("settings.captchaSvg"))}</label>
              <label><input type="radio" name="captchaProvider" value="turnstile" ${
                settings.captchaMode === "turnstile" ? "checked" : ""
              }> ${escapeHtml(t("settings.captchaTurnstile"))}</label>
            </div>
          </div>
          <div class="form-grid" style="margin-bottom:10px" data-show-when="turnstile">
            ${settingField(t, {
              name: "turnstileSiteKey",
              label: t("settings.turnstileSiteKey"),
              hint: t("settings.turnstileSiteKeyHint"),
              control: (id) => `<input id="${id}" type="text" name="turnstileSiteKey" value="${escapeHtml(config.turnstileSiteKey)}"
                placeholder="0x4AAAAAAA…" spellcheck="false">`,
            })}
            ${settingField(t, {
              name: "turnstileSecretKey",
              label: t("settings.turnstileSecretKey"),
              hint: t("settings.turnstileSecretKeyHint"),
              control: (id) => `<input id="${id}" type="password" name="turnstileSecretKey" autocomplete="new-password" spellcheck="false"
                placeholder="${escapeHtml(
                  data.hasTurnstileSecret ? t("settings.turnstileSecretKeySet") : "0x4AAAAAAA…",
                )}">`,
            })}
          </div>
          ${
            data.hasTurnstileSecret
              ? `<div class="checks" style="margin-bottom:12px" data-show-when="turnstile">
                  <label><input type="checkbox" name="clearTurnstileSecret" value="1"> ${escapeHtml(
                    t("settings.clearTurnstileSecret"),
                  )}</label>
                </div>`
              : ""
          }
          <div class="card-divider"></div>
          <div class="toggle-grid">
            ${toggle(t, "registerEnabled", t("settings.register"), t("settings.registerHint"), settings.registerEnabled)}
            ${toggle(t, "resetEnabled", t("settings.reset"), t("settings.resetHint"), settings.resetEnabled)}
          </div>
        </div>
        <div class="card">
          <h2 class="h2row">${escapeHtml(t("settings.email"))} ${mailPill} ${hintTip(t, emailTip)}</h2>
          <div class="form-grid">
            ${settingField(t, {
              name: "publicBaseUrl",
              label: t("settings.publicBaseUrl"),
              hint: t("settings.publicBaseUrlHint"),
              control: (id) => `<input id="${id}" type="url" name="publicBaseUrl" value="${escapeHtml(config.publicBaseUrl)}"
                placeholder="https://certum.example.com">`,
            })}
            ${settingField(t, {
              name: "resendFrom",
              label: t("settings.resendFrom"),
              hint: t("settings.resendFromHint"),
              control: (id) => `<input id="${id}" type="text" name="resendFrom" value="${escapeHtml(config.resendFrom)}"
                placeholder="CertumSigner &lt;noreply@example.com&gt;">`,
            })}
            ${settingField(t, {
              name: "resendApiKey",
              label: t("settings.resendApiKey"),
              hint: t("settings.resendApiKeyHint"),
              wide: true,
              control: (id) => `<input id="${id}" type="password" name="resendApiKey" autocomplete="new-password" spellcheck="false"
                placeholder="${escapeHtml(data.hasResendApiKey ? t("settings.resendApiKeySet") : "re_…")}">`,
            })}
          </div>
          ${
            data.hasResendApiKey
              ? `<div class="checks" style="margin-top:10px">
                  <label><input type="checkbox" name="clearResendApiKey" value="1"> ${escapeHtml(
                    t("settings.clearResendApiKey"),
                  )}</label>
                </div>`
              : ""
          }
          <div class="card-divider"></div>
          ${toggle(t, "emailCaptcha", t("settings.emailCaptcha"), t("settings.emailCaptchaHint"), settings.emailCaptcha)}
        </div>
      </div>
      <div class="card" style="margin-bottom:16px">
        <h2 class="h2row">${escapeHtml(t("settings.services"))} ${hintTip(t, t("settings.servicesHint"))}</h2>
        <div class="form-grid">
          ${settingField(t, {
            name: "certumApiBase",
            label: t("settings.certumApiBase"),
            hint: t("settings.certumApiBaseHint"),
            control: (id) => `<input id="${id}" type="url" name="certumApiBase" value="${escapeHtml(config.certumApiBase)}"
              placeholder="https://cloudsign.webnotarius.pl">`,
          })}
          ${settingField(t, {
            name: "tsaUpstream",
            label: t("settings.tsaUpstream"),
            hint: t("settings.tsaUpstreamHint"),
            control: (id) => `<input id="${id}" type="url" name="tsaUpstream" value="${escapeHtml(config.tsaUpstream)}"
              placeholder="http://time.certum.pl/">`,
          })}
          ${settingField(t, {
            name: "certumChainPem",
            label: t("settings.chainPem"),
            hint: t("settings.chainPemHint"),
            wide: true,
            control: (id) => `<textarea id="${id}" name="certumChainPem" rows="4" spellcheck="false"
              placeholder="-----BEGIN CERTIFICATE-----">${escapeHtml(config.certumChainPem)}</textarea>`,
          })}
        </div>
        <div class="card-divider"></div>
        ${toggle(t, "logSignatures", t("settings.logSignatures"), t("settings.logSignaturesHint"), config.logSignatures)}
        ${
          settings.updatedAt
            ? `<p class="small muted" style="margin:10px 0 0">${escapeHtml(t("settings.updatedAt"))}：${fmtTime(
                settings.updatedAt,
              )}</p>`
            : ""
        }
      </div>
      <div class="card" style="margin-bottom:16px">
        <h2 class="h2row">${escapeHtml(t("settings.scan"))} ${scanPill} ${hintTip(t, scanTip)}</h2>
        <div class="form-grid">
          ${settingField(t, {
            name: "scanProvider",
            label: t("settings.scanProvider"),
            hint: t("settings.scanProviderHint"),
            control: (id) => `<select id="${id}" name="scanProvider">
              <option value="virustotal" ${config.scanProvider === "metadefender" ? "" : "selected"}>VirusTotal</option>
              <option value="metadefender" ${config.scanProvider === "metadefender" ? "selected" : ""}>MetaDefender Cloud</option>
            </select>`,
          })}
          ${settingField(t, {
            name: "scanApiKey",
            label: t("settings.scanApiKey"),
            hint: t("settings.scanApiKeyHint"),
            control: (id) => `<input id="${id}" type="password" name="scanApiKey" autocomplete="new-password" spellcheck="false"
              placeholder="${escapeHtml(data.hasScanApiKey ? t("settings.scanApiKeySet") : "vt_… / md_…")}">`,
          })}
          ${settingField(t, {
            name: "scanBaseUrl",
            label: t("settings.scanBaseUrl"),
            hint: t("settings.scanBaseUrlHint"),
            wide: true,
            control: (id) => `<input id="${id}" type="url" name="scanBaseUrl" value="${escapeHtml(config.scanBaseUrl)}"
              placeholder="https://www.virustotal.com/api/v3">`,
          })}
          ${settingField(t, {
            name: "scanMaxUploadMb",
            label: t("settings.scanMaxUploadMb"),
            hint: t("settings.scanMaxUploadMbHint"),
            control: (id) => `<input id="${id}" type="number" name="scanMaxUploadMb" min="1" max="650" step="1"
              value="${config.scanMaxUploadMb}">`,
          })}
          ${settingField(t, {
            name: "scanCacheMinutes",
            label: t("settings.scanCacheMinutes"),
            hint: t("settings.scanCacheMinutesHint"),
            control: (id) => `<input id="${id}" type="number" name="scanCacheMinutes" min="1" max="10080" step="1"
              value="${config.scanCacheMinutes}">`,
          })}
        </div>
        ${
          data.hasScanApiKey
            ? `<div class="checks" style="margin-top:10px">
                <label><input type="checkbox" name="clearScanApiKey" value="1"> ${escapeHtml(
                  t("settings.clearScanApiKey"),
                )}</label>
              </div>`
            : ""
        }
      </div>
      <div class="card settings-savebar">
        <p>${escapeHtml(t("settings.saveHint"))}</p>
        <button class="btn btn--primary" type="submit">${escapeHtml(t("settings.save"))}</button>
      </div>
    </form>
    ${adminAccountCard(data)}`,
  );
}

/** 管理员账号卡片：显示当前用户名 + 改密码（改完会踢掉其他会话） */
function adminAccountCard(data: SettingsPageData): string {
  const { t } = data;
  return `<div class="card" style="margin-top:16px">
    <h2 style="margin:0 0 10px">${escapeHtml(t("settings.adminAccount"))}</h2>
    <p class="small muted" style="margin:0 0 12px">${escapeHtml(
      t("settings.adminUser", { name: data.adminUsername ?? "" }),
    )}</p>
    <form method="post" action="/admin/settings/password">
      <input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
      <div class="grid cols-3">
        <label class="field">${escapeHtml(t("settings.currentPassword"))}
          <input type="password" name="current" autocomplete="current-password" required>
        </label>
        <label class="field">${escapeHtml(t("settings.newPassword"))}
          <input type="password" name="next" autocomplete="new-password" minlength="10" required>
        </label>
        <label class="field">${escapeHtml(t("settings.confirmPassword"))}
          <input type="password" name="confirm" autocomplete="new-password" minlength="10" required>
        </label>
      </div>
      <div class="row row--end" style="margin-top:14px">
        <button class="btn btn--primary" type="submit">${escapeHtml(t("settings.changePassword"))}</button>
      </div>
    </form>
  </div>`;
}
