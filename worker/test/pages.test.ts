import test from "node:test";
import assert from "node:assert/strict";
import type { ApiKeyRecord, CredentialRecord, SignLogRecord, StatsBucket, UserRecord } from "../src/types.ts";
import {
  adminCredentialsPage,
  adminKeysPage,
  adminLogsPage,
  adminSettingsPage,
  adminUserPage,
  adminUsersPage,
} from "../src/ui/admin-pages.ts";
import { DEFAULT_SETTINGS } from "../src/store/settings.ts";
import type { RuntimeConfig } from "../src/store/config.ts";
import { userDashboardPage } from "../src/ui/user-pages.ts";
import { translator } from "../src/ui/i18n.ts";
import type { Prefs } from "../src/ui/prefs.ts";

const prefs: Prefs = { lang: "zh", theme: "aurora", mode: "auto" };
const t = translator("zh");
const csrf = "csrf-token";

const credential: CredentialRecord = {
  id: "cred_a",
  label: "第一张证书",
  email: "a@example.com",
  otpUri: "otpauth://totp/Certum:a@example.com?secret=JBSWY3DPEHPK3PXP",
  enabled: true,
  createdAt: 1,
  createdBy: "admin",
};

function makeUser(credentialIds: string[]): UserRecord {
  return {
    id: "user_1",
    email: "owner@example.com",
    passwordHash: "pbkdf2$100000$xx$yy",
    emailVerified: true,
    enabled: true,
    credentialIds,
    dailyQuota: 0,
    createdAt: 1,
    createdBy: "admin",
  };
}

function makeKey(overrides: Partial<ApiKeyRecord> = {}): ApiKeyRecord {
  return {
    id: "key_1",
    name: "桌面端",
    hash: "hash",
    prefix: "csk_Tzkb_1kF",
    createdAt: 1,
    createdBy: "admin",
    enabled: true,
    dailyQuota: 0,
    totalSigns: 0,
    userId: "user_1",
    credentialId: "cred_a",
    ...overrides,
  };
}

const emptyStats: StatsBucket = { requests: 0, ok: 0, fail: 0, sha1: 0, sha256: 0, sha384: 0, sha512: 0, signatures: 0 };

test("后台密钥列表标出证书已撤销分配的密钥", () => {
  const html = adminKeysPage({
    csrf,
    prefs,
    t,
    self: "/admin/keys",
    keys: [makeKey()],
    users: [makeUser([])],
    credentials: [credential],
  });
  assert.ok(html.includes("证书已撤销分配"), "撤销分配后要在列表里提示");
});

test("证书仍分配时不误报", () => {
  const html = adminKeysPage({
    csrf,
    prefs,
    t,
    self: "/admin/keys",
    keys: [makeKey()],
    users: [makeUser(["cred_a"])],
    credentials: [credential],
  });
  assert.ok(!html.includes("证书已撤销分配"));
});

test("平台密钥没有主人，不做分配校验", () => {
  const html = adminKeysPage({
    csrf,
    prefs,
    t,
    self: "/admin/keys",
    keys: [makeKey({ userId: undefined })],
    users: [makeUser([])],
    credentials: [credential],
  });
  assert.ok(!html.includes("证书已撤销分配"));
});

test("用户详情页同样标出失效密钥，编辑弹窗带上说明", () => {
  const html = adminUserPage({
    csrf,
    prefs,
    t,
    self: "/admin/users/user_1",
    user: makeUser([]),
    credentials: [credential],
    keys: [makeKey()],
    stats: { total: emptyStats },
  });
  assert.ok(html.includes("证书已撤销分配"));
  assert.ok(html.includes("重新分配证书或重建密钥"), "编辑弹窗要说明为什么签不了");
});

test("用户门户的密钥列表标出证书已撤销分配", () => {
  const html = userDashboardPage({
    csrf,
    prefs,
    t,
    self: "/user",
    user: makeUser([]),
    credentials: [],
    keys: [makeKey()],
    usage: {},
    logs: [],
  });
  assert.ok(html.includes("证书已撤销分配"));
});

test("后台用户详情显示总限额与已用量（扣掉重置基准）", () => {
  const html = adminUserPage({
    csrf,
    prefs,
    t,
    self: "/admin/users/user_1",
    user: { ...makeUser(["cred_a"]), totalQuota: 100, totalUsedBase: 2 },
    credentials: [credential],
    keys: [makeKey({ totalSigns: 7 }), makeKey({ id: "key_2", hash: "h2", totalSigns: 5 })],
    stats: { total: emptyStats },
  });
  assert.ok(html.includes("已用 10 / 总计 100 / 可用 90"), "已用 12 减基准 2 应显示已用/总计/可用");
  assert.ok(html.includes("重置总用量"), "要提供重置按钮");
});

test("没设总限额时显示不限而不是 0", () => {
  const html = adminUserPage({
    csrf,
    prefs,
    t,
    self: "/admin/users/user_1",
    user: makeUser(["cred_a"]),
    credentials: [credential],
    keys: [makeKey({ totalSigns: 3 })],
    stats: { total: emptyStats },
  });
  assert.ok(html.includes("已用 3 / 不限") || html.includes("Used 3 / unlimited"), "不限时不能把上限显示成 0");
});

test("用户门户展示账号总配额，且不再暴露 Key 级额度输入", () => {
  const html = userDashboardPage({
    csrf,
    prefs,
    t,
    self: "/user",
    user: { ...makeUser(["cred_a"]), totalQuota: 50 },
    credentials: [credential],
    keys: [makeKey({ totalSigns: 8 })],
    usage: {},
    logs: [],
  });
  assert.ok(html.includes("已用 8 / 总计 50 / 可用 42"), "门户要能看到总配额进度");
  assert.ok(!html.includes('name="dailyQuota"'), "用户不能自己设置 Key 级额度");
});

test("后台密钥可以设置总签名次数并显示已用/总计/可用", () => {
  const html = adminKeysPage({
    csrf,
    prefs,
    t,
    self: "/admin/keys",
    keys: [makeKey({ dailyQuota: 10, totalQuota: 100, totalSigns: 12 })],
    users: [makeUser(["cred_a"])],
    credentials: [credential],
  });
  assert.ok(html.includes('name="totalQuota"'), "新建与编辑弹窗都要有总限额输入框");
  assert.ok(html.includes("已用 12 / 总计 100 / 可用 88"), "列表要显示 Key 总限额进度");
});

const baseConfig: RuntimeConfig = {
  publicBaseUrl: "",
  certumApiBase: "https://cloudsign.webnotarius.pl",
  certumChainPem: "",
  resendApiKey: "",
  resendFrom: "",
  turnstileSiteKey: "",
  turnstileSecretKey: "",
  tsaUpstream: "http://time.certum.pl/",
  scanProvider: "virustotal",
  scanApiKey: "",
  scanBaseUrl: "",
  scanMaxUploadMb: 100,
  scanCacheMinutes: 1440,
  scanDirectUpload: false,
  strictSigning: false,
  logSignatures: true,
};

test("系统设置页把说明文字收进信息图标气泡，签名模式不再放在全局设置", () => {
  const html = adminSettingsPage({
    csrf,
    prefs,
    t,
    self: "/admin/settings",
    settings: DEFAULT_SETTINGS,
    config: { ...baseConfig, strictSigning: true },
    hasResendApiKey: false,
    hasTurnstileSecret: false,
    hasScanApiKey: false,
    mailReady: false,
  });
  assert.ok(html.includes('class="tip__body"'), "长说明应放进点击展开的气泡");
  const outsideTips = html.replace(/<details class="tip">[\s\S]*?<\/details>/g, "");
  assert.ok(!outsideTips.includes(t("settings.scanDirectUploadHint")), "说明文字不应再铺在页面上");
  assert.ok(!outsideTips.includes(t("settings.strictSigningHint")), "说明文字不应再铺在页面上");
  assert.ok(!html.includes('name="strictSigning"'), "严格模式改到凭据上设置，不再出现在系统设置");
  assert.ok(!html.includes('name="scanDirectUpload"'), "直传开关改到凭据上设置，不再出现在系统设置");
  assert.ok(html.includes("settings-savebar"), "保存按钮应放进卡片里的保存栏，不再悬在外面");
  assert.ok(html.includes('data-show-when="turnstile"'), "Turnstile 字段按验证码类型显示");
});

test("凭据页支持四种来源和用途选择，且不回显导入的私钥", () => {
  const x509: CredentialRecord = {
    ...credential,
    id: "cred_x509",
    label: "文档证书",
    kind: "x509",
    usage: "document",
    email: "",
    otpUri: "",
    x509PrivateKeyPem: "-----BEGIN PRIVATE KEY-----\nSECRET-X509\n-----END PRIVATE KEY-----",
  };
  const openpgp: CredentialRecord = {
    ...credential,
    id: "cred_pgp",
    label: "包签名",
    kind: "openpgp",
    usage: "digest",
    email: "",
    otpUri: "",
    openpgpPrivateKey: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nSECRET-PGP\n-----END PGP PRIVATE KEY BLOCK-----",
  };
  const proxy: CredentialRecord = {
    ...credential,
    id: "cred_proxy",
    label: "公司智能卡",
    kind: "proxy",
    usage: "kernel",
    email: "",
    otpUri: "",
    proxyUrl: "https://proxy.example.com",
    proxyPublicKey: "A".repeat(43),
    proxyCertificateSha256: "b".repeat(64),
  };
  const html = adminCredentialsPage({
    csrf,
    prefs,
    t,
    self: "/admin/credentials",
    credentials: [credential, x509, openpgp, proxy],
    statuses: {},
  });
  assert.ok(html.includes('name="kind" data-kind-select'));
  assert.ok(html.includes('name="usages" value="code"'));
  assert.ok(html.includes('name="usages" value="kernel"'));
  assert.ok(!html.includes('value="kernel_cross"'), "内核交叉签名类型已删除");
  assert.ok(html.includes('data-kind="x509"'));
  assert.ok(html.includes('data-kind="openpgp"'));
  assert.ok(html.includes('data-kind="proxy"'));
  assert.ok(html.includes("文档（PDF / Office）"));
  assert.ok(html.includes("https://proxy.example.com"));
  assert.ok(html.includes('name="signingModeForm" value="1"'), "凭据表单带签名模式分组标记");
  assert.ok(
    /<input type="checkbox" name="strictSigning" value="1" checked>/.test(html),
    "新建凭据默认勾选严格签名模式",
  );
  assert.ok(
    !/<input type="checkbox" name="directUpload" value="1" checked>/.test(html),
    "新建凭据默认不勾选允许客户端直传",
  );
  assert.ok(html.includes('[hidden] { display: none !important; }'), "hidden 属性必须真正隐藏字段");
  assert.ok(!html.includes("SECRET-X509"), "X.509 私钥不能出现在页面里");
  assert.ok(!html.includes("SECRET-PGP"), "OpenPGP 私钥不能出现在页面里");
  assert.ok(html.includes("/admin/credentials"), "操作按钮仍指向凭据路由");
});

test("签名记录列表显示算法、类型与文件名，摘要前缀只留在详情里；失败结果悬停显示原因", () => {
  const base: SignLogRecord = {
    id: "log_1",
    at: 1760000000000,
    keyId: "key_1",
    keyName: "构建机",
    algorithm: "sha256",
    digestPrefix: "abcdef0123456789",
    count: 1,
    ok: false,
    durationMs: 35,
    ip: "1.2.3.4",
    userAgent: "certumsigner/2.0",
    error: "usage_mismatch: 该证书用途不匹配",
    format: "pe",
    fileName: "setup.exe",
    userId: "user_1",
    credentialId: "cred_a",
  };
  const html = adminLogsPage({
    csrf,
    prefs,
    t,
    self: "/admin/logs",
    logs: [base],
    userName: new Map([["user_1", "owner@example.com"]]),
    credName: new Map([["cred_a", "第一张证书"]]),
  });
  assert.ok(html.includes("setup.exe"), "列表要显示文件名");
  assert.ok(html.includes(">PE<"), "列表要显示文件类型");
  assert.ok(html.includes("SHA256"), "列表要显示算法");
  assert.ok(html.includes('title="usage_mismatch: 该证书用途不匹配"'), "失败结果要能悬浮看到原因");
  const listPart = html.slice(0, html.indexOf('<dialog'));
  assert.ok(!listPart.includes("abcdef0123456789"), "列表不再显示摘要前缀");
  assert.ok(html.includes("usage_mismatch: 该证书用途不匹配"), "详情仍保留错误信息");
});

test("密钥、用户与凭据页用进度条展示配额使用情况", () => {
  const keysHtml = adminKeysPage({
    csrf,
    prefs,
    t,
    self: "/admin/keys",
    keys: [makeKey({ dailyQuota: 100, totalQuota: 500, totalSigns: 40 })],
    keyUsage: { key_1: 12 },
    users: [makeUser(["cred_a"])],
    credentials: [{ ...credential, dailyQuota: 20, totalQuota: 100 }],
  });
  assert.ok(keysHtml.includes("quota__bar"), "密钥配额要有进度条");
  assert.ok(keysHtml.includes("已用 12 / 总计 100 / 可用 88"), "保留完整配额提示");
  assert.ok(keysHtml.includes('data-cert-info'), "编辑密钥时右侧显示证书类型与支持格式");
  assert.ok(keysHtml.includes('data-kind="Certum 云端"'), "证书下拉携带类型信息");

  const usersHtml = adminUsersPage({
    csrf,
    prefs,
    t,
    self: "/admin/users",
    users: [{ ...makeUser(["cred_a"]), dailyQuota: 50, totalQuota: 200 }],
    credentials: [credential],
    keyCounts: { user_1: 1 },
    userUsage: { user_1: { daily: 10, total: 20 } },
  });
  assert.ok(usersHtml.includes("quota__bar"), "用户列表展示配额进度");
  assert.ok(usersHtml.includes("10/50"), "用户列表展示每日已用/总计");
  assert.ok(usersHtml.includes("20/200"), "用户列表展示累计已用/总计");

  const credHtml = adminCredentialsPage({
    csrf,
    prefs,
    t,
    self: "/admin/credentials",
    credentials: [{ ...credential, dailyQuota: 20, totalQuota: 100 }],
    statuses: {},
    credUsage: { cred_a: { daily: 3, total: 9 } },
  });
  assert.ok(credHtml.includes("quota__bar"), "凭据页也复用进度条");
  assert.ok(credHtml.includes("3/20"), "凭据页展示每日已用/总计");
});
