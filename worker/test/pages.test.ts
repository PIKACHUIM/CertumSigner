import test from "node:test";
import assert from "node:assert/strict";
import type { ApiKeyRecord, CredentialRecord, StatsBucket, UserRecord } from "../src/types.ts";
import { adminCredentialsPage, adminKeysPage, adminSettingsPage, adminUserPage } from "../src/ui/admin-pages.ts";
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
  assert.ok(html.includes("10/100"), "已用 12 减基准 2 应显示 10/100");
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
  assert.ok(html.includes("3/不限") || html.includes("3/Unlimited"), "不限时不能把上限显示成 0");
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
  assert.ok(html.includes("总配额: 8/50"), "门户要能看到总配额进度");
  assert.ok(!html.includes('name="dailyQuota"'), "用户不能自己设置 Key 级额度");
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

test("系统设置页把说明文字收进信息图标气泡", () => {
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
  assert.ok(html.includes('name="scanModeForm" value="1"'), "表单要带开关分组标记，未勾选才能表示关闭");
  assert.ok(html.includes('class="tip__body"'), "长说明应放进点击展开的气泡");
  const tipBodies = [...html.matchAll(/<div class="tip__body">([\s\S]*?)<\/div>/g)].map((m) => m[1]);
  assert.ok(tipBodies.some((body) => body.includes("与严格签名模式互斥")), "直传说明要在气泡里");
  assert.ok(tipBodies.some((body) => body.includes("与允许客户端直传互斥")), "严格模式说明要在气泡里");
  const outsideTips = html.replace(/<details class="tip">[\s\S]*?<\/details>/g, "");
  assert.ok(!outsideTips.includes(t("settings.scanDirectUploadHint")), "说明文字不应再铺在页面上");
  assert.ok(!outsideTips.includes(t("settings.strictSigningHint")), "说明文字不应再铺在页面上");
  assert.ok(
    /<input type="checkbox" name="strictSigning" value="1" checked>/.test(html),
    "严格模式开启时勾选 strictSigning",
  );
  assert.ok(
    !/<input type="checkbox" name="scanDirectUpload" value="1" checked>/.test(html),
    "严格模式下不再勾选客户端直传",
  );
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
  assert.ok(html.includes('<option value="kernel_cross"'));
  assert.ok(html.includes('data-kind="x509"'));
  assert.ok(html.includes('data-kind="openpgp"'));
  assert.ok(html.includes('data-kind="proxy"'));
  assert.ok(html.includes("文档（PDF / Office）"));
  assert.ok(html.includes("https://proxy.example.com"));
  assert.ok(!html.includes("SECRET-X509"), "X.509 私钥不能出现在页面里");
  assert.ok(!html.includes("SECRET-PGP"), "OpenPGP 私钥不能出现在页面里");
  assert.ok(html.includes("/admin/credentials"), "操作按钮仍指向凭据路由");
});
