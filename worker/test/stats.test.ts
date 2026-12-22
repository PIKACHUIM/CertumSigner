import test from "node:test";
import assert from "node:assert/strict";
import type { Env, SignLogRecord } from "../src/types.ts";
import { readRecentLogs, readStats, readUserLogs } from "../src/store/stats.ts";

function makeEnv(delayMs = 0) {
  const store = new Map<string, string>();
  let active = 0;
  let maxActive = 0;
  const kv = {
    async get(key: string, type?: string) {
      active += 1;
      maxActive = Math.max(maxActive, active);
      if (delayMs > 0) await new Promise((resolve) => setTimeout(resolve, delayMs));
      active -= 1;
      const raw = store.get(key);
      if (raw === undefined) return null;
      return type === "json" ? JSON.parse(raw) : raw;
    },
    async put(key: string, value: string) {
      store.set(key, value);
    },
    async list(options: { prefix?: string; limit?: number } = {}) {
      const prefix = options.prefix ?? "";
      const names = [...store.keys()].filter((name) => name.startsWith(prefix)).sort();
      return { keys: names.slice(0, options.limit ?? 1000).map((name) => ({ name })), list_complete: true };
    },
  };
  return { env: { CERTUM_KV: kv } as unknown as Env, store, getMaxActive: () => maxActive };
}

function log(id: string, at: number, userId?: string): SignLogRecord {
  return {
    id,
    at,
    keyId: "key_1",
    keyName: "桌面端",
    credentialId: "cred_a",
    userId,
    algorithm: "sha256",
    digestPrefix: "abcdef012345",
    count: 1,
    ok: true,
    durationMs: 10,
    ip: "127.0.0.1",
  };
}

test("最近签名记录按时间倒序返回，且并发读取 KV 而不是逐条串行", async () => {
  const { env, store, getMaxActive } = makeEnv(5);
  for (let i = 0; i < 12; i++) {
    const at = 1_700_000_000_000 + i * 1000;
    const inverted = String(9_999_999_999_999 - at).padStart(13, "0");
    store.set(`log:${inverted}:req_${i}`, JSON.stringify(log(`req_${i}`, at)));
  }
  const records = await readRecentLogs(env, 100);
  assert.equal(records.length, 12);
  assert.equal(records[0].id, "req_11", "最新的记录应排在最前");
  assert.equal(records[11].id, "req_0", "最旧的记录排在最后");
  assert.ok(getMaxActive() > 1, "批量读取应并发执行，避免延迟乘以记录条数");
});

test("用户记录只读取自己的前缀，并去掉已过期/缺失的项", async () => {
  const { env, store } = makeEnv();
  const inverted = (at: number) => String(9_999_999_999_999 - at).padStart(13, "0");
  store.set(`ulog:user_1:${inverted(3000)}:a`, JSON.stringify(log("a", 3000, "user_1")));
  store.set(`ulog:user_1:${inverted(1000)}:b`, JSON.stringify(log("b", 1000, "user_1")));
  store.set(`ulog:user_2:${inverted(2000)}:c`, JSON.stringify(log("c", 2000, "user_2")));
  store.set(`ulog:user_1:${inverted(4000)}:gone`, "null");
  const records = await readUserLogs(env, "user_1", 30);
  assert.deepEqual(
    records.map((record) => record.id),
    ["a", "b"],
  );
});

test("统计快照并发读取每一天的桶", async () => {
  const { env, store, getMaxActive } = makeEnv(5);
  const bucket = { requests: 1, ok: 1, fail: 0, sha1: 0, sha256: 1, sha384: 0, sha512: 0, signatures: 1 };
  for (let i = 0; i < 7; i++) {
    const date = new Date(Date.now() - i * 86_400_000).toISOString().slice(0, 10);
    store.set(`stats:day:${date}`, JSON.stringify(bucket));
  }
  store.set("stats:total", JSON.stringify(bucket));
  const snapshot = await readStats(env, 7);
  assert.equal(snapshot.days.length, 7);
  assert.equal(snapshot.days[0].bucket.requests, 1);
  assert.ok(getMaxActive() > 1);
});
