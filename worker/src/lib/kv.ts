import type { Env } from "../types";

/** 单批并发读取的 KV 条数：KV 没有批量 get，逐条串行会把延迟乘以条数 */
const READ_CONCURRENCY = 10;

/** 批量读取 KV 的 JSON 值；跳过已过期/缺失的键，保持原有键顺序 */
export async function getJsonMany<T>(env: Env, keys: string[]): Promise<T[]> {
  const records: T[] = [];
  for (let i = 0; i < keys.length; i += READ_CONCURRENCY) {
    const batch = keys.slice(i, i + READ_CONCURRENCY);
    const values = await Promise.all(batch.map((key) => env.CERTUM_KV.get<T>(key, "json")));
    for (const value of values) {
      if (value != null) records.push(value);
    }
  }
  return records;
}
