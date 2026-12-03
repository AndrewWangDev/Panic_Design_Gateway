export const CHAOS_LOG_RETENTION_DAYS = 180;
export const CHAOS_LOG_PURGE_BATCH_SIZE = 500;
export const CHAOS_LOG_PURGE_MAX_BATCHES = 10;

export interface RetentionPreparedStatement {
  bind(...values: unknown[]): {
    run(): Promise<{ success?: boolean; meta?: { changes?: number } }>;
  };
}

export interface RetentionDatabase {
  prepare(query: string): RetentionPreparedStatement;
}

export interface PurgeChaosLogsOptions {
  nowMs?: number;
  retentionDays?: number;
  batchSize?: number;
  maxBatches?: number;
}

export interface PurgeChaosLogsResult {
  deletedCount: number;
  batchesExecuted: number;
  truncatedByMaxBatches: boolean;
  cutoffIso: string;
}

/**
 * Deletes expired `ChaosLog` rows older than `retentionDays` (default 180d) in bounded batches.
 *
 * Uses an index-friendly upper envelope (`executedAt < envelopeIso`) before applying exact
 * multi-format timestamp normalization across ISO-8601 (`YYYY-MM-DDTHH:MM:SS.sssZ`),
 * SQLite `CURRENT_TIMESTAMP` (`YYYY-MM-DD HH:MM:SS`), and numeric Unix seconds/milliseconds.
 */
export async function purgeExpiredChaosLogs(
  db: RetentionDatabase,
  options: PurgeChaosLogsOptions = {}
): Promise<PurgeChaosLogsResult> {
  const nowMs = options.nowMs ?? Date.now();
  const retentionDays = options.retentionDays ?? CHAOS_LOG_RETENTION_DAYS;
  const batchSize = options.batchSize ?? CHAOS_LOG_PURGE_BATCH_SIZE;
  const maxBatches = options.maxBatches ?? CHAOS_LOG_PURGE_MAX_BATCHES;

  if (!Number.isFinite(nowMs) || retentionDays <= 0 || batchSize <= 0 || maxBatches <= 0) {
    throw new RangeError('Invalid retention purge parameters.');
  }

  const cutoffMs = nowMs - retentionDays * 86_400_000;
  const cutoffIso = new Date(cutoffMs).toISOString();
  // +1 day conservative upper bound ensures space-delimited CURRENT_TIMESTAMP rows (' ' < 'T')
  // remain inside the index range scan before exact unixepoch() filtering evaluates cutoffMs.
  const envelopeIso = new Date(cutoffMs + 86_400_000).toISOString();

  const deleteSql = `
    DELETE FROM "ChaosLog"
    WHERE "id" IN (
      SELECT "id" FROM "ChaosLog"
      WHERE "executedAt" < ?1
        AND (
          CASE
            WHEN typeof("executedAt") IN ('integer', 'real') THEN
              CASE WHEN "executedAt" > 100000000000 THEN ("executedAt" / 1000.0) ELSE "executedAt" END
            ELSE COALESCE(unixepoch("executedAt", 'subsec'), 0)
          END
        ) < unixepoch(?2, 'subsec')
      ORDER BY "executedAt" ASC
      LIMIT ?3
    )
  `;

  let deletedCount = 0;
  let batchesExecuted = 0;
  let truncatedByMaxBatches = false;

  for (let i = 0; i < maxBatches; i++) {
    const res = await db
      .prepare(deleteSql)
      .bind(envelopeIso, cutoffIso, batchSize)
      .run();

    const changes = Number(res?.meta?.changes ?? 0);
    deletedCount += changes;
    batchesExecuted += 1;

    if (changes < batchSize) {
      break;
    }

    if (i === maxBatches - 1) {
      truncatedByMaxBatches = true;
    }
  }

  return {
    deletedCount,
    batchesExecuted,
    truncatedByMaxBatches,
    cutoffIso
  };
}
