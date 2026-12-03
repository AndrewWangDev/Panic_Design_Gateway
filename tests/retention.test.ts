import { describe, it, expect } from 'vitest';
import worker from '../src/index';
import { purgeExpiredChaosLogs, type RetentionDatabase } from '../src/retention';

interface SqliteDatabaseSync {
  exec(sql: string): void;
  prepare(sql: string): {
    run(...args: unknown[]): { changes: number };
    all(...args: unknown[]): Array<Record<string, unknown>>;
  };
  close(): void;
}

async function openInMemorySqlite(): Promise<SqliteDatabaseSync> {
  const sqliteModuleName = ['node', 'sqlite'].join(':');
  const mod = (await import(/* @vite-ignore */ sqliteModuleName)) as {
    DatabaseSync: new (path: string) => SqliteDatabaseSync;
  };
  return new mod.DatabaseSync(':memory:');
}

function createSqliteAdapter(db: SqliteDatabaseSync): RetentionDatabase {
  return {
    prepare(query: string) {
      const stmt = db.prepare(query);
      return {
        bind(...values: unknown[]) {
          return {
            async run() {
              const res = stmt.run(...values);
              return { success: true, meta: { changes: Number(res.changes ?? 0) } };
            }
          };
        }
      };
    }
  };
}

describe('ChaosLog 180-Day Multi-Format Retention Purge (PD-F08a)', () => {
  it('purges expired records across ISO-8601, CURRENT_TIMESTAMP space format, and Unix s/ms without boundary false-positives', async () => {
    const db = await openInMemorySqlite();
    try {
      db.exec(`
        CREATE TABLE "ChaosLog" (
          "id" TEXT NOT NULL PRIMARY KEY,
          "executedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX "ChaosLog_executedAt_idx" ON "ChaosLog"("executedAt");
      `);

      const nowMs = Date.parse('2026-12-03T12:00:00.000Z');
      const cutoffMs = nowMs - 180 * 86_400_000; // 2026-06-06T12:00:00.000Z

      const insert = db.prepare(`INSERT INTO "ChaosLog" ("id", "executedAt") VALUES (?, ?)`);

      // Should BE DELETED (strictly older than 180 days)
      insert.run('old_iso_1', '2026-06-05T23:59:59.000Z');
      insert.run('old_iso_plus00', '2026-06-06T11:59:59.000+00:00');
      insert.run('old_space_curr_ts', '2026-06-06 11:59:59');
      insert.run('old_unix_ms', cutoffMs - 5_000);
      insert.run('old_unix_s', Math.floor((cutoffMs - 60_000) / 1000));

      // Should BE RETAINED (newer than or equal to 180d cutoff, including same-day space format and unparseable values!)
      insert.run('keep_same_day_space_after_cutoff', '2026-06-06 18:30:00'); // '2026-06-06 18:30:00' < '2026-06-06T12:00:00.000Z' lexicographically, MUST KEEP!
      insert.run('keep_exact_cutoff_iso', new Date(cutoffMs).toISOString());
      insert.run('keep_recent_iso', '2026-11-16T09:05:46.732Z');
      insert.run('keep_recent_unix_ms', nowMs - 86_400_000);
      insert.run('keep_recent_unix_s', Math.floor((nowMs - 3600_000) / 1000));
      insert.run('keep_unparseable_garbage', 'not-a-valid-date'); // unixepoch() => NULL, must NOT coerce to 1970 (0)
      insert.run('keep_unparseable_empty', ''); // '' < envelopeIso lexicographically, must still NEVER delete

      const adapter = createSqliteAdapter(db);

      // Run 1: batchSize=2, maxBatches=2 -> deletes 4 of 5 expired rows and signals truncatedByMaxBatches=true
      const pass1 = await purgeExpiredChaosLogs(adapter, {
        nowMs,
        retentionDays: 180,
        batchSize: 2,
        maxBatches: 2
      });
      expect(pass1.deletedCount).toBe(4);
      expect(pass1.batchesExecuted).toBe(2);
      expect(pass1.truncatedByMaxBatches).toBe(true);

      // Run 2: cleans up remaining 1 expired row in 1 batch and halts cleanly
      const pass2 = await purgeExpiredChaosLogs(adapter, {
        nowMs,
        retentionDays: 180,
        batchSize: 2,
        maxBatches: 2
      });
      expect(pass2.deletedCount).toBe(1);
      expect(pass2.batchesExecuted).toBe(1);
      expect(pass2.truncatedByMaxBatches).toBe(false);

      // Run 3: idempotent no-op
      const pass3 = await purgeExpiredChaosLogs(adapter, {
        nowMs,
        retentionDays: 180,
        batchSize: 2,
        maxBatches: 2
      });
      expect(pass3.deletedCount).toBe(0);
      expect(pass3.batchesExecuted).toBe(1);
      expect(pass3.truncatedByMaxBatches).toBe(false);

      const remaining = db.prepare(`SELECT "id" FROM "ChaosLog" ORDER BY "id" ASC`).all() as Array<{ id: string }>;
      expect(remaining.map((r) => r.id)).toEqual([
        'keep_exact_cutoff_iso',
        'keep_recent_iso',
        'keep_recent_unix_ms',
        'keep_recent_unix_s',
        'keep_same_day_space_after_cutoff',
        'keep_unparseable_empty',
        'keep_unparseable_garbage'
      ]);
    } finally {
      db.close();
    }
  });

  it('exposes a Cloudflare scheduled() Cron handler that invokes retention purge on env.DB (PD-F08a)', async () => {
    const db = await openInMemorySqlite();
    try {
      db.exec(`
        CREATE TABLE "ChaosLog" (
          "id" TEXT NOT NULL PRIMARY KEY,
          "executedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
      `);
      db.prepare(`INSERT INTO "ChaosLog" ("id", "executedAt") VALUES (?, ?)`).run('ancient_log', '2020-01-01T00:00:00.000Z');
      db.prepare(`INSERT INTO "ChaosLog" ("id", "executedAt") VALUES (?, ?)`).run('fresh_log', new Date().toISOString());

      const adapter = createSqliteAdapter(db);
      await worker.scheduled(
        {} as ScheduledController,
        { DB: adapter as unknown as D1Database },
        {} as ExecutionContext
      );

      const remaining = db.prepare(`SELECT "id" FROM "ChaosLog"`).all() as Array<{ id: string }>;
      expect(remaining.map((r) => r.id)).toEqual(['fresh_log']);
    } finally {
      db.close();
    }
  });
});
