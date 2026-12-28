import { withTenantDatabase } from "./tenantDatabase";
import { SQL } from "bun";
import { drizzle } from "drizzle-orm/bun-sql";
import { createDrizzlePolicyStore } from "../src/drizzle";
import {
  createPolicyEngine,
  createMemoryPolicyStore,
  createPostgresPolicyStore,
  policyPostgresSchemaSql,
  policyDrizzleSchemaSql,
  type PolicyStore,
} from "../src";
import { expect, test } from "bun:test";
async function exercise(store: PolicyStore) {
  const hold = Promise.withResolvers<void>(),
    started = Promise.withResolvers<void>();
  const adapters = {
    test: {
      evaluate: async () => {
        started.resolve();
        await hold.promise;
        return { allowed: true };
      },
    },
  };
  const engine = (tenantId: string) =>
    createPolicyEngine({ adapters, tenantId, store, authorize: () => true });
  const p = engine("t"),
    q = engine("other");
  const source = { rule: "allow" };
  const draft = {
    policyId: "same",
    createdBy: "tester",
    provider: "test",
    source,
  };
  const d = p.draft(draft);
  source.rule = "changed";
  const one = await d;
  expect(one.source).toEqual({ rule: "allow" });
  const two = await p.draft(draft),
    three = await p.draft(draft);
  const review = (digest: string, expectedRevision: number) => ({
    operator: "op",
    reason: "review",
    evidence: "ref",
    digest,
    expectedRevision,
  });
  await expect(p.activate("same", 1, review(two.digest, 0))).rejects.toThrow();
  expect(await p.activate("same", 1, review(one.digest, 0))).toBe(true);
  await expect(q.revision("same")).rejects.toThrow();
  const deciding = p.evaluate("same", {});
  await started.promise;
  const results = await Promise.allSettled(
    [two, three].map((row) =>
      p.activate("same", row.version, review(row.digest, 1)),
    ),
  );
  expect(
    results.filter((r) => r.status === "fulfilled" && r.value),
  ).toHaveLength(1);
  hold.resolve();
  await expect(deciding).rejects.toThrow();
  const v = await store.getActive("t", "same");
  expect(v?.activation?.operator).toBe("op");
  expect(await p.revision("same")).toBe(v!.digest);
  await expect(
    p.activate("same", 1, review(one.digest, v!.version)),
  ).rejects.toThrow();
}
test("immutable sources, no stale allows, no rollback", () =>
  exercise(createMemoryPolicyStore()));
const url = process.env.POLICY_TEST_DATABASE_URL;
test.skipIf(!url)("PostgreSQL activation and Drizzle", async () => {
  const db = new SQL(url!);
  try {
    await db
      .unsafe(policyPostgresSchemaSql() + policyDrizzleSchemaSql())
      .simple();
    await exercise(
      createPostgresPolicyStore({
        client: {
          async query<Row>(s: string, a: readonly unknown[] = []) {
            return { rows: (await db.unsafe(s, [...a])) as Row[] };
          },
        },
      }),
    );
    await exercise(createDrizzlePolicyStore({ db: drizzle({ client: db }) }));
  } finally {
    await db.close();
  }
});

test.skipIf(!url)("an app that may not create schemas uses a prefix", () =>
  withTenantDatabase(url!, async (db) => {
    const namespace = { prefix: "app_policy" };
    await expect(
      (async () => db.unsafe(policyPostgresSchemaSql()))(),
    ).rejects.toThrow("permission denied");
    await db.unsafe(policyPostgresSchemaSql(namespace));
    await exercise(
      createPostgresPolicyStore({
        client: {
          async query<Row>(s: string, a: readonly unknown[] = []) {
            return { rows: (await db.unsafe(s, [...a])) as Row[] };
          },
        },
        namespace,
      }),
    );
    await db`delete from app_policy_versions_v6`;
    await exercise(
      createDrizzlePolicyStore({ db: drizzle({ client: db }), namespace }),
    );
  }),
);
