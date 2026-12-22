import { policyDrizzleSchemaSql } from "../src";
const activation = (v: number, digest = "digest-" + v) => ({
  operator: "op",
  reason: "review",
  evidence: "ticket",
  expectedRevision: v - 1,
  digest,
  at: 100,
});
import { PGlite } from "@electric-sql/pglite";
import { Type } from "typebox";
import { Value } from "typebox/value";
import { describe, expect, test } from "bun:test";
import { sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/pglite";
import type { PgTable } from "drizzle-orm/pg-core";
import {
  createDrizzlePolicyStore,
  policyVersions,
  PolicyVersionInsertSchema,
  PolicyVersionSelectSchema,
} from "../src/drizzle";
import type { PolicyDocument } from "../src";

const createTestStore = async () => {
  const client = new PGlite();
  await client.exec(policyDrizzleSchemaSql());

  const db = drizzle({ client });

  return { db, store: createDrizzlePolicyStore({ db }) };
};

// Compile-time proof: the exported table carries drizzle-orm rc.6's table
// config (including `isAlias`) and is assignable to `PgTable`.
const exportedTable: PgTable = policyVersions;

const document = (version: number): PolicyDocument => ({
  tenantId: "t",
  createdAt: version,
  createdBy: "admin",
  digest: `digest-${version}`,
  policyId: "agent-actions",
  provider: "local",
  source: { maximum: version * 10 },
  status: "draft",
  version,
});

describe("createDrizzlePolicyStore", () => {
  test("derives typebox 1.x schemas from the Drizzle table", () => {
    expect(exportedTable).toBe(policyVersions);
    expect(Type.IsObject(PolicyVersionInsertSchema)).toBe(true);
    expect(Type.IsObject(PolicyVersionSelectSchema)).toBe(true);
    expect(
      Value.Check(PolicyVersionInsertSchema, {
        tenantId: "t",
        policyId: "p",
        version: 1,
        data: document(1),
      }),
    ).toBe(true);
  });

  test("stores jsonb sources as objects and selects rows the schema accepts", async () => {
    const { db, store } = await createTestStore();
    expect(await store.save(document(1))).toBe(true);
    const [row] = await db.select().from(policyVersions);
    expect((row?.data as PolicyDocument).source).toEqual({ maximum: 10 });
    expect(Value.Check(PolicyVersionSelectSchema, row)).toBe(true);
    const [raw] = (
      await db.execute<{ kind: string }>(
        sql`select jsonb_typeof(data->'source') as kind from policy_versions_v6`,
      )
    ).rows;
    expect(raw?.kind).toBe("object");
  });

  test("keeps immutable versions and atomically moves the active pointer", async () => {
    const { store } = await createTestStore();
    expect(await store.save(document(1))).toBe(true);
    expect(await store.save(document(1))).toBe(false);
    expect(await store.save(document(2))).toBe(true);
    expect(await store.activate("t", "agent-actions", 1, activation(1))).toBe(
      true,
    );
    expect((await store.getActive("t", "agent-actions"))?.version).toBe(1);
    expect(await store.activate("t", "agent-actions", 2, activation(2))).toBe(
      true,
    );
    expect((await store.getActive("t", "agent-actions"))?.version).toBe(2);
    expect((await store.get("t", "agent-actions", 1))?.status).toBe("retired");
    expect(
      (await store.list("t", "agent-actions")).map(({ version }) => version),
    ).toEqual([2, 1]);
    expect(await store.activate("t", "agent-actions", 3, activation(3))).toBe(
      false,
    );
  });
});

test("direct PostgreSQL persists and activates policy versions in the configured namespace", async () => {
  const { createPostgresPolicyStore, policyPostgresSchemaSql } = await import(
    "../src"
  );
  const client = new PGlite();
  try {
    const namespace = "review_1";
    await client.exec(policyPostgresSchemaSql(namespace));
    const store = createPostgresPolicyStore({
      client: {
        query: (text, params) => client.query(text, params ? [...params] : []),
      },
      namespace,
    });
    const doc: PolicyDocument = {
      tenantId: "t",
      createdAt: 1,
      createdBy: "user",
      digest: "sample",
      policyId: "sample",
      provider: "local",
      source: {},
      status: "draft",
      version: 1,
    };
    expect(await store.save(doc)).toBe(true);
    expect(
      await store.activate("t", doc.policyId, 1, activation(1, "sample")),
    ).toBe(true);
    expect(await store.getActive("t", doc.policyId)).toEqual({
      ...doc,
      activation: activation(1, "sample"),
      status: "active",
    });
    expect(() => policyPostgresSchemaSql("Mixed")).toThrow();
  } finally {
    await client.close();
  }
}, 15000);
