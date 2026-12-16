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
  await client.exec(`
    CREATE TABLE policy_versions (
      policy_id text NOT NULL,
      version integer NOT NULL,
      status text NOT NULL,
      digest text NOT NULL,
      created_at bigint NOT NULL,
      created_by text NOT NULL,
      provider text NOT NULL,
      source jsonb NOT NULL,
      PRIMARY KEY (policy_id, version)
    );
    CREATE UNIQUE INDEX policy_one_active_idx
      ON policy_versions (policy_id) WHERE status = 'active';
  `);

  const db = drizzle({ client });

  return { db, store: createDrizzlePolicyStore({ db }) };
};

// Compile-time proof: the exported table carries drizzle-orm rc.6's table
// config (including `isAlias`) and is assignable to `PgTable`.
const exportedTable: PgTable = policyVersions;

const document = (version: number): PolicyDocument => ({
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
    expect(Value.Check(PolicyVersionInsertSchema, document(1))).toBe(true);
  });

  test("stores jsonb sources as objects and selects rows the schema accepts", async () => {
    const { db, store } = await createTestStore();
    expect(await store.save(document(1))).toBe(true);
    const [row] = await db.select().from(policyVersions);
    expect(row?.source).toEqual({ maximum: 10 });
    expect(Value.Check(PolicyVersionSelectSchema, row)).toBe(true);
    const [raw] = (
      await db.execute<{ kind: string }>(
        sql`select jsonb_typeof(source) as kind from policy_versions`,
      )
    ).rows;
    expect(raw?.kind).toBe("object");
  });

  test("keeps immutable versions and atomically moves the active pointer", async () => {
    const { store } = await createTestStore();
    expect(await store.save(document(1))).toBe(true);
    expect(await store.save(document(1))).toBe(false);
    expect(await store.save(document(2))).toBe(true);
    expect(await store.activate("agent-actions", 1)).toBe(true);
    expect((await store.getActive("agent-actions"))?.version).toBe(1);
    expect(await store.activate("agent-actions", 2)).toBe(true);
    expect((await store.getActive("agent-actions"))?.version).toBe(2);
    expect((await store.get("agent-actions", 1))?.status).toBe("retired");
    expect(
      (await store.list("agent-actions")).map(({ version }) => version),
    ).toEqual([2, 1]);
    expect(await store.activate("agent-actions", 3)).toBe(false);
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
    expect(await store.activate(doc.policyId, 1)).toBe(true);
    expect(await store.getActive(doc.policyId)).toEqual({
      ...doc,
      status: "active",
    });
    expect(() => policyPostgresSchemaSql("Mixed")).toThrow();
  } finally {
    await client.close();
  }
}, 15000);
