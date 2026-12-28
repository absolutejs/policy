import type { PolicyTables } from "./tables";
import { sql } from "drizzle-orm";
import { sqlStore, type PolicySqlClient } from "./index";
import {
  bigint,
  customType,
  index,
  integer,
  pgTable,
  primaryKey,
  text,
  uniqueIndex,
  type PgAsyncDatabase,
} from "drizzle-orm/pg-core";
import { createInsertSchema, createSelectSchema } from "drizzle-orm/typebox";
import type { PolicyDocument, PolicyStatus, PolicyStore } from "./index";

const portableJsonb = customType<{ data: unknown; driverData: unknown }>({
  dataType: () => "jsonb",
  fromDriver: (value) =>
    typeof value === "string" ? JSON.parse(value) : value,
  toDriver: (value) => JSON.stringify(value),
});

export const policyVersions = pgTable(
  "policy_versions_v6",
  {
    tenantId: text("tenant_id").notNull(),
    policyId: text("policy_id").notNull(),
    version: integer().notNull(),
    data: portableJsonb().notNull(),
    previous: integer(),
    activation: portableJsonb(),
  },
  (t) => [
    primaryKey({ columns: [t.tenantId, t.policyId, t.version] }),
    uniqueIndex("policy_predecessor_v6").on(t.tenantId, t.policyId, t.previous),
  ],
);
export const policyDrizzleSchema = { policyVersions };
export const PolicyVersionInsertSchema = createInsertSchema(policyVersions);
export const PolicyVersionSelectSchema = createSelectSchema(policyVersions);
type AnyPgDatabase = PgAsyncDatabase<any, any>;
export type CreateDrizzlePolicyStoreOptions<DB extends AnyPgDatabase> = {
  db: DB;
  /** Where the tables are, when not `public.policy_versions_v6`. */
  namespace?: PolicyTables;
};
// Only internal SQL templates become raw fragments. All values stay bound.
function bridge(db: Pick<AnyPgDatabase, "execute">): PolicySqlClient {
  return {
    async query<Row>(query: string, params: readonly unknown[] = []) {
      const stmt = sql.empty();
      for (const part of query.split(/(\$\d+)/)) {
        if (/^\$\d+$/.test(part))
          stmt.append(sql`${params[Number(part.slice(1)) - 1]}`);
        else stmt.append(sql.raw(part));
      }
      const result = (await db.execute(stmt)) as unknown as
        | Row[]
        | { rows: Row[] };
      return { rows: Array.isArray(result) ? result : result.rows };
    },
  };
}
export const createDrizzlePolicyStore = <DB extends AnyPgDatabase>({
  db,
  namespace,
}: CreateDrizzlePolicyStoreOptions<DB>) => sqlStore(bridge(db), namespace);
