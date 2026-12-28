# @absolutejs/policy

Immutable, provider-neutral policy lifecycle for agent actions. Drafts are
validated and content-digested, versions only increase, activation atomically
retires the previous version, evaluations record the exact version and digest,
and simulation evaluates an unpersisted candidate without changing live policy.

## Provider-neutral evaluation

`createAuthzenAdapter()` speaks the OpenID AuthZEN evaluation API while custom
adapters can target Cedar, OPA, cloud IAM, or an embedded rules engine. PostgreSQL
enforces one active version per policy with a unique predecessor per tenant and policy.

## AuthZEN, AARP, and COAZ

Version 0.2 adds direct support for the OpenID AuthZEN AARP and COAZ Working
Group Drafts. AARP helpers extract requestable denials, preserve their binding,
submit idempotent access requests, persist portable task handles, and only
produce approval context for a fresh PDP evaluation. COAZ validates MCP
`coaz` / `x-coaz-mapping` declarations and constructs single or aligned bulk
SARC requests through an injected CEL evaluator. Any mapping, PDP, or decision
failure denies tool execution.

## Drizzle persistence

Version 0.3 adds `@absolutejs/policy/drizzle`, a typed Postgres store for
production deployments including Neon:

```ts
import {
  createDrizzlePolicyStore,
  policyDrizzleSchema,
} from "@absolutejs/policy/drizzle";

const policyStore = createDrizzlePolicyStore({ db });
```

Include `policyDrizzleSchema` in the host's normal Drizzle migrations; the
store never mutates schema at runtime. Activation locks a policy's versions,
retires the prior active row, and moves the active pointer transactionally,
backed by the one-active partial unique index. `PolicyVersionInsertSchema` and
`PolicyVersionSelectSchema` are generated from the table with Drizzle-TypeBox.
The structural SQL adapter remains available for compatibility, while new
Drizzle applications can stay fully typed end to end.

## Health checks

`@absolutejs/policy/health` gives checks for `@absolutejs/health` (an
optional peer):

```ts
import { createHealthChecker } from "@absolutejs/health";
import { createPolicyHealthChecks } from "@absolutejs/policy/health";

const checker = createHealthChecker({ checks: createPolicyHealthChecks() });
```

| Check                    | Fails when                                                                                          |
| ------------------------ | --------------------------------------------------------------------------------------------------- |
| `policy_store`           | The policy store keeps failing. Missing tables fail at once.                                        |
| `policy_decisions`       | A provider keeps failing or timing out. A refused key fails at once. A deny decision doesn't count. |
| `policy_active`          | A policy that is evaluated has no active version. Fails at once until one is activated.             |
| `policy_access_requests` | The AARP service keeps failing or timing out. A denial naming an untrusted endpoint doesn't count.  |
| `policy_coaz`            | The CoAZ token verifier or CEL evaluator keeps throwing. A token that doesn't verify doesn't count. |

`createPolicyEngine`, `createAarpClient` and `createCoazRequest` record their
calls; nothing to wire. Messages carry provider, method and policy ids only,
never a subject, resource, input or token. Options: `windowMs` (15 min),
`failAfter` (3), `graceMs` (2 min), `exclude`, `describe`, `group`.

`createAuthzenAdapter` and `createAarpClient` give up on a call after
`timeoutMs` (default 10 s), and their errors carry the HTTP `status`.

## Check persistence

Run `absolute doctor --policy --production` or
`bunx @absolutejs/doctor --policy --production` with Doctor 0.16.
Review calls to the memory store before deploying. Its contents disappear
on restart and are local to each process. For Drizzle, supply a PostgreSQL
database as `db` and include `policyDrizzleSchema` in your migrations.
Doctor checks the peer version and arguments without opening the database.

For the direct PostgreSQL adapter use `createPostgresPolicyStore({ client, namespace })`.
Apply `policyPostgresSchemaSql(namespace)` through your migration process.
The namespace defaults to `policy`. Use lowercase letters, digits and
underscores, starting with a letter or underscore. Direct SQL and Drizzle
use different tables. Plan a data migration before switching.

## Migration to 0.6

Pause old writers and archive the legacy tables. Apply policyPostgresSchemaSql() or policyDrizzleSchemaSql() for the new empty ledger. Retain historical rows read-only. Verify ownership, review each source offline and draft it under its verified tenant. Never copy an old active flag or reuse an old approval. Issue new approvals after activation.

Create an engine per verified tenant with tenantId, store, adapters and authorize. Bind authorize to the host principal and check each operation, the exact document and operator review. Supply an independently reviewed digest, expectedRevision (current active version, zero for first activation), operator, reason and evidence to activate as the third argument. A conflict can return false or throw. Reload and review again. To restore earlier rules draft a new version. Treat simulation decisions as previews only.

Use engine.revision(policyId) for Agency with immutable local policy logic. For external policy services also include the trusted current remote revision and configuration. Fail closed when unavailable. Enforce these checks on every dispatch. Keep raw stores private.

## Apps that may not create schemas

On a shared database an app usually owns one schema and may not make more. Pass
a prefix instead of a schema name, to the SQL and to every store:

```ts
const tables = { prefix: "policy" };

policyPostgresSchemaSql(tables);
// and `namespace: tables` when you create a store
```

The tables are then made in the connection's own schema, as `policy_…`. A prefix
is at most 16 lowercase letters, digits and underscores.
