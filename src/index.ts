import {
  recordPolicyCall,
  recordPolicyProblem,
  recordPolicySuccess,
  watchPolicyCalls,
} from "./healthLog";
import { DEFAULT_POLICY_TIMEOUT_MS, policyResponseError } from "./response";
import { policyNamespace } from "./namespace";
export type PolicyStatus = "draft" | "active" | "retired";
export * from "./aarp";
export * from "./coaz";
export type PolicyDocument = {
  tenantId: string;
  activation?: Activation;
  createdAt: number;
  createdBy: string;
  digest: string;
  policyId: string;
  provider: string;
  source: unknown;
  status: PolicyStatus;
  version: number;
};
export type PolicyDecision = {
  tenantId: string;
  simulation: boolean;
  allowed: boolean;
  decisionId: string;
  evaluatedAt: number;
  metadata?: Record<string, unknown>;
  policyDigest: string;
  policyId: string;
  policyVersion: number;
  reason?: string;
};
export type PolicyAdapter<Input = unknown> = {
  evaluate: (
    document: PolicyDocument,
    input: Input,
  ) => Promise<
    Omit<
      PolicyDecision,
      | "decisionId"
      | "tenantId"
      | "simulation"
      | "evaluatedAt"
      | "policyDigest"
      | "policyId"
      | "policyVersion"
    >
  >;
  validate?: (source: unknown) => Promise<void> | void;
};
export type PolicyReview = {
  operator: string;
  reason: string;
  evidence: string;
  expectedRevision: number;
  digest: string;
};
export type Activation = PolicyReview & { at: number };
export type PolicyStore = {
  activate(
    tenant: string,
    id: string,
    version: number,
    a: Activation,
  ): Promise<boolean>;
  get(
    tenant: string,
    id: string,
    version: number,
  ): Promise<PolicyDocument | undefined>;
  getActive(tenant: string, id: string): Promise<PolicyDocument | undefined>;
  list(tenant: string, id: string): Promise<PolicyDocument[]>;
  save(document: PolicyDocument): Promise<boolean>;
};
function check(value: unknown): asserts value {
  if (!value) throw Error("Invalid, stale or unauthorized policy");
}
function text(value: unknown) {
  check(
    typeof value === "string" &&
      !!value &&
      value.trim() === value &&
      value.length <= 512 &&
      value.isWellFormed() &&
      !value.includes("\0"),
  );
}
function canonical(v: unknown): string {
  if (
    v === null ||
    typeof v === "boolean" ||
    typeof v === "string" ||
    (typeof v === "number" && Number.isFinite(v))
  )
    return JSON.stringify(v);
  if (Array.isArray(v)) {
    check(Object.keys(v).length === v.length);
    return "[" + Array.from(v, canonical).join(",") + "]";
  }
  check(
    v && typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype,
  );
  return (
    "{" +
    Object.keys(v)
      .sort()
      .map(
        (k) =>
          JSON.stringify(k) +
          ":" +
          canonical((v as Record<string, unknown>)[k]),
      )
      .join(",") +
    "}"
  );
}
const copy = structuredClone;
const fingerprint = ({
  tenantId,
  policyId,
  provider,
  source,
  version,
  createdAt,
  createdBy,
}: PolicyDocument) =>
  new Bun.CryptoHasher("sha256")
    .update(
      canonical({
        tenantId,
        policyId,
        provider,
        source,
        version,
        createdAt,
        createdBy,
      }),
    )
    .digest("hex");
export function createMemoryPolicyStore(): PolicyStore {
  const map = new Map<string, PolicyDocument>();
  const key = (t: string, id: string, v: number) => JSON.stringify([t, id, v]);
  const rows = (t: string, id: string) =>
    [...map.values()]
      .filter((d) => d.tenantId === t && d.policyId === id)
      .sort((a, b) => b.version - a.version);
  const active = (t: string, id: string) =>
    rows(t, id).find((d) => d.status === "active");
  return {
    async list(t, id) {
      return copy(rows(t, id));
    },
    async getActive(t, id) {
      return copy(active(t, id));
    },
    async get(t, id, v) {
      return copy(map.get(key(t, id, v)));
    },
    async save(d) {
      const k = key(d.tenantId, d.policyId, d.version);
      if (map.has(k) || d.status !== "draft" || d.activation) return false;
      map.set(k, copy(d));
      return true;
    },
    async activate(t, id, v, a) {
      const current = active(t, id),
        next = map.get(key(t, id, v));
      if (
        !next ||
        next.digest !== a.digest ||
        next.status !== "draft" ||
        v <= a.expectedRevision ||
        (current?.version ?? 0) !== a.expectedRevision
      )
        return false;
      if (current) current.status = "retired";
      next.activation = copy(a);
      next.status = "active";
      return true;
    },
  };
}
export type PolicyAccess = {
  tenantId: string;
  operation: "draft" | "activate" | "evaluate" | "simulate" | "revision";
  document: PolicyDocument;
  review?: PolicyReview;
};
export function createPolicyEngine<Input>({
  tenantId,
  authorize,
  adapters,
  now = Date.now,
  store,
}: {
  tenantId: string;
  authorize: (a: PolicyAccess) => boolean | Promise<boolean>;
  adapters: Record<string, PolicyAdapter<Input>>;
  now?: () => number;
  store: PolicyStore;
}) {
  text(tenantId);
  check(typeof authorize === "function");
  const policies = watchPolicyCalls("store", store, { prefix: "store." });
  const time = () => {
    const n = now();
    check(Number.isSafeInteger(n) && n >= 0);
    return n;
  };
  const access = async (
    operation: PolicyAccess["operation"],
    d: PolicyDocument,
    id: string,
    review?: PolicyReview,
  ) => {
    text(id);
    text(d.provider);
    text(d.createdBy);
    check(
      d.tenantId === tenantId &&
        d.policyId === id &&
        d.digest === fingerprint(d),
    );
    check(
      (await authorize(copy({ tenantId, operation, document: d, review }))) ===
        true,
    );
    if (!Object.hasOwn(adapters, d.provider))
      throw Error("Unknown policy provider");
    const adapter = adapters[d.provider];
    check(adapter);
    await adapter.validate?.(copy(d.source));
    return adapter;
  };
  async function current(id: string) {
    text(id);
    const d = await policies.getActive(tenantId, id);
    if (!d) {
      recordPolicyProblem("policies", id, "missing");
      throw Error("No active policy");
    }
    check(
      d.tenantId === tenantId &&
        d.policyId === id &&
        d.status === "active" &&
        d.digest === fingerprint(d) &&
        d.activation?.digest === d.digest &&
        d.version > d.activation.expectedRevision,
    );
    recordPolicySuccess("policies", id);
    return d;
  }
  const make = (
    p: Pick<PolicyDocument, "policyId" | "createdBy" | "provider" | "source">,
    version: number,
  ): PolicyDocument => {
    check(Number.isSafeInteger(version) && version >= 0);
    const d: PolicyDocument = {
      tenantId,
      policyId: p.policyId,
      provider: p.provider,
      createdBy: p.createdBy,
      source: copy(p.source),
      version,
      digest: "",
      createdAt: time(),
      status: "draft",
    };
    d.digest = fingerprint(d);
    return d;
  };
  async function decide(
    d: PolicyDocument,
    id: string,
    input: Input,
    simulation: boolean,
  ): Promise<PolicyDecision> {
    const adapter = await access(simulation ? "simulate" : "evaluate", d, id);
    const result = copy(
      await recordPolicyCall("adapters", d.provider + ".evaluate", () =>
        adapter.evaluate(copy(d), input),
      ),
    );
    check(typeof result.allowed === "boolean");
    if (!simulation) check((await current(id)).digest === d.digest);
    return {
      ...result,
      tenantId,
      simulation,
      decisionId: "decision_" + crypto.randomUUID(),
      evaluatedAt: time(),
      policyDigest: d.digest,
      policyId: id,
      policyVersion: d.version,
    };
  }
  return {
    async draft(
      raw: Pick<
        PolicyDocument,
        "policyId" | "createdBy" | "provider" | "source"
      >,
    ) {
      const p = copy(raw);
      text(p.policyId);
      const versions = await policies.list(tenantId, p.policyId);
      const d = make(p, (versions[0]?.version ?? 0) + 1);
      await access("draft", d, p.policyId);
      if (!(await policies.save(d)))
        throw Error("Policy version already exists");
      return d;
    },
    async activate(id: string, v: number, approval: PolicyReview) {
      const r = copy(approval);
      text(id);
      text(r.operator);
      text(r.reason);
      text(r.evidence);
      check(
        Number.isSafeInteger(v) &&
          Number.isSafeInteger(r.expectedRevision) &&
          r.expectedRevision >= 0 &&
          v > r.expectedRevision,
      );
      const d = await policies.get(tenantId, id, v);
      check(
        d && d.version === v && d.status === "draft" && d.digest === r.digest,
      );
      await access("activate", d, id, r);
      return policies.activate(tenantId, id, v, { ...r, at: time() });
    },
    async revision(id: string) {
      const d = await current(id);
      await access("revision", d, id);
      check((await current(id)).digest === d.digest);
      return d.digest;
    },
    async evaluate(id: string, input: Input) {
      const snapshot = copy(input);
      return decide(await current(id), id, snapshot, false);
    },
    async simulate(p: { provider: string; source: unknown }, input: Input) {
      return decide(
        make({ ...p, createdBy: "simulation", policyId: "simulation" }, 0),
        "simulation",
        copy(input),
        true,
      );
    },
  };
}
export type PolicyFetch = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

export const createAuthzenAdapter = <Input>({
  endpoint,
  fetch: request = fetch,
  headers,
  mapRequest,
  timeoutMs = DEFAULT_POLICY_TIMEOUT_MS,
}: {
  endpoint: string;
  fetch?: PolicyFetch;
  headers?: HeadersInit | (() => HeadersInit | Promise<HeadersInit>);
  mapRequest: (input: Input, document: PolicyDocument) => unknown;
  /** How long one evaluation may take. Default 10 s. */
  timeoutMs?: number;
}): PolicyAdapter<Input> => ({
  evaluate: async (document, input) => {
    const supplied = typeof headers === "function" ? await headers() : headers;
    const response = await request(endpoint, {
      body: JSON.stringify(mapRequest(input, document)),
      headers: {
        "content-type": "application/json",
        ...Object.fromEntries(new Headers(supplied)),
      },
      method: "POST",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok)
      throw policyResponseError(
        `AuthZEN PDP failed: ${response.status}`,
        response.status,
      );
    const body = (await response.json()) as {
      decision?: boolean;
      context?: Record<string, unknown>;
    };
    if (typeof body.decision !== "boolean")
      throw new Error("Invalid AuthZEN decision response");
    return {
      allowed: body.decision,
      metadata: body.context,
      reason: body.decision ? undefined : "authzen_denied",
    };
  },
});

export type PolicySqlResult<Row> = { rows: Row[]; rowCount?: number };
export type PolicySqlClient = {
  query: <Row = Record<string, unknown>>(
    text: string,
    values?: readonly unknown[],
  ) => Promise<PolicySqlResult<Row>>;
};
const nsOf = (value: string) => {
  if (value.length > 63 || !policyNamespace.test(value))
    throw new Error("Policy namespace must be a simple identifier");
  return value;
};
function table(ns?: string) {
  return ns ? nsOf(ns) + ".versions_v6" : "public.policy_versions_v6";
}
export const policyPostgresSchemaSql = (namespace = "policy") =>
  "CREATE SCHEMA IF NOT EXISTS " + nsOf(namespace) + ";" + schema(namespace);
export const policyDrizzleSchemaSql = () => schema();
function schema(ns?: string) {
  return (
    "CREATE TABLE IF NOT EXISTS " +
    table(ns) +
    " (tenant_id text NOT NULL,policy_id text NOT NULL,version integer NOT NULL CHECK(version>0),data jsonb NOT NULL,previous integer CHECK(previous>=0 AND previous<version),activation jsonb,PRIMARY KEY(tenant_id,policy_id,version),UNIQUE(tenant_id,policy_id,previous),CHECK((activation IS NULL)=(previous IS NULL)));"
  );
}
export const createPostgresPolicyStore = ({
  client,
  namespace = "policy",
}: {
  client: PolicySqlClient;
  namespace?: string;
}) => sqlStore(client, nsOf(namespace));
export function sqlStore(
  client: PolicySqlClient,
  namespace?: string,
): PolicyStore {
  const t = table(namespace);
  async function read(
    tenant: string,
    id: string,
    where = "",
    args: unknown[] = [],
  ) {
    const rows = (
      await client.query<{
        data: PolicyDocument | string;
        activation: Activation | string | null;
        active: number;
      }>(
        "SELECT data,activation,(SELECT max(version) FROM " +
          t +
          " WHERE tenant_id=$1 AND policy_id=$2 AND previous IS NOT NULL) AS active FROM " +
          t +
          " WHERE tenant_id=$1 AND policy_id=$2 " +
          where +
          " ORDER BY version DESC",
        [tenant, id, ...args],
      )
    ).rows;
    return rows.map((r) => {
      const d: PolicyDocument =
        typeof r.data === "string" ? JSON.parse(r.data) : r.data;
      if (r.activation !== null) {
        d.activation =
          typeof r.activation === "string"
            ? JSON.parse(r.activation)
            : r.activation;
        d.status = d.version === Number(r.active) ? "active" : "retired";
      }
      return d;
    });
  }
  return {
    list: (tenant, id) => read(tenant, id),
    async get(tenant, id, v) {
      return (await read(tenant, id, "AND version=$3", [v]))[0];
    },
    async getActive(tenant, id) {
      return (await read(tenant, id, "AND previous IS NOT NULL"))[0];
    },
    async save(d) {
      return (
        d.status === "draft" &&
        !d.activation &&
        (
          await client.query(
            "INSERT INTO " +
              t +
              "(tenant_id,policy_id,version,data) VALUES($1,$2,$3,$4::text::jsonb) ON CONFLICT DO NOTHING RETURNING version",
            [d.tenantId, d.policyId, d.version, JSON.stringify(d)],
          )
        ).rows.length === 1
      );
    },
    async activate(tenant, id, v, a) {
      // A unique predecessor fences even competing updates of different rows.
      return (
        (
          await client.query(
            "UPDATE " +
              t +
              " SET previous=$4,activation=$5::text::jsonb WHERE tenant_id=$1 AND policy_id=$2 AND version=$3 AND previous IS NULL AND data->>'digest'=$6 AND version>$4 AND $4=COALESCE((SELECT max(version) FROM " +
              t +
              " WHERE tenant_id=$1 AND policy_id=$2 AND previous IS NOT NULL),0) RETURNING version",
            [tenant, id, v, a.expectedRevision, JSON.stringify(a), a.digest],
          )
        ).rows.length === 1
      );
    },
  };
}
