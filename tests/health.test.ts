import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  createAarpClient,
  createAuthzenAdapter,
  createCoazRequest,
  createMemoryPolicyStore,
  createPolicyEngine,
  type PolicyFetch,
} from "../src";
import {
  clearPolicyHealthLog,
  createPolicyHealthChecks,
  type PolicyHealthCheckName,
} from "../src/health";

beforeEach(() => clearPolicyHealthLog());
afterEach(() => clearPolicyHealthLog());

const run = async (name: PolicyHealthCheckName) => {
  const check = createPolicyHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === name,
  );
  if (!check) throw new Error(`no check ${name}`);
  return check.check();
};

const engineWith = (fetch: PolicyFetch, timeoutMs?: number) =>
  createPolicyEngine<{ user: string }>({
    tenantId: "t",
    authorize: () => true,
    adapters: {
      authzen: createAuthzenAdapter({
        endpoint: "https://pdp.example/access/v1/evaluation",
        fetch,
        mapRequest: (input) => input,
        ...(timeoutMs !== undefined && { timeoutMs }),
      }),
    },
    store: Object.freeze(createMemoryPolicyStore()),
  });

const activated = async (engine: ReturnType<typeof engineWith>) => {
  const d = await engine.draft({
    createdBy: "admin",
    policyId: "spend",
    provider: "authzen",
    source: {},
  });
  await engine.activate("spend", 1, {
    operator: "op",
    reason: "review",
    evidence: "ticket",
    expectedRevision: 0,
    digest: d.digest,
  });
  return engine;
};

describe("policy health", () => {
  test("names its five checks, all for the team", () => {
    const checks = createPolicyHealthChecks();
    expect(checks.map((check) => check.name)).toEqual([
      "policy_store",
      "policy_decisions",
      "policy_active",
      "policy_access_requests",
      "policy_coaz",
    ]);
    expect(checks.every((check) => check.describe?.audience === "team")).toBe(
      true,
    );
  });

  test("a deny decision is the engine working", async () => {
    const engine = await activated(
      engineWith(async () => Response.json({ decision: false })),
    );
    expect(await engine.evaluate("spend", { user: "u" })).toMatchObject({
      allowed: false,
    });
    for (const name of [
      "policy_store",
      "policy_decisions",
      "policy_active",
    ] as const)
      expect(await run(name)).toMatchObject({
        observed: { failures: 0 },
        status: "pass",
      });
  });

  test("a decision point that refuses the key fails at once", async () => {
    const engine = await activated(
      engineWith(async () => new Response(null, { status: 403 })),
    );
    await expect(engine.evaluate("spend", { user: "u" })).rejects.toThrow();
    expect(await run("policy_decisions")).toMatchObject({
      message: "Policy evaluation failed: it refuses the app's credentials",
      status: "fail",
    });
  });

  test("a decision point that never answers times out", async () => {
    const engine = await activated(
      engineWith(
        (_url, init) =>
          new Promise((_resolve, reject) =>
            init?.signal?.addEventListener("abort", () =>
              reject(init.signal?.reason),
            ),
          ),
        20,
      ),
    );
    await expect(engine.evaluate("spend", { user: "u" })).rejects.toThrow();
    expect(await run("policy_decisions")).toMatchObject({
      message: expect.stringContaining("it doesn't answer in time"),
      status: "warn",
    });
  });

  test("an unparseable decision is invalid", async () => {
    const engine = await activated(
      engineWith(async () => Response.json({ allowed: true })),
    );
    await expect(engine.evaluate("spend", { user: "u" })).rejects.toThrow();
    expect(await run("policy_decisions")).toMatchObject({
      message: expect.stringContaining("it returns values it can't use"),
    });
  });

  test("a policy with no active version fails at once", async () => {
    const engine = engineWith(async () => Response.json({ decision: true }));
    await expect(engine.evaluate("spend", { user: "u" })).rejects.toThrow(
      "No active policy",
    );
    expect(await run("policy_active")).toMatchObject({
      message: "A policy couldn't be evaluated: no version of it is active",
      observed: { failing: ["spend"] },
      status: "fail",
    });
  });

  test("an untrusted AARP endpoint doesn't count; a failing service does", async () => {
    const client = createAarpClient({
      fetch: async () => new Response("{}", { status: 502 }),
      trustedOrigins: ["https://pdp.example"],
    });
    const request = {
      action: { name: "read" },
      reason: "need it",
      resource: { id: "r", type: "doc" },
      subject: { id: "u", type: "user" },
    };
    await expect(
      client.submit(
        { endpoint: "https://evil.example/aarp", type: "aarp" } as never,
        request as never,
        "key-1",
      ),
    ).rejects.toThrow("Untrusted");
    expect((await run("policy_access_requests")).observed).toMatchObject({
      failures: 0,
    });
    await expect(
      client.submit(
        { endpoint: "https://pdp.example/aarp", type: "aarp" } as never,
        request as never,
        "key-2",
      ),
    ).rejects.toThrow("502");
    expect(await run("policy_access_requests")).toMatchObject({
      message: expect.stringContaining("it can't be reached"),
      status: "warn",
    });
  });

  test("a token that doesn't verify doesn't count; a verifier that throws does", async () => {
    const tool = {
      coaz: true,
      inputSchema: {
        "x-coaz-mapping": {
          context: [],
          resource: [{ id: "'r'", type: "'doc'" }],
          subject: [{ id: "token.sub", type: "'user'" }],
        },
      },
      name: "read",
    };
    await expect(
      createCoazRequest({
        arguments: {},
        evaluate: async () => "x",
        token: {},
        tool,
        verifyToken: () => false,
      }),
    ).rejects.toThrow("verification failed");
    expect((await run("policy_coaz")).observed).toMatchObject({ failures: 0 });
    await expect(
      createCoazRequest({
        arguments: {},
        evaluate: async () => "x",
        token: {},
        tool,
        verifyToken: () => {
          throw new Error("jwks fetch failed");
        },
      }),
    ).rejects.toThrow();
    expect(await run("policy_coaz")).toMatchObject({ status: "warn" });
  });
});
