/**
 * `@absolutejs/policy/health` — the health checks of the policy engine, for
 * `@absolutejs/health`. Each check is described, so a status page can import
 * it. All of them are for the team.
 *
 *   const checker = createHealthChecker({
 *     checks: createPolicyHealthChecks({ exclude: ["policy_coaz"] }),
 *   });
 *
 * Nothing to wire: `createPolicyEngine` records each call to its store and
 * provider adapters, `createAarpClient` each AARP call and
 * `createCoazRequest` each token check and CEL evaluation. A deny decision, a
 * token that doesn't verify and a denial naming an untrusted AARP endpoint
 * don't count. Messages name dependencies, providers, methods and policy ids
 * only: never a subject, resource, input or token.
 */
import type {
  CheckResult,
  HealthCheckDefinition,
  HealthDescription,
  HealthStatus,
} from "@absolutejs/health";
import {
  policyCounts,
  policyHealthEvents,
  type PolicyFailureKind,
  type PolicyHealthEvent,
  type PolicyHealthSeries,
} from "./healthLog";

export { clearPolicyHealthLog, type PolicyHealthEvent } from "./healthLog";

export type PolicyHealthCheckName =
  | "policy_store"
  | "policy_decisions"
  | "policy_active"
  | "policy_access_requests"
  | "policy_coaz";

export type PolicyHealthOptions = {
  /** Suggested status page heading, for checks you make public. */
  group?: string;
  /** The window failures are counted over. Default 15 min. */
  windowMs?: number;
  /** Failures in a row, with no success between, that fail a check. Default 3. */
  failAfter?: number;
  /** After the checks are created, how long a failing check passes (with
   *  `observed.wouldBe`). Default 2 min. */
  graceMs?: number;
  /** Leave out checks for parts the app doesn't use. */
  exclude?: readonly PolicyHealthCheckName[];
  /** Per check: change its title, impact, audience, group or summary. */
  describe?: Partial<Record<PolicyHealthCheckName, Partial<HealthDescription>>>;
  /** Clock, for tests. */
  now?: () => number;
};

const SOURCE = "@absolutejs/policy";
const MINUTE = 60_000;
const DEFAULT_WINDOW_MS = 15 * MINUTE;
const DEFAULT_GRACE_MS = 2 * MINUTE;
const DEFAULT_FAIL_AFTER = 3;
/* Half of them failing is broken, even when others get through. */
const BROKEN_SHARE = 0.5;
const ATTEMPTS_TO_JUDGE = 5;

/* Refused credentials or missing tables stop everything until fixed. */
const LASTING: readonly PolicyHealthEvent["kind"][] = [
  "credentials",
  "missing",
  "schema",
];
const REASONS: Partial<Record<PolicyFailureKind, string>> = {
  invalid: ": it returns values it can't use",
  missing: ": no version of it is active",
  busy: ": it is rate limiting or out of capacity",
  conflict: ": writes keep colliding",
  credentials: ": it refuses the app's credentials",
  down: ": it can't be reached",
  full: ": it is out of space",
  permission: ": it refuses the app's role",
  readonly: ": it only accepts reads",
  rejected: ": it refuses the request",
  schema: ": its tables are missing or out of date",
  timeout: ": it doesn't answer in time",
};

const verdict = (
  status: HealthStatus,
  message: string,
  observed?: Record<string, unknown>,
): CheckResult => ({ message, status, ...(observed && { observed }) });

const failuresInRow = (events: readonly PolicyHealthEvent[]) =>
  events.slice(events.findLastIndex((event) => event.ok) + 1);

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;
const times = (count: number) => plural(count, "time", "times");

const reason = (events: readonly PolicyHealthEvent[]) => {
  const [first] = events;
  return first &&
    first.kind !== "success" &&
    events.every((event) => event.kind === first.kind)
    ? (REASONS[first.kind] ?? "")
    : "";
};

export const createPolicyHealthChecks = (
  options: PolicyHealthOptions = {},
): HealthCheckDefinition[] => {
  const now = options.now ?? Date.now;
  const createdAt = now();
  const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
  const failAfter = options.failAfter ?? DEFAULT_FAIL_AFTER;
  const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
  const excluded = new Set(options.exclude ?? []);
  const inWindow = `in the last ${Math.round(windowMs / MINUTE)} min`;

  const graced = (result: CheckResult): CheckResult =>
    result.status !== "pass" && now() - createdAt < graceMs
      ? verdict("pass", `Starting: ${result.message}`, {
          ...result.observed,
          wouldBe: result.status,
        })
      : result;

  const checks: HealthCheckDefinition[] = [];
  const add = (
    name: PolicyHealthCheckName,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    check: () => CheckResult | Promise<CheckResult>,
  ) => {
    if (excluded.has(name)) return;
    const audience =
      options.describe?.[name]?.audience ?? description.audience ?? "team";
    checks.push({
      check: async () => graced(await check()),
      describe: {
        impact: "degraded",
        ...(options.group && audience === "public" && { group: options.group }),
        ...description,
        ...options.describe?.[name],
        audience,
        source: SOURCE,
      },
      kind: "readiness",
      name,
    });
  };

  /* Each part is judged by itself, so one that always fails can't hide behind
   * the others. */
  const judge = (
    series: PolicyHealthSeries,
    words: { failed: string; working: string },
    settings: { quiet?: PolicyFailureKind; share?: number } = {},
  ) => {
    const since = now() - windowMs;
    const tolerated = settings.share ?? 0;
    const events = policyHealthEvents(series).filter(
      (event) => event.at >= since,
    );
    const byPart = Map.groupBy(events, (event) => event.key);
    const parts = [...byPart].map(([key, own]) => {
      const counts = policyCounts(series, key, since);
      return {
        counts,
        failures: own.filter((event) => !event.ok),
        key,
        row: failuresInRow(own),
        share: counts.failed / Math.max(1, counts.failed + counts.ok),
      };
    });
    const worst = parts.toSorted((a, b) => b.row.length - a.row.length);
    const observed = {
      failing: parts
        .filter((part) => part.failures.length > 0)
        .map((part) => part.key),
      failures: parts.reduce((sum, part) => sum + part.counts.failed, 0),
      failuresInRow: worst[0]?.row.length ?? 0,
      successes: parts.reduce((sum, part) => sum + part.counts.ok, 0),
      windowMs,
    };
    const stays = worst.find(({ row }) => {
      const last = row.at(-1);
      return last !== undefined && LASTING.includes(last.kind);
    });
    if (stays)
      return verdict(
        "fail",
        `${words.failed}${reason(stays.row.slice(-1))}`,
        observed,
      );
    const [longest] = worst;
    if (longest && longest.row.length >= failAfter)
      return verdict(
        "fail",
        `${words.failed} ${times(longest.row.length)} in a row${reason(longest.row)}`,
        observed,
      );
    const message = (part: (typeof parts)[number]) =>
      `${words.failed} ${times(part.counts.failed)} ${inWindow}${reason(part.failures)}`;
    const broken = parts.find(
      ({ counts, share }) =>
        counts.failed + counts.ok >= ATTEMPTS_TO_JUDGE && share >= BROKEN_SHARE,
    );
    if (broken) return verdict("fail", message(broken), observed);
    // A quiet kind only counts in a row or as a broken share: anyone can
    // send one forged request.
    const some = parts.find(
      ({ failures, share }) =>
        failures.some((event) => event.kind !== settings.quiet) &&
        share >= tolerated,
    );
    if (some) return verdict("warn", message(some), observed);
    return verdict("pass", words.working, observed);
  };

  const part = (
    name: PolicyHealthCheckName,
    series: PolicyHealthSeries,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    words: { failed: string; working: string },
    settings?: { quiet?: PolicyFailureKind },
  ) =>
    add(name, { impact: "partial_outage", ...description }, () =>
      judge(series, words, settings),
    );

  part(
    "policy_store",
    "store",
    {
      summary:
        "The policy store fails, so policies can't be drafted, activated or loaded, and no decision can be made. Missing tables fail at once.",
      title: "Policy store",
    },
    { failed: "The policy store failed", working: "The policy store answers" },
  );

  part(
    "policy_decisions",
    "adapters",
    {
      summary:
        "A policy provider (an AuthZEN decision point or your own adapter) fails or times out, so its policies can't decide. A deny decision doesn't count; a refused key fails at once.",
      title: "Policy decisions",
    },
    {
      failed: "Policy evaluation failed",
      working: "Policy providers answer",
    },
  );

  part(
    "policy_active",
    "policies",
    {
      summary:
        "A policy that is evaluated has no active version, so every evaluation of it fails. Fails at once until a version is activated.",
      title: "Active policies",
    },
    {
      failed: "A policy couldn't be evaluated",
      working: "Evaluated policies have an active version",
    },
  );

  part(
    "policy_access_requests",
    "aarp",
    {
      impact: "degraded",
      summary:
        "The AARP access request service fails or times out, so denied callers can't request access or follow a request. A denial naming an untrusted endpoint doesn't count.",
      title: "Policy access requests",
    },
    {
      failed: "AARP access requests failed",
      working: "The AARP service answers",
    },
  );

  part(
    "policy_coaz",
    "coaz",
    {
      summary:
        "The CoAZ token verifier or CEL evaluator throws, so tool calls can't be mapped to decisions. A token that doesn't verify doesn't count.",
      title: "Policy CoAZ mapping",
    },
    {
      failed: "CoAZ mapping failed",
      working: "CoAZ tokens and mappings evaluate",
    },
  );

  return checks;
};
