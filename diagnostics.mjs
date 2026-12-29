// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/policy",
    name: "createAarpClient",
    methods: ["submit", "status"],
  },
  { from: "@absolutejs/policy", name: "createCoazRequest" },
  { from: "@absolutejs/policy", name: "validateCoazTool" },
];
function inspect(input, { absent, unknown }) {
  function policy(r, c) {
    if (c.name === "createAarpClient") {
      if (!c.method) {
        const origins = list(
          r,
          "trustedOrigins",
          r.get("trustedOrigins"),
          c.members?.("trustedOrigins", "list"),
          true,
        );
        for (const origin of origins ?? [])
          https(r, "trustedOrigins", origin.literal("$self"), true);
        timeout(r);
        r.limit("maxResponseBytes");
        r.callback("fetch", true);
        return;
      }
      const key = c.method === "submit" ? "endpoint" : "status_endpoint";
      const endpoint = https(r, key, r.get(key));
      const allowed = c
        .receiverMembers?.("trustedOrigins")
        ?.map((x) => x.literal("$self"));
      if (!allowed || allowed.includes(unknown))
        r.pending.add("trustedOrigins");
      else if (endpoint && !allowed.includes(endpoint))
        r.errors.add("AARP endpoint is outside trustedOrigins");
      if (c.method === "submit")
        text(r, "idempotency key", c.argumentLiteral(2));
      return;
    }
    const request = c.name === "createCoazRequest";
    if (request) {
      r.callback("verifyToken");
      r.callback("evaluate");
      if (r.prod && c.returnLiteral?.("verifyToken") === true)
        r.errors.add("Verify the token before evaluating claims");
    }
    const prefix = request ? "tool." : "",
      coaz = r.get(prefix + "coaz");
    if (coaz === unknown) r.pending.add("coaz");
    else if (coaz !== true) r.errors.add("Declare COAZ compatibility");
    const lengths = [];
    for (const field of ["subject", "resource", "context", "action"]) {
      const key = prefix + "inputSchema.x-coaz-mapping." + field;
      if (field === "action" && r.get(key) === absent) continue;
      const entries = list(
        r,
        field,
        r.get(key),
        c.members?.(key, "list"),
        true,
      );
      if (!entries) continue;
      lengths.push(entries.length);
      for (const item of entries) {
        const expressions = item.entries?.("$self");
        if (!expressions) {
          if (item.literal("$self") !== unknown || item.items?.("$self"))
            r.errors.add("Use COAZ mapping objects");
          else r.pending.add("mapping expressions");
        }
        for (const expression of expressions ?? [])
          text(r, "COAZ expression", expression.literal("$self"));
      }
    }
    if (new Set(lengths.filter((n) => n !== 1)).size > 1)
      r.errors.add(
        "Use one mapping or the same number of mappings for each entity",
      );
  }
  function list(r, key, v, items, nonempty = false) {
    if (!items && v === unknown) r.pending.add(key);
    else if (!items || (nonempty && !items.length))
      r.errors.add(
        "Provide " + (nonempty ? "a nonempty list" : "a list") + " for " + key,
      );
    return items;
  }
  function https(r, key, v, exact = false) {
    if (v === unknown) {
      r.pending.add(key);
      return;
    }
    const url = typeof v === "string" ? URL.parse(v) : null;
    if (
      !url ||
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      (exact && url.origin !== v)
    ) {
      r.errors.add(
        "Use a credential-free HTTPS " +
          (exact ? "origin" : "URL") +
          " for " +
          key,
      );
      return;
    }
    return url.origin;
  }
  function timeout(r) {
    if (r.get("timeoutMs") !== absent)
      range(r, "timeoutMs", r.get("timeoutMs"), 1, 2147483647, true);
  }
  function range(r, key, v, min, max, integer = false) {
    if (v === unknown) r.pending.add(key);
    else if (
      typeof v !== "number" ||
      !Number.isFinite(v) ||
      v < min ||
      v > max ||
      (integer && !Number.isSafeInteger(v))
    )
      r.errors.add("Invalid range for " + key);
  }
  function text(r, key, v) {
    if (v === unknown) r.pending.add(key);
    else if (typeof v !== "string" || !v.trim())
      r.errors.add("Provide nonblank " + key);
  }
  policy(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "policy diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
