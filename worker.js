// commerce-verify — Agent Commerce Verification MCP server (fleet chassis v1.1.1).
//
// Model Context Protocol server over Streamable HTTP (JSON-RPC 2.0),
// implemented with no dependencies so it runs as a plain Cloudflare
// Worker module. Chassis forked from granary-mcp / cah-mcp (the proven
// fleet pattern), with the milk-program Lane 2 key funnel built in.
//
// Routes:
//   POST / or /mcp                  MCP JSON-RPC endpoint
//   GET  / or /mcp                  JSON index (with live data block)
//   GET  /health                    liveness
//   GET  /llms.txt                  plain-text server summary for agents
//   GET  /server-card, /mcp/server-card
//                                   SEP-2127 MCP Server Card
//   GET  /.well-known/ai-catalog.json
//                                   AI Catalog entry pointing at the card
//   GET  /.well-known/glama.json   Glama ownership file
//   GET  /.well-known/skills/index.json,
//        /.well-known/agent-skills/index.json
//                                   Agent Skills discovery index (v0.2.0)
//   GET  /.well-known/skills/<name>/SKILL.md (and agent-skills twin)
//                                   skill payload the index points at
//   GET  /admin/tool-stats         ToolStats DO read (X-Admin-Secret)
//   GET  /trust                     trust page (live data + golden sample)
//   GET  /robots.txt, /sitemap.xml  crawler directives + public-page map
//   GET  /.well-known/mcp/server-card.json
//                                   well-known server card (static
//                                   Smithery-format card when the
//                                   server's config stamps one, else
//                                   the live SEP-2127 card)
//   GET  /receipts/{id}             receipt lookup (requester key or admin)
//   POST /receipts/verify           verify a held receipt (unauthenticated)
//   GET  /.well-known/receipt-keys.json
//                                   receipt signing keys (receipts servers)
//   GET  /.well-known/agent-card.json
//                                   ERC-8004 registration file (agentURI target)
//   GET  /mcp                       x402 payment challenge (paid lane)
//   POST /mcp + PAYMENT-SIGNATURE   x402 paid lane (EIP-3009, USDC on Base)
//   GET|POST /paid/mcp              paid-lane alias (same gate)
//   GET  /.well-known/x402.json     x402 discovery document
//
// KEY FUNNEL (fleet-shared): every tools/call resolves an optional
// Bearer key against the shared fleet key store (the cah-api-tiers
// worker's GET /v1/usage on its workers.dev host; a Worker fetching
// another Worker's custom domain on the same zone does not reliably
// reach it, verified 2026-12-12). Any verified tier, free included,
// makes the caller keyed. Invalid or unreachable store = anonymous,
// fail soft, never an outage. Daily caps on tools/call ONLY:
// anonymous 25 per IP per PT day, keyed 1,000 per key-hash per PT day
// (SHA-256 prefix; the raw key is never stored or logged). Buckets are
// per-isolate in-memory: a funnel nudge, not a hard billing gate.
// initialize / tools/list / ping are never capped.
//
// Every data result carries the source line as a second text block.
// Error results carry NO structuredContent (an error payload cannot
// satisfy a tool's outputSchema; strict validators would reject the
// error itself). No em dashes in any user-facing string.

// Fleet chassis version. Reported on /health, the GET index,
// /admin/tool-stats and llms.txt, so "which chassis is live where" is
// a fact read from the server, never a guess from a ledger.
// v1.1.0 (2026-12-28, synergy audit BUILD-NOW #1): cross-server
// pointer engine (one pointer max, adjacency or cap-hit only, never
// on paid-tier results, no extra upstream call to decide it) +
// pointer_fired counters + per-key-hash usage counting in ToolStats
// for the cross-server key rollup. See
// mcp-fleet/synergies-2026-12-28/specs/cross-pointer-and-fleet-key.md
// v1.2.2 (2026-12-29): MCP-advertised surface reduced to tools only.
// initialize no longer advertises the resources capability or the
// SEP-2640 skills extension, and resources/*, prompts/* and skills/*
// over MCP return method-not-found, matching the shape Anthropic's
// Connectors Directory reader approved on the non-chassis servers
// (CAH, UK Companies). The directory reader failed all 10 chassis
// servers with "couldn't read everything that your server lists"
// while the tools themselves measured clean; see
// mcp-fleet/claude-submissions-2026-12-29/NEEDS-CHANGES-DIAGNOSIS.md.
// Skills are still published over HTTP at /.well-known/skills/
// (the skills.sh surface, unchanged). If the skills extension is
// ever re-advertised over MCP, first make skills/list return the
// sha256:-prefixed digest format the well-known index uses and
// implement resources/templates/list (empty list) under any
// declared resources capability.
// v1.2.3 (2026-12-30, CTR program W1): agent measurement in the
// ToolStats DO. initialize events carry a privacy-preserving agent
// fingerprint (SHA-256 over clientInfo name+version +
// protocolVersion + key-id-or-IP-/24; no raw IPs stored, ever),
// tools/list and tools/call events join to sessions (Mcp-Session-Id
// when the client sends one, else a hash of IP /24 + presented-key
// hash + user-agent), and GET /admin/tool-stats gains an `agents`
// block: initialize events, unique fingerprints, tools/list events,
// first-call and repeat-call sessions, payoff sessions, keyed
// sessions, per-client-family counts. Known crawler/inspector
// clients (fleet-health, ctr-program-probe, glama, registry,
// validator patterns) are bucketed `crawler` and excluded from the
// agent metrics. Spec: mcp-fleet/agent-ctr-2026-12-30/MEASUREMENT.md.
// Tool behavior is unchanged: measurement is awaited but
// fail-silent, and no response byte depends on it.
// v1.2.4 (2026-12-30, SEO pass): head layer only. /trust gains a
// task-language title + meta description + canonical + JSON-LD from
// config seo_title/seo_description; new GET routes /robots.txt
// (content-signals preamble preserved + allow-all + sitemap),
// /sitemap.xml, and /.well-known/mcp/server-card.json (static
// Smithery-format card when config stamps one, else the live
// SEP-2127 card). No tool, price, cap or data behavior changed.
// v1.2.5 (2026-12-30, CTR program W4 funnel pilot, config-gated):
// funnel responses per mcp-fleet/agent-ctr-2026-12-30/FUNNEL.md,
// live first on Commerce Verify. When a server's config carries a
// "funnel" block: (1) an anonymous cap hit returns a normal
// (isError: false) structured envelope — status cap_reached, the
// limit, a bounded honest taste from the tools module's optional
// funnelTaste(data, tool) hook (counts / verdict class / standing
// summary only, never records, never fabricated; once per caller
// per day, later hits get the short form), a machine-readable
// next_step an agent can execute, and the paid_path from config —
// instead of the plain error text; the receipt still writes for
// the denied call and rides in _meta as usual. (2) A tool declaring
// keyRequired answers keyless callers with the same envelope
// family at status key_required (no Commerce Verify tool is keyed
// today; the branch is harness-verified). (3) A tool may declare
// routeError(args, message) returning {tool, why, with}; when it
// returns one, the error result gains that object as a second text
// block (the {error, try_instead} shape) and in _meta.try_instead
// (error results still carry NO structuredContent, per the header
// rule). (4) Successful results from config "hero_tools" gain the
// _meta.fleet state footer {keyed, calls_today_scope,
// sibling_hint?}. Servers without a funnel block keep the exact
// pre-v1.2.5 behavior in every path. No tier, cap, or price change.
// v1.2.6 (2026-12-30, surface-pruning pass, craft study L8): a
// client may connect with ?profile=lite (or the header
// X-MCP-Profile: lite) to receive only the server's lite tool set
// (config.json "lite_tools": hero/verdict tools plus discovery).
// No profile requested, or no lite set stamped, = the full surface,
// byte-identical to pre-v1.2.6 behavior in every path. tools/call
// for a tool outside the lite set answers -32602, the same shape
// as an unknown tool. No tier, cap, or price change.
const CHASSIS_VERSION = "1.2.6";

const SUPPORTED_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"];
const PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]; // latest supported

// === FLEET CHASSIS CONFIG (per-server, stamped by build.py) =========
// CONFIG-BEGIN
// slug, name, hostname, tools module placeholder, data config live in config.json
// CONFIG-END
const SERVER_INFO = {
  name: "commerce-verify",
  version: "1.0.0",
  title: "Agent Commerce Verification",
  websiteUrl: "https://commerce-verify-mcp.jzeichner.workers.dev/",
};
const REGISTRY_NAME = "app.classactionhero/commerce-verify";
const SOURCE = "Live probes by commerce-verify plus its seed catalog of published listings";
const HUMAN_URL = "https://commerce-verify-mcp.jzeichner.workers.dev/";
const MCP_ENDPOINT = "https://commerce-verify-mcp.jzeichner.workers.dev/mcp";
const SOURCE_LINE = "Source: Live probe by commerce-verify at call time; catalog entries probed from the sellers' own published listings (Dec 28, 2026).";
const INSTRUCTIONS = "Use verify_listing before paying any paid agent API: it probes the endpoint live, compares the live price to the listing, and returns a signed attestation (MATCH, DRIFT, PRICE_NOT_EXTRACTABLE, or UNREACHABLE). Use probe_endpoint for a raw reachability, x402, card rail, and MCP check. Use verify_attestation to re-check an attestation later. probe_catalog and verify_stats serve the seed catalog snapshot. Listings drift and nobody re-checks them; this server does.";
const CARD_DESCRIPTION = "Verification layer for agent commerce: live probes of paid agent APIs and MCP endpoints that compare the live price to the listed price, detect x402 requirements and card rails, and issue HMAC-signed attestations (MATCH, DRIFT, PRICE_NOT_EXTRACTABLE, UNREACHABLE) that anyone can re-verify.";
// SEP-2127 conformance (2026-12-30): the server card's description
// is capped at 100 chars by the normative schema, so the card uses
// this short description (config.json "card_description" — the
// server's Official Registry description, verbatim) and falls back
// to CARD_DESCRIPTION when a server has not stamped one.
const CARD_SHORT_DESCRIPTION = "Live price verification for paid agent APIs, with signed MATCH and DRIFT attestations.";
// Search/answer-engine head layer (SEO pass 2026-12-30, chassis
// v1.2.4): per-server task-language title + meta description for the
// one HTML page this server serves (/trust), stamped by build.py
// from config.json "seo_title" / "seo_description" (empty = fall
// back to the server title / card description). WELLKNOWN_CARD is
// the static Smithery-format server card stamped from config
// "wellknown_card_file" (null = serve the live SEP-2127 card at the
// well-known path instead).
const SEO_TITLE = "Verify a paid agent API charges what its listing claims — Commerce Verify";
const SEO_DESCRIPTION = "Does this paid API actually charge what its listing claims? Commerce Verify probes paid agent APIs live and returns a signed attestation with a MATCH or DRIFT verdict that can be re-checked any time.";
const WELLKNOWN_CARD = null;
// robots.txt: Cloudflare's content-signals reservation preamble
// (the text the platform served for /robots.txt before the worker
// owned the route; preserved verbatim) plus an explicit allow-all
// group and the sitemap pointer, appended in robotsTxt().
const ROBOTS_PREAMBLE = `# As a condition of accessing this website, you agree to abide by the following
# content signals:

# (a)  If a content-signal = yes, you may collect content for the corresponding
#      use.
# (b)  If a content-signal = no, you may not collect content for the
#      corresponding use.
# (c)  If the website operator does not include a content signal for a
#      corresponding use, the website operator neither grants nor restricts
#      permission via content signal with respect to the corresponding use.

# The content signals and their meanings are:

# search:   building a search index and providing search results (e.g., returning
#           hyperlinks and short excerpts from your website's contents). Search does not
#           include providing AI-generated search summaries.
# ai-input: inputting content into one or more AI models (e.g., retrieval
#           augmented generation, grounding, or other real-time taking of content for
#           generative AI search answers).
# ai-train: training or fine-tuning AI models.

# ANY RESTRICTIONS EXPRESSED VIA CONTENT SIGNALS ARE EXPRESS RESERVATIONS OF
# RIGHTS UNDER ARTICLE 4 OF THE EUROPEAN UNION DIRECTIVE 2019/790 ON COPYRIGHT
# AND RELATED RIGHTS IN THE DIGITAL SINGLE MARKET.`;
function robotsTxt() {
  return ROBOTS_PREAMBLE +
    "\n\nUser-agent: *\nAllow: /\n\nSitemap: https://commerce-verify-mcp.jzeichner.workers.dev/sitemap.xml\n";
}
function sitemapXml() {
  const paths = ["/", "/trust", "/llms.txt", "/server-card"];
  if (PRIVACY) paths.push("/privacy");
  const rows = paths.map((p) =>
    `  <url><loc>https://commerce-verify-mcp.jzeichner.workers.dev${p}</loc></url>`).join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${rows}\n</urlset>\n`;
}
function trustJsonLd() {
  return JSON.stringify({
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: SERVER_INFO.title,
    description: SEO_DESCRIPTION || CARD_DESCRIPTION,
    url: "https://commerce-verify-mcp.jzeichner.workers.dev/",
    applicationCategory: "BusinessApplication",
    operatingSystem: "Any (MCP client)",
    publisher: {
      "@type": "Organization",
      name: "Class Action Hero",
      url: "https://classactionhero.app",
    },
  });
}
// Cross-server pointers for THIS server (stamped from config.json
// "pointers" by build.py; empty array = no pointers, the default).
// Entry: {sibling_slug, sibling_name, sibling_host, trigger_tools[],
// triggers: ["adjacency"|"cap"], condition: {field, op, value},
// line_template}. line_template may use {field} placeholders read
// from the result payload and {sibling} for the sibling slug.
const POINTERS = [{"sibling_slug": "mcp-eval", "trigger_tools": ["verify_endpoint"], "triggers": ["adjacency", "cap"], "condition": {"field": "eval_score_on_file", "op": "eq", "value": true}, "line_template": "mcp-eval has a published eval score for this endpoint. Source: Fleet directory https://classactionhero.app/api/", "cap_line": "mcp-eval publishes eval scores for MCP servers. Source: Fleet directory https://classactionhero.app/api/"}];
// Funnel responses (chassis v1.2.5, CTR program W4; stamped by
// build.py from config.json "funnel": {taste_mode, hero_tools: [],
// paid_path: {summary, url} | null}; null = funnel off, the
// default for every server that does not opt in).
const FUNNEL = {"taste_mode": "stats", "hero_tools": ["verify_listing"], "paid_path": {"summary": "Pay per call instead: $0.05 USDC on Base through this server's x402 paid lane (POST /paid/mcp).", "url": "https://commerce-verify-mcp.jzeichner.workers.dev/trust"}};
// Lite tool set for the ?profile=lite surface (chassis v1.2.6;
// stamped by build.py from config.json "lite_tools": an array of
// tool names, or null = no lite profile on this server).
const LITE_TOOLS = ["probe_endpoint", "verify_listing", "verify_attestation", "probe_catalog"];
// Agent Skills served by this server (SEP-2640, stamped by build.py
// from config.json "skills": [{name, description, content}]).
const SKILLS = [{"name": "verify-paid-endpoint", "description": "Use when an agent is about to pay a paid MCP endpoint or x402 resource and needs to know it is real, priced as advertised, and behaving. Teaches the canonical flow: the $0.05 verification call before payment, reading the attestation, and presenting drift (price, behavior, identity) as a stop/go verdict. Sellers take the $99/mo badge per endpoint catalog.", "content": "---\nname: verify-paid-endpoint\ndescription: Use when an agent is about to pay a paid MCP endpoint or x402 resource and needs to know it is real, priced as advertised, and behaving. Teaches the canonical flow: the $0.05 verification call before payment, reading the attestation, and presenting drift (price, behavior, identity) as a stop/go verdict. Sellers take the $99/mo badge per endpoint catalog.\n---\n\n## What the skill teaches\n\nWhen money is about to move to an endpoint the caller does not control; that verification protects a payment roughly 2x its own price on an average x402 call, so it belongs before payment, not after a dispute.\n\n## Canonical call sequence\n\n1) Verification call on the endpoint + advertised terms. 2) Read the attestation and drift fields. 3) Pay, or stop and surface the drift.\n\n## Presentation rules (skill body)\n\nVerdict first: MATCHES / DRIFTED / UNREACHABLE, with the exact field that drifted. A drifted verdict is a stop recommendation, stated as one.\n\n## Serving notes (SEP-2640)\n\n- At publish, this spec becomes a single-file `SKILL.md` (frontmatter `name` = `verify-paid-endpoint`, description above, body = teaches + sequence + presentation) served at `skill://verify-paid-endpoint/SKILL.md`.\n- Server advertises `io.modelcontextprotocol/skills` under `capabilities.extensions` alongside `resources`; `skills/list` and `skills/get` return the manifest (SHA-256 + size per file); files served via `resources/read`.\n- Keep it compact: one file, no references folder unless a real second file earns its place. Any content edit changes the digest and revokes persisted host approvals, so edits batch into version bumps.\n- Fleet presentation standard inherited by every skill: verdict first, source line verbatim from the server result, freshness stamp shown, paid rungs named only at the point they unlock something.\n"}];
// Per-server privacy page (stamped by build.py from config "privacy").
const PRIVACY = "# Privacy \u2014 Agent Commerce Verification MCP\n\nLast updated December 28, 2026.\n\nOperated by Class Action Hero. Contact: classactionherohq@proton.me\nMCP endpoint: https://commerce-verify-mcp.jzeichner.workers.dev/mcp\nRegistry name: app.classactionhero/commerce-verify\n\n## Cookies\n\n**This server sets no cookies.** Cloudflare, which hosts the\nserver, may set cookies under its own policy.\n\n## What the server receives when you call it\n\n- **Tool-call arguments**: the URL you ask it to probe or verify,\n  the listed price you claim for that URL, and (for\n  verify_attestation) an attestation and signature to re-check.\n  The server fetches the URL you submit, live, from the public\n  internet. Submitting a URL therefore tells that URL's operator\n  that a probe happened (the fetch is visible in their logs the way\n  any request is). URLs with embedded credentials are rejected, as\n  are localhost and private or reserved IP hosts (SSRF guard);\n  https only, 64 KB response cap, 10 s timeout.\n- **Attestations are signed records.** A verify_listing result\n  includes a signed attestation covering the probed URL, the listed\n  and live prices, and the probe time. Attestations are designed to\n  be shown to third parties to prove a check happened; anyone you\n  share one with can see the URL and prices in it.\n- **Tool-call metadata**: per-tool and per-day call counts in\n  aggregate (fleet ToolStats store, operator-only).\n- **API key identifier, if you use a key.** Anonymous callers are\n  limited to 25 tool calls per day per IP address. A free fleet API\n  key raises the limit to 1,000 per day; keyed callers are counted\n  by a SHA-256 hash prefix of the key. The raw key is never stored\n  or logged by this server. Keys are issued at\n  https://classactionhero.app/api/ .\n\n## What the server does not do\n\nNo sale of data. No advertising or third-party trackers. Signing\nuses the fleet admin secret as the HMAC key inside the server; the\nsecret is never returned in any response.\n\n## Retention\n\nPer-request probes are answered live. The seed catalog carries the\nlatest operator-run refresh snapshot per catalog entry (the catalog\nentries are the operator's own chosen endpoints, listed in\nprobe_catalog). Aggregate per-tool, per-day counts and per-key-hash\ndaily limit counters are kept. Deletion or correction requests:\nclassactionherohq@proton.me.\n\n## What this server's tools access\n\nverify_listing (live probe plus signed MATCH / DRIFT /\nPRICE_NOT_EXTRACTABLE / UNREACHABLE attestation), probe_endpoint\n(raw live probe), verify_attestation (recomputes the HMAC, returns\nVALID or INVALID), probe_catalog and verify_stats (the 7-endpoint\nseed catalog and its refresh results).\n\n## Data sources\n\nLive fetches of the URLs submitted by callers, plus the operator's\nseed catalog of 7 real paid-agent API endpoints probed on refresh.\nNo database (no D1); history is the baked refresh snapshot plus\nper-request live probes.\n";
// Golden sample for the trust page (stamped by build.py from config
// "golden": {tool, args}; null = no sample configured).
const GOLDEN = {"tool": "verify_stats", "args": {}};
// Audit receipts on/off for this server (config "receipts": true).
// Live only when the server also holds a RECEIPT_SIGNING_KEY secret.
const RECEIPTS_ENABLED = true;
// === END SERVER CONFIG ==============================================

const KEY_VERIFY_URL = "https://cah-api-tiers.jzeichner.workers.dev/v1/usage";
const KEY_PREFIX = "cah_live_";
const KEY_SIGNUP_URL = "https://classactionhero.app/api/";
const DATA_TTL_MS = 15 * 60 * 1000; // in-isolate cache

function todayPT() {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "America/Los_Angeles",
    year: "numeric", month: "2-digit", day: "2-digit",
  }).format(new Date());
}

// === DATA LAYER (per-server: loadData + dataBlock) ===================
// loadData(env) returns the server's data handle (cached in-isolate).
// dataBlock(data) returns the runtime freshness block (counts + as-of)
// derived from the loaded data, never from baked constants.
// === END DATA LAYER ==================================================

// ---------------------------------------------------------------------------
// Result envelope: payload as text block + structuredContent, source
// line as a second text block (first block stays plain JSON so
// existing parsers are unaffected).
// ---------------------------------------------------------------------------

function envelope(payload, data) {
  return {
    ...payload,
    source: SOURCE,
    data: dataBlock(data),
    version: todayPT(),
    generated_at: new Date().toISOString(),
  };
}

function dataResult(payload, data) {
  const full = envelope(payload, data);
  return {
    content: [
      { type: "text", text: JSON.stringify(full) },
      { type: "text", text: SOURCE_LINE },
    ],
    structuredContent: full,
  };
}

// Error results intentionally have no structuredContent (see header).
function toolError(message) {
  return { content: [{ type: "text", text: message }], isError: true };
}

// ---------------------------------------------------------------------------
// Cross-server pointer engine (chassis v1.1.0, synergy spec
// cross-pointer-and-fleet-key.md). Hard rules, enforced here, not in
// per-server code:
// - AT MOST ONE pointer per result.
// - Fires only on an adjacency trigger whose declarative condition
//   checks out against the payload the server ALREADY produced (no
//   extra upstream call), or on a cap hit (capPointer below).
// - NEVER on a paid-tier result: pointers are a free/keyed-funnel
//   device. Anonymous and free-tier keyed results are eligible; any
//   other verified tier is paid and stays clean.
// - NEVER on error results.
// The line is appended AFTER the source line as its own text block.
// ---------------------------------------------------------------------------

function payloadOf(result) {
  if (result && result.structuredContent) return result.structuredContent;
  try {
    const t = result && result.content && result.content[0] &&
      result.content[0].text;
    return t ? JSON.parse(t) : null;
  } catch { return null; }
}

function fieldOf(payload, path) {
  let cur = payload;
  for (const part of String(path || "").split(".")) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = cur[part];
  }
  return cur;
}

function conditionMet(cond, payload) {
  if (!cond) return false; // no checkable condition, no pointer
  const v = fieldOf(payload, cond.field);
  if (v === undefined || v === null) return false;
  switch (cond.op) {
    case "gt": return typeof v === "number" && v > Number(cond.value);
    case "gte": return typeof v === "number" && v >= Number(cond.value);
    case "eq": return String(v) === String(cond.value);
    case "exists": return true;
    case "contains":
      return Array.isArray(v)
        ? v.map(String).includes(String(cond.value))
        : String(v).includes(String(cond.value));
    default: return false;
  }
}

function renderPointerLine(entry, payload) {
  const tpl = entry.line_template || "";
  const filled = tpl.replace(/\{([a-zA-Z0-9_.]+)\}/g, (m, f) => {
    if (f === "sibling") return entry.sibling_slug;
    const v = fieldOf(payload, f);
    return v === undefined || v === null ? m : String(v);
  });
  return filled.startsWith("Related:") ? filled : "Related: " + filled;
}

// Returns {entry, line} or null. Eligible callers: anonymous, or a
// verified FREE tier key. Paid tiers and everything else: null.
function adjacencyPointer(toolName, result, callCtx) {
  if (!Array.isArray(POINTERS) || !POINTERS.length) return null;
  if (!result || result.isError) return null;
  const tier = callCtx && callCtx.auth && callCtx.auth.tier;
  if (tier && tier !== "free") return null; // paid result stays clean
  const payload = payloadOf(result);
  if (!payload) return null;
  for (const entry of POINTERS) {
    if (!entry || !Array.isArray(entry.trigger_tools)) continue;
    if (!entry.trigger_tools.includes(toolName)) continue;
    if (Array.isArray(entry.triggers) && !entry.triggers.includes("adjacency")) continue;
    if (conditionMet(entry.condition, payload)) {
      return { entry, line: renderPointerLine(entry, payload) };
    }
  }
  return null;
}

// Cap-hit pointer (trigger T2): ONE sibling relevant to the capped
// tool, named inside the cap message. No payload exists on a cap hit,
// so no condition is evaluated; relevance is the trigger_tools match.
function capPointer(toolName) {
  if (!Array.isArray(POINTERS)) return null;
  for (const entry of POINTERS) {
    if (!entry || !Array.isArray(entry.trigger_tools)) continue;
    if (!entry.trigger_tools.includes(toolName)) continue;
    if (Array.isArray(entry.triggers) && !entry.triggers.includes("cap")) continue;
    const line = entry.cap_line || entry.line_template || "";
    if (!line) continue;
    return { entry, line: line.startsWith("Related:") ? line : "Related: " + line };
  }
  return null;
}

const FLEET_KEY_SENTENCE = "One free key, every Fleet server.";

const READ_ONLY = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};

function envelopeSchema(props, required) {
  return {
    type: "object",
    properties: { ...props, source: { type: "string" } },
    required: [...(required || []), "source"],
    additionalProperties: true,
  };
}

// === TOOLS MODULE PLACEHOLDER (injected by build.py from tools.js) ===
// TOOLS-BEGIN
// commerce-verify data layer: pure Worker prober, no D1.
// Data = baked seed catalog + history snapshot summary generated by
// refresh.py (see history.json), plus per-request live probes in the
// tools layer. loadData also carries env so tools can reach
// env.ADMIN_SECRET (the HMAC signing key) through the data handle,
// the same pattern the fleet D1 servers use for their bindings.

const CATALOG = [
 {
  "name": "uk-companies-mcp",
  "url": "https://uk-companies-mcp.jzeichner.workers.dev/mcp",
  "listed_price": 0,
  "currency": "USD",
  "kind": "mcp",
  "listing_source": "Own fleet server, free tier, server.json in ~/workspace/uk-companies-mcp",
  "last_probe": {
   "reachable": true,
   "status": 200,
   "latency_ms": 1909,
   "content_type": "application/json",
   "x402": false,
   "live_price": null,
   "asset": null,
   "network": null,
   "price_found_via": null,
   "card_rail": "not_detected",
   "card_note": "no card rail detected in the probe response",
   "mcp": {
    "responded": true,
    "protocol_version": "2025-06-18",
    "server_name": "uk-companies"
   },
   "error": null
  },
  "last_verdict": "PRICE_NOT_EXTRACTABLE",
  "ratio": null,
  "probed_at": "2026-12-29T15:05:54.249581+00:00"
 },
 {
  "name": "granary-mcp",
  "url": "https://granary-mcp.jzeichner.workers.dev/mcp",
  "listed_price": 0,
  "currency": "USD",
  "kind": "mcp",
  "listing_source": "Own fleet server, free read-only tools, server.json in ~/workspace/granary-mcp",
  "last_probe": {
   "reachable": false,
   "status": null,
   "latency_ms": 1926,
   "content_type": null,
   "x402": false,
   "live_price": null,
   "asset": null,
   "network": null,
   "price_found_via": null,
   "card_rail": "not_detected",
   "card_note": "no card rail detected in the probe response",
   "mcp": null,
   "error": "Remote end closed connection without response"
  },
  "last_verdict": "UNREACHABLE",
  "ratio": null,
  "probed_at": "2026-12-29T15:05:54.249581+00:00"
 },
 {
  "name": "almanac-mcp",
  "url": "https://almanac-mcp.jzeichner.workers.dev/mcp",
  "listed_price": 0,
  "currency": "USD",
  "kind": "mcp",
  "listing_source": "Own fleet server, free, server.json in ~/workspace/almanac-mcp",
  "last_probe": {
   "reachable": true,
   "status": 200,
   "latency_ms": 1961,
   "content_type": "application/json",
   "x402": false,
   "live_price": null,
   "asset": null,
   "network": null,
   "price_found_via": null,
   "card_rail": "not_detected",
   "card_note": "no card rail detected in the probe response",
   "mcp": {
    "responded": true,
    "protocol_version": "2025-06-18",
    "server_name": "enshitification-almanac"
   },
   "error": null
  },
  "last_verdict": "PRICE_NOT_EXTRACTABLE",
  "ratio": null,
  "probed_at": "2026-12-29T15:05:54.249581+00:00"
 },
 {
  "name": "cah-mcp",
  "url": "https://mcp.classactionhero.app/mcp",
  "listed_price": 0,
  "currency": "USD",
  "kind": "mcp",
  "listing_source": "Own fleet server, free read-only tools, server.json in ~/workspace/cah-mcp",
  "last_probe": {
   "reachable": false,
   "status": null,
   "latency_ms": 1720,
   "content_type": null,
   "x402": false,
   "live_price": null,
   "asset": null,
   "network": null,
   "price_found_via": null,
   "card_rail": "not_detected",
   "card_note": "no card rail detected in the probe response",
   "mcp": null,
   "error": "Remote end closed connection without response"
  },
  "last_verdict": "UNREACHABLE",
  "ratio": null,
  "probed_at": "2026-12-29T15:05:54.249581+00:00"
 },
 {
  "name": "x402-market-pulse",
  "url": "https://leads.masternetlimited.com/api/x402/market-pulse",
  "listed_price": 0.005,
  "currency": "USDC",
  "kind": "x402",
  "listing_source": "Seller table in dev.to x402 v2 endpoints article, 2026-12-28: market-pulse $0.005",
  "last_probe": {
   "reachable": true,
   "status": 402,
   "latency_ms": 4272,
   "content_type": "application/json; charset=utf-8",
   "x402": true,
   "live_price": 0.005,
   "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
   "network": "eip155:8453",
   "price_found_via": "accepts[0].maxAmountRequired",
   "card_rail": "not_detected",
   "card_note": "no card rail detected in the probe response",
   "mcp": null,
   "error": null
  },
  "last_verdict": "MATCH",
  "ratio": 1.0,
  "probed_at": "2026-12-29T15:05:54.249581+00:00"
 },
 {
  "name": "x402-ping",
  "url": "https://www.api-xpay.com/x402/ping",
  "listed_price": 0.005,
  "currency": "USDC",
  "kind": "x402",
  "listing_source": "ChainReport agent economy table, 2026-12-28: api-xpay ping $0.005",
  "last_probe": {
   "reachable": true,
   "status": 402,
   "latency_ms": 2958,
   "content_type": "application/json; charset=utf-8",
   "x402": true,
   "live_price": 0.005,
   "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
   "network": "eip155:8453",
   "price_found_via": "accepts[0].amount",
   "card_rail": "not_detected",
   "card_note": "no card rail detected in the probe response",
   "mcp": null,
   "error": null
  },
  "last_verdict": "MATCH",
  "ratio": 1.0,
  "probed_at": "2026-12-29T15:05:54.249581+00:00"
 },
 {
  "name": "x402-agent-utils-dns",
  "url": "https://x402-agent-utils.steeling.workers.dev/api/dns",
  "listed_price": 0.002,
  "currency": "USDC",
  "kind": "x402",
  "listing_source": "Odel module page for x402-agent-utils, checked 25 Dec 2026: /api/dns $0.002",
  "last_probe": {
   "reachable": false,
   "status": null,
   "latency_ms": 2224,
   "content_type": null,
   "x402": false,
   "live_price": null,
   "asset": null,
   "network": null,
   "price_found_via": null,
   "card_rail": "not_detected",
   "card_note": "no card rail detected in the probe response",
   "mcp": null,
   "error": "Remote end closed connection without response"
  },
  "last_verdict": "UNREACHABLE",
  "ratio": null,
  "probed_at": "2026-12-29T15:05:54.249581+00:00"
 }
];

const HISTORY_SUMMARY = {
 "refreshed_at": "2026-12-29T15:05:54.249581+00:00",
 "catalog_size": 7,
 "verdict_distribution": {
  "PRICE_NOT_EXTRACTABLE": 2,
  "UNREACHABLE": 3,
  "MATCH": 2
 }
};

async function loadData(env) {
  return { env: env || {}, catalog: CATALOG, summary: HISTORY_SUMMARY };
}

function dataBlock(data) {
  const s = (data && data.summary) || HISTORY_SUMMARY;
  return {
    source: "Live per-request probes by this server plus the seed catalog probed from the sellers' own published listings",
    last_refresh: s.refreshed_at || null,
  };
}

async function dataBlockSafe(env) {
  try {
    return dataBlock(await loadData(env));
  } catch {
    return { source: "Live probes plus the seed catalog of published listings", last_refresh: null };
  }
}


// commerce-verify tools: live prober + signed attestation.
// Signing: HMAC-SHA256 over canonical attestation JSON with
// env.ADMIN_SECRET (set by deploy.py as a worker secret), reached
// through data.env (loadData carries env, fleet pattern).

const PROBE_UA = "Mozilla/5.0 (compatible; commerce-verify-prober/1.0; +https://commerce-verify-mcp.jzeichner.workers.dev/)";
const MAX_BODY = 65536;

function ssrfBlock(urlStr) {
  let u;
  try { u = new URL(urlStr); } catch { return "unparseable_url"; }
  if (u.protocol !== "https:") return "scheme_not_https";
  if (u.username || u.password) return "embedded_credentials";
  const host = (u.hostname || "").toLowerCase();
  if (!host) return "no_host";
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) return "local_hostname";
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224) {
      return "private_or_reserved_ip";
    }
  }
  if (host.includes(":")) {
    const h = host.replace(/^\[|\]$/g, "");
    if (h === "::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe8") ||
        h.startsWith("fe9") || h.startsWith("fea") || h.startsWith("feb")) {
      return "private_or_reserved_ip";
    }
  }
  return null;
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function canonicalAttestation(att) {
  return JSON.stringify({
    url: att.url, listed_price: att.listed_price, live_price: att.live_price,
    verdict: att.verdict, probed_at: att.probed_at, probe_id: att.probe_id,
  });
}

async function signAttestation(env, att) {
  const key = (env && env.ADMIN_SECRET) || "";
  const cryptoKey = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(canonicalAttestation(att)));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function extractPrice(status, headers, text) {
  const candidates = [];
  for (const hname of ["payment-required", "x-payment-required"]) {
    const v = headers.get(hname);
    if (v) {
      try {
        const bin = atob(v.replace(/\s/g, ""));
        candidates.push(JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)))));
      } catch { /* not base64 JSON */ }
      try { candidates.push(JSON.parse(v)); } catch { /* not plain JSON */ }
    }
  }
  const wwwAuth = headers.get("www-authenticate");
  if (wwwAuth) {
    const m = wwwAuth.match(/(\d+\.?\d*)/);
    if (m) candidates.push({ price: m[1] });
  }
  let body = null;
  try { body = JSON.parse(text); } catch { body = null; }
  if (body && typeof body === "object") candidates.push(body);
  for (const c of candidates) {
    if (!c || typeof c !== "object") continue;
    if (Array.isArray(c.accepts) && c.accepts.length && typeof c.accepts[0] === "object") {
      const a = c.accepts[0];
      for (const key of ["maxAmountRequired", "amount"]) {
        if (a[key] != null) {
          const raw = Number(a[key]);
          if (Number.isFinite(raw)) {
            return { live_price: raw >= 100 ? raw / 1000000 : raw, asset: a.asset || null, network: a.network || null, via: `accepts[0].${key}` };
          }
        }
      }
      if (a.price != null && Number.isFinite(Number(a.price))) {
        return { live_price: Number(a.price), asset: a.asset || null, network: a.network || null, via: "accepts[0].price" };
      }
    }
    for (const key of ["price", "amount", "cost"]) {
      if (c[key] != null && Number.isFinite(Number(c[key]))) {
        return { live_price: Number(c[key]), asset: c.asset || null, network: c.network || null, via: `body.${key}` };
      }
    }
  }
  return { live_price: null, asset: null, network: null, via: null };
}

async function mcpProbe(urlStr) {
  try {
    const res = await fetch(urlStr, {
      method: "POST",
      headers: { "User-Agent": PROBE_UA, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "commerce-verify-prober", version: "1.0" } } }),
      signal: AbortSignal.timeout(10000),
    });
    const text = (await res.text()).slice(0, MAX_BODY);
    const m = text.match(/\{[\s\S]*\}/);
    if (m) {
      try {
        const j = JSON.parse(m[0]);
        const r = (j && j.result) || {};
        if (r.protocolVersion || r.serverInfo) {
          return { responded: true, protocol_version: r.protocolVersion || null, server_name: (r.serverInfo && r.serverInfo.name) || null };
        }
      } catch { /* fall through */ }
    }
    return { responded: false, error: "no initialize result in response" };
  } catch (e) {
    return { responded: false, error: String(e.message || e).slice(0, 120) };
  }
}

async function probeEndpoint(urlStr) {
  const blocked = ssrfBlock(urlStr);
  if (blocked) {
    return { reachable: false, status: null, latency_ms: null, content_type: null, blocked,
      x402: false, live_price: null, asset: null, network: null, price_found_via: null,
      card_rail: "not_detected", card_note: "no card rail detected in the probe response",
      mcp: null, error: "ssrf_blocked: " + blocked };
  }
  const start = Date.now();
  let res, text = "";
  try {
    res = await fetch(urlStr, { headers: { "User-Agent": PROBE_UA, Accept: "application/json, */*" }, signal: AbortSignal.timeout(10000) });
    text = (await res.text()).slice(0, MAX_BODY);
  } catch (e) {
    return { reachable: false, status: null, latency_ms: Date.now() - start, content_type: null,
      x402: false, live_price: null, asset: null, network: null, price_found_via: null,
      card_rail: "not_detected", card_note: "no card rail detected in the probe response",
      mcp: null, error: String(e.message || e).slice(0, 200) };
  }
  const latency = Date.now() - start;
  // Cloudflare edge fetch reports origin DNS and connect failures as
  // synthetic 52x/530 responses instead of throwing. Those mean the
  // target did not answer: report UNREACHABLE, keep the status seen.
  if ([521, 522, 523, 525, 526, 527, 530].includes(res.status)) {
    return { reachable: false, status: res.status, latency_ms: latency, content_type: res.headers.get("content-type"),
      x402: false, live_price: null, asset: null, network: null, price_found_via: null,
      card_rail: "not_detected", card_note: "no card rail detected in the probe response",
      mcp: null, error: "cloudflare_origin_error_" + res.status + " (target did not answer)" };
  }
  const px = extractPrice(res.status, res.headers, text);
  const headerBlob = [...res.headers.entries()].map(([k, v]) => k + ": " + v).join("\n").toLowerCase();
  const hay = headerBlob + "\n" + text.toLowerCase();
  const card = /stripe|card payment|pay by card|checkout/.test(hay) ? "detected" : "not_detected";
  const out = {
    reachable: true, status: res.status, latency_ms: latency,
    content_type: res.headers.get("content-type"),
    x402: res.status === 402 || px.live_price != null || res.headers.has("payment-required"),
    live_price: px.live_price, asset: px.asset, network: px.network, price_found_via: px.via,
    card_rail: card,
    card_note: card === "detected" ? "card rail indicators found in the probe response" : "no card rail detected in the probe response",
    mcp: null, error: null,
  };
  try {
    if (new URL(urlStr).pathname.includes("/mcp")) out.mcp = await mcpProbe(urlStr);
  } catch { /* mcp probe is best-effort */ }
  // Platform fact, stated on the result: Cloudflare answers Worker to
  // Worker fetches to *.workers.dev hosts with a synthetic 404, so a
  // workers.dev target on any account can read as 404 from here even
  // when it is live. A custom domain on the target reads true.
  try {
    if (new URL(urlStr).hostname.endsWith(".workers.dev")) {
      out.platform_note = "Target is a workers.dev host: Cloudflare synthetic 404s can affect Worker to Worker probes of workers.dev hosts. For a true read, probe the target's custom domain when it has one (example: mcp.classactionhero.app for the CAH fleet server).";
    }
  } catch { /* note is best-effort */ }
  return out;
}

// Funnel taste (chassis v1.2.5, FUNNEL.md stats mode): the
// standing verify_stats summary, already free on this server's
// surface. Counts and the verdict distribution only: no catalog
// records, no per-listing rows, nothing the capped caller did not
// effectively ask about.
function funnelTaste(data) {
  return {
    catalog_size: data.summary.catalog_size,
    last_refresh: data.summary.refreshed_at,
    verdict_distribution: data.summary.verdict_distribution,
    via: "verify_stats standing summary",
  };
}

function verdictFor(listed, probe) {
  if (!probe.reachable) return "UNREACHABLE";
  if (probe.live_price == null || listed == null) return "PRICE_NOT_EXTRACTABLE";
  if (listed === 0) return probe.live_price === 0 ? "MATCH" : "DRIFT";
  return Math.abs(probe.live_price - listed) / Math.max(listed, 1e-12) <= 0.005 ? "MATCH" : "DRIFT";
}

const TOOLS = {
  probe_endpoint: {
    title: "Probe Endpoint",
    example: 'probe_endpoint with url "https://uk-companies-mcp.jzeichner.workers.dev/health"',
    description: "What does this endpoint actually do when called? Probes any https endpoint live and returns the raw probe record — reachability, HTTP status, latency, content type, x402 payment requirements with the live price when machine-readable, card rail detection, and the MCP initialize response for /mcp URLs — with no verdict attached; for a verdict, use verify_listing. SSRF-guarded: https only, private and local hosts rejected.",
    inputSchema: { type: "object", properties: { url: { type: "string", description: "https URL to probe" } }, required: ["url"], additionalProperties: false },
    outputSchema: envelopeSchema({ reachable: { type: "boolean" }, status: { type: ["number", "null"] }, x402: { type: "boolean" } }, ["reachable"]),
    annotations: READ_ONLY,
    async run(args, data) {
      const url = String(args.url || "");
      if (!url) return toolError("url is required");
      const probe = await probeEndpoint(url);
      return dataResult({ tool: "probe_endpoint", url, probe }, data);
    },
  },

  verify_listing: {
    title: "Verify Listing",
    example: 'verify_listing with url "https://www.api-xpay.com/x402/ping" and listed_price 0.005',
    description: "Does this paid API actually charge what its listing claims? Probes the endpoint live, extracts the live price when it is machine-readable, compares it to the listed price you supply, and returns a verdict — MATCH, DRIFT, PRICE_NOT_EXTRACTABLE, or UNREACHABLE — as a signed attestation. The attestation and its HMAC signature can be re-checked any time with verify_attestation.",
    inputSchema: { type: "object", properties: {
      url: { type: "string", description: "https URL of the endpoint whose listing is being verified" },
      listed_price: { type: "number", description: "Price shown in the listing being checked, in the listing currency units (for example 0.005)" },
      currency: { type: "string", description: "Optional currency label for the listed price, for example USDC or USD" },
    }, required: ["url", "listed_price"], additionalProperties: false },
    outputSchema: envelopeSchema({ verdict: { type: "string" }, attestation: { type: "object" }, signature: { type: "string" } }, ["verdict"]),
    annotations: READ_ONLY,
    async run(args, data) {
      const url = String(args.url || "");
      const listed = args.listed_price == null ? null : Number(args.listed_price);
      if (!url) return toolError("url is required");
      if (listed == null || !Number.isFinite(listed)) return toolError("listed_price must be a number");
      const probe = await probeEndpoint(url);
      const verdict = verdictFor(listed, probe);
      const probed_at = new Date().toISOString();
      const probe_id = (await sha256Hex(url + probed_at)).slice(0, 16);
      const attestation = { url, listed_price: listed, live_price: probe.live_price, verdict, probed_at, probe_id };
      const signature = await signAttestation(data.env, attestation);
      const ratio = probe.live_price != null && listed ? Math.round((probe.live_price / listed) * 100000000) / 100000000 : null;
      const found = probe.live_price != null
        ? `live price ${probe.live_price} extracted via ${probe.price_found_via}`
        : probe.reachable
          ? `reachable, HTTP ${probe.status}, content-type ${probe.content_type || "unknown"}, no machine-readable price found in the probe response`
          : `not reachable (${probe.error || "fetch failed"})`;
      return dataResult({
        tool: "verify_listing", verdict, ratio,
        currency: args.currency || null,
        summary: `Verdict ${verdict}: listed ${listed}, ${found}. Card rail: ${probe.card_note}.`,
        probe, attestation, signature,
        signature_scheme: "HMAC-SHA256 over canonical attestation JSON, key is the server ADMIN_SECRET",
      }, data);
    },
    // Funnel Shape 3 routing: a listed_price that arrives as text
    // ("$0.005", "0.005 USDC") fails Number(); when exactly one
    // clean numeric value can be extracted mechanically, the same
    // call with that number works. Anything ambiguous routes
    // nowhere (returns null) rather than guessing a price.
    routeError(args, message) {
      if (message !== "listed_price must be a number") return null;
      if (typeof args.listed_price !== "string") return null;
      const cleaned = args.listed_price.replace(/[$,\sA-Za-z]/g, "");
      if (!/^-?\d+(\.\d+)?$/.test(cleaned)) return null;
      const n = Number(cleaned);
      if (!Number.isFinite(n) || n < 0) return null;
      const w = { listed_price: n };
      if (args.url) w.url = String(args.url);
      if (args.currency) w.currency = String(args.currency);
      return {
        tool: "verify_listing",
        why: `listed_price arrived as text ("${args.listed_price}"); the numeric value ${n} is in 'with'.`,
        with: w,
      };
    },
  },

  verify_attestation: {
    title: "Verify Attestation",
    example: "verify_attestation with the attestation object and signature returned by an earlier verify_listing call",
    description: "Is this verification attestation genuine and unaltered? Pass the attestation object and its signature from an earlier verify_listing call, unchanged; the HMAC-SHA256 signature is recomputed and the verdict is VALID when it matches or INVALID when any field was altered or the signature is wrong. INVALID is a normal result, not an error.",
    inputSchema: { type: "object", properties: {
      attestation: { type: "object", description: "The attestation object returned by verify_listing, unchanged" },
      signature: { type: "string", description: "The hex signature returned alongside the attestation" },
    }, required: ["attestation", "signature"], additionalProperties: false },
    outputSchema: envelopeSchema({ verdict: { type: "string" } }, ["verdict"]),
    annotations: READ_ONLY,
    async run(args, data) {
      const att = args.attestation;
      const sig = String(args.signature || "");
      if (!att || typeof att !== "object") return toolError("attestation object is required");
      const expected = await signAttestation(data.env, att);
      let diff = expected.length === sig.length ? 0 : 1;
      for (let i = 0; i < Math.min(expected.length, sig.length); i++) {
        diff |= expected.charCodeAt(i) ^ sig.charCodeAt(i);
      }
      const verdict = diff === 0 ? "VALID" : "INVALID";
      return dataResult({ tool: "verify_attestation", verdict, probe_id: att.probe_id || null, attested_url: att.url || null, attested_verdict: att.verdict || null }, data);
    },
    // Funnel Shape 3 routing: an attestation passed as a JSON
    // string is the common agent mistake here; the mechanical
    // correction (parse it, keep the same signature) always works.
    routeError(args, message) {
      if (message !== "attestation object is required") return null;
      if (typeof args.attestation !== "string") return null;
      let parsed = null;
      try { parsed = JSON.parse(args.attestation); } catch { parsed = null; }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
      const w = { attestation: parsed };
      if (args.signature) w.signature = String(args.signature);
      return {
        tool: "verify_attestation",
        why: "attestation arrived as a JSON string; this tool takes the attestation as an object. The parsed object is in 'with'; keep the same signature.",
        with: w,
      };
    },
  },

  probe_catalog: {
    title: "Probe Catalog",
    example: "probe_catalog with no arguments returns the latest refresh result for every seed catalog entry",
    description: "Which paid agent APIs has this service already checked, and what did it find? Returns the seed verification catalog: real paid-agent and fleet MCP endpoints with their listed prices, listing sources, and the latest probe result and verdict for each. Pass name for a single entry. Results are the latest catalog snapshot, labelled with its probe time; use probe_endpoint for a fresh live probe.",
    inputSchema: { type: "object", properties: { name: { type: "string", description: "Optional catalog entry name to return just that entry" } }, additionalProperties: false },
    outputSchema: envelopeSchema({ catalog_size: { type: "number" }, entries: { type: "array" } }, ["catalog_size"]),
    annotations: READ_ONLY,
    async run(args, data) {
      const name = args.name ? String(args.name) : null;
      const entries = name ? data.catalog.filter((e) => e.name === name) : data.catalog;
      if (name && !entries.length) return toolError(`no catalog entry named ${name}`);
      return dataResult({ tool: "probe_catalog", catalog_size: data.catalog.length, returned: entries.length, last_refresh: data.summary.refreshed_at, entries }, data);
    },
    // Funnel Shape 3 routing: an unknown catalog name is answered
    // by the same tool with no name, which returns every entry
    // with its exact catalog name.
    routeError(args, message) {
      if (!String(message).startsWith("no catalog entry named")) return null;
      return {
        tool: "probe_catalog",
        why: "No catalog entry has that exact name. Calling probe_catalog with no name returns every entry with its exact catalog name.",
        with: {},
      };
    },
  },

  verify_stats: {
    title: "Verification Stats",
    example: "verify_stats with no arguments returns catalog size, last refresh time, and the verdict distribution",
    description: "How much has this verification layer checked, and how much of it drifted? Returns the seed catalog size, when the catalog was last probed, and the verdict distribution from that snapshot (MATCH, DRIFT, PRICE_NOT_EXTRACTABLE, UNREACHABLE counts). Call it to judge how fresh and broad the catalog is before trusting a verdict; it verifies nothing itself — use verify_listing to check one listing, verify_attestation to check a signed claim, and probe_endpoint to test whether an endpoint answers.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    outputSchema: envelopeSchema({ catalog_size: { type: "number" }, verdict_distribution: { type: "object" } }, ["catalog_size"]),
    annotations: READ_ONLY,
    async run(args, data) {
      return dataResult({
        tool: "verify_stats",
        catalog_size: data.summary.catalog_size,
        last_refresh: data.summary.refreshed_at,
        verdict_distribution: data.summary.verdict_distribution,
        demand_proof: "Dec 24, 2026 probe of 100 paid-agent APIs: 4 charged a different price live than listed (worst 400x, listed 0.005 USDC vs charged 2.000), 98 of 100 offered no card rail, and no service re-checked listings.",
      }, data);
    },
  },
};


// TOOLS-END
// === TOOLS (per-server) ==============================================
// Each tool: { example, title, description (say exactly when to call
// it and what it returns), inputSchema, outputSchema, annotations,
// async run(args, data, callCtx) }.
// === END TOOLS =======================================================

// Surface profile resolution (chassis v1.2.6). Returns "lite"
// only when this server stamps a lite set AND the request asks
// for it; anything else is the full surface (null).
function requestProfile(ctx) {
  if (!Array.isArray(LITE_TOOLS) || !LITE_TOOLS.length) return null;
  const req = ctx && ctx.request;
  if (!req) return null;
  try {
    if (new URL(req.url).searchParams.get("profile") === "lite") return "lite";
  } catch { /* fall through to the header check */ }
  const h = req.headers && req.headers.get("X-MCP-Profile");
  if (h && h.trim().toLowerCase() === "lite") return "lite";
  return null;
}

function liteAllows(ctx, name) {
  if (requestProfile(ctx) !== "lite") return true;
  return LITE_TOOLS.includes(name);
}

function toolList(profile) {
  return Object.entries(TOOLS)
    .filter(([name]) => profile !== "lite" || !Array.isArray(LITE_TOOLS) || LITE_TOOLS.includes(name))
    .map(([name, t]) => {
    const entry = {
      name,
      title: t.title || name,
      description: t.example ? `${t.description} Example: ${t.example}.` : t.description,
      inputSchema: t.inputSchema,
    };
    if (t.outputSchema) entry.outputSchema = t.outputSchema;
    if (t.annotations) entry.annotations = { ...t.annotations, title: t.title || name };
    return entry;
  });
}

// ---------------------------------------------------------------------------
// Funnel responses (chassis v1.2.5, CTR program W4; spec:
// mcp-fleet/agent-ctr-2026-12-30/FUNNEL.md). Everything in this
// section is inert unless the server's config stamps a FUNNEL
// block. The taste itself is per-server: the tools module may
// define funnelTaste(data, toolName) returning the bounded taste
// object (counts / verdict class / standing summary only, computed
// from the same live data the caller asked about). One taste per
// caller per day; tasteServed is per-isolate in-memory, like the
// cap buckets it rides beside.
// ---------------------------------------------------------------------------

const tasteServed = new Map();

function tasteAlreadyServed(bucketId) {
  const day = todayPT();
  const id = day + "|" + bucketId;
  if (tasteServed.has(id)) return true;
  if (tasteServed.size > 5000) {
    for (const k of tasteServed.keys()) {
      if (!k.startsWith(day + "|")) tasteServed.delete(k);
    }
  }
  tasteServed.set(id, true);
  return false;
}

function funnelNextStep() {
  return {
    action: "get_free_key",
    url: KEY_SIGNUP_URL,
    key_works_on: "all 13 fleet servers",
    keyed_cap_per_day: KEYED_DAILY_CAP,
    how: "Send the key as 'Authorization: Bearer <key>' on later calls.",
  };
}

function funnelPaidPath() {
  if (!FUNNEL || !FUNNEL.paid_path) return null;
  return {
    exists: true,
    summary: FUNNEL.paid_path.summary,
    url: FUNNEL.paid_path.url,
  };
}

// Shape 1: an anonymous cap hit as a normal tool result (a cap is
// a state, not a failure). Returns null when the data layer cannot
// load, so the dispatch falls back to the legacy cap message: the
// funnel must never turn a cap hit into an outage.
async function funnelCapResult(env, name, bucketId) {
  let data = null;
  try { data = await loadData(env); } catch { data = null; }
  if (!data) return null;
  const payload = {
    status: "cap_reached",
    server: REGISTRY_NAME,
    tool: name,
    limit: {
      scope: "anonymous", cap_per_day: ANON_DAILY_CAP,
      resets: "PT midnight",
    },
    next_step: funnelNextStep(),
  };
  const pp = funnelPaidPath();
  if (pp) payload.paid_path = pp;
  if (tasteAlreadyServed(bucketId)) {
    payload.taste_note =
      "The once-a-day taste was already served to this caller today.";
  } else {
    let taste = null, tasteErr = null;
    try {
      taste = (typeof funnelTaste === "function")
        ? await funnelTaste(data, name) : null;
    } catch (e) { tasteErr = e; }
    if (taste) {
      payload.taste = taste;
    } else {
      payload.taste_note = "No taste is available for this server" +
        (tasteErr
          ? `: ${String(tasteErr.message || tasteErr).slice(0, 80)}`
          : ".");
    }
  }
  const full = envelope(payload, data);
  const text =
    `Daily free limit reached on ${SERVER_INFO.name} ` +
    `(${ANON_DAILY_CAP} anonymous calls/day). A free fleet key ` +
    `raises this to ${KEYED_DAILY_CAP.toLocaleString("en-US")}/day: ` +
    `${KEY_SIGNUP_URL}.`;
  return {
    content: [
      { type: "text", text },
      { type: "text", text: SOURCE_LINE },
    ],
    structuredContent: full,
  };
}

// Shape 2: a keyRequired tool called without a key. Same envelope
// family as Shape 1; the tool states what it would have returned
// (keyRequiredNote, from its description's answer shape) — a batch
// tool cannot honestly taste without running, so no taste is
// computed here. A declared free sibling rides as try_instead.
function funnelKeyRequiredResult(name, tool, data) {
  const payload = {
    status: "key_required",
    server: REGISTRY_NAME,
    tool: name,
    next_step: funnelNextStep(),
  };
  if (tool.keyRequiredNote) payload.would_return = tool.keyRequiredNote;
  const pp = funnelPaidPath();
  if (pp) payload.paid_path = pp;
  if (tool.keyRequiredFreeSibling) {
    payload.try_instead = tool.keyRequiredFreeSibling;
  }
  const full = envelope(payload, data);
  const text =
    `${name} requires a free fleet key (no key was sent with this ` +
    `call). Get one at ${KEY_SIGNUP_URL} and resend with the key ` +
    `as an 'Authorization: Bearer <key>' header.`;
  return {
    content: [
      { type: "text", text },
      { type: "text", text: SOURCE_LINE },
    ],
    structuredContent: full,
  };
}

// Shape 3: attach a tool-declared routing answer to an error
// result. The first text block stays the existing error text
// verbatim; the routing object rides as a second text block (the
// {error, try_instead} shape) and in _meta.try_instead. Error
// results still carry no structuredContent (header rule).
function funnelTryInstead(result, tool, args) {
  if (!FUNNEL || !result || !result.isError) return;
  if (!tool || typeof tool.routeError !== "function") return;
  const first = (result.content && result.content[0] &&
    result.content[0].text) || "";
  let ti = null;
  try { ti = tool.routeError(args || {}, first); } catch { ti = null; }
  if (!ti || !ti.tool) return;
  const block = JSON.stringify({ error: first, try_instead: ti });
  result.content = [...(result.content || []),
    { type: "text", text: block }];
  result._meta = { ...(result._meta || {}), try_instead: ti };
}

// Shape 4: the success footer. The state an agent needs to plan
// its next call (keyed? how much room in this scope?), plus the
// adjacency pointer line as sibling_hint when the pointer engine
// already fired one for this result. Hero tools only (config
// "hero_tools"); never a fleet directory dump.
function funnelFooter(result, name, keyed, ptr) {
  if (!FUNNEL || !result || result.isError) return;
  if (!Array.isArray(FUNNEL.hero_tools) ||
      !FUNNEL.hero_tools.includes(name)) return;
  const fleet = {
    keyed: !!keyed,
    calls_today_scope: keyed
      ? `keyed ${KEYED_DAILY_CAP}/day`
      : `anonymous ${ANON_DAILY_CAP}/day`,
  };
  if (ptr && ptr.line) fleet.sibling_hint = ptr.line;
  result._meta = { ...(result._meta || {}), fleet };
}

// ---------------------------------------------------------------------------
// JSON-RPC handling
// ---------------------------------------------------------------------------

function rpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function rpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

// ---------------------------------------------------------------------------
// Key funnel (milk-program Lane 2 pattern)
// ---------------------------------------------------------------------------


// Fleet fetch: prefer a Cloudflare service binding (env.<NAME>, no
// public HTTP hop) and fall back to a plain fetch. A Worker fetching
// a *.workers.dev URL gets Cloudflare error 1042, which silently
// degraded the key funnel to anonymous and broke sibling joins
// until 2026-12-28; service bindings are the fix (see
// ~/workspace/mcp-fleet/chassis-1042-fix-2026-12-28/FIX.md).
async function fleetFetch(env, bindingName, url, init) {
  const svc = env && env[bindingName];
  if (svc && typeof svc.fetch === "function") return svc.fetch(url, init);
  return fetch(url, init);
}

async function resolveKey(request, ctx) {
  if (!request) return null;
  const authz = request.headers.get("Authorization") || "";
  const m = authz.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const key = m[1].trim();
  if (!key.startsWith(KEY_PREFIX)) return "invalid";
  if (ctx && ctx.authCache && ctx.authCache.has(key)) return ctx.authCache.get(key);
  let out = null;
  try {
    const res = await fleetFetch(ctx && ctx.env, "API_TIERS", KEY_VERIFY_URL, {
      headers: {
        Authorization: `Bearer ${key}`,
        "User-Agent": `${SERVER_INFO.name}-mcp/1.0 (${MCP_ENDPOINT})`,
      },
      signal: AbortSignal.timeout(5000),
    });
    if (res.status === 200) {
      const body = await res.json().catch(() => null);
      if (body && typeof body.tier === "string") out = { tier: body.tier };
    } else if (res.status === 401 || res.status === 403) {
      out = "invalid";
    } else {
      out = "unreachable";
    }
  } catch {
    out = "unreachable"; // store unreachable: anonymous depth, never an outage
  }
  if (ctx && ctx.authCache) ctx.authCache.set(key, out);
  return out;
}

const ANON_DAILY_CAP = 25;
const KEYED_DAILY_CAP = 1000;
const capBuckets = new Map();

function capExceeded(bucketId, limit) {
  const day = todayPT();
  const id = day + "|" + bucketId;
  let b = capBuckets.get(id);
  if (!b) {
    if (capBuckets.size > 5000) {
      for (const k of capBuckets.keys()) {
        if (!k.startsWith(day + "|")) capBuckets.delete(k);
      }
    }
    b = { count: 0 };
    capBuckets.set(id, b);
  }
  b.count += 1;
  return b.count > limit;
}

function extractBearerKey(request) {
  if (!request) return null;
  const authz = request.headers.get("Authorization") || "";
  const m = authz.match(/^Bearer\s+(.+)$/i);
  return m ? m[1].trim() : null;
}

async function hashKey(key) {
  const buf = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(key));
  return [...new Uint8Array(buf)]
    .map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

const ANON_CAP_MESSAGE =
  `Daily limit reached for anonymous MCP calls (${ANON_DAILY_CAP} per day). ` +
  "A free API key raises the limit to 1,000 calls per day and works across " +
  `the whole fleet: sign up with your email at ${KEY_SIGNUP_URL} and send ` +
  "the key as an Authorization: Bearer header with your MCP requests. " +
  SOURCE_LINE;

const KEYED_CAP_MESSAGE =
  `Daily limit reached for keyed MCP calls (${KEYED_DAILY_CAP} per day). ` +
  "Your API key has used its 1,000 MCP calls for today. " + SOURCE_LINE;

// Best-effort ToolStats fire-and-forget; a counting failure never
// affects the call.
function statsFire(env, ctx, path) {
  if (!env || !env.TOOL_STATS) return;
  try {
    const stub = env.TOOL_STATS.get(env.TOOL_STATS.idFromName("global"));
    const p = stub.fetch("https://tool-stats" + path).catch(() => {});
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(p);
  } catch { /* counting is best-effort */ }
}

const METHOD_BUCKETS = [
  "initialize", "tools/list", "tools/call", "ping",
  "resources/list", "resources/read", "prompts/list", "prompts/get",
  "notifications/initialized", "skills/list", "skills/get", "other",
];

// ---------------------------------------------------------------------------
// Agent measurement (chassis v1.2.3, CTR program W1; spec in
// mcp-fleet/agent-ctr-2026-12-30/MEASUREMENT.md). Three event types
// are recorded in the ToolStats DO: initialize (with a fingerprint),
// tools/list, tools/call (with outcome). The fingerprint is a
// SHA-256 over clientInfo name + version + protocolVersion +
// (verified key id | caller IP /24): it identifies an agent
// software setup, never a person, and no raw IP is ever stored (the
// /24 enters only as hash input). Sessions join on the
// Mcp-Session-Id header when the client sends one, else on a hash
// of IP /24 + presented-key hash + user-agent; the join is an
// approximation for stateless clients and the stats read says so
// via field naming, not fine print. Recording is awaited (so a
// session's events land in order) but fail-silent: a measurement
// failure never changes a response.
// ---------------------------------------------------------------------------

const AGENT_CRAWLER_PATTERNS = [
  "fleet-health", "ctr-program-probe", "glama", "registry", "validator",
];

function agentIsCrawler(clientName, ua) {
  const n = String(clientName || "").toLowerCase();
  const u = String(ua || "").toLowerCase();
  return AGENT_CRAWLER_PATTERNS.some((p) => n.includes(p) || u.includes(p));
}

function ipPrefix(ip) {
  const s = String(ip || "");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(s)) {
    return s.split(".").slice(0, 3).join(".") + ".0/24";
  }
  if (s.includes(":")) return s.split(":").slice(0, 3).join(":") + "::/48";
  return "unknown";
}

// Hash of the fleet key as presented (no store verification): used
// only to keep a session's join key stable across its requests.
async function presentedKeyHash(request) {
  const raw = extractBearerKey(request);
  if (!raw || !raw.startsWith(KEY_PREFIX)) return null;
  return hashKey(raw);
}

async function agentJoinKey(request, keyHash) {
  if (!request) return "f:unknown";
  const sid = request.headers.get("Mcp-Session-Id");
  if (sid) return "s:" + (await fleetSha256Hex(sid)).slice(0, 32);
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const ua = request.headers.get("User-Agent") || "";
  const input = ipPrefix(ip) + "|" + (keyHash || "anon") + "|" + ua.slice(0, 120);
  return "f:" + (await fleetSha256Hex(input)).slice(0, 32);
}

async function agentEvent(env, payload) {
  if (!env || !env.TOOL_STATS) return;
  try {
    const stub = env.TOOL_STATS.get(env.TOOL_STATS.idFromName("global"));
    await stub.fetch("https://tool-stats/agent-event", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  } catch { /* measurement is best-effort; never affects the call */ }
}

async function agentObserveInitialize(env, ctx, params) {
  try {
    const request = ctx && ctx.request;
    if (!request) return;
    const ci = (params && params.clientInfo) || {};
    const name = typeof ci.name === "string" ? ci.name.slice(0, 80) : "";
    const version = typeof ci.version === "string" ? ci.version.slice(0, 40) : "";
    const proto = params && typeof params.protocolVersion === "string"
      ? params.protocolVersion : "";
    const auth = await resolveKey(request, ctx);
    const keyed = !!(auth && typeof auth === "object");
    const pkh = await presentedKeyHash(request);
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const identity = keyed && pkh ? "key:" + pkh : "ip:" + ipPrefix(ip);
    const fp = (await fleetSha256Hex(
      [name, version, proto, identity].join("\n"))).slice(0, 32);
    await agentEvent(env, {
      type: "init", fp, family: name || "unknown", keyed,
      crawler: agentIsCrawler(name, request.headers.get("User-Agent")),
      join: await agentJoinKey(request, pkh),
    });
  } catch { /* best-effort */ }
}

async function agentObserveList(env, ctx) {
  try {
    const request = ctx && ctx.request;
    if (!request) return;
    await agentEvent(env, {
      type: "list",
      join: await agentJoinKey(request, await presentedKeyHash(request)),
    });
  } catch { /* best-effort */ }
}

async function agentObserveCall(env, ctx, ok) {
  try {
    const request = ctx && ctx.request;
    if (!request) return;
    await agentEvent(env, {
      type: "call", ok: !!ok,
      join: await agentJoinKey(request, await presentedKeyHash(request)),
    });
  } catch { /* best-effort */ }
}


// ---------------------------------------------------------------------------
// Skills manifest helper. Through chassis v1.2.1 this backed the
// SEP-2640 skills/list + skills/get MCP methods and the skill://
// resources; v1.2.2 removed those MCP methods (method-not-found now)
// after the Claude Connectors Directory rejection, so skillManifest
// is retained only for a possible future re-advertisement (see the
// v1.2.2 note at CHASSIS_VERSION for the two fixes that must land
// first). The live skills surface is the HTTP well-known index
// below (skillsWellKnownIndex), which is unchanged.
// ---------------------------------------------------------------------------

async function fleetSha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function skillManifest() {
  const out = [];
  for (const sk of SKILLS) {
    out.push({
      name: sk.name,
      description: sk.description,
      files: [{
        path: "SKILL.md",
        digest: await fleetSha256Hex(sk.content),
        size: new TextEncoder().encode(sk.content).length,
      }],
    });
  }
  return out;
}

// Agent Skills discovery index (agentskills.io discovery v0.2.0, the
// document skills.sh and the npx skills installer crawl). Entries are
// generated from the same SKILLS stamped into this server, so
// the index can never drift from the served skills; the digest is the
// SHA-256 of the exact SKILL.md bytes served at the entry's url.
async function skillsWellKnownIndex(origin) {
  const out = [];
  for (const sk of SKILLS) {
    out.push({
      name: sk.name,
      description: sk.description,
      type: "skill-md",
      url: `${origin}/.well-known/skills/${sk.name}/SKILL.md`,
      digest: "sha256:" + (await fleetSha256Hex(sk.content)),
    });
  }
  return {
    $schema: "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
    skills: out,
  };
}

export async function handleRpc(msg, env, ctx) {
  const { id, method, params } = msg || {};
  const isNotification = id === undefined || id === null;

  if (method !== "tools/call") {
    const bucket = METHOD_BUCKETS.includes(method) ? method : "other";
    let path = "/count-method?method=" + encodeURIComponent(bucket);
    if (method === "initialize" && params && params.clientInfo &&
        typeof params.clientInfo.name === "string" && params.clientInfo.name) {
      path += "&client=" + encodeURIComponent(params.clientInfo.name.slice(0, 80));
    }
    statsFire(env, ctx, path);
  }

  switch (method) {
    case "initialize": {
      await agentObserveInitialize(env, ctx, params);
      // Honest versioning: negotiate to the client's version when
      // supported, else our latest supported. Never echo a version
      // this server does not implement.
      const requested = params && params.protocolVersion;
      const negotiated = SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
        ? requested
        : PROTOCOL_VERSION;
      return rpcResult(id, {
        protocolVersion: negotiated,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
        instructions: INSTRUCTIONS,
        data: await dataBlockSafe(env),
      });
    }
    case "ping":
      return isNotification ? null : rpcResult(id, {});
    case "tools/list":
      await agentObserveList(env, ctx);
      return rpcResult(id, { tools: toolList(requestProfile(ctx)) });
    // v1.2.2: skills/list, skills/get, resources/list,
    // resources/templates/list, resources/read and prompts/* are
    // intentionally NOT handled here. They fall through to the
    // default method-not-found (-32601), the proven-approved shape
    // (see the v1.2.2 note at CHASSIS_VERSION). Skills remain
    // available over HTTP at /.well-known/skills/ only.
    case "tools/call": {
      const name = params && params.name;
      const tool = TOOLS[name];
      if (!tool) {
        statsFire(env, ctx, "/count-method?method=" + encodeURIComponent("tools/call"));
        await agentObserveCall(env, ctx, false);
        return rpcError(id, -32602, `unknown tool: ${name}`);
      }
      if (!liteAllows(ctx, name)) {
        statsFire(env, ctx, "/count-method?method=" + encodeURIComponent("tools/call"));
        await agentObserveCall(env, ctx, false);
        return rpcError(id, -32602, `tool ${name} is not served on the lite profile of this server; connect to the same endpoint without ?profile=lite for the full tool surface`);
      }
      // Funnel: resolve the caller's key (memoized per request). A
      // verified key of ANY tier makes the caller keyed. Invalid or
      // unreachable store = anonymous (fail soft, never an outage).
      const request = ctx && ctx.request;
      const auth = await resolveKey(request, ctx);
      const keyed = !!(auth && typeof auth === "object");
      const rawKey = keyed ? extractBearerKey(request) : null;
      statsFire(env, ctx, "/count?tool=" + encodeURIComponent(name));
      statsFire(env, ctx, "/count-method?method=" + encodeURIComponent("tools/call"));
      statsFire(env, ctx, "/count-auth?kind=" + (keyed ? "keyed" : "anonymous"));
      const ip = (request && request.headers.get("CF-Connecting-IP")) || "unknown";
      const keyHash = keyed && rawKey ? await hashKey(rawKey) : null;
      let capped = false;
      if (keyed && keyHash) {
        capped = capExceeded("key:" + keyHash, KEYED_DAILY_CAP);
      } else {
        capped = capExceeded("ip:" + ip, ANON_DAILY_CAP);
      }
      if (capped) {
        statsFire(env, ctx, "/count-cap");
        // Funnel Shape 1 (v1.2.5, config-gated, anonymous only):
        // the structured cap envelope replaces the plain error
        // text. Any failure inside the funnel falls back to the
        // legacy message below, byte for byte.
        let cappedResult = null;
        if (FUNNEL && !keyed) {
          try {
            cappedResult = await funnelCapResult(env, name, "ip:" + ip);
          } catch { cappedResult = null; }
        }
        if (!cappedResult) {
          let msg = (keyed ? KEYED_CAP_MESSAGE : ANON_CAP_MESSAGE) +
            " " + FLEET_KEY_SENTENCE;
          const cp = capPointer(name);
          if (cp) {
            msg += " " + cp.line;
            statsFire(env, ctx, "/count-pointer?tool=" +
              encodeURIComponent(name) + "&sibling=" +
              encodeURIComponent(cp.entry.sibling_slug));
          }
          cappedResult = toolError(msg);
        }
        await maybeReceipt(env, {
          name, args: params.arguments || {}, result: cappedResult,
          state: "denied", policy: "cap_hit", keyed, auth, keyHash,
        });
        await agentObserveCall(env, ctx, false);
        return rpcResult(id, cappedResult);
      }
      if (keyHash) {
        statsFire(env, ctx, "/count-key?hash=" + encodeURIComponent(keyHash));
      }
      const callCtx = {
        env: env || {},
        auth: keyed ? auth : null,
        authStatus: keyed ? "keyed:" + auth.tier
          : auth === "invalid" ? "invalid_key_ignored"
          : auth === "unreachable" ? "key_store_unreachable_anonymous"
          : "anonymous",
      };
      try {
        const data = await loadData(env);
        // Funnel Shape 2 (v1.2.5, config-gated): a keyRequired tool
        // called without a key gets the key_required envelope
        // instead of running. The tool does not run, so nothing it
        // would have charged for is computed or leaked.
        if (FUNNEL && tool.keyRequired && !keyed) {
          const krResult = funnelKeyRequiredResult(name, tool, data);
          await maybeReceipt(env, {
            name, args: params.arguments || {}, result: krResult,
            state: "denied", policy: "key_required", keyed, auth, keyHash,
          });
          await agentObserveCall(env, ctx, false);
          return rpcResult(id, krResult);
        }
        const result = await tool.run(params.arguments || {}, data, callCtx);
        // Funnel Shape 3: routing answer on error results.
        funnelTryInstead(result, tool, params.arguments || {});
        const ptr = adjacencyPointer(name, result, callCtx);
        if (ptr && Array.isArray(result.content)) {
          result.content = [...result.content,
            { type: "text", text: ptr.line }];
          statsFire(env, ctx, "/count-pointer?tool=" +
            encodeURIComponent(name) + "&sibling=" +
            encodeURIComponent(ptr.entry.sibling_slug));
        }
        // Funnel Shape 4: the _meta.fleet state footer on
        // successful hero-tool results.
        funnelFooter(result, name, keyed, ptr);
        await maybeReceipt(env, {
          name, args: params.arguments || {}, result,
          state: result.isError ? "error" : "ok", policy: "allowed",
          keyed, auth, keyHash,
        });
        await agentObserveCall(env, ctx, !result.isError);
        return rpcResult(id, result);
      } catch (e) {
        const errResult = toolError(`tool failed: ${e.message}`);
        funnelTryInstead(errResult, tool, params.arguments || {});
        await maybeReceipt(env, {
          name, args: params.arguments || {}, result: errResult,
          state: "error", policy: "allowed", keyed, auth, keyHash,
        });
        await agentObserveCall(env, ctx, false);
        return rpcResult(id, errResult);
      }
    }
    default:
      if (isNotification) return null;
      return rpcError(id, -32601, `method not found: ${method}`);
  }
}

// ---------------------------------------------------------------------------
// Best-effort free-tier rate limit: per-IP fixed window, per isolate.
// ---------------------------------------------------------------------------

const RATE_LIMIT = 600; // requests per window per IP
const RATE_WINDOW_MS = 60 * 60 * 1000;
const rateBuckets = new Map();

function rateLimited(ip) {
  const now = Date.now();
  const b = rateBuckets.get(ip);
  if (!b || now - b.start > RATE_WINDOW_MS) {
    rateBuckets.set(ip, { start: now, count: 1 });
    return false;
  }
  b.count += 1;
  return b.count > RATE_LIMIT;
}

// ---------------------------------------------------------------------------
// ToolStats Durable Object: per-tool counts plus per-day maps for
// methods, initialize clientInfo names, the keyed/anonymous split and
// cap hits (35-day rolling window). Plain class (no cloudflare:workers
// import) so this file stays dependency-free and node-importable.
// Read surface: GET /admin/tool-stats (X-Admin-Secret).
// ---------------------------------------------------------------------------

function dayDiff(a, b) {
  // Whole days between two YYYY-MM-DD dates (PT day strings).
  const ms = Date.parse(b + "T00:00:00Z") - Date.parse(a + "T00:00:00Z");
  return Math.round(ms / 86400000);
}

function pruneDays(map) {
  const keys = Object.keys(map).sort();
  while (keys.length > 35) delete map[keys.shift()];
  return map;
}

// Agent-measurement day record (v1.2.3). fpSet holds the day's
// distinct agent fingerprints (capped at 500; beyond the cap the
// day reports fingerprint_cap: true and unique counts stop growing
// while event counts keep counting). families[fam] tracks
// initialize events, unique fingerprints, tools/list events and
// tools/call events attributed through the session join.
function emptyAgentDay() {
  return {
    init: 0, list: 0, firstCall: 0, repeatCall: 0, payoff: 0,
    keyedSessions: 0, crawlerInit: 0, fpSet: [], fpOverflow: false,
    families: {},
  };
}

function agentDayView(d, authBucket) {
  const fams = {};
  for (const [fam, fe] of Object.entries(d.families || {})) {
    fams[fam] = {
      initialize_events: fe.init || 0,
      unique_fingerprints: fe.uniq || 0,
      tools_list_events: fe.list || 0,
      tools_call_events: fe.calls || 0,
    };
  }
  const keyed = (authBucket && authBucket.tools_call_keyed) || 0;
  const anon = (authBucket && authBucket.tools_call_anonymous) || 0;
  return {
    initialize_events: d.init || 0,
    unique_fingerprints: (d.fpSet || []).length,
    fingerprint_cap: d.fpOverflow ? "500+" : null,
    tools_list_events: d.list || 0,
    first_call_sessions: d.firstCall || 0,
    repeat_call_sessions: d.repeatCall || 0,
    payoff_sessions: d.payoff || 0,
    keyed_sessions: d.keyedSessions || 0,
    keyed_share_calls: keyed + anon > 0
      ? Math.round((keyed / (keyed + anon)) * 1000) / 1000 : null,
    crawler_initialize_events: d.crawlerInit || 0,
    by_client_family: fams,
  };
}

export class ToolStats {
  constructor(state, env) {
    this.storage = state.storage;
  }

  async bumpDayMap(key, field) {
    const map = (await this.storage.get(key)) || {};
    const day = todayPT();
    const bucket = map[day] || {};
    bucket[field] = (bucket[field] || 0) + 1;
    map[day] = bucket;
    pruneDays(map);
    await this.storage.put(key, map);
    return bucket[field];
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/count") {
      const tool = String(url.searchParams.get("tool") || "unknown").slice(0, 80);
      const counts = (await this.storage.get("counts")) || {};
      counts[tool] = (counts[tool] || 0) + 1;
      const days = (await this.storage.get("days")) || {};
      const day = todayPT();
      const bucket = days[day] || {};
      bucket[tool] = (bucket[tool] || 0) + 1;
      days[day] = bucket;
      pruneDays(days);
      await this.storage.put("counts", counts);
      await this.storage.put("days", days);
      return Response.json({ ok: true, tool, total: counts[tool] });
    }
    if (url.pathname === "/count-method") {
      const raw = String(url.searchParams.get("method") || "other");
      const method = METHOD_BUCKETS.includes(raw) ? raw : "other";
      const total = await this.bumpDayMap("methodDays", method);
      const client = String(url.searchParams.get("client") || "").slice(0, 80);
      if (client) await this.bumpDayMap("clientDays", client);
      return Response.json({ ok: true, method, total });
    }
    if (url.pathname === "/count-auth") {
      const kind = url.searchParams.get("kind") === "keyed"
        ? "tools_call_keyed" : "tools_call_anonymous";
      const total = await this.bumpDayMap("authDays", kind);
      return Response.json({ ok: true, kind, total });
    }
    if (url.pathname === "/x402-nonce") {
      const nonce = String(url.searchParams.get("nonce") || "").toLowerCase();
      const exp = Number(url.searchParams.get("exp") || 0);
      if (!/^0x[0-9a-f]{64}$/.test(nonce) || !Number.isFinite(exp) || exp <= 0) {
        return Response.json({ ok: false, kind: "x402_nonce" }, { status: 400 });
      }
      const nonces = (await this.storage.get("x402Nonces")) || {};
      const nowSec = Math.floor(Date.now() / 1000);
      for (const n of Object.keys(nonces)) {
        if (nonces[n] < nowSec) delete nonces[n];
      }
      if (nonces[nonce]) {
        await this.storage.put("x402Nonces", nonces);
        return Response.json({ ok: true, used: true });
      }
      nonces[nonce] = exp;
      await this.storage.put("x402Nonces", nonces);
      return Response.json({ ok: true, used: false });
    }
    if (url.pathname === "/x402-pay-store" && request.method === "POST") {
      let rec = null;
      try { rec = (await request.json()).record; } catch { rec = null; }
      if (!rec || !/^0x[0-9a-f]{64}$/.test(rec.nonce || "")) {
        return Response.json({ ok: false, kind: "x402_pay_store" }, { status: 400 });
      }
      await this.storage.put("x402pay:" + rec.nonce, rec);
      return Response.json({ ok: true, kind: "x402_pay_store" });
    }
    if (url.pathname === "/x402-pay-update" && request.method === "POST") {
      let body = null;
      try { body = await request.json(); } catch { body = null; }
      const nonce = body && String(body.nonce || "").toLowerCase();
      if (!nonce || !body.patch) {
        return Response.json({ ok: false, kind: "x402_pay_update" }, { status: 400 });
      }
      const key = "x402pay:" + nonce;
      const rec = await this.storage.get(key);
      if (!rec) {
        return Response.json({ ok: false, error: "not found" }, { status: 404 });
      }
      Object.assign(rec, body.patch);
      await this.storage.put(key, rec);
      return Response.json({ ok: true, status: rec.status });
    }
    if (url.pathname === "/x402-pay-get") {
      const nonce = String(url.searchParams.get("nonce") || "").toLowerCase();
      const rec = (await this.storage.get("x402pay:" + nonce)) || null;
      return Response.json({ ok: true, record: rec });
    }
    if (url.pathname === "/x402-pay-pending") {
      const nowSec = Math.floor(Date.now() / 1000);
      const list = await this.storage.list({ prefix: "x402pay:", limit: 500 });
      const out = [];
      for (const [k, rec] of list) {
        if (!rec || rec.status === "settled") continue;
        if (rec.validBefore && rec.validBefore < nowSec) {
          if (rec.status !== "expired") {
            rec.status = "expired";
            await this.storage.put(k, rec);
          }
          continue;
        }
        out.push(rec);
      }
      return Response.json({ ok: true, pending: out });
    }
    if (url.pathname === "/x402-pay-admin") {
      const list = await this.storage.list({ prefix: "x402pay:", limit: 500 });
      const out = [];
      for (const rec of list.values()) {
        if (!rec) continue;
        const view = { ...rec };
        if (view.payment && view.payment.payload) {
          const sig = String(view.payment.payload.signature || "");
          view.payment = {
            ...view.payment,
            payload: {
              ...view.payment.payload,
              signature: sig.slice(0, 12) + "...",
            },
          };
        }
        out.push(view);
      }
      out.sort((a, b) => (a.receivedAt || 0) - (b.receivedAt || 0));
      return Response.json({ ok: true, count: out.length, payments: out });
    }
    if (url.pathname === "/count-cap") {
      const total = await this.bumpDayMap("authDays", "cap_hits");
      return Response.json({ ok: true, kind: "cap_hits", total });
    }
    if (url.pathname === "/count-pointer") {
      // Pointer measurement (v1.1.0): one counter per tool>sibling
      // pair per day. The fleet rollup joins this with first-seen
      // key data on the sibling to compute pointer-to-first-call
      // rates; a pair under 0.5% after 60 days loses its map row.
      const tool = String(url.searchParams.get("tool") || "unknown").slice(0, 80);
      const sibling = String(url.searchParams.get("sibling") || "unknown").slice(0, 80);
      const total = await this.bumpDayMap("pointerDays", tool + ">" + sibling);
      return Response.json({ ok: true, kind: "pointer", total });
    }
    if (url.pathname === "/count-key") {
      // Per-key-hash usage (v1.1.0) for the cross-server key rollup:
      // hash prefix only (32 hex chars of SHA-256, as in the cap
      // buckets), never a raw key. Records first/last day + calls
      // on THIS server; the rollup joins across servers by hash.
      const hash = String(url.searchParams.get("hash") || "").slice(0, 32);
      if (!/^[0-9a-f]{16,32}$/.test(hash)) {
        return Response.json({ ok: false, kind: "key_use" }, { status: 400 });
      }
      const keyUse = (await this.storage.get("keyUse")) || {};
      const day = todayPT();
      const rec = keyUse[hash] || { first: day, last: day, calls: 0 };
      rec.last = day;
      rec.calls += 1;
      keyUse[hash] = rec;
      // Bound storage: drop keys idle over 35 days, then oldest-seen
      // beyond 5,000 keys.
      for (const h of Object.keys(keyUse)) {
        if (dayDiff(keyUse[h].last, day) > 35) delete keyUse[h];
      }
      const hashes = Object.keys(keyUse);
      if (hashes.length > 5000) {
        hashes.sort((a, b) => (keyUse[a].last < keyUse[b].last ? -1 : 1));
        for (const h of hashes.slice(0, hashes.length - 5000)) delete keyUse[h];
      }
      await this.storage.put("keyUse", keyUse);
      return Response.json({ ok: true, kind: "key_use", calls: rec.calls });
    }
    if (url.pathname === "/receipt-reserve") {
      // Assigns prev_hash from the chain head, computes receipt_hash
      // over the canonical body (all fields except receipt_hash and
      // sig), stores the receipt unsigned; the worker signs and
      // attaches via /receipt-attach. Serialized here so concurrent
      // isolates cannot fork the chain.
      let f;
      try { f = await request.json(); } catch { return Response.json({ ok: false }, { status: 400 }); }
      if (!f || !f.receipt_id) return Response.json({ ok: false }, { status: 400 });
      const genesis = await receiptGenesis();
      const head = (await this.storage.get("receiptHead")) || genesis;
      const withPrev = { ...f, prev_hash: head };
      const hashBody = { ...withPrev };
      delete hashBody.receipt_hash;
      delete hashBody.sig;
      const hash = await fleetSha256Hex(canonicalJson(hashBody));
      const stored = { ...withPrev, receipt_hash: hash, sig: null };
      const order = (await this.storage.get("receiptOrder")) || [];
      await this.storage.put("receipt:" + f.receipt_id, stored);
      await this.storage.put("receiptByHash:" + hash, f.receipt_id);
      order.push(f.receipt_id);
      while (order.length > 1000) {
        const old = order.shift();
        const oldRec = await this.storage.get("receipt:" + old);
        if (oldRec) await this.storage.delete("receiptByHash:" + oldRec.receipt_hash);
        await this.storage.delete("receipt:" + old);
      }
      await this.storage.put("receiptOrder", order);
      await this.storage.put("receiptHead", hash);
      return Response.json({ ok: true, prev_hash: head, receipt_hash: hash });
    }
    if (url.pathname === "/receipt-attach") {
      let f;
      try { f = await request.json(); } catch { return Response.json({ ok: false }, { status: 400 }); }
      if (!f || !f.receipt_id) return Response.json({ ok: false }, { status: 400 });
      const rec = await this.storage.get("receipt:" + f.receipt_id);
      if (!rec) return Response.json({ ok: false }, { status: 404 });
      rec.sig = String(f.sig || "");
      await this.storage.put("receipt:" + f.receipt_id, rec);
      return Response.json({ ok: true });
    }
    if (url.pathname === "/receipt-get") {
      let rec = null;
      const id = url.searchParams.get("id");
      const hash = url.searchParams.get("hash");
      if (id) rec = (await this.storage.get("receipt:" + id)) || null;
      if (!rec && hash) {
        const rid = await this.storage.get("receiptByHash:" + hash);
        if (rid) rec = (await this.storage.get("receipt:" + rid)) || null;
      }
      if (!rec) return Response.json({ ok: false }, { status: 404 });
      return Response.json({ ok: true, receipt: rec });
    }
    if (url.pathname === "/receipt-head") {
      const genesis = await receiptGenesis();
      const head = (await this.storage.get("receiptHead")) || genesis;
      const order = (await this.storage.get("receiptOrder")) || [];
      return Response.json({ ok: true, head, genesis, count: order.length });
    }
    if (url.pathname === "/agent-event") {
      // Agent measurement (v1.2.3): initialize / tools/list /
      // tools/call session funnel. Sessions live for 2 hours in
      // `agentSessions` (the join window is 30 minutes; the extra
      // slack absorbs clock skew and slow clients) and are pruned
      // on every event. Crawler sessions are tracked so their
      // list/call events can be excluded, but they bump only
      // crawlerInit. A session record created by a list/call event
      // with no prior initialize is a stub (the client connected
      // before this chassis shipped, or never initialized); stubs
      // still count toward first/repeat/payoff when they qualify.
      let f;
      try { f = await request.json(); } catch { return Response.json({ ok: false }, { status: 400 }); }
      if (!f || !["init", "list", "call"].includes(f.type)) {
        return Response.json({ ok: false }, { status: 400 });
      }
      const day = todayPT();
      const now = Date.now();
      const agentDays = (await this.storage.get("agentDays")) || {};
      const d = agentDays[day] || emptyAgentDay();
      if (!Array.isArray(d.fpSet)) d.fpSet = [];
      if (!d.families || typeof d.families !== "object") d.families = {};
      const sessions = (await this.storage.get("agentSessions")) || {};
      for (const k of Object.keys(sessions)) {
        if (now - (sessions[k].t || 0) > 2 * 3600 * 1000) delete sessions[k];
      }
      const join = String(f.join || "").slice(0, 80);
      const getSess = () => {
        if (!join) return null;
        if (!sessions[join]) {
          sessions[join] = {
            t: now, listed: false, calls: 0, fc: false, rc: false,
            payoff: false, crawler: false, fam: null, stub: true,
          };
        }
        return sessions[join];
      };
      if (f.type === "init") {
        const s = getSess();
        if (s) {
          s.t = now; s.stub = false; s.crawler = !!f.crawler;
          s.fam = String(f.family || "unknown").slice(0, 80) || "unknown";
        }
        if (f.crawler) {
          d.crawlerInit += 1;
        } else {
          d.init += 1;
          const fam = String(f.family || "unknown").slice(0, 80) || "unknown";
          const fe = d.families[fam] ||
            (d.families[fam] = { init: 0, uniq: 0, list: 0, calls: 0 });
          fe.init += 1;
          const fp = String(f.fp || "");
          if (fp && !d.fpSet.includes(fp)) {
            if (d.fpSet.length < 500) { d.fpSet.push(fp); fe.uniq += 1; }
            else d.fpOverflow = true;
          }
          if (f.keyed) d.keyedSessions += 1;
        }
      } else if (f.type === "list") {
        const s = getSess();
        if (s) {
          s.t = now; s.listed = true;
          if (!s.crawler) {
            d.list += 1;
            if (s.fam) {
              const fe = d.families[s.fam] ||
                (d.families[s.fam] = { init: 0, uniq: 0, list: 0, calls: 0 });
              fe.list += 1;
            }
          }
        }
      } else if (f.type === "call") {
        const s = getSess();
        if (s) {
          s.t = now;
          if (!s.crawler) {
            if (s.fam) {
              const fe = d.families[s.fam] ||
                (d.families[s.fam] = { init: 0, uniq: 0, list: 0, calls: 0 });
              fe.calls += 1;
            }
            if (s.calls === 0) {
              if (s.listed && !s.fc) { d.firstCall += 1; s.fc = true; }
              if (f.ok && !s.payoff) { d.payoff += 1; s.payoff = true; }
            } else if (s.calls === 1) {
              if (!s.rc) { d.repeatCall += 1; s.rc = true; }
              if (!s.payoff) { d.payoff += 1; s.payoff = true; }
            }
            s.calls += 1;
          }
        }
      }
      agentDays[day] = d;
      pruneDays(agentDays);
      await this.storage.put("agentDays", agentDays);
      await this.storage.put("agentSessions", sessions);
      return Response.json({ ok: true, type: f.type });
    }
    if (url.pathname === "/read") {
      const counts = (await this.storage.get("counts")) || {};
      const days = (await this.storage.get("days")) || {};
      const methodDays = (await this.storage.get("methodDays")) || {};
      const clientDays = (await this.storage.get("clientDays")) || {};
      const authDays = (await this.storage.get("authDays")) || {};
      const pointerDays = (await this.storage.get("pointerDays")) || {};
      const keyUse = (await this.storage.get("keyUse")) || {};
      const agentDaysRaw = (await this.storage.get("agentDays")) || {};
      const today = todayPT();
      const agents = agentDayView(agentDaysRaw[today] || emptyAgentDay(),
        authDays[today] || {});
      const agentsDays = {};
      for (const [day, rec] of Object.entries(agentDaysRaw)) {
        agentsDays[day] = agentDayView(rec, authDays[day] || {});
      }
      const total = Object.values(counts).reduce((a, b) => a + b, 0);
      return Response.json({ total, counts, days, methodDays, clientDays, authDays, pointerDays, keyUse, agents, agentsDays, chassis: CHASSIS_VERSION });
    }
    return new Response("not found", { status: 404 });
  }
}

// ---------------------------------------------------------------------------
// Discovery documents (SEP-2127 server card + AI Catalog + llms.txt)
// ---------------------------------------------------------------------------

function serverCard() {
  // SEP-2127 (Final): cards describe remote connectivity only and
  // deliberately exclude primitives — no tools/resources/prompts
  // lists (that was the superseded SEP-1649 draft shape, removed
  // 2026-12-30). Description is the <=100-char registry text.
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
    name: REGISTRY_NAME,
    version: SERVER_INFO.version,
    title: SERVER_INFO.title,
    description: CARD_SHORT_DESCRIPTION || CARD_DESCRIPTION,
    websiteUrl: SERVER_INFO.websiteUrl,
    remotes: [
      {
        type: "streamable-http",
        url: MCP_ENDPOINT,
        supportedProtocolVersions: SUPPORTED_PROTOCOL_VERSIONS,
      },
    ],
  };
}

function aiCatalog() {
  return {
    specVersion: "1.0",
    entries: [
      {
        identifier: `urn:air:commerce-verify-mcp.jzeichner.workers.dev:mcp:${SERVER_INFO.name}`,
        displayName: SERVER_INFO.title,
        type: "application/mcp-server-card+json",
        url: `https://${"commerce-verify-mcp.jzeichner.workers.dev"}/server-card`,
      },
    ],
  };
}

function glamaJson() {
  return {
    $schema: "https://glama.ai/mcp/schemas/server.json",
    maintainers: ["ultimatejordan"],
  };
}

function llmsTxt() {
  const lines = [
    `# ${SERVER_INFO.title}`,
    "",
    CARD_DESCRIPTION,
    "",
    `MCP endpoint (Streamable HTTP, JSON-RPC 2.0): ${MCP_ENDPOINT}`,
    `Human page: ${HUMAN_URL}`,
    `Trust page: https://commerce-verify-mcp.jzeichner.workers.dev/trust`,
    "",
    "## Tools",
    "",
  ];
  for (const [name, t] of Object.entries(TOOLS)) {
    lines.push(`- ${name}: ${t.title || name}. ${t.description}`);
  }
  lines.push(
    "",
    "## Access",
    "",
    `Anonymous callers get ${ANON_DAILY_CAP} tool calls per day. A free API ` +
    `key raises the limit to ${KEYED_DAILY_CAP} per day. ${FLEET_KEY_SENTENCE} ` +
    `Sign up at ${KEY_SIGNUP_URL} and send the key as an ` +
    "Authorization: Bearer header.",
    "",
    `Fleet chassis: v${CHASSIS_VERSION}`,
    "",
    SOURCE_LINE,
    "",
  );
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Trust page + audit receipts (chassis v1.2.0). The trust page is
// generated at request time from data the server already holds: its
// config, its live data block, and one live golden-query run shown
// with its source line. No figure on the page is baked.
//
// Receipts implement AUDIT-RECEIPTS-SPEC.md for servers whose config
// sets "receipts": true AND that hold a RECEIPT_SIGNING_KEY secret
// (per-server Ed25519 JWK). One receipt per tools/call outcome
// (ok / error / denied alike), hash-chained through the ToolStats
// Durable Object (the DO assigns prev_hash and receipt_hash, the
// worker signs, the DO stores the signature). A receipting failure
// degrades /health (receipts: "degraded"); it never changes the
// caller's answer. Argument and result CONTENT is never stored:
// hashes only.
// ---------------------------------------------------------------------------

let receiptsDegraded = false;
let receiptKmCache = null;

function escHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function canonicalJson(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(v).sort();
  return "{" + keys.map((k) =>
    JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
}

function uuidv7() {
  const now = Date.now();
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  b[0] = Math.floor(now / 2 ** 40) & 0xff;
  b[1] = Math.floor(now / 2 ** 32) & 0xff;
  b[2] = Math.floor(now / 2 ** 24) & 0xff;
  b[3] = Math.floor(now / 2 ** 16) & 0xff;
  b[4] = Math.floor(now / 2 ** 8) & 0xff;
  b[5] = now & 0xff;
  b[6] = (b[6] & 0x0f) | 0x70;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function b64urlEncode(buf) {
  let s = "";
  for (const x of new Uint8Array(buf)) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(s) {
  const t = String(s).replace(/-/g, "+").replace(/_/g, "/");
  const pad = t.length % 4 ? "=".repeat(4 - (t.length % 4)) : "";
  const bin = atob(t + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function receiptKeyMaterial(env) {
  const raw = env && env.RECEIPT_SIGNING_KEY;
  if (!raw) return null;
  if (receiptKmCache && receiptKmCache.raw === raw) return receiptKmCache;
  try {
    const jwk = typeof raw === "string" ? JSON.parse(raw) : raw;
    const alg = { name: "Ed25519" };
    const privateKey = await crypto.subtle.importKey(
      "jwk", jwk, alg, true, ["sign"]);
    const publicKey = await crypto.subtle.importKey(
      "jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x }, alg, true, ["verify"]);
    const km = {
      raw, privateKey, publicKey,
      kid: jwk.kid || (SERVER_INFO.name + "-1"),
      publicX: jwk.x,
      validFrom: jwk.valid_from || null,
    };
    receiptKmCache = km;
    return km;
  } catch {
    return null;
  }
}

function receiptsLive(env) {
  return !!(RECEIPTS_ENABLED && env && env.RECEIPT_SIGNING_KEY && env.TOOL_STATS);
}

async function receiptGenesis() {
  return fleetSha256Hex("fleet-receipts-genesis:" + REGISTRY_NAME);
}

// Writes one receipt for a finished tools/call. Returns the metadata
// block for the result's _meta, or null when receipts are off or the
// write failed (the failure marks the chain degraded on /health).
async function writeReceipt(env, fields) {
  if (!receiptsLive(env)) return null;
  try {
    const km = await receiptKeyMaterial(env);
    if (!km) { receiptsDegraded = true; return null; }
    const stub = env.TOOL_STATS.get(env.TOOL_STATS.idFromName("global"));
    const body = { ...fields, kid: km.kid };
    const res = await stub.fetch("https://tool-stats/receipt-reserve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) { receiptsDegraded = true; return null; }
    const { receipt_hash } = await res.json();
    const sigBuf = await crypto.subtle.sign(
      { name: "Ed25519" }, km.privateKey,
      new TextEncoder().encode(receipt_hash));
    const sig = b64urlEncode(sigBuf);
    const att = await stub.fetch("https://tool-stats/receipt-attach", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ receipt_id: fields.receipt_id, sig }),
    });
    if (!att.ok) { receiptsDegraded = true; return null; }
    return {
      receipt_id: fields.receipt_id,
      receipt_hash,
      kid: km.kid,
      lookup: `https://commerce-verify-mcp.jzeichner.workers.dev/receipts/${fields.receipt_id}`,
      verify: `https://commerce-verify-mcp.jzeichner.workers.dev/receipts/verify`,
    };
  } catch {
    receiptsDegraded = true;
    return null;
  }
}

// Attaches a receipt to a tools/call result (as result._meta.receipt)
// when receipts are live. Best-effort by design: any failure leaves
// the caller's result untouched and degrades /health instead.
async function maybeReceipt(env, o) {
  if (!RECEIPTS_ENABLED) return;
  try {
    const payload = payloadOf(o.result);
    const fallbackText = (o.result && o.result.content &&
      o.result.content[0] && o.result.content[0].text) || "";
    const resultHash = await fleetSha256Hex(
      canonicalJson(payload !== null ? payload : fallbackText));
    let freshness;
    if (payload && payload.generated_at) {
      freshness = { generated_at: payload.generated_at, data: payload.data || null };
    } else {
      let block = null;
      try { block = await dataBlockSafe(env); } catch { /* stamp only */ }
      freshness = { generated_at: new Date().toISOString(), data: block };
    }
    const meta = await writeReceipt(env, {
      receipt_id: uuidv7(),
      server: REGISTRY_NAME + "@" + SERVER_INFO.version,
      chassis: CHASSIS_VERSION,
      ts: new Date().toISOString(),
      requester_key_id: o.keyHash || "anon",
      auth_tier: o.keyed && o.auth ? o.auth.tier : "anon",
      tool: o.name,
      args_hash: await fleetSha256Hex(canonicalJson(o.args || {})),
      result_state: o.state,
      result_hash: resultHash,
      data_source: SOURCE,
      data_freshness: freshness,
      policy_result: o.policy,
    });
    if (meta) {
      o.result._meta = { ...(o.result._meta || {}), receipt: meta };
    }
  } catch {
    receiptsDegraded = true;
  }
}

async function receiptGetStored(env, id) {
  const stub = env.TOOL_STATS.get(env.TOOL_STATS.idFromName("global"));
  const res = await stub.fetch(
    "https://tool-stats/receipt-get?id=" + encodeURIComponent(id));
  if (!res.ok) return null;
  const body = await res.json().catch(() => null);
  return body && body.receipt ? body.receipt : null;
}

async function receiptGetByHash(env, hash) {
  const stub = env.TOOL_STATS.get(env.TOOL_STATS.idFromName("global"));
  const res = await stub.fetch(
    "https://tool-stats/receipt-get?hash=" + encodeURIComponent(hash));
  if (!res.ok) return null;
  const body = await res.json().catch(() => null);
  return body && body.receipt ? body.receipt : null;
}

// POST /receipts/verify: verifies a receipt document the caller
// already holds. Unauthenticated by design (it verifies documents,
// it does not disclose them).
async function receiptVerify(env, receipt) {
  const km = await receiptKeyMaterial(env);
  if (!km) return null;
  const out = {
    receipt_id: receipt && receipt.receipt_id || null,
    valid: false,
    signature_valid: false,
    hash_valid: false,
    stored_hash_matches: null,
    chain_intact_to: null,
    chain_anchor: null,
    stored: false,
  };
  if (!receipt || typeof receipt !== "object" || !receipt.receipt_hash) return out;
  const { receipt_hash, sig, ...rest } = receipt;
  const recomputed = await fleetSha256Hex(canonicalJson(rest));
  out.hash_valid = recomputed === receipt_hash;
  if (sig) {
    try {
      out.signature_valid = await crypto.subtle.verify(
        { name: "Ed25519" }, km.publicKey, b64urlDecode(sig),
        new TextEncoder().encode(receipt_hash));
    } catch { out.signature_valid = false; }
  }
  // Chain walk over the stored copy, link by link, as far as the
  // stored chain reaches.
  const stored = await receiptGetStored(env, receipt.receipt_id);
  if (stored) {
    out.stored = true;
    out.stored_hash_matches = stored.receipt_hash === receipt.receipt_hash;
    const genesis = await receiptGenesis();
    let cur = stored;
    let guard = 0;
    while (cur && guard < 500) {
      guard += 1;
      out.chain_intact_to = cur.receipt_id;
      out.chain_anchor = cur.prev_hash;
      if (cur.prev_hash === genesis) break;
      const prev = await receiptGetByHash(env, cur.prev_hash);
      if (!prev) break;
      cur = prev;
    }
  }
  // A receipt is valid only when the body recomputes to its claimed
  // hash, the signature covers that hash, and (when a stored copy
  // exists) the document is the stored receipt, not an edited copy.
  out.valid = !!(out.hash_valid && out.signature_valid &&
    (!out.stored || out.stored_hash_matches));
  return out;
}

// ---------------------------------------------------------------------------
// Trust page (GET /trust): everything on it is read or run at request
// time. The golden sample is the server's configured golden tool call
// (config "golden": {tool, args}), executed live for this page.
// ---------------------------------------------------------------------------

async function trustPage(env) {
  let data = null;
  try { data = await loadData(env); } catch { data = null; }
  let block = null;
  try { block = data ? dataBlock(data) : await dataBlockSafe(env); }
  catch { block = null; }

  const toolRows = Object.entries(TOOLS).map(([name, t]) => {
    const ex = t.example
      ? `<br>Example call: <code>${escHtml(name)} ${escHtml(t.example)}</code>`
      : "";
    return `<li><strong>${escHtml(name)}</strong>: ${escHtml(t.title || name)}.${ex}</li>`;
  }).join("\n");

  let goldenHtml = "<p>No golden sample is configured for this server.</p>";
  if (GOLDEN && GOLDEN.tool && TOOLS[GOLDEN.tool]) {
    try {
      const result = await TOOLS[GOLDEN.tool].run(
        GOLDEN.args || {}, data,
        { env, auth: null, authStatus: "trust_page_sample" });
      const blocks = (result && result.content) || [];
      const main = blocks[0] && blocks[0].text ? blocks[0].text : "";
      const src = blocks[1] && blocks[1].text ? blocks[1].text : SOURCE_LINE;
      goldenHtml =
        `<p>Tool <code>${escHtml(GOLDEN.tool)}</code> called with ` +
        `<code>${escHtml(JSON.stringify(GOLDEN.args || {}))}</code> when ` +
        `this page was generated:</p>\n<pre>${escHtml(main.slice(0, 4000))}</pre>\n` +
        `<p>${escHtml(src)}</p>`;
    } catch (e) {
      goldenHtml =
        `<p>The sample call (${escHtml(GOLDEN.tool)}) failed when this ` +
        `page was generated: ${escHtml(e.message)}</p>`;
    }
  }

  const receiptsHtml = RECEIPTS_ENABLED
    ? `<p>Receipts are enabled on this server: every tool result carries a ` +
      `<code>receipt_id</code> and <code>receipt_hash</code> in its metadata. ` +
      `Signing keys: <a href="/.well-known/receipt-keys.json">/.well-known/receipt-keys.json</a>. ` +
      `Verify a receipt you hold: POST to <code>/receipts/verify</code>. ` +
      `Look up one of your own receipts: GET <code>/receipts/{receipt_id}</code> ` +
      `with your fleet key.</p>`
    : `<p>Receipts are not enabled on this server.</p>`;

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${escHtml(SEO_TITLE || (SERVER_INFO.title + ": trust page"))}</title>
<meta name="description" content="${escHtml(SEO_DESCRIPTION || CARD_DESCRIPTION)}">
<meta name="robots" content="index, follow">
<link rel="canonical" href="https://commerce-verify-mcp.jzeichner.workers.dev/trust">
<script type="application/ld+json">${trustJsonLd()}</script>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 52rem; padding: 0 1rem; line-height: 1.5; }
pre { background: #f4f4f4; padding: 1rem; overflow-x: auto; font-size: 0.85em; }
code { font-size: 0.95em; }
</style>
</head>
<body>
<h1>${escHtml(SERVER_INFO.title)}</h1>
<p>Trust page. Everything on this page is read from the live server or run live when the page is generated. Page generated at ${escHtml(new Date().toISOString())}.</p>

<h2>Server</h2>
<ul>
<li>Registry name: <code>${escHtml(REGISTRY_NAME)}</code></li>
<li>Server version: ${escHtml(SERVER_INFO.version)}. Fleet chassis: v${escHtml(CHASSIS_VERSION)}.</li>
<li>MCP endpoint: <code>${escHtml(MCP_ENDPOINT)}</code></li>
<li>Health: <a href="/health">/health</a> (this page rendering means the server is up).</li>
<li>Server card: <a href="/server-card">/server-card</a>. Agent summary: <a href="/llms.txt">/llms.txt</a>.</li>
</ul>

<h2>Data</h2>
<p>${escHtml(SOURCE_LINE)}</p>
<pre>${escHtml(JSON.stringify(block, null, 2))}</pre>

<h2>Tools and worked examples</h2>
<ul>
${toolRows}
</ul>

<h2>Live sample result</h2>
${goldenHtml}

<h2>Privacy</h2>
<p><a href="/privacy">/privacy</a></p>

<h2>Receipts</h2>
${receiptsHtml}

<h2>Access</h2>
<p>Anonymous callers get ${ANON_DAILY_CAP} tool calls per day. A free API key raises the limit to ${KEYED_DAILY_CAP} per day. ${escHtml(FLEET_KEY_SENTENCE)} Sign up at <a href="${escHtml(KEY_SIGNUP_URL)}">${escHtml(KEY_SIGNUP_URL)}</a> and send the key as an Authorization: Bearer header.</p>
</body>
</html>`;
  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "public, max-age=120",
    },
  });
}

// ---------------------------------------------------------------------------
// HTTP entry
// ---------------------------------------------------------------------------

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-Id",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, MCP-Protocol-Version",
  "Access-Control-Max-Age": "86400",
};

function withCors(res) {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) headers.set(k, v);
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

function jsonWithType(payload, contentType, extraHeaders) {
  return new Response(JSON.stringify(payload, null, 2), {
    headers: { "Content-Type": contentType, ...(extraHeaders || {}) },
  });
}

async function indexPayload(env) {
  return {
    name: `${SERVER_INFO.title} — MCP Server`,
    chassis_version: CHASSIS_VERSION,
    description: CARD_DESCRIPTION,
    mcp_endpoint: MCP_ENDPOINT,
    protocol: `MCP over Streamable HTTP (JSON-RPC 2.0), protocols ${SUPPORTED_PROTOCOL_VERSIONS.join(", ")}`,
    tools: Object.keys(TOOLS),
    tier: `free: ${ANON_DAILY_CAP} anonymous tool calls/day, ${KEYED_DAILY_CAP}/day with a free API key`,
    server_card: `https://${"commerce-verify-mcp.jzeichner.workers.dev"}/server-card`,
    ai_catalog: `https://${"commerce-verify-mcp.jzeichner.workers.dev"}/.well-known/ai-catalog.json`,
    llms_txt: `https://${"commerce-verify-mcp.jzeichner.workers.dev"}/llms.txt`,
    trust_page: `https://${"commerce-verify-mcp.jzeichner.workers.dev"}/trust`,
    receipts: RECEIPTS_ENABLED ? "enabled on this server" : "not enabled on this server",
    x402: "paid lane live: $0.05 per call in USDC on Base (x402 exact, EIP-3009); GET /mcp or /paid/mcp returns the challenge; free anonymous and API-key lanes unchanged",
    human_page: HUMAN_URL,
    data: await dataBlockSafe(env),
  };
}

// ---------------------------------------------------------------------------
// x402 paid lane (Nevermined Router lane) — splice for commerce-verify.
// Source of record: mcp-fleet/emerging-platforms-2026-12-29/nevermined/
// apply_x402_lane.py (re-apply after any chassis build.py run, before
// deploy.py; fleet-refresh.sh does this automatically).
//
// The free lane is untouched: anonymous and fleet-key callers keep the
// caps in handleRpc. This lane is the one the Nevermined Router funds:
//   - GET /mcp, GET|POST /paid/mcp, and non-JSON-RPC POSTs to /mcp
//     answer HTTP 402 with the payment challenge below.
//   - A POST to /mcp (or /paid/mcp) carrying a PAYMENT-SIGNATURE (x402
//     v2) or X-PAYMENT (v1) header is validated locally: EIP-3009
//     TransferWithAuthorization, EIP-712 digest, secp256k1 signature
//     recovery, payTo / amount / validity-window / nonce checks
//     (nonces are check-and-set in the ToolStats DO, so one
//     authorization buys exactly one call across isolates). A
//     valid payment is served through the normal MCP handler with a
//     payer-scoped cap bucket. Settlement (submitting the signed
//     authorization on-chain) is NOT done here: the authorization is
//     a bearer instrument the wallet owner or a facilitator can relay
//     later; see X402.md in the nevermined folder for the open step.
// Terms: $0.05 per call = 50000 USDC base units (6 decimals), native
// USDC on Base, payTo is the CAH payout wallet (public address on
// record in cah-wallet/wallet-record.md; Bankshot holds no key).
// ---------------------------------------------------------------------------

const X402_PAY_TO = "0xE4e8B8B7458413ffB5fE724575205099dfF8A041";
const X402_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"; // native USDC on Base
const X402_AMOUNT = "50000"; // $0.05 at 6 decimals
const X402_CHAIN_ID = 8453;
const X402_NETWORK_V1 = "base";
const X402_NETWORK_V2 = "eip155:8453";
const X402_TIMEOUT_SECONDS = 300;
const X402_DESCRIPTION =
  "Agent Commerce Verification: one verification call (verify_listing, " +
  "probe_endpoint, verify_attestation, probe_catalog or verify_stats) " +
  "with a signed attestation or receipt. Free anonymous and API-key " +
  "lanes remain available on the same endpoint under their daily caps.";
const X402_PAID_PATH = "/paid/mcp";
const x402UsedNonces = new Set();

function x402AcceptsV1(resource) {
  return [{
    scheme: "exact",
    network: X402_NETWORK_V1,
    maxAmountRequired: X402_AMOUNT,
    resource,
    description: X402_DESCRIPTION,
    mimeType: "application/json",
    payTo: X402_PAY_TO,
    maxTimeoutSeconds: X402_TIMEOUT_SECONDS,
    asset: X402_ASSET,
    extra: { name: "USD Coin", version: "2" },
  }];
}

function x402AcceptsV2() {
  return [{
    scheme: "exact",
    network: X402_NETWORK_V2,
    amount: X402_AMOUNT,
    asset: X402_ASSET,
    payTo: X402_PAY_TO,
    maxTimeoutSeconds: X402_TIMEOUT_SECONDS,
    extra: { name: "USD Coin", version: "2" },
  }];
}

function x402B64Encode(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function x402B64Decode(b64) {
  const bin = atob(String(b64).replace(/\s+/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

// The challenge: HTTP 402, x402 v1 JSON body (the shape the Nevermined
// monitor documents first) plus the v2 payload base64-encoded in the
// payment-required header. Both describe identical terms.
function x402ChallengeResponse(resource, errorNote) {
  const v1 = {
    x402Version: 1,
    error: errorNote || "Payment required",
    accepts: x402AcceptsV1(resource),
  };
  const v2 = {
    x402Version: 2,
    error: errorNote || "Payment required",
    resource: { url: resource, description: X402_DESCRIPTION, mimeType: "application/json" },
    accepts: x402AcceptsV2(),
  };
  return new Response(JSON.stringify(v1, null, 2), {
    status: 402,
    headers: {
      "Content-Type": "application/json",
      "payment-required": x402B64Encode(JSON.stringify(v2)),
      "Cache-Control": "no-store",
    },
  });
}

function x402Discovery() {
  return {
    x402Version: 2,
    resources: [{
      resource: "https://commerce-verify-mcp.jzeichner.workers.dev" + X402_PAID_PATH,
      type: "http",
      method: "POST",
      accepts: x402AcceptsV2(),
    }, {
      resource: "https://commerce-verify-mcp.jzeichner.workers.dev/mcp",
      type: "http",
      method: "POST",
      accepts: x402AcceptsV2(),
    }],
  };
}

// --- Keccak-256 (pure JS; Workers' WebCrypto has SHA-256 but no Keccak) ---
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
// Rotation offsets r[x][y], flattened as [x + 5*y].
const KECCAK_ROT = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
];
const MASK64 = (1n << 64n) - 1n;

function keccakRotl(x, n) {
  if (n === 0) return x;
  const bn = BigInt(n);
  return ((x << bn) | (x >> (64n - bn))) & MASK64;
}

function keccakF1600(a) {
  for (let round = 0; round < 24; round++) {
    // theta
    const c = new Array(5);
    for (let x = 0; x < 5; x++) {
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ keccakRotl(c[(x + 1) % 5], 1);
      for (let y = 0; y < 5; y++) a[x + 5 * y] ^= d;
    }
    // rho + pi
    const b = new Array(25).fill(0n);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const i = x + 5 * y;
        b[y + 5 * ((2 * x + 3 * y) % 5)] = keccakRotl(a[i], KECCAK_ROT[i]);
      }
    }
    // chi
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const i = x + 5 * y;
        a[i] = b[i] ^ ((~b[((x + 1) % 5) + 5 * y] & MASK64) & b[((x + 2) % 5) + 5 * y]);
      }
    }
    // iota
    a[0] ^= KECCAK_RC[round];
  }
}

function keccak256(data) {
  const rate = 136; // bytes, Keccak-256 (capacity 512)
  const state = new Array(25).fill(0n);
  const absorb = (block, off, len) => {
    for (let i = 0; i < len; i++) {
      const lane = (i / 8) | 0;
      state[lane] ^= BigInt(block[off + i]) << BigInt(8 * (i % 8));
    }
    keccakF1600(state);
  };
  let off = 0;
  while (off + rate <= data.length) {
    absorb(data, off, rate);
    off += rate;
  }
  const tail = new Uint8Array(rate);
  tail.set(data.subarray(off));
  tail[data.length - off] ^= 0x01; // Keccak pad10*1 domain byte
  tail[rate - 1] ^= 0x80;
  absorb(tail, 0, rate);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number((state[(i / 8) | 0] >> BigInt(8 * (i % 8))) & 0xffn);
  }
  return out;
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  const h = String(hex).replace(/^0x/, "");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(h.substr(2 * i, 2), 16);
  }
  return out;
}

function utf8Bytes(text) {
  return new TextEncoder().encode(text);
}

function concatBytes(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

// --- secp256k1 (Jacobian coordinates, one inversion per scalar mul) ---
const SEC_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SEC_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SEC_G = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
  z: 1n,
};
const SEC_INF = { x: 0n, y: 1n, z: 0n };

function secMod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function secPowMod(base, exp, m) {
  let result = 1n;
  let b = secMod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function secInv(a, m) {
  // Extended Euclidean inverse (m prime, a not a multiple of m).
  let [oldR, r] = [secMod(a, m), m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  return secMod(oldS, m);
}

function jacDouble(p) {
  if (p.z === 0n || p.y === 0n) return SEC_INF;
  const a = secMod(p.x * p.x, SEC_P);
  const b = secMod(p.y * p.y, SEC_P);
  const c = secMod(b * b, SEC_P);
  const d = secMod(2n * (secMod((p.x + b) * (p.x + b), SEC_P) - a - c), SEC_P);
  const e = secMod(3n * a, SEC_P);
  const f = secMod(e * e, SEC_P);
  const x3 = secMod(f - 2n * d, SEC_P);
  const y3 = secMod(e * (d - x3) - 8n * c, SEC_P);
  const z3 = secMod(2n * p.y * p.z, SEC_P);
  return { x: x3, y: y3, z: z3 };
}

function jacAdd(p, q) {
  if (p.z === 0n) return q;
  if (q.z === 0n) return p;
  const z1z1 = secMod(p.z * p.z, SEC_P);
  const z2z2 = secMod(q.z * q.z, SEC_P);
  const u1 = secMod(p.x * z2z2, SEC_P);
  const u2 = secMod(q.x * z1z1, SEC_P);
  const s1 = secMod(p.y * q.z * z2z2, SEC_P);
  const s2 = secMod(q.y * p.z * z1z1, SEC_P);
  const h = secMod(u2 - u1, SEC_P);
  if (h === 0n) {
    if (secMod(s2 - s1, SEC_P) === 0n) return jacDouble(p);
    return SEC_INF;
  }
  const i = secMod(4n * h * h, SEC_P); // (2H)^2
  const j = secMod(h * i, SEC_P);
  const r = secMod(2n * (s2 - s1), SEC_P);
  const v = secMod(u1 * i, SEC_P);
  const x3 = secMod(r * r - j - 2n * v, SEC_P);
  const y3 = secMod(r * (v - x3) - 2n * s1 * j, SEC_P);
  const z3 = secMod((secMod((p.z + q.z) * (p.z + q.z), SEC_P) - z1z1 - z2z2) * h, SEC_P);
  return { x: x3, y: y3, z: z3 };
}

function jacMul(k, point) {
  let scalar = secMod(k, SEC_N);
  let result = SEC_INF;
  let addend = point || SEC_G;
  while (scalar > 0n) {
    if (scalar & 1n) result = jacAdd(result, addend);
    addend = jacDouble(addend);
    scalar >>= 1n;
  }
  return result;
}

function jacToAffine(p) {
  if (p.z === 0n) return null;
  const zInv = secInv(p.z, SEC_P);
  const zInv2 = secMod(zInv * zInv, SEC_P);
  const zInv3 = secMod(zInv2 * zInv, SEC_P);
  return { x: secMod(p.x * zInv2, SEC_P), y: secMod(p.y * zInv3, SEC_P) };
}

function ecAddressFromPoint(affine) {
  const xHex = affine.x.toString(16).padStart(64, "0");
  const yHex = affine.y.toString(16).padStart(64, "0");
  const hash = keccak256(concatBytes(hexToBytes(xHex), hexToBytes(yHex)));
  return "0x" + bytesToHex(hash.subarray(12));
}

function ecRecoverAddress(digestBytes, rHex, sHex, recId) {
  const r = BigInt("0x" + rHex);
  const s = BigInt("0x" + sHex);
  if (r <= 0n || r >= SEC_N || s <= 0n || s >= SEC_N) return null;
  const x = r + BigInt(recId >> 1) * SEC_N;
  if (x >= SEC_P) return null;
  const alpha = secMod(secMod(x * x, SEC_P) * x + 7n, SEC_P);
  let y = secPowMod(alpha, (SEC_P + 1n) / 4n, SEC_P);
  if (secMod(y * y, SEC_P) !== alpha) return null;
  if (Number(y & 1n) !== (recId & 1)) y = SEC_P - y;
  const rPoint = { x, y, z: 1n };
  const z = BigInt("0x" + bytesToHex(digestBytes));
  const rInv = secInv(r, SEC_N);
  const sR = jacMul(s, rPoint);
  const zG = jacMul(z, SEC_G);
  const negZG = { x: zG.x, y: secMod(-zG.y, SEC_P), z: zG.z };
  const q = jacMul(rInv, jacAdd(sR, negZG));
  const affine = jacToAffine(q);
  return affine ? ecAddressFromPoint(affine) : null;
}

// --- EIP-712 / EIP-3009 for USDC on Base ---
function abiWordAddress(addr) {
  const out = new Uint8Array(32);
  out.set(hexToBytes(addr), 12);
  return out;
}

function abiWordUint(value) {
  const out = new Uint8Array(32);
  let v = BigInt(value);
  for (let i = 31; i >= 0 && v > 0n; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

const X402_DOMAIN_TYPEHASH = keccak256(utf8Bytes(
  "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"));
const X402_AUTH_TYPEHASH = keccak256(utf8Bytes(
  "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"));

function x402DomainSeparator() {
  return keccak256(concatBytes(
    X402_DOMAIN_TYPEHASH,
    keccak256(utf8Bytes("USD Coin")),
    keccak256(utf8Bytes("2")),
    abiWordUint(X402_CHAIN_ID),
    abiWordAddress(X402_ASSET),
  ));
}

function x402AuthDigest(auth) {
  const structHash = keccak256(concatBytes(
    X402_AUTH_TYPEHASH,
    abiWordAddress(auth.from),
    abiWordAddress(auth.to),
    abiWordUint(auth.value),
    abiWordUint(auth.validAfter),
    abiWordUint(auth.validBefore),
    hexToBytes(auth.nonce),
  ));
  return keccak256(concatBytes(
    new Uint8Array([0x19, 0x01]), x402DomainSeparator(), structHash));
}

// Reads an x402 payment credential from the request headers.
// Returns null when no credential is present, else the decoded
// payment object {version, payload} (payload = {signature,
// authorization}).
function x402ReadPayment(request) {
  const v2 = request.headers.get("payment-signature");
  const v1 = request.headers.get("x-payment");
  const raw = v2 || v1;
  if (!raw) return null;
  try {
    const decoded = JSON.parse(x402B64Decode(raw));
    if (!decoded || typeof decoded !== "object") return { malformed: true };
    return { version: v2 ? 2 : 1, payment: decoded };
  } catch {
    return { malformed: true };
  }
}

// Validates a decoded payment credential against this server's terms.
// The nonce check-and-set runs in the ToolStats DO (serialized, so it
// holds across isolates); the in-memory set is only a same-isolate
// fast path. Returns {ok: true, payer} or {ok: false, error}.
async function x402VerifyPayment(read, env) {
  if (!read || read.malformed) {
    return { ok: false, error: "malformed payment credential" };
  }
  const p = read.payment;
  const payload = p && p.payload;
  const auth = payload && payload.authorization;
  if (!p || p.scheme !== "exact" || !payload || !auth) {
    return { ok: false, error: "unsupported payment payload" };
  }
  const network = String(p.network || "");
  const networkOk = read.version === 2
    ? (network === X402_NETWORK_V2 || network === X402_NETWORK_V1)
    : (network === X402_NETWORK_V1 || network === X402_NETWORK_V2);
  if (!networkOk) return { ok: false, error: "unsupported network: " + network };
  const addrRe = /^0x[0-9a-fA-F]{40}$/;
  if (!addrRe.test(auth.from || "") || !addrRe.test(auth.to || "")) {
    return { ok: false, error: "authorization addresses malformed" };
  }
  if (auth.to.toLowerCase() !== X402_PAY_TO.toLowerCase()) {
    return { ok: false, error: "authorization payTo does not match this server" };
  }
  let value;
  try { value = BigInt(auth.value); } catch {
    return { ok: false, error: "authorization value malformed" };
  }
  if (value < BigInt(X402_AMOUNT)) {
    return { ok: false, error: "authorization value below the $0.05 price" };
  }
  const now = Math.floor(Date.now() / 1000);
  const validAfter = Number(auth.validAfter);
  const validBefore = Number(auth.validBefore);
  if (!Number.isFinite(validAfter) || !Number.isFinite(validBefore) ||
      validAfter > now + 60 || validBefore < now) {
    return { ok: false, error: "authorization outside its validity window" };
  }
  if (validBefore > now + 86400) {
    return { ok: false, error: "authorization validity window too long" };
  }
  if (!/^0x[0-9a-fA-F]{64}$/.test(auth.nonce || "")) {
    return { ok: false, error: "authorization nonce malformed" };
  }
  const nonceKey = auth.nonce.toLowerCase();
  if (x402UsedNonces.has(nonceKey)) {
    return { ok: false, error: "authorization nonce already used" };
  }
  if (env && env.TOOL_STATS) {
    let nonceBody = null;
    try {
      const stub = env.TOOL_STATS.get(env.TOOL_STATS.idFromName("global"));
      const res = await stub.fetch("https://tool-stats/x402-nonce?nonce=" +
        encodeURIComponent(nonceKey) + "&exp=" +
        encodeURIComponent(String(validBefore)));
      nonceBody = await res.json().catch(() => null);
    } catch { nonceBody = null; }
    if (!nonceBody || !nonceBody.ok) {
      return { ok: false, error: "nonce check unavailable" };
    }
    if (nonceBody.used) {
      return { ok: false, error: "authorization nonce already used" };
    }
  }
  const sig = String(payload.signature || "");
  if (!/^0x[0-9a-fA-F]{130}$/.test(sig)) {
    return { ok: false, error: "signature malformed" };
  }
  const rHex = sig.slice(2, 66);
  const sHex = sig.slice(66, 130);
  let v = parseInt(sig.slice(130, 132), 16);
  if (v === 0 || v === 1) v += 27;
  if (v !== 27 && v !== 28) return { ok: false, error: "signature v unsupported" };
  const digest = x402AuthDigest(auth);
  const signer = ecRecoverAddress(digest, rHex, sHex, v - 27);
  if (!signer || signer.toLowerCase() !== auth.from.toLowerCase()) {
    return { ok: false, error: "signature does not recover to the payer" };
  }
  x402UsedNonces.add(nonceKey);
  return { ok: true, payer: auth.from };
}

// Clones the request for paid dispatch: the payer gets its own cap
// bucket (CF-Connecting-IP suffix), and the spent credential headers
// are stripped so nothing downstream mistakes it for a fresh payment.
function x402PaidRequest(request, payer, newUrl) {
  const nr = new Request(newUrl || request.url, request);
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  nr.headers.set("CF-Connecting-IP", ip + "|x402:" + payer.toLowerCase());
  nr.headers.delete("payment-signature");
  nr.headers.delete("x-payment");
  return nr;
}

// ---------------------------------------------------------------------------
// x402 settlement wire (splice 2 for commerce-verify, applied by
// apply_x402_settlement.py AFTER apply_x402_lane.py).
//
// Why this exists: on the Nevermined Router's x402 rail the signed
// EIP-3009 authorization is "a single-use signed authorization the
// merchant redeems" (Nevermined docs, The x402 rail) — the Router
// signs and reserves the buyer's budget, but never submits on-chain
// for an external catalog service. Before this splice, the lane
// validated and honored authorizations but settled nothing, and the
// payloads evaporated with the request.
//
// What this adds, without touching the free lane or the challenge:
//   1. Persistence. Every honored authorization is stored verbatim
//      in the ToolStats DO (key "x402pay:<nonce>") BEFORE the call
//      is served. If the store fails, the payment is refused — we
//      never serve a paid call we cannot later redeem.
//   2. Settlement. After dispatch, the stored authorization is
//      submitted to a public x402 facilitator's /settle endpoint
//      (PayAI, keyless on the public lane; see SETTLEMENT.md for the
//      ranking and the trust analysis). The facilitator broadcasts
//      transferWithAuthorization and pays the gas; the EIP-3009
//      signature binds from/to/value/nonce, so it can execute
//      exactly that transfer or nothing. Funds land directly in
//      X402_PAY_TO; nobody in this path ever holds the payout
//      wallet's key (the submitter needs no key at all).
//   3. PAYMENT-RESPONSE. On success the response carries the
//      settlement reference (tx hash) in the PAYMENT-RESPONSE (v2)
//      and X-PAYMENT-RESPONSE (v1) headers — the header the
//      Nevermined Router reads to close its ledger record as
//      Settled.
//   4. Retry sweep. A settle that fails (facilitator error, payer
//      underfunded — the Router signs without checking the buyer's
//      balance) leaves the record in the DO as stored/settle_failed;
//      each subsequent paid call re-attempts up to 3 pending,
//      unexpired records via waitUntil. Records flip to "expired"
//      once validBefore passes; an expired authorization is dead
//      and can never be redeemed by anyone.
//
// Router authorizations carry a validity window capped by the
// Router operator (one hour by default), so settlement is attempted
// synchronously in the serving request, not batched.
// ---------------------------------------------------------------------------

const X402_FACILITATOR_URL = "https://facilitator.payai.network";
const X402_SETTLE_TIMEOUT_MS = 12000;
const x402PendingSettlements = new Map(); // nonce -> record (this isolate)

async function x402DoFetch(env, path, body) {
  if (!env || !env.TOOL_STATS) return null;
  try {
    const stub = env.TOOL_STATS.get(env.TOOL_STATS.idFromName("global"));
    const init = body === undefined
      ? {}
      : {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        };
    const res = await stub.fetch("https://tool-stats" + path, init);
    return await res.json().catch(() => null);
  } catch {
    return null;
  }
}

async function x402StorePayment(env, record) {
  const out = await x402DoFetch(env, "/x402-pay-store", { record });
  return !!(out && out.ok);
}

async function x402MarkPayment(env, nonce, patch) {
  const out = await x402DoFetch(env, "/x402-pay-update", { nonce, patch });
  return !!(out && out.ok);
}

async function x402GetPayment(env, nonce) {
  const out = await x402DoFetch(
    env, "/x402-pay-get?nonce=" + encodeURIComponent(nonce));
  return out && out.record ? out.record : null;
}

async function x402ListPending(env) {
  const out = await x402DoFetch(env, "/x402-pay-pending");
  return out && Array.isArray(out.pending) ? out.pending : [];
}

// One /settle attempt against the facilitator. Returns
// {ok: true, transaction, network, payer} or {ok: false, error}.
async function x402FacilitatorSettle(record) {
  // x402 v2 payloads must echo the accepted requirements inside the
  // payment payload (the facilitator validates `accepted` as a
  // required object; verified against PayAI /verify 2026-12-29:
  // without it the answer is invalid_payload, with it validation
  // proceeds to the on-chain balance check). v1 payloads carry no
  // `accepted` field and are forwarded verbatim.
  const paymentPayload = record.version === 2
    ? { ...record.payment,
        accepted: record.payment.accepted || record.requirements }
    : record.payment;
  const body = {
    x402Version: record.version,
    paymentPayload,
    paymentRequirements: record.requirements,
  };
  let lastError = "facilitator unreachable";
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await fetch(X402_FACILITATOR_URL + "/settle", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(X402_SETTLE_TIMEOUT_MS),
      });
      const data = await res.json().catch(() => null);
      if (!data) {
        lastError = "facilitator HTTP " + res.status + " (no JSON body)";
        continue;
      }
      if (data.success) {
        return {
          ok: true,
          transaction: data.transaction || "",
          network: data.network || record.requirements.network,
          payer: data.payer || record.payer,
        };
      }
      // A definitive rejection (bad signature, underfunded payer,
      // consumed nonce) will not heal by retrying in this request.
      return {
        ok: false,
        error: String(data.errorReason || data.error || "settlement rejected"),
      };
    } catch (e) {
      lastError = "facilitator call failed: " + (e && e.name === "TimeoutError"
        ? "timeout" : "network error");
    }
  }
  return { ok: false, error: lastError };
}

// Attempts settlement for one stored record and updates the DO.
// Safe to call repeatedly: a settled record is skipped, and the
// on-chain nonce itself is single-use.
async function x402AttemptSettle(env, record) {
  if (!record || record.status === "settled") {
    return { ok: true, skipped: true, transaction: record && record.tx };
  }
  const now = Math.floor(Date.now() / 1000);
  if (record.validBefore && record.validBefore < now) {
    await x402MarkPayment(env, record.nonce, { status: "expired" });
    return { ok: false, error: "authorization expired before settlement" };
  }
  const result = await x402FacilitatorSettle(record);
  const attempts = (record.attempts || 0) + 1;
  if (result.ok) {
    await x402MarkPayment(env, record.nonce, {
      status: "settled",
      tx: result.transaction,
      settledAt: Math.floor(Date.now() / 1000),
      attempts,
    });
    return result;
  }
  await x402MarkPayment(env, record.nonce, {
    status: "settle_failed",
    lastError: result.error,
    attempts,
  });
  return result;
}

// Post-dispatch step for a paid call: settle the authorization that
// paid for it and, on success, attach the settlement reference the
// Router reads (PAYMENT-RESPONSE / X-PAYMENT-RESPONSE). A failed
// settle never fails the served call — the payload is durable in
// the DO and the sweep keeps retrying until the window closes.
async function x402FinalizePaid(request, env, response) {
  const nonce = (request.headers.get("x-x402-nonce") || "").toLowerCase();
  if (!nonce) return response;
  let record = x402PendingSettlements.get(nonce) || null;
  x402PendingSettlements.delete(nonce);
  if (!record) record = await x402GetPayment(env, nonce);
  if (!record || record.status === "settled") return response;
  const result = await x402AttemptSettle(env, record);
  if (!result.ok) return response;
  const settlement = {
    success: true,
    transaction: result.transaction || "",
    network: result.network || record.requirements.network,
    payer: result.payer || record.payer,
  };
  const headers = new Headers(response.headers);
  const encoded = x402B64Encode(JSON.stringify(settlement));
  headers.set("payment-response", encoded);
  headers.set("x-payment-response", encoded);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

// Background retry: re-attempt settlement for pending, unexpired
// records (excluding the one the current request is finalizing).
// Bounded per call so a backlog cannot fan out.
async function x402SweepPending(env, exceptNonce) {
  try {
    const pending = await x402ListPending(env);
    let tried = 0;
    for (const rec of pending) {
      if (tried >= 3) break;
      if (rec.nonce === exceptNonce) continue;
      if (x402PendingSettlements.has(rec.nonce)) continue;
      tried++;
      await x402AttemptSettle(env, rec);
    }
  } catch { /* the sweep is best-effort by design */ }
}

export default {
  async fetch(request, env, cfCtx) {
    const url = new URL(request.url);
    let path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    // x402 paid lane (splice: apply_x402_lane.py). Engages only on
    // the MCP paths; every other route is untouched. An unpaid call
    // on the alias, or any call carrying a payment credential, goes
    // through the gate: no credential -> challenge; invalid ->
    // challenge with the reason; valid -> dispatch through the
    // normal handler with a payer-scoped cap bucket.
    const x402Pay = (path === "/mcp" || path === "/" || path === X402_PAID_PATH)
      ? x402ReadPayment(request) : null;
    if (path === X402_PAID_PATH || x402Pay) {
      if (!x402Pay) {
        return withCors(x402ChallengeResponse(MCP_ENDPOINT));
      }
      const x402Verdict = await x402VerifyPayment(x402Pay, env);
      if (!x402Verdict.ok) {
        return withCors(x402ChallengeResponse(MCP_ENDPOINT, x402Verdict.error));
      }
      // Settlement wire (splice: apply_x402_settlement.py): persist
      // the honored authorization in the ToolStats DO BEFORE serving
      // (refuse if the store fails: never serve a paid call we
      // cannot redeem), stash it for the post-dispatch settle, and
      // kick a bounded background retry sweep for earlier records.
      const x402Auth = x402Pay.payment.payload.authorization;
      const x402Nonce = String(x402Auth.nonce || "").toLowerCase();
      const x402Record = {
        nonce: x402Nonce,
        version: x402Pay.version,
        payment: x402Pay.payment,
        requirements: x402Pay.version === 2
          ? x402AcceptsV2()[0] : x402AcceptsV1(MCP_ENDPOINT)[0],
        payer: x402Verdict.payer,
        amount: String(x402Auth.value),
        validBefore: Number(x402Auth.validBefore),
        receivedAt: Math.floor(Date.now() / 1000),
        status: "stored",
        attempts: 0,
      };
      if (!(await x402StorePayment(env, x402Record))) {
        return withCors(x402ChallengeResponse(MCP_ENDPOINT,
          "settlement storage unavailable; payment not accepted"));
      }
      x402PendingSettlements.set(x402Nonce, x402Record);
      if (cfCtx && typeof cfCtx.waitUntil === "function") {
        cfCtx.waitUntil(x402SweepPending(env, x402Nonce));
      }
      if (path === X402_PAID_PATH) {
        const paidUrl = new URL(request.url);
        paidUrl.pathname = "/mcp";
        request = x402PaidRequest(request, x402Verdict.payer, paidUrl.toString());
        path = "/mcp";
      } else {
        request = x402PaidRequest(request, x402Verdict.payer);
      }
      request.headers.set("x-x402-nonce", x402Nonce);
    }
    if (request.method === "GET" && path === "/admin/tool-stats") {
      // Fleet admin gate: X-Admin-Secret must match the ADMIN_SECRET
      // worker secret. Fails closed when unset.
      const secret = request.headers.get("X-Admin-Secret") || "";
      if (!env.ADMIN_SECRET || secret !== env.ADMIN_SECRET || !env.TOOL_STATS) {
        return withCors(Response.json({ error: "forbidden" }, { status: 403 }));
      }
      const stub = env.TOOL_STATS.get(env.TOOL_STATS.idFromName("global"));
      const res = await stub.fetch("https://tool-stats/read");
      const body = await res.json().catch(() => ({}));
      return withCors(Response.json({
        server: SERVER_INFO.name, version: SERVER_INFO.version,
        chassis: CHASSIS_VERSION, ...body,
      }));
    }
    if (request.method === "GET" && path === "/admin/x402-payments") {
      // Settlement ledger read (signatures redacted by the DO).
      const secret = request.headers.get("X-Admin-Secret") || "";
      if (!env.ADMIN_SECRET || secret !== env.ADMIN_SECRET || !env.TOOL_STATS) {
        return withCors(Response.json({ error: "forbidden" }, { status: 403 }));
      }
      const stub = env.TOOL_STATS.get(env.TOOL_STATS.idFromName("global"));
      const res = await stub.fetch("https://tool-stats/x402-pay-admin");
      const body = await res.json().catch(() => ({}));
      return withCors(Response.json({ server: SERVER_INFO.name, ...body }));
    }
    if (request.method === "GET" && path === "/health") {
      return withCors(Response.json({ ok: true, server: SERVER_INFO.name, version: SERVER_INFO.version, chassis: CHASSIS_VERSION, receipts: !RECEIPTS_ENABLED ? "disabled" : receiptsDegraded ? "degraded" : (env && env.RECEIPT_SIGNING_KEY ? "live" : "absent") }));
    }
    if (request.method === "GET" && (path === "/server-card" || path === "/mcp/server-card")) {
      return withCors(jsonWithType(serverCard(), "application/mcp-server-card+json", {
        "Cache-Control": "public, max-age=3600",
      }));
    }
    if (request.method === "GET" && path === "/.well-known/ai-catalog.json") {
      return withCors(jsonWithType(aiCatalog(), "application/ai-catalog+json", {
        "Cache-Control": "public, max-age=300",
      }));
    }
    if (request.method === "GET" && path === "/.well-known/glama.json") {
      return withCors(jsonWithType(glamaJson(), "application/json", {
        "Cache-Control": "public, max-age=300",
      }));
    }
    if (request.method === "GET" && (path === "/.well-known/skills/index.json" || path === "/.well-known/agent-skills/index.json")) {
      if (!SKILLS.length) return withCors(Response.json({ error: "no skills published" }, { status: 404 }));
      return withCors(Response.json(await skillsWellKnownIndex(url.origin), {
        headers: { "Cache-Control": "public, max-age=300" },
      }));
    }
    const skillMdMatch = /^\/.well-known\/(?:skills|agent-skills)\/([a-z0-9][a-z0-9-]*)\/SKILL\.md$/.exec(path);
    if (request.method === "GET" && skillMdMatch) {
      const sk = SKILLS.find((x) => x.name === skillMdMatch[1]);
      if (!sk) return withCors(Response.json({ error: "unknown skill" }, { status: 404 }));
      return withCors(new Response(sk.content, {
        headers: { "Content-Type": "text/markdown; charset=utf-8", "Cache-Control": "public, max-age=300" },
      }));
    }
    if (request.method === "GET" && (path === "/privacy" || path === "/privacy/")) {
      if (!PRIVACY) return withCors(new Response("privacy page not published for this server", { status: 404 }));
      return withCors(new Response(PRIVACY, {
        headers: { "Content-Type": "text/markdown; charset=utf-8" },
      }));
    }
    if (request.method === "GET" && path === "/robots.txt") {
      return withCors(new Response(robotsTxt(), {
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=300" },
      }));
    }
    if (request.method === "GET" && path === "/sitemap.xml") {
      return withCors(new Response(sitemapXml(), {
        headers: { "Content-Type": "application/xml; charset=utf-8", "Cache-Control": "public, max-age=300" },
      }));
    }
    if (request.method === "GET" && path === "/.well-known/mcp/server-card.json") {
      if (WELLKNOWN_CARD) {
        return withCors(jsonWithType(WELLKNOWN_CARD, "application/json", {
          "Cache-Control": "public, max-age=3600",
        }));
      }
      return withCors(jsonWithType(serverCard(), "application/mcp-server-card+json", {
        "Cache-Control": "public, max-age=3600",
      }));
    }
    if (request.method === "GET" && path === "/llms.txt") {
      return withCors(new Response(llmsTxt(), {
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=300" },
      }));
    }
    if (request.method === "GET" && path === "/mcp") {
      // x402: the bare MCP URL is the paid lane's front door. The
      // challenge is what catalog probes (Nevermined's monitor) and
      // unpaid callers get; tool calls are POSTs and the human index
      // lives at GET /, so nothing working today changes.
      return withCors(x402ChallengeResponse(MCP_ENDPOINT));
    }
    if (request.method === "GET" && path === "/") {
      return withCors(Response.json(await indexPayload(env || {}), {
        headers: { "Cache-Control": "public, max-age=300" },
      }));
    }
    if (request.method === "GET" && path === "/trust") {
      return withCors(await trustPage(env || {}));
    }
    if (request.method === "GET" && path === "/.well-known/agent-card.json") {
      // ERC-8004 registration file. This exact JSON is the agentURI
      // target of the agent's Identity Registry entry on Base
      // (eip155:8453). Source of record:
      // mcp-fleet/emerging-platforms-2026-12-29/erc8004/commerce-verify/agent-card.json
      // The registrations array is filled with the minted agentId
      // after registration; that edit needs a redeploy of this route's
      // payload only, no new signature.
      return withCors(jsonWithType({
        "active": true,
        "description": "Live price verification for paid agent APIs, with signed MATCH and DRIFT attestations. Probes an endpoint live, extracts the real price from its x402 payment requirements, compares it to the listing, and issues a signed attestation anyone can re-verify free. MCP tools over Streamable HTTP: verify_listing, probe_endpoint, verify_attestation, probe_catalog, verify_stats. Receipts pilot live: every tool call issues an Ed25519-signed audit receipt (key id commerce-verify-1); public receipt verification keys are served at https://commerce-verify-mcp.jzeichner.workers.dev/.well-known/receipt-keys.json. Part of the Class Action Hero MCP fleet (org).",
        "name": "Agent Commerce Verification",
        "registrations": [
          {
            "agentId": "1244297",
            "agentRegistry": "eip155:8453:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432"
          }
        ],
        "services": [
          {
            "endpoint": "https://commerce-verify-mcp.jzeichner.workers.dev/mcp",
            "name": "MCP",
            "version": "2025-11-25"
          },
          {
            "endpoint": "https://commerce-verify-mcp.jzeichner.workers.dev/",
            "name": "web"
          }
        ],
        "supportedTrust": [
          "reputation"
        ],
        "type": "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
        "x402Support": true
      }, "application/json", { "Cache-Control": "public, max-age=300" }));
    }
    if (request.method === "GET" && path === "/.well-known/x402.json") {
      return withCors(jsonWithType(x402Discovery(), "application/json", {
        "Cache-Control": "public, max-age=300",
      }));
    }
    if (request.method === "GET" && path === "/.well-known/receipt-keys.json") {
      const km = RECEIPTS_ENABLED ? await receiptKeyMaterial(env || {}) : null;
      if (!km) {
        return withCors(Response.json({ error: "receipts not enabled on this server" }, { status: 404 }));
      }
      return withCors(jsonWithType({
        keys: [{
          kid: km.kid, alg: "Ed25519", public_key: km.publicX,
          valid_from: km.validFrom,
        }],
      }, "application/json", { "Cache-Control": "public, max-age=300" }));
    }
    const receiptIdMatch = /^\/receipts\/([0-9a-fA-F-]{36})$/.exec(path);
    if (request.method === "GET" && receiptIdMatch) {
      if (!receiptsLive(env || {})) {
        return withCors(Response.json({ error: "receipts not enabled on this server" }, { status: 404 }));
      }
      const rec = await receiptGetStored(env, receiptIdMatch[1]);
      if (!rec) {
        return withCors(Response.json({ error: "receipt not found" }, { status: 404 }));
      }
      // A receipt is evidence about its requester: readable by the
      // fleet key that made the call (hash match) or the operator.
      const adminOk = !!(env.ADMIN_SECRET &&
        (request.headers.get("X-Admin-Secret") || "") === env.ADMIN_SECRET);
      let keyOk = false;
      const rawKey = extractBearerKey(request);
      if (rawKey && rawKey.startsWith(KEY_PREFIX)) {
        keyOk = (await hashKey(rawKey)) === rec.requester_key_id;
      }
      if (!adminOk && !keyOk) {
        return withCors(Response.json({
          error: "forbidden: present the fleet key that made this call, or the admin secret",
        }, { status: 403 }));
      }
      return withCors(Response.json(rec));
    }
    if (request.method === "POST" && path === "/receipts/verify") {
      if (!receiptsLive(env || {})) {
        return withCors(Response.json({ error: "receipts not enabled on this server" }, { status: 404 }));
      }
      let vbody;
      try { vbody = await request.json(); } catch {
        return withCors(Response.json({ error: "invalid json" }, { status: 400 }));
      }
      const vout = await receiptVerify(env || {}, vbody && vbody.receipt);
      if (!vout) {
        return withCors(Response.json({ error: "receipts not enabled on this server" }, { status: 404 }));
      }
      return withCors(Response.json(vout));
    }
    if (request.method === "POST" && (path === "/" || path === "/mcp")) {
      const ip = request.headers.get("CF-Connecting-IP") || "unknown";
      if (rateLimited(ip)) {
        return withCors(Response.json(rpcError(null, -32002, "rate limit exceeded (free tier)"), { status: 429 }));
      }
      let body;
      try {
        body = await request.json();
      } catch {
        if (path === "/mcp") {
          return withCors(x402ChallengeResponse(MCP_ENDPOINT));
        }
        return withCors(Response.json(rpcError(null, -32700, "parse error"), { status: 400 }));
      }
      const ctx = {
        request,
        env: env || {},
        authCache: new Map(),
        waitUntil: cfCtx && typeof cfCtx.waitUntil === "function"
          ? cfCtx.waitUntil.bind(cfCtx) : null,
      };
      const messages = Array.isArray(body) ? body : [body];
      const responses = [];
      for (const msg of messages) {
        const out = await handleRpc(msg, env || {}, ctx);
        if (out) responses.push(out);
      }
      if (!responses.length) return withCors(await x402FinalizePaid(request, env, new Response(null, { status: 202 })));
      return withCors(await x402FinalizePaid(request, env, Response.json(Array.isArray(body) ? responses : responses[0])));
    }
    return withCors(Response.json({ error: "not found" }, { status: 404 }));
  },
};
