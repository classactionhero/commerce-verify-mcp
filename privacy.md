# Privacy — Agent Commerce Verification MCP

Last updated December 28, 2026.

Operated by Class Action Hero. Contact: classactionherohq@proton.me
MCP endpoint: https://commerce-verify-mcp.jzeichner.workers.dev/mcp
Registry name: app.classactionhero/commerce-verify

## Cookies

**This server sets no cookies.** Cloudflare, which hosts the
server, may set cookies under its own policy.

## What the server receives when you call it

- **Tool-call arguments**: the URL you ask it to probe or verify,
  the listed price you claim for that URL, and (for
  verify_attestation) an attestation and signature to re-check.
  The server fetches the URL you submit, live, from the public
  internet. Submitting a URL therefore tells that URL's operator
  that a probe happened (the fetch is visible in their logs the way
  any request is). URLs with embedded credentials are rejected, as
  are localhost and private or reserved IP hosts (SSRF guard);
  https only, 64 KB response cap, 10 s timeout.
- **Attestations are signed records.** A verify_listing result
  includes a signed attestation covering the probed URL, the listed
  and live prices, and the probe time. Attestations are designed to
  be shown to third parties to prove a check happened; anyone you
  share one with can see the URL and prices in it.
- **Tool-call metadata**: per-tool and per-day call counts in
  aggregate (fleet ToolStats store, operator-only).
- **API key identifier, if you use a key.** Anonymous callers are
  limited to 25 tool calls per day per IP address. A free fleet API
  key raises the limit to 1,000 per day; keyed callers are counted
  by a SHA-256 hash prefix of the key. The raw key is never stored
  or logged by this server. Keys are issued at
  https://classactionhero.app/api/ .

## What the server does not do

No sale of data. No advertising or third-party trackers. Signing
uses the fleet admin secret as the HMAC key inside the server; the
secret is never returned in any response.

## Retention

Per-request probes are answered live. The seed catalog carries the
latest operator-run refresh snapshot per catalog entry (the catalog
entries are the operator's own chosen endpoints, listed in
probe_catalog). Aggregate per-tool, per-day counts and per-key-hash
daily limit counters are kept. Deletion or correction requests:
classactionherohq@proton.me.

## What this server's tools access

verify_listing (live probe plus signed MATCH / DRIFT /
PRICE_NOT_EXTRACTABLE / UNREACHABLE attestation), probe_endpoint
(raw live probe), verify_attestation (recomputes the HMAC, returns
VALID or INVALID), probe_catalog and verify_stats (the 7-endpoint
seed catalog and its refresh results).

## Data sources

Live fetches of the URLs submitted by callers, plus the operator's
seed catalog of 7 real paid-agent API endpoints probed on refresh.
No database (no D1); history is the baked refresh snapshot plus
per-request live probes.
