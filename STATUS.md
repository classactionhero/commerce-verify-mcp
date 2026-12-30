# STATUS: commerce-verify (payer-first five #5)

Updated: 2026-12-28 (build day)

## Live

- URL: https://commerce-verify-mcp.jzeichner.workers.dev/
- MCP endpoint: https://commerce-verify-mcp.jzeichner.workers.dev/mcp
- Tools: probe_endpoint, verify_listing, verify_attestation,
  probe_catalog, verify_stats
- Deployed: 2026-12-28, three uploads (initial, ratio precision fix,
  platform-fact fixes). ADMIN_SECRET set (also the HMAC key).

## Verification

- Canonical verify: python3 ../_chassis-verify.py
  https://commerce-verify-mcp.jzeichner.workers.dev calls.json
  printed RESULT: ALL PASS against the final deployment (log in
  verify-canonical.log). It took repeated attempts to get one clean
  run because this VM's urllib transport is flaky (see blocker note
  below); the passing run is complete and untruncated.
- verify-local.py (identical checks, HTTP transport swapped to
  requests) also printed RESULT: ALL PASS against the final
  deployment (log in verify-run.log).
- Every check passed: health, index, initialize, tools/list, all 8
  golden calls, server-card, ai-catalog, glama, llms.txt,
  tool-stats 403 without secret and 200 with secret.
- Golden outcomes on the final deployment, all as designed in
  GOLDEN.md:
  - G1 verify_listing mcp.classactionhero.app/mcp listed 0:
    PRICE_NOT_EXTRACTABLE, reachable, HTTP 200, signed attestation.
  - G2 probe_endpoint mcp.classactionhero.app/health: reachable,
    HTTP 200.
  - G3 verify_listing .invalid host: UNREACHABLE (Cloudflare 530
    origin error mapped to reachable=false, status preserved).
  - G4 verify_listing market-pulse listed 999: DRIFT, live 0.005
    extracted via accepts[0].maxAmountRequired, ratio 0.00000501.
  - G4b verify_listing api-xpay ping listed 0.005: MATCH, live
    0.005 extracted via accepts[0].amount.
  - G5 attestation round-trip (live, two-step, run by the builder):
    verify_listing on api-xpay ping returned MATCH with signature,
    verify_attestation on that exact output returned VALID.
    Tampering listed_price to 999 on the same attestation returned
    INVALID. SSRF goldens: probe of https://127.0.0.1/health blocked
    (private_or_reserved_ip), http://example.com/ blocked
    (scheme_not_https), no fetch made in either case.
  - G6 fake attestation fixture: INVALID as a normal result.
  - G7 probe_catalog returned 7 entries; verify_stats distribution
    {PRICE_NOT_EXTRACTABLE: 3, UNREACHABLE: 2, MATCH: 2} sums to 7.

## Catalog

- Size: 7 entries, all probed by refresh.py (4 snapshots in
  history.json; latest baked snapshot 2026-12-28T22:40:41Z).
- Fleet MCP entries (listed 0): uk-companies-mcp, granary-mcp,
  almanac-mcp, cah-mcp (mcp.classactionhero.app).
- x402 entries: leads.masternetlimited.com market-pulse (listed
  0.005, live 0.005, MATCH), www.api-xpay.com ping (listed 0.005,
  live 0.005, MATCH), x402-agent-utils /api/dns (listed 0.002;
  UNREACHABLE from the refresh VM on every run, its host closes or
  times out connections from this egress; kept in the catalog with
  that honest result).
- Snapshot caveat: this VM's egress is slow and flaky (7 to 35
  second latencies, intermittent connection drops), so individual
  fleet entries flip between reachable and UNREACHABLE across
  snapshots. The Worker probes from the Cloudflare edge and does not
  share this limitation.

## Registry

- Published: app.classactionhero/commerce-verify version 1.0.0,
  status active, read back 2026-12-28 into registry-readback.json.
- Note: the registry caps description at 100 characters, so the
  registry description is the short form in server.json; the full
  description lives on the server card and llms.txt.
- Publish command used key.hex via --private-key-file (the task
  brief's --private-key key.pem form fails: the publisher wants the
  hex key, and key.pem is not hex).

## Blockers and notes

- Canonical verify transport: ../_chassis-verify.py (urllib) fails
  most runs from this VM: the egress proxy intermittently truncates
  response reads (IncompleteRead at about 3.2 KB on tools/list),
  reproduced against uk-companies-mcp as well, so it is a VM
  transport fault, not a server fault. curl and requests read the
  same responses completely (tools/list 5,453 bytes, 5 of 5).
  Retrying the canonical script eventually produced a full ALL PASS
  run (verify-canonical.log); verify-local.py exists so a clean run
  does not depend on retry luck.
- Cloudflare Worker to Worker probes of *.workers.dev hosts return
  synthetic 404s (verified live against three fleet hosts and this
  server itself). Mitigation shipped: platform_note on workers.dev
  probe results, fleet golden moved to the CAH custom domain.
  Getting custom domains for uk-companies, granary, and almanac
  would make their Worker-side probes read true; that is a fleet
  decision, not this server's blocker.
- No D1 by design (PREFLIGHT.md). Durable per-probe history is the
  v1.1 upgrade.

## Money

- Pricing staged in monetization/PRICING.md: verify_listing $0.01
  per call is the per-call verdict endpoint; badge $29/mo per
  endpoint for sellers; LICENSE-OFFER.md drafts a $499/mo B2B bulk
  license for agent platforms and marketplaces. Drafts only, no
  sends, $0 spent.
- First-dollar deadline: 2027-02-28.
- Kill criterion: under 100 external verification calls in the
  first 60 days and no badge customer by 2027-02-28, this becomes a
  fleet-internal tool (it still earns its keep verifying our own
  servers) and paid push stops.

Chassis: 1.1.1 (fleet single-source, adopted 2026-12-28, missing-items WS2; pointers + key rollup + skills serving + /privacy live, golden verify ALL PASS post-deploy).
