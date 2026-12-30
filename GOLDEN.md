# GOLDEN: commerce-verify expected results (written BEFORE the build)

Expectations are set to what the probing method honestly produces.
A reachable endpoint with no machine-readable price is
PRICE_NOT_EXTRACTABLE, not a failure and not a MATCH.

## G1. verify_listing on our own live fleet MCP host, listed_price 0
- Call: verify_listing(url="https://mcp.classactionhero.app/mcp", listed_price=0)
- Platform correction found during the build (2026-12-28, verified
  live): Cloudflare answers Worker to Worker fetches to
  *.workers.dev hosts with a synthetic 404, so fleet hosts are
  probed through their custom domain where one exists
  (mcp.classactionhero.app for CAH). Probes of workers.dev targets
  carry a platform_note saying exactly this. The uk-companies
  workers.dev URL remains in the seed catalog with its refresh.py
  results (refresh.py probes from outside Cloudflare, so its reads
  are true).
- Expected: reachable=true, verdict PRICE_NOT_EXTRACTABLE or MATCH.
  Rationale: the fleet MCP hosts are free (listed 0) and their GET
  response carries no machine-readable price field, so the honest
  verdict is PRICE_NOT_EXTRACTABLE with live_price=null, UNLESS the
  prober extracts a price, in which case 0 vs that price decides
  MATCH/DRIFT. Attestation present with a 64-char hex signature and a
  16-char probe_id. MCP probe reports a protocol response.
- calls.json check: result present, not an error, source line present.

## G2. probe_endpoint on a known public https API
- Call: probe_endpoint(url="https://mcp.classactionhero.app/health")
- Expected: reachable=true, status=200, latency_ms > 0,
  card_rail reported as detected or not_detected (honest wording).

## G3. verify_listing on an unreachable host
- Call: verify_listing(url="https://commerce-verify-nonexistent.invalid/health", listed_price=0.01)
- Expected: verdict UNREACHABLE, reachable=false, attestation still
  issued and signed (an unreachable result is itself attestable).
  Note: from the Cloudflare edge, a DNS-dead host surfaces as a
  synthetic 530 response rather than a thrown fetch error; the
  prober maps Cloudflare 52x/530 origin-error statuses to
  reachable=false with the status preserved, which is what makes
  this verdict UNREACHABLE rather than PRICE_NOT_EXTRACTABLE.

## G4. Deliberate wrong listed price
- Call: verify_listing(url="https://leads.masternetlimited.com/api/x402/market-pulse", listed_price=999)
- Expected: DRIFT if the live x402 price is extractable (listed
  0.005 USDC in the seller's own published listing found 2026-12-28;
  live probe decides), otherwise PRICE_NOT_EXTRACTABLE with the probe
  detail saying what was found. Either outcome passes if the verdict
  matches what the probe actually extracted; refresh.py records which
  one the live endpoint produces before deploy, and this file is
  updated with the observed branch before verification runs.
- Observed branch (filled after refresh.py run, before deploy):
  EXTRACTABLE. refresh.py snapshots on 2026-12-28 probed
  market-pulse live: HTTP 402, live price 0.005 USDC extracted from
  the x402 payment requirements, verdict MATCH at listed 0.005.
  Therefore listed_price=999 against the same endpoint must produce
  DRIFT with ratio about 0.000005. That is the expected golden
  outcome for the live calls.json run.

## G5. Attestation round-trip VALID
- Procedure: take the attestation + signature returned by any
  verify_listing golden call, pass them unchanged to
  verify_attestation.
- Expected: verdict VALID.
- calls.json note: calls.json carries a fixed attestation captured
  from the live G1 run after deploy? No: signatures depend on
  probed_at, so the round-trip is verified in a two-step live check
  scripted in STATUS.md (verify_listing, then verify_attestation on
  its output) and recorded there. calls.json includes
  verify_attestation with a deliberately stale attestation expecting
  INVALID (G6 covers the negative), and the positive round-trip is
  run live by the builder and pasted into STATUS.md.

## G6. Tampered attestation INVALID
- Call: verify_attestation with an attestation whose listed_price was
  changed after signing (fixed fixture in calls.json).
- Expected: verdict INVALID, isError=false (INVALID is a result, not
  a tool error).

## G7. probe_catalog and verify_stats
- probe_catalog: returns every seed catalog entry with its last
  refresh probe result; count equals the catalog size in history.json.
- verify_stats: catalog_size matches, verdict distribution sums to
  catalog_size, last_refresh matches history.json.

## SSRF golden (manual, recorded in STATUS.md)
- probe_endpoint(url="https://127.0.0.1/health") and
  probe_endpoint(url="http://example.com/") must both return
  reachable=false with an ssrf_blocked / scheme note, no fetch made.
