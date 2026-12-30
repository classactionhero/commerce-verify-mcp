# PRICING: Agent Commerce Verification Layer

Status: staged pricing, live server runs on the fleet free tier today
(25 anonymous calls/day, 1,000/day with a free fleet API key). Paid
rails below are the offer structure for when billing is switched on.
No sends, no charges yet.

## Who pays

1. Agent builders, per verification call. An agent about to pay a
   paid API checks the listing first. One DRIFT catch (the Dec 24
   probe found a 400x overcharge: listed 0.005 USDC, charged 2.000)
   pays for thousands of verification calls.
2. Sellers and marketplaces, for a verified badge (below).

## Per-call pricing (the verdict endpoint is the product)

| Tool | Price | Notes |
|---|---|---|
| verify_listing | $0.01 per call | The per-call verdict endpoint: live probe, price comparison, signed attestation. Priced at the x402 median for agent APIs ($0.005) plus attestation value; still 200x cheaper than one 400x drift catch on a $2 charge. |
| probe_endpoint | $0.005 per call | Raw probe, no verdict, no attestation. |
| verify_attestation | Free | Re-checking an attestation must cost nothing or nobody re-checks; it is also the badge's public proof link. |
| probe_catalog | $0.005 per call | Snapshot read. |
| verify_stats | Free | Discovery and trust surface. |

Volume tiers for builders:
- Pay as you go: prices above, settled per call (x402 USDC on Base
  or a fleet API key with monthly invoicing).
- Builder plan: $19/mo for 5,000 verify_listing calls ($0.0038 per
  call), overage at list price.
- Platform plan: see LICENSE-OFFER.md ($499/mo bulk license).

## Verified badge (sellers pay)

- Verified Listing badge: $29/mo per endpoint. Includes daily
  re-probes of the seller's endpoint, a public attestation page whose
  latest verdict anyone can re-check free with verify_attestation,
  and a DRIFT alert to the seller before the badge lapses publicly.
- Badge rules: badge shows the last verdict and probe time, never a
  blanket "trusted" claim. Two consecutive DRIFT probes or 24 hours
  unreachable and the badge flips to its real state automatically.
  Honesty is the product; a badge that cannot fail is worth nothing.

## Free tier (stays)

- Fleet API key holders keep the chassis free caps. Verification of
  our own fleet servers is always free: the fleet eats its own
  cooking.
