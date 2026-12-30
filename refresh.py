#!/usr/bin/env python3
"""refresh.py: probe every seed catalog entry for commerce-verify,
write history.json (snapshot with timestamps + verdicts) and append
refresh.log. Run once before build; re-run any time to refresh the
snapshot that gets baked into worker.js (CATALOG + HISTORY_SUMMARY).

Probe logic mirrors the Worker's probe_endpoint / verify_listing:
GET, normal UA, 30s timeout in this local script (VM egress is slow; the Worker uses 10s from the Cloudflare edge), 64KB cap, x402 price extraction,
card-rail scan, MCP initialize POST for /mcp URLs, SSRF guard.
"""
import base64
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
UA = "Mozilla/5.0 (compatible; commerce-verify-prober/1.0; +https://commerce-verify-mcp.jzeichner.workers.dev/)"

# Seed catalog: real endpoints only. Fleet MCP hosts are our own live
# servers (listed_price 0, free). x402 entries: listed prices are the
# sellers' own published listings found 2026-12-28 (dev.to x402 v2
# endpoint table for leads.masternetlimited.com; ChainReport agent
# economy table for api-xpay.com; Odel module page for
# x402-agent-utils). Every entry is probed below; none invented.
CATALOG = [
    {"name": "uk-companies-mcp", "url": "https://uk-companies-mcp.jzeichner.workers.dev/mcp",
     "listed_price": 0, "currency": "USD", "kind": "mcp",
     "listing_source": "Own fleet server, free tier, server.json in ~/workspace/uk-companies-mcp"},
    {"name": "granary-mcp", "url": "https://granary-mcp.jzeichner.workers.dev/mcp",
     "listed_price": 0, "currency": "USD", "kind": "mcp",
     "listing_source": "Own fleet server, free read-only tools, server.json in ~/workspace/granary-mcp"},
    {"name": "almanac-mcp", "url": "https://almanac-mcp.jzeichner.workers.dev/mcp",
     "listed_price": 0, "currency": "USD", "kind": "mcp",
     "listing_source": "Own fleet server, free, server.json in ~/workspace/almanac-mcp"},
    {"name": "cah-mcp", "url": "https://mcp.classactionhero.app/mcp",
     "listed_price": 0, "currency": "USD", "kind": "mcp",
     "listing_source": "Own fleet server, free read-only tools, server.json in ~/workspace/cah-mcp"},
    {"name": "x402-market-pulse", "url": "https://leads.masternetlimited.com/api/x402/market-pulse",
     "listed_price": 0.005, "currency": "USDC", "kind": "x402",
     "listing_source": "Seller table in dev.to x402 v2 endpoints article, 2026-12-28: market-pulse $0.005"},
    {"name": "x402-ping", "url": "https://www.api-xpay.com/x402/ping",
     "listed_price": 0.005, "currency": "USDC", "kind": "x402",
     "listing_source": "ChainReport agent economy table, 2026-12-28: api-xpay ping $0.005"},
    {"name": "x402-agent-utils-dns", "url": "https://x402-agent-utils.steeling.workers.dev/api/dns",
     "listed_price": 0.002, "currency": "USDC", "kind": "x402",
     "listing_source": "Odel module page for x402-agent-utils, checked 25 Dec 2026: /api/dns $0.002"},
]


def ssrf_blocked(url):
    try:
        u = urllib.parse.urlparse(url)
    except Exception:
        return "unparseable_url"
    if u.scheme != "https":
        return "scheme_not_https"
    if u.username or u.password:
        return "embedded_credentials"
    host = (u.hostname or "").lower()
    if not host:
        return "no_host"
    if host in ("localhost",) or host.endswith(".local") or host.endswith(".internal"):
        return "local_hostname"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return "private_or_reserved_ip"
    except ValueError:
        pass
    return None


def extract_price(status, headers, text):
    """Return (live_price, asset, network, found_note) or (None, ...)."""
    candidates = []
    hdrs = {k.lower(): v for k, v in headers.items()}
    for hname in ("payment-required", "x-payment-required"):
        if hname in hdrs:
            try:
                candidates.append(json.loads(base64.b64decode(hdrs[hname]).decode()))
            except Exception:
                pass
    if "www-authenticate" in hdrs:
        m = re.search(r"(\d+\.?\d*)", hdrs["www-authenticate"])
        if m:
            candidates.append({"price": m.group(1)})
    body = None
    try:
        body = json.loads(text)
    except Exception:
        body = None
    if isinstance(body, dict):
        candidates.append(body)
    for c in candidates:
        if not isinstance(c, dict):
            continue
        accepts = c.get("accepts")
        if isinstance(accepts, list) and accepts and isinstance(accepts[0], dict):
            a = accepts[0]
            asset = a.get("asset")
            network = a.get("network")
            for key in ("maxAmountRequired", "amount"):
                if a.get(key) is not None:
                    try:
                        raw = float(a[key])
                    except Exception:
                        continue
                    # x402 base units for USDC-like assets are 6dp.
                    price = raw / 1_000_000 if raw >= 100 else raw
                    return price, asset, network, f"accepts[0].{key}"
            if a.get("price") is not None:
                try:
                    return float(a["price"]), asset, network, "accepts[0].price"
                except Exception:
                    pass
        for key in ("price", "amount", "cost"):
            if c.get(key) is not None:
                try:
                    return float(c[key]), c.get("asset"), c.get("network"), f"body.{key}"
                except Exception:
                    pass
    return None, None, None, None


def probe(url):
    blocked = ssrf_blocked(url)
    if blocked:
        return {"reachable": False, "status": None, "latency_ms": None,
                "content_type": None, "blocked": blocked,
                "x402": False, "live_price": None, "asset": None,
                "network": None, "price_found_via": None,
                "card_rail": "not_detected",
                "card_note": "no card rail detected in the probe response",
                "mcp": None, "error": "ssrf_blocked: " + blocked}
    start = time.time()
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json, */*"})
    status, headers, text, err = None, {}, "", None
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            status = r.status
            headers = dict(r.headers.items())
            text = r.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status = e.code
        headers = dict(e.headers.items()) if e.headers else {}
        try:
            text = e.read(65536).decode("utf-8", "replace")
        except Exception:
            text = ""
    except Exception as e:
        err = str(e)[:200]
    latency = int((time.time() - start) * 1000)
    if status is None:
        return {"reachable": False, "status": None, "latency_ms": latency,
                "content_type": None, "x402": False, "live_price": None,
                "asset": None, "network": None, "price_found_via": None,
                "card_rail": "not_detected",
                "card_note": "no card rail detected in the probe response",
                "mcp": None, "error": err}
    live_price, asset, network, via = extract_price(status, headers, text)
    hay = (json.dumps(headers) + "\n" + text).lower()
    card = "detected" if any(w in hay for w in ("stripe", "card payment", "pay by card", "checkout")) else "not_detected"
    x402 = status == 402 or live_price is not None or "payment-required" in {k.lower() for k in headers}
    out = {"reachable": True, "status": status, "latency_ms": latency,
           "content_type": headers.get("Content-Type") or headers.get("content-type"),
           "x402": bool(x402), "live_price": live_price, "asset": asset,
           "network": network, "price_found_via": via,
           "card_rail": card,
           "card_note": "card rail indicators found in the probe response" if card == "detected" else "no card rail detected in the probe response",
           "mcp": None, "error": None}
    if "/mcp" in urllib.parse.urlparse(url).path:
        out["mcp"] = mcp_probe(url)
    return out


def mcp_probe(url):
    payload = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "commerce-verify-prober", "version": "1.0"}}}
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"User-Agent": UA, "Content-Type": "application/json",
                                          "Accept": "application/json, text/event-stream"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            text = r.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            text = e.read(65536).decode("utf-8", "replace")
        except Exception:
            text = ""
    except Exception as e:
        return {"responded": False, "error": str(e)[:120]}
    # SSE or JSON
    m = re.search(r"\{.*\}", text, re.S)
    if m:
        try:
            j = json.loads(m.group(0))
            res = j.get("result") or {}
            if res.get("protocolVersion") or res.get("serverInfo"):
                return {"responded": True, "protocol_version": res.get("protocolVersion"),
                        "server_name": (res.get("serverInfo") or {}).get("name")}
        except Exception:
            pass
    return {"responded": False, "error": "no initialize result in response"}


def verdict_for(listed, p):
    if not p["reachable"]:
        return "UNREACHABLE"
    if p["live_price"] is None:
        return "PRICE_NOT_EXTRACTABLE"
    if listed is None:
        return "PRICE_NOT_EXTRACTABLE"
    if listed == 0 and p["live_price"] == 0:
        return "MATCH"
    if listed and abs(p["live_price"] - listed) / max(listed, 1e-12) <= 0.005:
        return "MATCH"
    if listed == 0 and p["live_price"] == 0:
        return "MATCH"
    return "DRIFT"


def main():
    now = datetime.now(timezone.utc).isoformat()
    entries = []
    log_lines = [f"[{now}] refresh start, catalog={len(CATALOG)}"]
    for e in CATALOG:
        p = probe(e["url"])
        v = verdict_for(e["listed_price"], p)
        ratio = None
        if p["live_price"] is not None and e["listed_price"]:
            ratio = round(p["live_price"] / e["listed_price"], 4)
        rec = {**e, "probe": p, "verdict": v, "ratio": ratio, "probed_at": now}
        entries.append(rec)
        log_lines.append(
            f"[{now}] {e['name']} status={p['status']} reachable={p['reachable']} "
            f"live_price={p['live_price']} listed={e['listed_price']} verdict={v} "
            f"card_rail={p['card_rail']} x402={p['x402']} mcp={(p['mcp'] or {}).get('responded') if p['mcp'] else None}")
        print(log_lines[-1])
    dist = {}
    for r in entries:
        dist[r["verdict"]] = dist.get(r["verdict"], 0) + 1
    snapshot = {"refreshed_at": now, "catalog_size": len(entries),
                "verdict_distribution": dist, "entries": entries}
    hist_path = os.path.join(HERE, "history.json")
    history = []
    if os.path.exists(hist_path):
        try:
            history = json.load(open(hist_path))
            if not isinstance(history, list):
                history = [history]
        except Exception:
            history = []
    history.append(snapshot)
    with open(hist_path, "w") as f:
        json.dump(history, f, indent=2)
    with open(os.path.join(HERE, "refresh.log"), "a") as f:
        f.write("\n".join(log_lines) + "\n")
    print(f"wrote history.json snapshot #{len(history)}: size={len(entries)} dist={dist}")


if __name__ == "__main__":
    main()
