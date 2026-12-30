#!/usr/bin/env python3
"""Fleet chassis v1.1.1 build (adopted 2026-12-28, missing-items WS2).
Regenerates tools.js from history.json + datalayer.tmpl.js +
tools.tmpl.js (so refresh.py snapshot re-bakes keep flowing), then
builds worker.js from the single-source fleet chassis. Old splice
build kept as build.py.pre-v110 rollback.
"""
import subprocess, sys, os, json
HERE = os.path.dirname(os.path.abspath(__file__))
FLEET_BUILD = "/home/hatch/workspace/mcp-fleet/solve-for-all-2026-12-28/chassis/fleet-chassis/build.py"
history = json.load(open(os.path.join(HERE, "history.json")))
snap = history[-1]
catalog = [{"name": e["name"], "url": e["url"], "listed_price": e["listed_price"],
            "currency": e["currency"], "kind": e["kind"], "listing_source": e["listing_source"],
            "last_probe": e["probe"], "last_verdict": e["verdict"], "ratio": e["ratio"],
            "probed_at": e["probed_at"]} for e in snap["entries"]]
summary = {"refreshed_at": snap["refreshed_at"], "catalog_size": snap["catalog_size"],
           "verdict_distribution": snap["verdict_distribution"]}
datalayer = open(os.path.join(HERE, "datalayer.tmpl.js")).read()
datalayer = datalayer.replace("__CATALOG_JSON__", json.dumps(catalog, indent=1))
datalayer = datalayer.replace("__HISTORY_SUMMARY_JSON__", json.dumps(summary, indent=1))
tools = open(os.path.join(HERE, "tools.tmpl.js")).read()
open(os.path.join(HERE, "tools.js"), "w").write(datalayer + "\n\n" + tools + "\n")
r = subprocess.run([sys.executable, FLEET_BUILD, os.path.join(HERE, "config.json"),
                    os.path.join(HERE, "tools.js"), HERE])
sys.exit(r.returncode)
