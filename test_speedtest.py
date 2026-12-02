#!/usr/bin/env python3
"""Tests for speedtest.py (Phase 5).

Plain `python3 test_speedtest.py` -- no pytest, no network, no xray.
Mock end-to-end runs go through speedtest.run_speed(mock_file=...),
which never dials anything; pure-function checks cover median /
aggregation edge cases.

Run from this directory:  python3 test_speedtest.py
"""
import json, os, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import speedtest as st

PASS, FAIL = [], []

def check(name, cond, detail=""):
    if cond:
        PASS.append(name)
        print(f"PASS {name}")
    else:
        FAIL.append(name)
        print(f"FAIL {name}  {detail}")

# ---------------------------------------------------------------- median ---
check("median odd", st.median([120, 150, 180, 200, 240]) == 180)
check("median even", st.median([10, 20, 30, 40]) == 25.0)
check("median empty", st.median([]) is None)
check("median single", st.median([300]) == 300)
check("median ignores None", st.median([100, None, 300]) == 200.0)

# ------------------------------------------------------- aggregate_speed ---
per_ok5 = [{"speed_status": "ok", "latency_ms": t, "download_mbps": m}
           for t, m in [(120, 12.5), (150, 20.0), (180, 25.5),
                        (200, 30.0), (240, 45.2)]]
med_lat, med_mbps, tested, status, note = st.aggregate_speed(per_ok5)
check("agg 5 nodes median latency", med_lat == 180, str(med_lat))
check("agg 5 nodes median mbps", med_mbps == 25.5, str(med_mbps))
check("agg 5 nodes tested", tested == 5)
check("agg 5 nodes status ok", status == "ok")
check("agg 5 nodes no note", note == "")

per_ok1 = [{"speed_status": "ok", "latency_ms": 300, "download_mbps": 8.0}]
med_lat, med_mbps, tested, status, note = st.aggregate_speed(per_ok1)
check("agg 1 node median latency", med_lat == 300, str(med_lat))
check("agg 1 node median mbps", med_mbps == 8.0, str(med_mbps))
check("agg 1 node tested", tested == 1)
check("agg 1 node sample note", note == "样本不足", repr(note))
check("agg 1 node medians still reported",
      med_lat is not None and med_mbps is not None)

per_all_fail = [{"speed_status": "error", "latency_ms": None,
                 "download_mbps": None},
                {"speed_status": "error", "latency_ms": None,
                 "download_mbps": None}]
med_lat, med_mbps, tested, status, note = st.aggregate_speed(per_all_fail)
check("agg all fail status error", status == "error")
check("agg all fail tested 0", tested == 0)
check("agg all fail medians null", med_lat is None and med_mbps is None)

med_lat, med_mbps, tested, status, note = st.aggregate_speed([])
check("agg empty no_alive", status == "no_alive")
check("agg empty tested 0", tested == 0)

# ------------------------------------------------------- mock end-to-end ---
MOCK = {
    "sweep_id": "mock-liveness-001",
    "subs": [
        {"url": "https://mock.example/sub-a.txt", "grade": "A", "score": 100,
         "alive_nodes": [
             {"node_key": "vless|203.0.113.1|443|uuid-a1", "ttfb_ms": 120, "mbps": 12.5},
             {"node_key": "vless|203.0.113.2|443|uuid-a2", "ttfb_ms": 150, "mbps": 20.0},
             {"node_key": "vless|203.0.113.3|443|uuid-a3", "ttfb_ms": 180, "mbps": 25.5},
             {"node_key": "vless|203.0.113.4|443|uuid-a4", "ttfb_ms": 200, "mbps": 30.0},
             {"node_key": "vless|203.0.113.5|443|uuid-a5", "ttfb_ms": 240, "mbps": 45.2}]},
        {"url": "https://mock.example/sub-b.txt", "grade": "B", "score": 90,
         "alive_nodes": [
             {"node_key": "trojan|203.0.113.9|443|pw-b1", "ttfb_ms": 300, "mbps": 8.0}]},
        {"url": "https://mock.example/sub-c.txt", "grade": "C", "score": 80,
         "fetch_error": "mock fetch failure: connection refused"},
    ],
}

with tempfile.TemporaryDirectory(prefix="speedtest-test-") as td:
    mf = os.path.join(td, "mock.json")
    out = os.path.join(td, "speed-latest.json")
    with open(mf, "w") as f:
        json.dump(MOCK, f)
    rc = st.run_speed(mock_file=mf, out_json=out,
                      out_dated=os.path.join(td, "speed-dated.json"),
                      out_details=os.path.join(td, "speed-details.json"))
    doc = json.load(open(out))
    det = json.load(open(os.path.join(td, "speed-details.json")))
    check("mock exit 0", rc == 0, str(rc))
    check("mock sweep_id prefixed",
          doc.get("sweep_id") == "speed-mock-liveness-001", doc.get("sweep_id"))
    check("mock schema_version 1", doc.get("schema_version") == 1)
    check("mock top-level keys",
          all(k in doc for k in ("tested_at", "status", "errors", "results")))
    check("mock status partial (fetch error)", doc.get("status") == "partial",
          doc.get("status"))
    check("mock errors has sub-c",
          len(doc.get("errors", [])) == 1
          and doc["errors"][0]["url"] == "https://mock.example/sub-c.txt",
          json.dumps(doc.get("errors")))
    check("mock 2 result rows", len(doc.get("results", [])) == 2)
    ra, rb = doc["results"]
    check("mock A median latency 180", ra.get("median_latency_ms") == 180,
          str(ra.get("median_latency_ms")))
    check("mock A median mbps 25.5", ra.get("median_download_mbps") == 25.5,
          str(ra.get("median_download_mbps")))
    check("mock A speed_tested 5", ra.get("speed_tested") == 5)
    check("mock A status ok", ra.get("speed_status") == "ok")
    check("mock A no sample note", ra.get("sample_note") == "")
    check("mock B median latency 300", rb.get("median_latency_ms") == 300)
    check("mock B median mbps 8.0", rb.get("median_download_mbps") == 8.0)
    check("mock B speed_tested 1", rb.get("speed_tested") == 1)
    check("mock B sample note", rb.get("sample_note") == "样本不足",
          repr(rb.get("sample_note")))
    check("mock results light (no per-node in results)",
          "details" not in ra and "per_node" not in ra)
    # Panel contract (server fetchSpeedDoc zod schema): every
    # results entry is either an {url, error} entry or carries all
    # five panel keys; anything else rejects the whole document.
    PANEL_KEYS = ("tft_median_ms", "tft_p90_ms", "dl_median_mbps",
                  "dl_p90_mbps", "tested_n")
    check("mock entries are panel-shaped",
          all(("error" in r) or all(k in r for k in PANEL_KEYS)
              for r in doc["results"]))
    check("mock A panel tft median == legacy median",
          ra.get("tft_median_ms") == ra.get("median_latency_ms") == 180)
    check("mock A panel dl median == legacy median",
          ra.get("dl_median_mbps") == ra.get("median_download_mbps") == 25.5)
    check("mock A panel tested_n == speed_tested",
          ra.get("tested_n") == ra.get("speed_tested") == 5)
    check("mock A panel p90 >= median",
          ra.get("tft_p90_ms") is not None
          and ra["tft_p90_ms"] >= ra["tft_median_ms"]
          and ra.get("dl_p90_mbps") is not None)
    # A subscription whose nodes all fail must come out as an
    # {url, error} entry with NO panel measurement keys.
    err = st.panel_speed_fields(
        [{"speed_status": "error", "latency_ms": None,
          "download_mbps": None}], None, None, 0, "error")
    check("panel fields: all-fail -> error entry only",
          "error" in err and not any(k in err for k in PANEL_KEYS))
    na = st.panel_speed_fields(None, None, None, 0, "no_alive")
    check("panel fields: no_alive -> null panel keys, tested_n 0",
          all(k in na for k in PANEL_KEYS) and na["tested_n"] == 0
          and na["tft_median_ms"] is None and "error" not in na)
    check("mock details has 6 rows", len(det.get("details", [])) == 6,
          str(len(det.get("details", []))))
    check("mock details row fields",
          all(k in det["details"][0] for k in
              ("url", "node_key", "latency_ms", "download_mbps",
               "tested_at", "speed_status", "error")))

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("FAILED:", FAIL)
    sys.exit(1)
