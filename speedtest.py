#!/usr/bin/env python3
"""Download-speed tester for alive V2Ray/Clash nodes (Phase 5, four-dimensional
selection: liveness + speed + residential + purity).

What it measures (and what it does NOT):
- NEW: per-node download speed via curl through the node (xray local SOCKS,
  same rig shape as livetest_direct.py) against a fixed 1 MB file, plus
  time_starttransfer as the first-byte latency. This is the speed signal
  that enters the panel's selection score.
- The OLD 204-probe latency in liveness-latest.json is NOT reused as a
  speed signal: it is a tiny-payload dial latency and stays an auxiliary
  field only. speedtest measures its own time_starttransfer.
- Speed口径 (throughput definition): download_mbps =
  size_download_bytes * 8 / (time_total - time_starttransfer) / 1e6,
  i.e. bytes over the transfer phase only (connection setup + TTFB
  excluded). If the transfer phase is <= 0.05 s (degenerate timing),
  fall back to size * 8 / time_total / 1e6. latency_ms is
  time_starttransfer * 1000 (first byte, integer ms).

Input problem, stated plainly:
  liveness-latest.json carries per-subscription AGGREGATES ONLY
  (tested/alive/alive_rate) -- no per-node alive identities. Verified
  against the live doc (sweep 46822405287-09fa6761, 2026-12-02): its
  results[] rows have no node list, and (contrary to the audit note)
  no latency_ms / egress fields either. So this script cannot "read the
  alive nodes" out of that file. It instead:
    1. reads the liveness doc for sweep_id + per-sub alive counts
       (skip subs with alive == 0; they get speed_status "no_alive");
    2. re-fetches the same 32 subscriptions from
       quality-screening-20261130.json (the SAME list livetest uses --
       never a hand-written list), parses + globally dedups with
       livetest's node_key (proto|host|port|credential, ss adds method);
    3. re-verifies alive with the 204 probe (livetest.test_batch) over
       an evenly spread sample of at most PROBE_POOL_PER_SUB candidates
       per subscription, and speed-tests at most MAX_PER_SUB of the
       alive ones found (MAX_TOTAL global cap).
  The 204 re-probe is bounded and cheap; the alternative (a panel-side
  alive-node export) does not exist yet.

CN rule: this script does no egress-IP sampling, so the panel's
cc == "CN" skip rule (drop Chinese residential IPs at sampling/seed
layer) has no application point here and is NOT applied to the speed
sample -- the download path is country-agnostic. If egress sampling
is ever added, the CN skip must be re-applied there.

Dialing: one xray process per batch (same _build_cfg / config-test /
readiness shape as livetest_direct._test_batch_once), each node on its
own localhost SOCKS inbound (ports 12000+), curl --socks5-hostname
through it. One retry on timeout/failure; a node that still fails gets
speed_status "error" and NO fabricated speed (download_mbps null).

Limits (free / time-boxed): only alive nodes, <= 500 nodes/day total,
single curl --max-time 30 s (env SPEEDTEST_MAX_TIME), internal
deadline 50 min, job timeout 60 min. Only already-approved domains:
speed.cloudflare.com (test file) and jsDelivr (subscription fetches
via livetest's loader). No new domains.

Usage:
  python3 speedtest.py                 # CI: results/liveness-latest.json + quality JSON
  python3 speedtest.py --liveness results/liveness-latest.json
  python3 speedtest.py --liveness https://.../liveness-latest.json
  python3 speedtest.py --alive-file alive.json   # explicit alive nodes, skips re-probe
  python3 speedtest.py mock --mock-file mock.json --out-json out.json
Needs: ./xray binary (linux/amd64) in the same directory, python3 +
pyyaml (via livetest_direct). Mock mode needs neither xray nor network.

Output files (written on every save, including partial/error):
  speed-latest.json   - overwritten each run
  speed-YYYYMMDD.json - dated snapshot, date in Asia/Shanghai timezone
  speed-details.json  - per-node明細 (results[] itself stays light: only
                        per-subscription aggregates)
Override with env OUT_JSON / OUT_DATED / OUT_DETAILS.
sweep_id is "speed-<liveness sweep_id>" (e.g. speed-46822405287-09fa6761);
with --alive-file and no liveness doc it is "speed-local-<YYYYMMDD>".
status: "ok" (complete), "partial" (any subscription fetch failed or
its speed test fully failed), "error" (0 nodes tested and no results,
or the run raised). A subscription with alive == 0 in the liveness doc
is reported with speed_status "no_alive" and does NOT demote the run.
"""
import json, math, os, socket, subprocess, sys, tempfile, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from zoneinfo import ZoneInfo

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import livetest_direct as ld

XRAY = os.path.join(HERE, "xray")
BASE_PORT = 12000
SCHEMA_VERSION = 1
QUALITY_JSON = os.path.join(HERE, "quality-screening-20261130.json")
DEFAULT_LIVENESS = os.path.join(HERE, "results", "liveness-latest.json")
DEFAULT_TEST_URL = "https://speed.cloudflare.com/__down?bytes=1000000"

# Tunables (env-overridable; defaults are the approved budgets).
SPEEDTEST_URL = os.environ.get("SPEEDTEST_URL", DEFAULT_TEST_URL)
CURL_MAX_TIME = int(os.environ.get("SPEEDTEST_MAX_TIME", "30"))
MAX_PER_SUB = int(os.environ.get("SPEEDTEST_MAX_PER_SUB", "10"))
MAX_TOTAL = int(os.environ.get("SPEEDTEST_MAX_TOTAL", "500"))
PROBE_POOL_PER_SUB = int(os.environ.get("SPEEDTEST_PROBE_POOL", "40"))
WORKERS = int(os.environ.get("SPEEDTEST_WORKERS", "16"))
RETRIES = 1  # one retry after the first failure, then error (no fake speed)
DEADLINE_MINUTES = int(os.environ.get("SPEEDTEST_DEADLINE_MINUTES", "50"))


def _sweep_tz():
    tzname = os.environ.get("TZ") or "Asia/Shanghai"
    try:
        return ZoneInfo(tzname)
    except Exception:
        return ZoneInfo("Asia/Shanghai")


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def load_liveness(path_or_url):
    """Load a liveness doc from a local path or http(s) URL. Returns the
    parsed dict; raises on failure (caller records it in errors[])."""
    if path_or_url.startswith(("http://", "https://")):
        req = urllib.request.Request(path_or_url,
                                     headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode("utf-8", errors="ignore"))
    with open(path_or_url) as f:
        return json.load(f)


def median(vals):
    """Standard median (mean of the two middles for even n), like
    livetest_direct.aggregate_latency. None when the list is empty."""
    v = sorted(float(x) for x in (vals or [])
               if isinstance(x, (int, float)) and x is not None)
    if not v:
        return None
    n = len(v)
    return (v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2)


def _speed_one(port, url):
    """One curl download through one SOCKS port. Returns a dict with
    latency_ms (time_starttransfer), download_mbps (transfer-phase
    throughput, see module docstring), and speed_status ok/error.
    Never raises."""
    t0 = time.time()
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w",
             "%{time_starttransfer} %{time_total} %{size_download} %{http_code}",
             "--socks5-hostname", f"127.0.0.1:{port}",
             "--max-time", str(CURL_MAX_TIME), url],
            capture_output=True, text=True, timeout=CURL_MAX_TIME + 5)
    except Exception as e:
        return {"latency_ms": None, "download_mbps": None,
                "speed_status": "error", "error": f"curl spawn: {str(e)[:80]}"}
    parts = (r.stdout or "").strip().split()
    if r.returncode != 0 or len(parts) != 4:
        return {"latency_ms": None, "download_mbps": None,
                "speed_status": "error",
                "error": f"curl:{r.returncode} out={r.stdout.strip()[:60]!r}"}
    try:
        ttfb, total, size, code = (float(parts[0]), float(parts[1]),
                                   float(parts[2]), parts[3])
    except ValueError:
        return {"latency_ms": None, "download_mbps": None,
                "speed_status": "error", "error": f"bad curl -w: {r.stdout.strip()[:60]!r}"}
    if code != "200" or size <= 0:
        return {"latency_ms": None, "download_mbps": None,
                "speed_status": "error", "error": f"http:{code} size:{int(size)}"}
    transfer = total - ttfb
    denom = transfer if transfer > 0.05 else total
    if denom <= 0:
        return {"latency_ms": int(ttfb * 1000), "download_mbps": None,
                "speed_status": "error", "error": "zero transfer time"}
    mbps = size * 8 / denom / 1e6
    return {"latency_ms": int(ttfb * 1000), "download_mbps": round(mbps, 3),
            "speed_status": "ok", "error": ""}


def speed_batch(nodes, url=SPEEDTEST_URL):
    """Speed-test up to len(nodes) nodes with one xray process (same rig
    shape as livetest_direct._test_batch_once: config-test first, then
    launch, readiness probe, parallel curl). Each node is tried twice
    (1 retry); a node that still fails gets speed_status error with no
    fabricated speed. Returns per-node dicts in input order. Never
    raises at the batch level -- a rig failure marks every node error
    with reason rig_error."""
    idx_map = []
    unsupported = {}
    for i, n in enumerate(nodes):
        try:
            ob = ld.to_outbound(n, f"n{i}")
        except Exception:
            ob = None
        if ob is None:
            unsupported[i] = True
            continue
        idx_map.append((i, BASE_PORT + i, n))
    out = [None] * len(nodes)
    for i, n in enumerate(nodes):
        if i in unsupported:
            out[i] = {"node": n, "latency_ms": None, "download_mbps": None,
                      "speed_status": "error", "error": "unsupported outbound"}
    if not idx_map:
        return out
    with tempfile.TemporaryDirectory(prefix="xray-speed-") as tmpdir:
        cfg_path = os.path.join(tmpdir, "batch-cfg.json")
        cfg = ld._build_cfg(idx_map)
        with open(cfg_path, "w") as f:
            json.dump(cfg, f)
        ok, test_tail = ld._xray_config_test(cfg_path)
        if not ok:
            for i, _port, n in idx_map:
                out[i] = {"node": n, "latency_ms": None, "download_mbps": None,
                          "speed_status": "error",
                          "error": f"rig_error: xray config invalid: {test_tail[:120]}"}
            return out
        err_f = open(os.path.join(tmpdir, "xray-stderr.log"), "w")
        try:
            try:
                proc = subprocess.Popen([XRAY, "run", "-config", cfg_path],
                                        stdout=subprocess.DEVNULL, stderr=err_f)
            except Exception as e:
                for i, _port, n in idx_map:
                    out[i] = {"node": n, "latency_ms": None, "download_mbps": None,
                              "speed_status": "error",
                              "error": f"rig_error: xray launch: {str(e)[:120]}"}
                return out
            rig = False
            try:
                ready_port = idx_map[0][1]
                ready = False
                for _ in range(30):
                    if proc.poll() is not None:
                        rig = True
                        break
                    try:
                        s = socket.create_connection(("127.0.0.1", ready_port), timeout=0.5)
                        s.close()
                        ready = True
                        break
                    except OSError:
                        time.sleep(0.1)
                if ready and proc.poll() is None:
                    def probe(item):
                        i, port, n = item
                        res = _speed_one(port, url)
                        if res["speed_status"] != "ok":
                            res = _speed_one(port, url)  # one retry
                        res = dict(res)
                        res["node"] = n
                        return i, res
                    with ThreadPoolExecutor(max_workers=min(WORKERS, len(idx_map))) as ex:
                        for i, res in ex.map(probe, idx_map):
                            out[i] = res
                else:
                    rig = True
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
            if rig:
                for i, _port, n in idx_map:
                    out[i] = {"node": n, "latency_ms": None, "download_mbps": None,
                              "speed_status": "error", "error": "rig_error: xray died"}
            return out
        finally:
            try:
                err_f.close()
            except Exception:
                pass


def aggregate_speed(per_node):
    """Per-subscription aggregate over successful speed tests only.
    Returns (median_latency_ms, median_download_mbps, speed_tested,
    speed_status, sample_note). speed_status: ok (>=1 success),
    error (nodes tested, all failed), no_alive (no nodes to test).
    sample_note is "样本不足" when 0 < speed_tested < 3; medians are
    still reported, never hidden."""
    ok_rows = [r for r in (per_node or []) if r.get("speed_status") == "ok"]
    tested = len(ok_rows)
    if not per_node:
        return None, None, 0, "no_alive", ""
    if tested == 0:
        return None, None, 0, "error", ""
    med_lat = median([r["latency_ms"] for r in ok_rows])
    med_mbps = median([r["download_mbps"] for r in ok_rows])
    med_lat = int(med_lat) if med_lat is not None else None
    med_mbps = round(med_mbps, 2) if med_mbps is not None else None
    note = "样本不足" if tested < 3 else ""
    return med_lat, med_mbps, tested, "ok", note


def _p90(vals):
    """90th percentile, nearest-rank; None for an empty sample."""
    if not vals:
        return None
    s = sorted(vals)
    return s[max(0, math.ceil(0.9 * len(s)) - 1)]


def panel_speed_fields(per_node, med_lat, med_mbps, tested, st):
    """Panel-contract keys for one results[] entry.

    The panel (server fetchSpeedDoc) validates speed-latest.json
    with a strict schema: a measured entry MUST carry
    tft_median_ms / tft_p90_ms / dl_median_mbps / dl_p90_mbps /
    tested_n, and a failed subscription MUST be an {url, error}
    entry (the panel stamps speed_status "error" with NULL
    measurements for it). An entry matching neither shape rejects
    the WHOLE document, so the two shapes stay disjoint here:
    - st == "error" -> only an "error" key (the caller still adds
      the legacy descriptive keys); no panel measurement keys.
    - anything else -> the five panel keys, medians/p90 null when
      nothing was measured (e.g. "no_alive": tested_n 0, and the
      panel shows 未测速 for the row).
    """
    if st == "error":
        return {"error": "speed test failed for every sampled node"}
    ok_rows = [r for r in (per_node or []) if r.get("speed_status") == "ok"]
    lat90 = _p90([r["latency_ms"] for r in ok_rows
                  if r.get("latency_ms") is not None])
    dl90 = _p90([r["download_mbps"] for r in ok_rows
                 if r.get("download_mbps") is not None])
    return {
        "tft_median_ms": med_lat,
        "tft_p90_ms": int(lat90) if lat90 is not None else None,
        "dl_median_mbps": med_mbps,
        "dl_p90_mbps": round(dl90, 2) if dl90 is not None else None,
        "tested_n": tested,
    }


def run_speed(liveness_path=None, alive_file=None, mock_file=None,
              out_json=None, out_dated=None, out_details=None):
    """Full run. liveness_path: local path or URL of liveness-latest.json
    (default results/liveness-latest.json). alive_file: explicit alive
    nodes JSON (skips subscription fetch + 204 re-probe). mock_file:
    deterministic fake run for local acceptance (no xray, no network).
    Returns exit code 0 (ok/partial) or 1 (error)."""
    started_mono = time.monotonic()
    tz = _sweep_tz()
    cst = datetime.now(tz)
    cst_date = cst.strftime("%Y-%m-%d")
    latest_path = out_json or os.environ.get("OUT_JSON") or os.path.join(HERE, "speed-latest.json")
    dated_path = out_dated or os.environ.get("OUT_DATED") or os.path.join(HERE, f"speed-{cst.strftime('%Y%m%d')}.json")
    details_path = out_details or os.environ.get("OUT_DETAILS") or os.path.join(HERE, "speed-details.json")
    liveness_doc = {}
    sweep_id = f"speed-local-{cst.strftime('%Y%m%d')}"
    alive_counts = {}
    errors = []
    results = []
    details = []

    def save(status, complete):
        out = {"schema_version": SCHEMA_VERSION,
               "date": cst_date,
               "tested_at": _now_iso(),
               "sweep_id": sweep_id,
               "status": status,
               "complete": complete,
               "method": ("mock: deterministic fake nodes, no dialing" if mock_file else
                          "re-derived alive nodes (liveness doc has aggregates only): "
                          "fetch 32 subs, 204 re-probe spread sample, then curl 1MB "
                          f"download via xray SOCKS, --max-time {CURL_MAX_TIME}s, 1 retry; "
                          "latency_ms=time_starttransfer, download_mbps=bytes*8/(time_total-time_starttransfer)/1e6"),
               "speedtest_url": SPEEDTEST_URL,
               "max_per_sub": MAX_PER_SUB,
               "max_total": MAX_TOTAL,
               "errors": errors,
               "results": results}
        for p in (latest_path, dated_path):
            with open(p, "w") as f:
                json.dump(out, f, ensure_ascii=False, indent=1)
        with open(details_path, "w") as f:
            json.dump({"schema_version": SCHEMA_VERSION, "sweep_id": sweep_id,
                       "tested_at": _now_iso(), "details": details},
                      f, ensure_ascii=False, indent=1)
        return out

    try:
        # --- mock mode: deterministic, no xray / no network ---
        if mock_file:
            mock = json.load(open(mock_file))
            sweep_id = f"speed-{mock.get('sweep_id', 'mock')}"
            for sub in mock.get("subs", []):
                url = sub["url"]
                if sub.get("fetch_error"):
                    errors.append({"url": url, "error": sub["fetch_error"]})
                    print(f"{url}: MOCK FETCH ERROR {sub['fetch_error']}")
                    continue
                per_node = []
                for nd in sub.get("alive_nodes", []):
                    if nd.get("fail"):
                        per_node.append({"url": url, "node_key": nd.get("node_key", "?"),
                                         "latency_ms": None, "download_mbps": None,
                                         "tested_at": _now_iso(), "speed_status": "error",
                                         "error": nd.get("error", "mock failure")})
                    else:
                        per_node.append({"url": url, "node_key": nd.get("node_key", "?"),
                                         "latency_ms": nd["ttfb_ms"],
                                         "download_mbps": nd["mbps"],
                                         "tested_at": _now_iso(), "speed_status": "ok",
                                         "error": ""})
                details.extend(per_node)
                med_lat, med_mbps, tested, st, note = aggregate_speed(per_node)
                results.append({"url": url, "grade": sub.get("grade"),
                                "score": sub.get("score"),
                                "alive": len(sub.get("alive_nodes", [])),
                                "median_latency_ms": med_lat,
                                "median_download_mbps": med_mbps,
                                "speed_tested": tested, "speed_status": st,
                                "sample_note": note,
                                **panel_speed_fields(per_node, med_lat,
                                                     med_mbps, tested, st)})
                print(f"{url}: mock {tested}/{len(per_node)} ok, "
                      f"median {med_lat}ms / {med_mbps}Mbps {note}")
            status = "error" if not results else ("partial" if errors or
                       any(r["speed_status"] == "error" for r in results) else "ok")
            save(status, status == "ok")
            print("saved", latest_path, "and", dated_path)
            return 0 if status != "error" else 1

        # --- real mode ---
        if liveness_path:
            try:
                liveness_doc = load_liveness(liveness_path)
                lsid = liveness_doc.get("sweep_id")
                if lsid:
                    sweep_id = f"speed-{lsid}"
                for r in liveness_doc.get("results", []):
                    alive_counts[r.get("url")] = r.get("alive")
                print(f"liveness doc: sweep {lsid}, status "
                      f"{liveness_doc.get('status')}, {len(alive_counts)} subs")
            except Exception as e:
                errors.append({"url": liveness_path, "error": f"liveness load: {str(e)[:120]}"})
                print(f"liveness doc unreadable ({e}); proceeding without it")
        elif os.path.exists(DEFAULT_LIVENESS):
            try:
                liveness_doc = load_liveness(DEFAULT_LIVENESS)
                lsid = liveness_doc.get("sweep_id")
                if lsid:
                    sweep_id = f"speed-{lsid}"
                for r in liveness_doc.get("results", []):
                    alive_counts[r.get("url")] = r.get("alive")
                print(f"liveness doc: sweep {lsid}, status {liveness_doc.get('status')}")
            except Exception as e:
                errors.append({"url": DEFAULT_LIVENESS, "error": f"liveness load: {str(e)[:120]}"})

        # Explicit alive-node file: {url: [node dicts]} or
        # {"results": [{"url": ..., "alive_nodes": [node, ...]}]}.
        explicit = None
        if alive_file:
            raw = json.load(open(alive_file))
            explicit = {}
            if isinstance(raw, dict) and "results" in raw:
                for r in raw["results"]:
                    explicit[r["url"]] = r.get("alive_nodes", [])
            elif isinstance(raw, dict):
                explicit = raw

        q = json.load(open(QUALITY_JSON))
        total_tested = 0
        for entry in q["ranking"]:
            url = entry["url"]
            if time.monotonic() - started_mono >= DEADLINE_MINUTES * 60:
                print(f"deadline reached ({DEADLINE_MINUTES} min), stopping early")
                errors.append({"url": url, "error": "deadline: skipped remaining subscriptions"})
                break
            if total_tested >= MAX_TOTAL:
                print(f"global cap {MAX_TOTAL} reached, stopping")
                break
            alive_in_doc = alive_counts.get(url)
            if alive_in_doc == 0 and explicit is None:
                results.append({"url": url, "grade": entry.get("grade"),
                                "score": entry.get("score"), "alive": 0,
                                "median_latency_ms": None, "median_download_mbps": None,
                                "speed_tested": 0, "speed_status": "no_alive",
                                "sample_note": "",
                                **panel_speed_fields(None, None, None, 0,
                                                     "no_alive")})
                print(f"{url}: alive 0 in liveness doc, skipped")
                continue
            if explicit is not None:
                alive_nodes = explicit.get(url, [])
                if not alive_nodes:
                    results.append({"url": url, "grade": entry.get("grade"),
                                    "score": entry.get("score"),
                                    "alive": alive_in_doc if alive_in_doc is not None else 0,
                                    "median_latency_ms": None, "median_download_mbps": None,
                                    "speed_tested": 0, "speed_status": "no_alive",
                                    "sample_note": "",
                                    **panel_speed_fields(None, None, None, 0,
                                                         "no_alive")})
                    continue
            else:
                try:
                    nodes, _u, _g = ld.load_nodes(url)
                except Exception as e:
                    errors.append({"url": url, "error": str(e)[:120]})
                    print(f"{url}: FETCH ERROR {e}")
                    continue
                # Global dedup by livetest's node_key, then spread-sample
                # a bounded probe pool (avoid dialing whole files to find
                # 10 alive nodes).
                seen, uniq = set(), []
                for n in nodes:
                    k = ld.node_key(n)
                    if k not in seen:
                        seen.add(k)
                        uniq.append(n)
                pool = ld.spread_sample(uniq, PROBE_POOL_PER_SUB)
                verdicts = ld.test_batch(pool)
                alive_nodes = [r["node"] for r in verdicts if r.get("alive") is True]
                print(f"{url}: {len(alive_nodes)} alive in probe pool of {len(pool)}")
            budget = min(MAX_PER_SUB, MAX_TOTAL - total_tested)
            chosen = alive_nodes[:budget]
            per_node = []
            if chosen:
                for r in speed_batch(chosen):
                    per_node.append({"url": url, "node_key": ld.node_key(r["node"]),
                                     "latency_ms": r.get("latency_ms"),
                                     "download_mbps": r.get("download_mbps"),
                                     "tested_at": _now_iso(),
                                     "speed_status": r.get("speed_status"),
                                     "error": r.get("error", "")})
                total_tested += len(chosen)
            details.extend(per_node)
            med_lat, med_mbps, tested, st, note = aggregate_speed(per_node)
            results.append({"url": url, "grade": entry.get("grade"),
                            "score": entry.get("score"),
                            "alive": alive_in_doc if alive_in_doc is not None else len(alive_nodes),
                            "median_latency_ms": med_lat,
                            "median_download_mbps": med_mbps,
                            "speed_tested": tested, "speed_status": st,
                            "sample_note": note,
                            **panel_speed_fields(per_node, med_lat,
                                                 med_mbps, tested, st)})
            print(f"{url}: {tested}/{len(chosen)} speed ok, median "
                  f"{med_lat}ms / {med_mbps}Mbps {note}")
        if not results and not errors:
            save("error", False)
            print("no subscriptions processed")
            return 1
        any_failed = bool(errors) or any(r["speed_status"] == "error" for r in results)
        all_failed = bool(results) and all(r["speed_status"] in ("error",) for r in results) \
            and not any(r["speed_status"] == "ok" for r in results)
        status = "error" if (not results and errors) or (results and all_failed and not errors) \
            else ("partial" if any_failed else "ok")
        if not results and errors:
            status = "error"
        save(status, status == "ok")
        print("saved", latest_path, "and", dated_path)
        return 0 if status != "error" else 1
    except Exception as e:
        try:
            save("error", False)
        except Exception as e2:
            print(f"could not write error results: {e2}")
        print(f"speed run failed: {e}")
        return 1


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "mock":
        mf = out = None
        for a in args[1:]:
            if a.startswith("--mock-file="):
                mf = a.split("=", 1)[1]
            elif a.startswith("--out-json="):
                out = a.split("=", 1)[1]
        if not mf:
            print("usage: python3 speedtest.py mock --mock-file=mock.json [--out-json=out.json]")
            sys.exit(2)
        kw = {"mock_file": mf}
        if out:
            base = out[:-5] if out.endswith(".json") else out
            kw.update({"out_json": out, "out_dated": base + "-dated.json",
                       "out_details": base + "-details.json"})
        sys.exit(run_speed(**kw))
    liv, alive = None, None
    for a in args:
        if a.startswith("--liveness="):
            liv = a.split("=", 1)[1]
        elif a.startswith("--alive-file="):
            alive = a.split("=", 1)[1]
    sys.exit(run_speed(liveness_path=liv, alive_file=alive))
