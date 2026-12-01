#!/usr/bin/env python3
"""Direct-dial liveness tester for free proxy nodes. Runs ON a cloud box
(Simular Box / InstaBox), NOT in the Muse sandbox.

Why it must run on the box:
- Sandbox direct dial fires an approval card per node IP (user vetoed 2026-11-28).
- Sandbox nested-VLESS via Cloady: handshake passes but payload transfer fails
  with "websocket: close 1000" (proven with the user's own healthy main node).
- Sandbox TCP-connect test cannot discriminate (dead subs' servers listen on
  443 because they are real websites, e.g. sub1's webex/cisco CDN hosts).
- Sandbox DNS is fake (198.18.133.x for everything). The box has real DNS.

Method: one xray process per batch of up to 20 nodes. Each node gets its own
SOCKS inbound (ports 12000+) routed to its own outbound (direct dial, no
proxy). curl http://www.gstatic.com/generate_204 through each port in
parallel; HTTP 204 within 8s = alive (same signal as Clash/Karing url-test).

Supported: vless / vmess / trojan / ss (tcp, ws, tls, reality, vision flow).
Skipped (counted as unsupported, not dead): grpc, hysteria/hysteria2, tuic,
anytls, ss with plugins, vmess with exotic settings.

Usage on the box:
  python3 livetest_direct.py calibrate   # shaoyouvip (expect alive) vs sub1 (expect dead), 8 nodes each
  python3 livetest_direct.py sweep       # every unique node across all panel
                                         # subscriptions, deduped, -> liveness-latest.json
                                         # + liveness-YYYYMMDD.json (Asia/Shanghai date)
Needs: ./xray binary (linux/amd64) in the same directory, python3 + pyyaml.

Output files (both written on every save, including partial/error):
  liveness-latest.json   - overwritten each sweep
  liveness-YYYYMMDD.json - dated snapshot, date in Asia/Shanghai timezone
Override with env OUT_JSON / OUT_DATED. status field: "ok" (complete),
"partial" (internal deadline hit), "error" (0 nodes or sweep exception).
sweep_id is "$GITHUB_RUN_ID-$GITHUB_SHA[:8]" on CI, "local" otherwise.
"""
import base64, json, os, re, socket, subprocess, sys, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from zoneinfo import ZoneInfo

HERE = os.path.dirname(os.path.abspath(__file__))
XRAY = os.path.join(HERE, "xray")
BASE_PORT = 12000
BATCH = 200
TEST_URL = "http://www.gstatic.com/generate_204"
CURL_TIMEOUT = 8
QUALITY_JSON = os.path.join(HERE, "quality-screening-20261130.json")
# Internal sweep deadline (minutes). At the deadline the batch loop breaks
# and the sweep exits 0 with status="partial". Override for tests with
# LIVETEST_DEADLINE_MINUTES (e.g. 0 forces an immediate partial).
DEADLINE_MINUTES = int(os.environ.get("LIVETEST_DEADLINE_MINUTES", "24"))

def _sweep_tz():
    """Timezone for the dated output file. Asia/Shanghai by default; honors
    TZ when set (workflow sets TZ=Asia/Shanghai explicitly)."""
    tzname = os.environ.get("TZ") or "Asia/Shanghai"
    try:
        return ZoneInfo(tzname)
    except Exception:
        return ZoneInfo("Asia/Shanghai")

def _sweep_id():
    """CI run identity for the panel to track which sweep a doc came from."""
    run_id = os.environ.get("GITHUB_RUN_ID")
    sha = os.environ.get("GITHUB_SHA")
    if run_id and sha:
        return f"{run_id}-{sha[:8]}"
    return "local"

def fetch(u):
    req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode("utf-8", errors="ignore")

def try_b64(t):
    t = t.strip()
    if "://" in (t.splitlines() or [""])[0]:
        return t
    s = re.sub(r"\s+", "", t)
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", errors="ignore")
    except Exception:
        return t

def _b64d(s):
    s = s.strip()
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")

def parse_ss(line):
    try:
        rest = line.split("://", 1)[1]
        rest = rest.split("#", 1)[0]
        if "@" in rest:
            ui_b64, hostport = rest.rsplit("@", 1)
            ui = _b64d(ui_b64)
        else:
            ui = _b64d(rest)
            hostport = None
            m = re.match(r"^(.*)@([^@]+:\d+)$", ui)
            if not m:
                return None
            ui, hostport = m.group(1), m.group(2)
        method, password = ui.split(":", 1)
        host, port = hostport.rsplit(":", 1)
        return {"proto": "ss", "host": host, "port": int(port), "method": method,
                "password": urllib.parse.unquote(password), "net": "tcp", "tls": "",
                "sni": "", "path": "", "host_hdr": "", "pbk": "", "sid": "", "flow": "",
                "name": ""}
    except Exception:
        return None

def parse_uri(line):
    line = line.strip()
    if "://" not in line:
        return None
    scheme = line.split("://")[0].lower()
    if scheme == "ss":
        return parse_ss(line)
    try:
        p = urllib.parse.urlparse(line)
        q = urllib.parse.parse_qs(p.query or "")
        g = lambda k, d="": (q.get(k, [d]) or [d])[0]
        if scheme == "vmess":
            raw = line.split("://", 1)[1]
            j = json.loads(_b64d(raw))
            return {"proto": "vmess", "host": j.get("add"), "port": int(j.get("port", 0)),
                    "uuid": j.get("id"), "net": j.get("net", "tcp"), "tls": j.get("tls", ""),
                    "sni": j.get("sni") or j.get("host", ""), "path": j.get("path", ""),
                    "host_hdr": j.get("host", ""), "pbk": "", "sid": "", "flow": "",
                    "name": j.get("ps", "")}
        if scheme not in ("vless", "trojan"):
            return None
        return {"proto": scheme, "host": p.hostname, "port": p.port or 0,
                "uuid": urllib.parse.unquote(p.username or "") if scheme == "vless" else None,
                "password": urllib.parse.unquote(p.username or "") if scheme == "trojan" else None,
                "net": g("type", "tcp"), "tls": g("security", ""),
                "sni": g("sni", ""), "path": g("path", ""), "host_hdr": g("host", ""),
                "pbk": g("pbk", ""), "sid": g("sid", ""), "flow": g("flow", ""),
                "name": urllib.parse.unquote(p.fragment or "")}
    except Exception:
        return None

def parse_clash(text):
    import yaml
    doc = yaml.safe_load(text) or {}
    out = []
    for p in doc.get("proxies", []) or []:
        t = (p.get("type") or "").lower()
        if t not in ("vless", "vmess", "trojan", "ss"):
            continue
        ropts = p.get("reality-opts") or {}
        tls_flag = "reality" if ropts.get("public-key") else ("tls" if p.get("tls") else "")
        out.append({"proto": t, "host": p.get("server"), "port": int(p.get("port") or 0),
                    "uuid": p.get("uuid"), "password": p.get("password"),
                    "cipher": p.get("cipher", ""), "method": p.get("cipher", ""),
                    "net": p.get("network", "tcp"), "tls": tls_flag,
                    "sni": p.get("servername") or p.get("sni") or "",
                    "path": (p.get("ws-opts") or {}).get("path", ""),
                    "host_hdr": (p.get("ws-opts") or {}).get("headers", {}).get("Host", ""),
                    "pbk": ropts.get("public-key", ""), "sid": ropts.get("short-id", ""),
                    "flow": p.get("flow", ""), "name": p.get("name", "")})
    return out

def stream_settings(n):
    # tls/net arrive as strings from most parsers, but vmess JSON sometimes
    # carries a boolean ("tls": true). Coerce instead of crashing the sweep.
    net = n.get("net") or "tcp"
    net = net if isinstance(net, str) else str(net)
    net = net.lower()
    sec = n.get("tls") or ""
    if isinstance(sec, bool):
        sec = "tls" if sec else ""
    elif not isinstance(sec, str):
        sec = str(sec)
    sec = sec.lower()
    if net not in ("tcp", "ws", "xhttp"):
        return None
    ss = {"network": net,
          "security": "reality" if sec == "reality" else ("tls" if sec == "tls" else "none")}
    if sec == "tls":
        ss["tlsSettings"] = {"serverName": n.get("sni") or n.get("host") or ""}
    elif sec == "reality":
        if not n.get("pbk"):
            return None
        ss["realitySettings"] = {"serverName": n.get("sni") or n.get("host") or "",
                                 "publicKey": n["pbk"], "shortId": n.get("sid") or ""}
    if net == "ws":
        ss["wsSettings"] = {"path": n.get("path") or "/",
                            "headers": {"Host": n.get("host_hdr") or n.get("sni") or n.get("host") or ""}}
    if net == "xhttp":
        ss["xhttpSettings"] = {"path": n.get("path") or "/",
                               "host": n.get("host_hdr") or n.get("sni") or n.get("host") or ""}
    return ss

def to_outbound(n, tag):
    if not n.get("host") or not n.get("port"):
        return None
    ss = stream_settings(n)
    if ss is None:
        return None
    if n["proto"] == "vless":
        if not n.get("uuid"):
            return None
        user = {"id": n["uuid"], "encryption": "none"}
        if n.get("flow"):
            user["flow"] = n["flow"]
        return {"tag": tag, "protocol": "vless",
                "settings": {"vnext": [{"address": n["host"], "port": n["port"], "users": [user]}]},
                "streamSettings": ss}
    if n["proto"] == "vmess":
        if not n.get("uuid"):
            return None
        return {"tag": tag, "protocol": "vmess",
                "settings": {"vnext": [{"address": n["host"], "port": n["port"],
                                        "users": [{"id": n["uuid"], "alterId": 0, "security": "auto"}]}]},
                "streamSettings": ss}
    if n["proto"] == "trojan":
        if not n.get("password"):
            return None
        return {"tag": tag, "protocol": "trojan",
                "settings": {"servers": [{"address": n["host"], "port": n["port"], "password": n["password"]}]},
                "streamSettings": ss}
    if n["proto"] == "ss":
        if not n.get("password") or not n.get("method"):
            return None
        return {"tag": tag, "protocol": "shadowsocks",
                "settings": {"servers": [{"address": n["host"], "port": n["port"],
                                          "method": n["method"], "password": n["password"]}]},
                "streamSettings": {"network": "tcp"}}
    return None

def test_batch(nodes):
    """Test up to BATCH nodes with one xray process. Returns list of dicts."""
    inbounds, outbounds, rules = [], [], []
    idx_map = []
    for i, n in enumerate(nodes):
        try:
            ob = to_outbound(n, f"n{i}")
        except Exception:
            ob = None  # one malformed node must not kill the whole sweep
        if ob is None:
            continue
        port = BASE_PORT + i
        inbounds.append({"tag": f"in{i}", "port": port, "protocol": "socks",
                         "settings": {"auth": "noauth", "udp": False}})
        outbounds.append(ob)
        rules.append({"type": "field", "inboundTag": [f"in{i}"], "outboundTag": f"n{i}"})
        idx_map.append((i, port, n))
    if not inbounds:
        return [{"node": n, "alive": None, "reason": "unsupported"} for n in nodes]
    cfg = {"log": {"loglevel": "warning"},
           "inbounds": inbounds, "outbounds": outbounds,
           "routing": {"rules": rules}}
    cfg_path = os.path.join(HERE, "batch-cfg.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([XRAY, "run", "-config", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    results = {}
    try:
        for _ in range(30):
            try:
                s = socket.create_connection(("127.0.0.1", BASE_PORT), timeout=0.5)
                s.close()
                break
            except OSError:
                time.sleep(0.1)
        def probe(item):
            i, port, n = item
            t0 = time.time()
            try:
                r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                                    "--socks5-hostname", f"127.0.0.1:{port}",
                                    "--max-time", str(CURL_TIMEOUT), TEST_URL],
                                   capture_output=True, text=True, timeout=CURL_TIMEOUT + 5)
                ms = int((time.time() - t0) * 1000)
                return i, {"node": n, "alive": (r.stdout or "").strip() == "204",
                           "http": (r.stdout or "").strip(), "ms": ms}
            except Exception as e:
                return i, {"node": n, "alive": False, "reason": str(e)[:60]}
        with ThreadPoolExecutor(max_workers=len(idx_map)) as ex:
            for i, res in ex.map(probe, idx_map):
                results[i] = res
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
    out = []
    tested_idx = {i for i, _, _ in idx_map}
    for i, n in enumerate(nodes):
        out.append(results.get(i, {"node": n, "alive": None, "reason": "unsupported"}))
    return out

def load_nodes(url):
    text = fetch(url)
    if url.endswith((".yaml", ".yml")) or "clash" in url:
        try:
            nodes = parse_clash(text)
            if nodes:
                return nodes
        except Exception:
            pass
    return [x for x in (parse_uri(l) for l in try_b64(text).splitlines()) if x]

def spread_sample(nodes, k):
    """Evenly spaced sample of k nodes across the file (avoids testing one server cluster)."""
    if len(nodes) <= k:
        return nodes
    step = len(nodes) / k
    return [nodes[int(i * step)] for i in range(k)]

def node_key(n):
    """Identity of a node for dedup: every connection parameter except its display name."""
    k = {kk: vv for kk, vv in n.items() if kk != "name"}
    return json.dumps(k, sort_keys=True, ensure_ascii=False)


def run_sweep():
    """Full sweep: every unique node across all subscriptions, dialed once.

    Nodes repeat across subscriptions (12,791 of them appear in several), so
    dedup globally by connection parameters and test each unique node once,
    then map the verdict back to every subscription containing it. Results
    are written incrementally after each batch, so a killed run still leaves
    a partial file with complete=false.

    Exit code: 0 when the sweep completes (status="ok") or stops early at
    the internal deadline (status="partial"); 1 when there are 0 unique
    nodes to test or the sweep raises (status="error" file still written).
    """
    started = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    started_mono = time.monotonic()
    tz = _sweep_tz()
    cst = datetime.now(tz)
    cst_date = cst.strftime("%Y-%m-%d")
    latest_path = os.environ.get("OUT_JSON") or os.path.join(HERE, "liveness-latest.json")
    dated_path = os.environ.get("OUT_DATED") or os.path.join(HERE, f"liveness-{cst.strftime('%Y%m%d')}.json")
    sid = _sweep_id()
    subs = []  # (entry, url, [keys], error)
    keys = []
    all_nodes = {}
    verdicts = {}

    def save(status, complete, verbose):
        out = {"date": cst_date,
               "tested_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
               "sweep_started_at": started,
               "sweep_id": sid,
               "status": status,
               "complete": complete,
               "method": "full sweep: every unique node dialed once (deduped across subs), xray + curl gstatic generate_204, 8s timeout",
               "unique_nodes": len(keys),
               "results": []}
        for entry, url, skeys, err in subs:
            if err is not None:
                out["results"].append({"url": url, "error": err})
                continue
            tested = alive = unsupported = 0
            for k in skeys:
                r = verdicts.get(k)
                if r is None:
                    continue
                if r["alive"] is None:
                    unsupported += 1
                else:
                    tested += 1
                    alive += 1 if r["alive"] else 0
            rate = (alive / tested) if tested else None
            out["results"].append({"url": url, "grade": entry.get("grade"), "score": entry.get("score"),
                                   "tested": tested, "alive": alive, "unsupported": unsupported,
                                   "alive_rate": rate})
            if verbose:
                print(f"{url}: {alive}/{tested} alive (unsupported {unsupported})")
        for p in (latest_path, dated_path):
            with open(p, "w") as f:
                json.dump(out, f, ensure_ascii=False, indent=1)
        return out

    try:
        q = json.load(open(QUALITY_JSON))
        for entry in q["ranking"]:
            url = entry["url"]
            try:
                nodes = load_nodes(url)
            except Exception as e:
                subs.append((entry, url, [], str(e)[:120]))
                print(f"{url}: FETCH ERROR {e}")
                continue
            keys = []
            for n in nodes:
                k = node_key(n)
                all_nodes.setdefault(k, n)
                keys.append(k)
            subs.append((entry, url, keys, None))
            print(f"{url}: loaded {len(nodes)} nodes ({len(set(keys))} unique in file)")
        keys = list(all_nodes.keys())
        print(f"total unique nodes to test: {len(keys)}")
        if not keys:
            save("error", False, verbose=False)
            print("no unique nodes to test")
            return 1
        for j in range(0, len(keys), BATCH):
            if time.monotonic() - started_mono >= DEADLINE_MINUTES * 60:
                print(f"deadline reached ({DEADLINE_MINUTES} min), stopping early")
                save("partial", False, verbose=True)
                return 0
            batch_keys = keys[j:j + BATCH]
            batch_nodes = [all_nodes[k] for k in batch_keys]
            for r, k in zip(test_batch(batch_nodes), batch_keys):
                verdicts[k] = r
            done = min(j + BATCH, len(keys))
            print(f"progress: {done}/{len(keys)} unique nodes tested", flush=True)
            save("partial", False, verbose=False)
        save("ok", True, verbose=True)
        print("saved", latest_path, "and", dated_path)
        return 0
    except Exception as e:
        try:
            save("error", False, verbose=False)
        except Exception as e2:
            print(f"could not write error results: {e2}")
        print(f"sweep failed: {e}")
        return 1


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "calibrate"
    if mode == "calibrate":
        cases = [("shaoyouvip (expect ALIVE)", "https://cdn.jsdelivr.net/gh/shaoyouvip/free@main/mihomo.yaml", 8),
                 ("sub1 (expect DEAD)", "https://cdn.jsdelivr.net/gh/Alirewa/V2ray-Configs@main/sub1.txt", 8)]
        for label, url, k in cases:
            nodes = spread_sample(load_nodes(url), k)
            res = test_batch(nodes)
            alive = sum(1 for r in res if r["alive"] is True)
            tested = sum(1 for r in res if r["alive"] is not None)
            print(f"== {label}: {alive}/{tested} alive")
            for r in res:
                n = r["node"]
                print(f"   {'ALIVE' if r['alive'] else ('SKIP ' if r['alive'] is None else 'DEAD ')} "
                      f"{n['proto']} {n['host']}:{n['port']} {r.get('ms', '')}ms")
    elif mode == "sweep":
        sys.exit(run_sweep())
