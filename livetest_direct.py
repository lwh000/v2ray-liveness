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

Method: one xray process per batch of up to 200 nodes. Each node gets its own
SOCKS inbound (ports 12000+) routed to its own outbound (direct dial, no
proxy). curl http://www.gstatic.com/generate_204 through each port in
parallel; HTTP 204 within 8s = alive (same signal as Clash/Karing url-test).

Supported: vless / vmess / trojan / ss / http / socks5
(tcp, ws, tls, reality, vision flow).
Skipped (counted as unsupported, not dead): grpc, hysteria/hysteria2, tuic,
anytls, wireguard, ssr, ss with plugins, vmess with exotic settings.

Usage on the box:
  python3 livetest_direct.py calibrate   # shaoyouvip (expect alive) vs sub1 (expect dead), 8 nodes each
  python3 livetest_direct.py sweep       # every unique node across all panel
                                         # subscriptions, deduped, -> liveness-latest.json
                                         # + liveness-YYYYMMDD.json (Asia/Shanghai date)
Needs: ./xray binary (linux/amd64) in the same directory, python3 + pyyaml.

Output files (all written on every save, including partial/error):
  liveness-latest.json   - overwritten each sweep
  liveness-YYYYMMDD.json - dated snapshot, date in Asia/Shanghai timezone
  results/alive-nodes-latest.json - node-level alive list for rebuilding a
    curated subscription with only measured-alive nodes. Each entry is
    {h, ms, proto, src}: h is sha256 of the canonical node_key string,
    ms the alive dial latency, proto the protocol, src the source
    subscription URL (first subscription, in ranking order, containing
    the node). No host/uuid/password/URI or any other credential is ever
    written. Nodes are sorted by ms ascending. status/complete/date/
    tested_at/sweep_id mirror the liveness document of the same save.
Override with env OUT_JSON / OUT_DATED / OUT_ALIVE_JSON. Without
OUT_ALIVE_JSON the alive list goes next to OUT_JSON when that is set,
else to results/ under this script's directory (the CI publish step
commits results/ wholesale, so no workflow change is needed to ship
it). status field: "ok" (complete), "partial" (internal deadline hit),
"error" (0 nodes or sweep exception).
sweep_id is "$GITHUB_RUN_ID-$GITHUB_SHA[:8]" on CI, "local" otherwise.

Per-subscription accounting (all counts are distinct entries; a node that
appears twice in one file counts once, so the identity below holds exactly):
  parsed      = distinct testable keys + unsupported + garbage
              (== unique + unsupported + garbage + skipped)
  unique      = distinct testable keys that were actually dialed
                (verdict alive True/False, or rig_error)
  tested      = keys with a dial verdict (alive True/False)
  alive       = keys with alive True
  unsupported = parse-layer unsupported entries + to_outbound rejections
                + invalid_config nodes
  garbage     = entries no parser could make sense of
  skipped     = distinct testable keys with no verdict yet (partial only)
  rig_error   = keys whose batch failed at the tool level (xray died,
                fast-fail); NOT counted in tested / alive_rate
  latency_ms  = {median, p90, min, max, n} over the ALIVE nodes' curl
                generate_204 dial ms only (no download test; a dead
                node's ms is a timeout, not a latency, so it is
                excluded; all null + n 0 when no alive node)
  egress      = {sampled, residential, hosting, countries} from at most
                5 alive nodes per subscription queried once via
                ip-api.com/json through the node (hosting==false counts
                residential; a failed query is not counted in sampled)
"""
import base64, hashlib, json, math, os, re, socket, subprocess, sys, tempfile, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from zoneinfo import ZoneInfo

HERE = os.path.dirname(os.path.abspath(__file__))
XRAY = os.path.join(HERE, "xray")
BASE_PORT = 12000
BATCH = 200
TEST_URL = "http://www.gstatic.com/generate_204"
CURL_TIMEOUT = 8
# Egress-IP sampling (best-effort, never affects the sweep verdict).
# Per subscription at most EGRESS_SAMPLE_PER_SUB alive nodes are queried
# once via ip-api.com/json THROUGH the node (same xray + curl shape as
# the 204 probe). ip-api free tier is ~45 req/min, so requests are
# sequential with >= EGRESS_THROTTLE_S between starts; the whole phase
# is capped at EGRESS_BUDGET_S wall-clock and only starts when at least
# EGRESS_MIN_REMAINING_S of the internal deadline is left, so the sweep
# can never be pushed past DEADLINE_MINUTES by sampling.
EGRESS_IP_API_URL = "http://ip-api.com/json"
EGRESS_SAMPLE_PER_SUB = 5
EGRESS_MAX_REQUESTS = 160
EGRESS_THROTTLE_S = 1.5
EGRESS_TIMEOUT = 8
EGRESS_BUDGET_S = 360
EGRESS_MIN_REMAINING_S = 600
QUALITY_JSON = os.path.join(HERE, "quality-screening-20261130.json")
SCHEMA_VERSION = 1
# Internal sweep deadline (minutes). At the deadline the batch loop breaks
# and the sweep exits 0 with status="partial". Override for tests with
# LIVETEST_DEADLINE_MINUTES (e.g. 0 forces an immediate partial).
DEADLINE_MINUTES = int(os.environ.get("LIVETEST_DEADLINE_MINUTES", "60"))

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

# ---------------------------------------------------------------------------
# base64 helpers
# ---------------------------------------------------------------------------

def decode_b64url(s):
    """URL-safe base64 -> str: translates -_ to +/, repairs padding."""
    if isinstance(s, bytes):
        s = s.decode("utf-8", errors="ignore")
    s = re.sub(r"\s+", "", s.strip())
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")

def _b64d(s):
    return decode_b64url(s)

def _b64d_strict(s):
    """decode_b64url, but rejects input that is not valid base64 at all
    (used to tell base64-userinfo ss apart from plaintext userinfo)."""
    if isinstance(s, bytes):
        s = s.decode("utf-8", errors="ignore")
    s = re.sub(r"\s+", "", s.strip())
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=True).decode("utf-8", errors="ignore")

def try_b64(t):
    """If the text is a base64 blob of a URI list, return the decoded text.
    Decides by counting lines that contain '://' in the original vs the
    decoded candidate and keeping the better one (a comment first line no
    longer tricks it into decoding a plain list)."""
    def _uri_lines(s):
        return sum(1 for ln in s.splitlines() if "://" in ln)
    orig = t.strip()
    if not orig:
        return t
    s = re.sub(r"\s+", "", orig)
    s += "=" * (-len(s) % 4)
    try:
        dec = base64.b64decode(s).decode("utf-8", errors="ignore")
    except Exception:
        return orig
    return dec if _uri_lines(dec) > _uri_lines(orig) else orig

# ---------------------------------------------------------------------------
# canonical node shape
# ---------------------------------------------------------------------------

_NODE_FIELDS = ("proto", "host", "port", "uuid", "password", "method", "cipher",
                "net", "tls", "sni", "path", "host_hdr", "pbk", "sid", "flow",
                "name", "allow_insecure", "plugin", "fingerprint", "alpn")

def _blank_node(proto=""):
    n = {f: "" for f in _NODE_FIELDS}
    n["port"] = 0
    n["allow_insecure"] = False
    n["proto"] = proto
    return n

def _normalize(n):
    """Force the full canonical field set (missing -> ""), lowercase /
    strip the host, coerce port / tls / allow_insecure. Keys starting
    with '_' (e.g. '_unsupported') are dropped."""
    b = _blank_node()
    for k, v in (n or {}).items():
        if k.startswith("_") or k not in b:
            continue
        b[k] = v
    b["host"] = str(b.get("host") or "").strip().lower().strip("[]")
    try:
        b["port"] = int(b.get("port") or 0)
    except (TypeError, ValueError):
        b["port"] = 0
    b["net"] = str(b.get("net") or "tcp").lower()
    tls = b.get("tls")
    if isinstance(tls, bool):
        b["tls"] = "tls" if tls else ""
    else:
        b["tls"] = str(tls or "").lower()
    b["allow_insecure"] = bool(b.get("allow_insecure"))
    alpn = b.get("alpn")
    if isinstance(alpn, (list, tuple)):
        b["alpn"] = ",".join(str(a) for a in alpn if str(a).strip())
    elif alpn is None:
        b["alpn"] = ""
    else:
        b["alpn"] = str(alpn)
    for f in _NODE_FIELDS:
        if f in ("port", "allow_insecure"):
            continue
        if b.get(f) is None:
            b[f] = ""
        elif not isinstance(b[f], str):
            b[f] = str(b[f])
    return b

def _split_hostport(hp):
    """'host:port' or '[::1]:port' -> (host, port); (None, None) if bad."""
    hp = (hp or "").strip().rstrip("/")
    if not hp:
        return None, None
    m = re.match(r"^\[(.+)\]:(\d+)$", hp)
    if m:
        return m.group(1), int(m.group(2))
    if ":" not in hp:
        return None, None
    host, port = hp.rsplit(":", 1)
    try:
        return host, int(port)
    except ValueError:
        return None, None

# ---------------------------------------------------------------------------
# parsers: every parser emits the same canonical field set
# ---------------------------------------------------------------------------

def parse_ss(line):
    """Three forms: whole-segment base64, base64 userinfo, plaintext
    userinfo (password may contain '@' -> split at the last '@';
    IPv6 '[::1]:port' supported). Fragment stripped first."""
    try:
        rest = line.split("://", 1)[1]
        rest = rest.split("#", 1)[0]
        plugin = ""
        if "?" in rest:
            rest, qs = rest.split("?", 1)
            plugin = urllib.parse.unquote(
                (urllib.parse.parse_qs(qs).get("plugin") or [""])[0])
        if "@" in rest:
            ui_b64, hostport = rest.rsplit("@", 1)
            ui = None
            try:
                dec = _b64d_strict(ui_b64)
                if ":" in dec:
                    ui = dec
            except Exception:
                ui = None
            if ui is None:
                ui = urllib.parse.unquote(ui_b64)
        else:
            ui = decode_b64url(rest)
            m = re.match(r"^(.*)@([^@]+:\d+)$", ui)
            if not m:
                return None
            ui, hostport = m.group(1), m.group(2)
        method, password = ui.split(":", 1)
        host, port = _split_hostport(hostport)
        if host is None:
            return None
        n = _blank_node("ss")
        n.update({"host": host, "port": port, "method": method,
                  "password": urllib.parse.unquote(password),
                  "plugin": plugin})
        return _normalize(n)
    except Exception:
        return None

# Schemes we recognise but never dial: returned as a node-shaped dict with
# '_unsupported' set (so load_nodes counts them instead of losing them).
_UNSUPPORTED_SCHEMES = {"ssr", "hysteria", "hysteria2", "tuic", "anytls",
                        "wireguard"}

def parse_uri(line):
    line = line.strip()
    if "://" not in line:
        return None
    scheme = line.split("://")[0].lower()
    if scheme == "ss":
        return parse_ss(line)
    if scheme in _UNSUPPORTED_SCHEMES:
        n = _blank_node(scheme)
        try:
            p = urllib.parse.urlparse(line)
            n["host"] = p.hostname or ""
            n["port"] = p.port or 0
        except Exception:
            pass
        n = _normalize(n)
        n["_unsupported"] = True
        return n
    if scheme not in ("vless", "vmess", "trojan", "http", "socks5", "socks"):
        return None
    try:
        p = urllib.parse.urlparse(line)
        q = urllib.parse.parse_qs(p.query or "")
        g = lambda k, d="": (q.get(k, [d]) or [d])[0]
        if scheme == "vmess":
            # strip #fragment and ?query BEFORE base64-decoding
            raw = line.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
            j = json.loads(decode_b64url(raw))
            n = _blank_node("vmess")
            n.update({"host": j.get("add"), "port": j.get("port", 0),
                      "uuid": j.get("id"), "net": j.get("net", "tcp"),
                      "tls": j.get("tls", ""),
                      "sni": j.get("sni") or j.get("host", ""),
                      "path": j.get("path", ""),
                      "host_hdr": j.get("host", ""), "pbk": "", "sid": "",
                      "flow": "", "name": j.get("ps", ""),
                      "allow_insecure": bool(j.get("allowInsecure")),
                      "fingerprint": j.get("fp", ""),
                      "alpn": j.get("alpn", "")})
            return _normalize(n)
        if scheme in ("http", "socks5", "socks"):
            proto = "socks5" if scheme == "socks" else "http"
            n = _blank_node(proto)
            n.update({"host": p.hostname, "port": p.port or 0,
                      "uuid": urllib.parse.unquote(p.username or ""),
                      "password": urllib.parse.unquote(p.password or ""),
                      "name": urllib.parse.unquote(p.fragment or "")})
            return _normalize(n)
        # vless / trojan. trojan is TLS by definition: no security param
        # still means tls (vless keeps the empty default).
        tls = g("security", "")
        if not tls and scheme == "trojan":
            tls = "tls"
        n = _blank_node(scheme)
        n.update({"host": p.hostname, "port": p.port or 0,
                  "uuid": urllib.parse.unquote(p.username or "") if scheme == "vless" else "",
                  "password": urllib.parse.unquote(p.username or "") if scheme == "trojan" else "",
                  "net": g("type", "tcp"), "tls": tls,
                  "sni": g("sni", ""), "path": g("path", ""),
                  "host_hdr": g("host", ""), "pbk": g("pbk", ""),
                  "sid": g("sid", ""), "flow": g("flow", ""),
                  "name": urllib.parse.unquote(p.fragment or ""),
                  "allow_insecure": g("allowInsecure", "") in ("1", "true", "True"),
                  "fingerprint": g("fp", ""), "alpn": g("alpn", "")})
        return _normalize(n)
    except Exception:
        return None

def parse_clash(text):
    """Returns (nodes, unsupported, garbage). Testable: vless/vmess/trojan/
    ss (no plugin)/http/socks5. Unsupported: ssr/hysteria/hysteria2/tuic/
    anytls/wireguard, unknown proxy types, ss with plugin/plugin-opts.
    Garbage: entries without a usable server/port."""
    import yaml
    try:
        doc = yaml.safe_load(text) or {}
    except Exception:
        return [], 0, 0
    proxies = doc.get("proxies") if isinstance(doc, dict) else None
    if not proxies:
        return [], 0, 0
    nodes, unsupported, garbage = [], 0, 0
    for p in proxies:
        if not isinstance(p, dict):
            garbage += 1
            continue
        t = str(p.get("type") or "").lower()
        server, port = p.get("server"), p.get("port")
        if not server or not port:
            garbage += 1
            continue
        if t in _UNSUPPORTED_SCHEMES:
            unsupported += 1
            continue
        if t not in ("vless", "vmess", "trojan", "ss", "http", "socks5", "socks"):
            unsupported += 1
            continue
        if t == "ss" and (p.get("plugin") or p.get("plugin-opts")):
            unsupported += 1
            continue
        ropts = p.get("reality-opts") or {}
        # trojan is TLS by definition even when `tls:` is not written
        tls_flag = ("reality" if ropts.get("public-key")
                    else ("tls" if (p.get("tls") or t == "trojan") else ""))
        ws_opts = p.get("ws-opts") or {}
        alpn = p.get("alpn", "")
        if isinstance(alpn, (list, tuple)):
            alpn = ",".join(str(a) for a in alpn)
        n = _blank_node("socks5" if t == "socks" else t)
        n.update({"host": server, "port": port,
                  "uuid": p.get("uuid") or (p.get("username") if t in ("http", "socks5", "socks") else ""),
                  "password": p.get("password") or "",
                  "cipher": p.get("cipher", ""),
                  "method": p.get("cipher", ""),
                  "net": p.get("network", "tcp"), "tls": tls_flag,
                  "sni": p.get("servername") or p.get("sni") or "",
                  "path": ws_opts.get("path", ""),
                  "host_hdr": (ws_opts.get("headers") or {}).get("Host", ""),
                  "pbk": ropts.get("public-key", ""),
                  "sid": ropts.get("short-id", ""),
                  "flow": p.get("flow", ""),
                  "name": p.get("name", ""),
                  "allow_insecure": bool(p.get("skip-cert-verify")),
                  "fingerprint": p.get("client-fingerprint") or p.get("fingerprint") or "",
                  "alpn": alpn})
        nodes.append(_normalize(n))
    return nodes, unsupported, garbage

def parse_singbox(text):
    """sing-box JSON ('outbounds' list). Testable: vless/vmess/trojan/
    shadowsocks/http/socks; unsupported: hysteria2/tuic/anytls (+ss with
    plugin). Routing-only outbounds (direct/block/selector/...) are not
    entries and are ignored. Returns (nodes, unsupported, garbage)."""
    try:
        doc = json.loads(text)
    except Exception:
        return [], 0, 0
    outbounds = doc.get("outbounds") if isinstance(doc, dict) else None
    if not isinstance(outbounds, list):
        return [], 0, 0
    nodes, unsupported, garbage = [], 0, 0
    for ob in outbounds:
        if not isinstance(ob, dict):
            continue
        t = str(ob.get("type") or "").lower()
        if t in ("direct", "block", "dns", "selector", "urltest",
                 "hysteria", "hysteria2", "tuic", "anytls", "wireguard"):
            if t in ("hysteria", "hysteria2", "tuic", "anytls", "wireguard"):
                unsupported += 1
            continue
        if t not in ("vless", "vmess", "trojan", "shadowsocks", "http", "socks"):
            continue
        server, port = ob.get("server"), ob.get("server_port")
        if not server or not port:
            garbage += 1
            continue
        if t == "shadowsocks" and ob.get("plugin"):
            unsupported += 1
            continue
        tls_cfg = ob.get("tls") or {}
        reality = tls_cfg.get("reality") or {}
        if reality.get("enabled") and reality.get("public_key"):
            tls_flag, pbk, sid = "reality", reality.get("public_key", ""), reality.get("short_id", "")
        elif tls_cfg.get("enabled") or t == "trojan":
            tls_flag, pbk, sid = "tls", "", ""
        else:
            tls_flag, pbk, sid = "", "", ""
        transport = ob.get("transport") or {}
        alpn = tls_cfg.get("alpn", "")
        if isinstance(alpn, (list, tuple)):
            alpn = ",".join(str(a) for a in alpn)
        utls = tls_cfg.get("utls") or {}
        proto = "ss" if t == "shadowsocks" else t
        n = _blank_node(proto)
        n.update({"host": server, "port": port,
                  "uuid": ob.get("uuid") or (ob.get("username") if t in ("http", "socks") else ""),
                  "password": ob.get("password") or "",
                  "method": ob.get("method", ""),
                  "cipher": ob.get("method", ""),
                  "net": str(transport.get("type") or "tcp"),
                  "tls": tls_flag,
                  "sni": tls_cfg.get("server_name") or "",
                  "path": transport.get("path", ""),
                  "host_hdr": (transport.get("headers") or {}).get("Host", ""),
                  "pbk": pbk, "sid": sid,
                  "flow": ob.get("flow", ""),
                  "name": ob.get("tag", ""),
                  "allow_insecure": bool(tls_cfg.get("insecure")),
                  "fingerprint": utls.get("fingerprint", ""),
                  "alpn": alpn})
        nodes.append(_normalize(n))
    return nodes, unsupported, garbage

def _parse_uri_list(text):
    """URI/base64 lines. '#' comment lines are skipped. Returns
    (nodes, unsupported, garbage)."""
    nodes, unsupported, garbage = [], 0, 0
    seen_garbage = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        n = parse_uri(line)
        if n is None and "://" not in line:
            # a bare base64 line (e.g. one vmess blob per line)
            try:
                dec = decode_b64url(line)
            except Exception:
                dec = ""
            if "://" in dec:
                sub_n, sub_u, sub_g = _parse_uri_list(dec)
                nodes.extend(sub_n)
                unsupported += sub_u
                garbage += sub_g
                continue
        if n is None:
            if line not in seen_garbage:
                seen_garbage.add(line)
                garbage += 1
        elif n.get("_unsupported"):
            unsupported += 1
        elif n.get("plugin"):
            # ss with plugin: never dialled as a plain ss
            unsupported += 1
        else:
            nodes.append(n)
    return nodes, unsupported, garbage

def load_nodes(url):
    """Content-sniffed loader: tries sing-box JSON, Clash YAML and the
    URI/base64 list on the raw text and on its base64-decoded form, and
    keeps whichever yields the most testable nodes (so a Clash file with
    a .txt suffix still parses). Returns (nodes, unsupported, garbage)
    with unsupported/garbage deduplicated per file."""
    text = fetch(url)
    candidates = []
    texts = []
    for cand in (text, try_b64(text)):
        if cand not in texts:
            texts.append(cand)
    for cand in texts:
        for parser in (parse_singbox, parse_clash, _parse_uri_list):
            n, u, g = parser(cand)
            if n or u or g:
                candidates.append((n, u, g))
    if not candidates:
        return [], 0, 0
    return max(candidates, key=lambda c: len(c[0]))

def spread_sample(nodes, k):
    """Evenly spaced sample of k nodes across the file (avoids testing one server cluster)."""
    if len(nodes) <= k:
        return nodes
    step = len(nodes) / k
    return [nodes[int(i * step)] for i in range(k)]

def node_key(n):
    """Canonical dedup identity: proto|host|port|(uuid or password),
    plus method for ss. URI and Clash parses of the same node produce
    the same key (both emit the same canonical field set)."""
    n = _normalize(n)
    ident = n.get("uuid") or n.get("password") or ""
    k = f"{n['proto']}|{n['host']}|{n['port']}|{ident}"
    if n["proto"] == "ss":
        k += f"|{n.get('method', '')}"
    return k

def node_key_hash(key):
    """sha256 hexdigest of a canonical node_key string. This is the only
    node identity ever exported: the key itself embeds host + credential,
    so it must never be written to a results file."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()

def build_alive_nodes_doc(subs, all_nodes, verdicts, date, tested_at,
                          sweep_id, status, complete):
    """Node-level alive list (alive-nodes-latest.json document).

    Only nodes whose verdict is alive True are listed, each as
    {h, ms, proto, src} -- hash of the canonical node_key, alive dial
    ms, protocol, and source subscription URL. No host, port, uuid,
    password, method, or URI is exported.

    src rule (deterministic): the same node often appears in several
    subscriptions; src is the FIRST subscription in `subs` order (the
    quality-ranking order the sweep loaded them in) that contains the
    node. Fetch-error subscriptions never claim a node. Nodes are
    sorted by ms ascending (missing ms last, hash as tiebreak) so the
    file is stable across saves of the same verdicts."""
    src_by_key = {}
    for entry, url, skeys, parse_uns, garbage, parsed, err in subs:
        if err is not None:
            continue
        for k in skeys:
            src_by_key.setdefault(k, url)
    nodes = []
    for k, r in verdicts.items():
        if not r or r.get("alive") is not True:
            continue
        ms = r.get("ms")
        ms = int(ms) if isinstance(ms, (int, float)) \
            and not isinstance(ms, bool) else None
        proto = (all_nodes.get(k) or {}).get("proto") or k.split("|", 1)[0]
        nodes.append({"h": node_key_hash(k), "ms": ms, "proto": proto,
                      "src": src_by_key.get(k)})
    nodes.sort(key=lambda e: (e["ms"] is None,
                              e["ms"] if e["ms"] is not None else 0,
                              e["h"]))
    return {"schema_version": SCHEMA_VERSION,
            "date": date,
            "tested_at": tested_at,
            "sweep_id": sweep_id,
            "status": status,
            "complete": complete,
            "alive_count": len(nodes),
            "nodes": nodes}

def _alive_nodes_path(latest_path):
    """Where alive-nodes-latest.json goes. OUT_ALIVE_JSON wins; else,
    when OUT_JSON redirected the liveness output, sit next to it; else
    results/ under the script directory, where the CI publish step's
    `git add results/` picks it up without a workflow change."""
    override = os.environ.get("OUT_ALIVE_JSON")
    if override:
        return override
    if os.environ.get("OUT_JSON"):
        return os.path.join(os.path.dirname(latest_path) or ".",
                            "alive-nodes-latest.json")
    return os.path.join(HERE, "results", "alive-nodes-latest.json")

# ---------------------------------------------------------------------------
# xray outbound construction
# ---------------------------------------------------------------------------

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
        tls_settings = {"serverName": n.get("sni") or n.get("host") or "",
                        "allowInsecure": bool(n.get("allow_insecure"))}
        if n.get("fingerprint"):
            tls_settings["fingerprint"] = n["fingerprint"]
        if n.get("alpn"):
            tls_settings["alpn"] = [a.strip() for a in str(n["alpn"]).split(",") if a.strip()]
        ss["tlsSettings"] = tls_settings
    elif sec == "reality":
        if not n.get("pbk"):
            return None
        reality_settings = {"serverName": n.get("sni") or n.get("host") or "",
                            "publicKey": n["pbk"], "shortId": n.get("sid") or ""}
        if n.get("fingerprint"):
            reality_settings["fingerprint"] = n["fingerprint"]
        ss["realitySettings"] = reality_settings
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
    if n.get("plugin"):
        return None  # ss with plugin: never dialled as a plain ss
    if n["proto"] in ("http", "socks5"):
        users = []
        if n.get("uuid") or n.get("password"):
            users = [{"user": n.get("uuid") or "", "pass": n.get("password") or ""}]
        server = {"address": n["host"], "port": n["port"]}
        if users:
            server["users"] = users
        return {"tag": tag, "protocol": "http" if n["proto"] == "http" else "socks",
                "settings": {"servers": [server]},
                "streamSettings": {"network": "tcp"}}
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

# ---------------------------------------------------------------------------
# batch testing with rig-error isolation
# ---------------------------------------------------------------------------

def _xray_config_test(cfg_path, timeout=15):
    """Read-only config validation: `xray run -test -config cfg`.
    Returns (ok, stderr_tail). Never dials anything."""
    try:
        r = subprocess.run([XRAY, "run", "-test", "-config", cfg_path],
                           capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as e:
        return False, f"xray binary not found: {e}"
    except Exception as e:
        return False, str(e)[:200]
    tail = (r.stderr or "")[-2000:]
    if r.stdout:
        tail = ((r.stdout or "")[-500:] + "\n" + tail)[-2000:]
    return (r.returncode == 0), tail

def _build_cfg(idx_map):
    inbounds, outbounds, rules = [], [], []
    for i, port, n in idx_map:
        ob = to_outbound(n, f"n{i}")
        if ob is None:
            continue
        inbounds.append({"tag": f"in{i}", "port": port, "protocol": "socks",
                         "listen": "127.0.0.1",
                         "settings": {"auth": "noauth", "udp": False}})
        outbounds.append(ob)
        rules.append({"type": "field", "inboundTag": [f"in{i}"], "outboundTag": f"n{i}"})
    return {"log": {"loglevel": "warning"},
            "inbounds": inbounds, "outbounds": outbounds,
            "routing": {"rules": rules}}

def _test_batch_once(nodes):
    """One attempt over `nodes`. Returns (results, rig_error). Results are
    per-node dicts in input order; rig_error means the tool (not the nodes)
    failed: xray died, or the batch fast-failed (median probe <0.5s and
    >80% failed). rig_error results carry alive=None, reason='rig_error'."""
    idx_map = []
    unsupported_idx = {}
    for i, n in enumerate(nodes):
        try:
            ob = to_outbound(n, f"n{i}")
        except Exception:
            ob = None  # one malformed node must not kill the whole sweep
        if ob is None:
            unsupported_idx[i] = True
            continue
        idx_map.append((i, BASE_PORT + i, n))
    if not idx_map:
        return ([{"node": n, "alive": None, "reason": "unsupported"} for n in nodes],
                False)
    with tempfile.TemporaryDirectory(prefix="xray-cfg-") as tmpdir:
        cfg_path = os.path.join(tmpdir, "batch-cfg.json")
        err_path = os.path.join(tmpdir, "xray-stderr.log")
        bad_idx = set()
        cfg = _build_cfg(idx_map)
        with open(cfg_path, "w") as f:
            json.dump(cfg, f)
        # 1. Validate the whole-batch config before starting xray. On failure,
        #    isolate per node with single-outbound -test runs: only the bad
        #    nodes are marked invalid_config, the rest are tested normally.
        ok, test_tail = _xray_config_test(cfg_path)
        if not ok:
            good = []
            for (i, port, n) in idx_map:
                single = {"log": {"loglevel": "warning"},
                          "inbounds": [{"tag": "in0", "port": BASE_PORT, "protocol": "socks",
                                        "listen": "127.0.0.1",
                                        "settings": {"auth": "noauth", "udp": False}}],
                          "outbounds": [to_outbound(n, "n0")],
                          "routing": {"rules": [{"type": "field", "inboundTag": ["in0"],
                                                 "outboundTag": "n0"}]}}
                with open(cfg_path, "w") as f:
                    json.dump(single, f)
                ok1, _ = _xray_config_test(cfg_path)
                if ok1:
                    good.append((i, port, n))
                else:
                    bad_idx.add(i)
            if not good:
                # every single node "failed" validation: the tool itself is
                # broken, not the nodes
                return ([{"node": n, "alive": None,
                          "reason": "unsupported" if i in unsupported_idx else "rig_error",
                          **({"stderr_tail": test_tail} if i not in unsupported_idx else {})}
                         for i, n in enumerate(nodes)], True)
            idx_map = good
            cfg = _build_cfg(idx_map)
            with open(cfg_path, "w") as f:
                json.dump(cfg, f)
        # 2. Launch xray, stderr to disk (overwritten per batch).
        err_f = open(err_path, "w")
        try:
            try:
                proc = subprocess.Popen([XRAY, "run", "-config", cfg_path],
                                        stdout=subprocess.DEVNULL, stderr=err_f)
            except Exception as e:
                return ([{"node": n, "alive": None,
                          "reason": "unsupported" if i in unsupported_idx else "rig_error",
                          **({"stderr_tail": str(e)[:500]} if i not in unsupported_idx else {})}
                         for i, n in enumerate(nodes)], True)
            results = {}
            rig = False
            try:
                # readiness: probe idx_map[0]'s real port, watch the process
                ready_port = idx_map[0][1]
                for _ in range(30):
                    if proc.poll() is not None:
                        rig = True
                        break
                    try:
                        s = socket.create_connection(("127.0.0.1", ready_port), timeout=0.5)
                        s.close()
                        break
                    except OSError:
                        time.sleep(0.1)
                if proc.poll() is not None:
                    rig = True
                if not rig:
                    def probe(item):
                        i, port, n = item
                        t0 = time.time()
                        try:
                            r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                                                "--socks5-hostname", f"127.0.0.1:{port}",
                                                "--max-time", str(CURL_TIMEOUT), TEST_URL],
                                               capture_output=True, text=True, timeout=CURL_TIMEOUT + 5)
                            ms = int((time.time() - t0) * 1000)
                            code = (r.stdout or "").strip()
                            rc = r.returncode
                            if rc == 0 and code == "204":
                                return i, {"node": n, "alive": True, "http": code,
                                           "ms": ms, "curl_code": 0}
                            if rc == 0:
                                return i, {"node": n, "alive": False, "http": code,
                                           "ms": ms, "curl_code": 0,
                                           "reason": f"http:{code}"}
                            return i, {"node": n, "alive": False, "http": code,
                                       "ms": ms, "curl_code": rc,
                                       "reason": f"curl:{rc}"}
                        except Exception as e:
                            ms = int((time.time() - t0) * 1000)
                            return i, {"node": n, "alive": False, "ms": ms,
                                       "curl_code": None, "reason": str(e)[:60]}
                    with ThreadPoolExecutor(max_workers=min(32, len(idx_map))) as ex:
                        for i, res in ex.map(probe, idx_map):
                            results[i] = res
                    if proc.poll() is not None:
                        rig = True
                    if not rig:
                        # fast-fail: a batch that dies in milliseconds is a
                        # rig failure, not 200 dead nodes
                        probed = [results[i] for i, _, _ in idx_map if i in results]
                        if probed:
                            mss = sorted(r.get("ms", 0) for r in probed)
                            med = mss[len(mss) // 2]
                            fails = sum(1 for r in probed if r.get("alive") is not True)
                            if med < 500 and fails / len(probed) > 0.8:
                                rig = True
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
            err_f.close()
            err_f = None
            if rig:
                try:
                    stderr_tail = open(err_path).read()[-2000:]
                except Exception:
                    stderr_tail = test_tail if not ok else ""
                out = []
                for i, n in enumerate(nodes):
                    if i in bad_idx:
                        out.append({"node": n, "alive": None, "reason": "invalid_config"})
                    elif i in unsupported_idx:
                        out.append({"node": n, "alive": None, "reason": "unsupported"})
                    else:
                        out.append({"node": n, "alive": None, "reason": "rig_error",
                                    "stderr_tail": stderr_tail})
                return out, True
            out = []
            for i, n in enumerate(nodes):
                if i in bad_idx:
                    out.append({"node": n, "alive": None, "reason": "invalid_config"})
                elif i in unsupported_idx:
                    out.append({"node": n, "alive": None, "reason": "unsupported"})
                else:
                    out.append(results.get(i, {"node": n, "alive": None, "reason": "unsupported"}))
            return out, False
        finally:
            if err_f is not None:
                try:
                    err_f.close()
                except Exception:
                    pass

def test_batch(nodes):
    """Test up to BATCH nodes with one xray process. Returns list of dicts
    in input order. A rig_error batch is retried once at half size; if it
    still fails at the tool level the rig_error verdicts stand."""
    results, rig = _test_batch_once(nodes)
    if rig and len(nodes) > 1:
        mid = len(nodes) // 2
        r1, _ = _test_batch_once(nodes[:mid])
        r2, _ = _test_batch_once(nodes[mid:])
        results = r1 + r2
    return results

# ---------------------------------------------------------------------------
# latency aggregation + egress-IP sampling (panel-facing fields)
# ---------------------------------------------------------------------------

def aggregate_latency(ms_list):
    """median/p90/min/max/n over one subscription's ALIVE nodes' 204 dial
    ms. Dead nodes' ms is excluded (a timeout is not a latency). No alive
    nodes -> all null, n 0. p90 is nearest-rank; median is the standard
    middle (mean of the two middles for even n), truncated to int."""
    vals = sorted(int(m) for m in (ms_list or [])
                  if isinstance(m, (int, float)) and m is not None)
    if not vals:
        return {"median": None, "p90": None, "min": None, "max": None, "n": 0}
    n = len(vals)
    med = vals[n // 2] if n % 2 else (vals[n // 2 - 1] + vals[n // 2]) // 2
    p90 = vals[min(n - 1, math.ceil(0.9 * n) - 1)]
    return {"median": med, "p90": p90, "min": vals[0], "max": vals[-1], "n": n}

def _empty_egress():
    return {"sampled": 0, "residential": 0, "hosting": 0, "countries": []}

def aggregate_egress(samples):
    """samples: per-node ip-api results that SUCCEEDED (failed queries are
    dropped by the caller and never counted in sampled). residential =
    hosting==false; hosting = hosting==true; countries is [[cc, n], ...]
    ranked by count desc, then cc asc."""
    residential = hosting = 0
    countries = {}
    for s in samples:
        if s.get("hosting") is True:
            hosting += 1
        elif s.get("hosting") is False:
            residential += 1
        cc = (s.get("country") or "").strip().upper()
        if cc:
            countries[cc] = countries.get(cc, 0) + 1
    ranked = sorted(countries.items(), key=lambda kv: (-kv[1], kv[0]))
    return {"sampled": len(samples), "residential": residential,
            "hosting": hosting, "countries": [[cc, n] for cc, n in ranked]}

def probe_egress_batch(nodes):
    """Query ip-api.com/json once per node THROUGH that node (same xray +
    curl shape as the 204 probe, but sequential with >= EGRESS_THROTTLE_S
    between request starts). Returns a list aligned with `nodes`:
    {"node", "ok", "hosting", "country", "as", "org"} — ok False on any
    failure (timeout, non-200, bad JSON, status != success). Stops early
    when EGRESS_BUDGET_S wall-clock is spent; the rest come back not-ok.
    Best-effort: never raises, never affects the sweep verdict."""
    started = time.monotonic()
    failed = [{"node": n, "ok": False, "hosting": None, "country": "",
               "as": "", "org": ""} for n in nodes]
    try:
        idx_map = []
        for i, n in enumerate(nodes):
            try:
                ob = to_outbound(n, f"n{i}")
            except Exception:
                ob = None
            if ob is None:
                continue
            idx_map.append((i, BASE_PORT + i, n))
        if not idx_map:
            return failed
        with tempfile.TemporaryDirectory(prefix="xray-cfg-") as tmpdir:
            cfg_path = os.path.join(tmpdir, "batch-cfg.json")
            cfg = _build_cfg(idx_map)
            with open(cfg_path, "w") as f:
                json.dump(cfg, f)
            ok, _ = _xray_config_test(cfg_path)
            if not ok:
                return failed
            err_f = open(os.path.join(tmpdir, "xray-stderr.log"), "w")
            try:
                try:
                    proc = subprocess.Popen([XRAY, "run", "-config", cfg_path],
                                            stdout=subprocess.DEVNULL, stderr=err_f)
                except Exception:
                    return failed
                results = {}
                try:
                    ready_port = idx_map[0][1]
                    ready = False
                    for _ in range(30):
                        if proc.poll() is not None:
                            break
                        try:
                            s = socket.create_connection(("127.0.0.1", ready_port), timeout=0.5)
                            s.close()
                            ready = True
                            break
                        except OSError:
                            time.sleep(0.1)
                    if ready:
                        for i, port, n in idx_map:
                            if time.monotonic() - started > EGRESS_BUDGET_S:
                                break
                            if proc.poll() is not None:
                                break
                            t0 = time.monotonic()
                            rec = {"node": n, "ok": False, "hosting": None,
                                   "country": "", "as": "", "org": ""}
                            try:
                                r = subprocess.run(
                                    ["curl", "-s", "--socks5-hostname",
                                     f"127.0.0.1:{port}", "--max-time",
                                     str(EGRESS_TIMEOUT), EGRESS_IP_API_URL],
                                    capture_output=True, text=True,
                                    timeout=EGRESS_TIMEOUT + 5)
                                doc = json.loads(r.stdout or "")
                                if (r.returncode == 0 and isinstance(doc, dict)
                                        and doc.get("status") == "success"):
                                    rec = {"node": n, "ok": True,
                                           "hosting": doc.get("hosting"),
                                           "country": doc.get("countryCode") or "",
                                           "as": doc.get("as") or "",
                                           "org": doc.get("org") or ""}
                            except Exception:
                                pass
                            results[i] = rec
                            dt = time.monotonic() - t0
                            if dt < EGRESS_THROTTLE_S:
                                time.sleep(EGRESS_THROTTLE_S - dt)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except Exception:
                        proc.kill()
                out = []
                for i, n in enumerate(nodes):
                    out.append(results.get(i, failed[i]))
                return out
            finally:
                try:
                    err_f.close()
                except Exception:
                    pass
    except Exception:
        return failed

def sample_egress(subs, all_nodes, verdicts):
    """Per subscription, sample up to EGRESS_SAMPLE_PER_SUB alive nodes
    (evenly spaced via spread_sample) and query each one's egress IP
    once. Total requests are capped at EGRESS_MAX_REQUESTS (the per-sub
    sample shrinks if there are too many subscriptions). Returns
    {url: egress-dict}; a subscription with no alive nodes gets an empty
    egress. Never raises; any failure yields empty egress for that sub."""
    out = {}
    try:
        jobs = []
        for entry, url, skeys, *_rest in subs:
            alive_nodes = [all_nodes[k] for k in skeys
                           if verdicts.get(k, {}).get("alive") is True]
            if not alive_nodes:
                out[url] = _empty_egress()
                continue
            jobs.append((url, alive_nodes))
        if not jobs:
            return out
        per_sub = min(EGRESS_SAMPLE_PER_SUB,
                      max(1, EGRESS_MAX_REQUESTS // len(jobs)))
        sampled_jobs = [(url, spread_sample(ns, per_sub)) for url, ns in jobs]
        flat = [n for _, ns in sampled_jobs for n in ns]
        results = probe_egress_batch(flat)
        idx = 0
        for url, ns in sampled_jobs:
            samples = []
            for _ in ns:
                r = results[idx]
                idx += 1
                if r.get("ok"):
                    samples.append(r)
            out[url] = aggregate_egress(samples)
        return out
    except Exception as e:
        print(f"egress sampling failed (ignored): {e}")
        for _entry, url, _skeys, *_rest in subs:
            out.setdefault(url, _empty_egress())
        return out

def run_sweep():
    """Full sweep: every unique node across all subscriptions, dialed once.

    Nodes repeat across subscriptions, so dedup globally by the canonical
    node_key and test each unique node once, then map the verdict back to
    every subscription containing it. Results are written incrementally
    after each batch, so a killed run still leaves a partial file with
    complete=false.

    Exit code: 0 when the sweep completes (status="ok", or "partial" when
    one or more subscriptions failed to fetch — those are listed under
    errors[]) or stops early at the internal deadline (status="partial");
    1 when there are 0 unique nodes to test or the sweep raises
    (status="error" file still written).
    """
    started = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    started_mono = time.monotonic()
    tz = _sweep_tz()
    cst = datetime.now(tz)
    cst_date = cst.strftime("%Y-%m-%d")
    latest_path = os.environ.get("OUT_JSON") or os.path.join(HERE, "liveness-latest.json")
    dated_path = os.environ.get("OUT_DATED") or os.path.join(HERE, f"liveness-{cst.strftime('%Y%m%d')}.json")
    alive_path = _alive_nodes_path(latest_path)
    sid = _sweep_id()
    subs = []  # (entry, url, [deduped keys], parse_unsupported, garbage, parsed, error)
    keys = []
    all_nodes = {}
    verdicts = {}
    egress = {}  # url -> aggregate_egress dict; filled after the dial loop

    def save(status, complete, verbose):
        out = {"schema_version": SCHEMA_VERSION,
               "date": cst_date,
               "tested_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
               "sweep_started_at": started,
               "sweep_id": sid,
               "status": status,
               "complete": complete,
               "method": "full sweep: every unique node dialed once (deduped across subs), xray + curl gstatic generate_204, 8s timeout",
               "unique_nodes": len(keys),
               # P1-B: a subscription whose file could not be fetched is
               # reported here, NOT as a results[] entry — the panel's
               # schema requires tested/alive/unsupported on every
               # results[] row, so an {"url","error"} row made it reject
               # the whole document. Any fetch error also demotes an
               # otherwise-complete sweep from "ok" to "partial".
               "errors": [],
               "results": []}
        for entry, url, skeys, parse_uns, garbage, parsed, err in subs:
            if err is not None:
                out["errors"].append({"url": url, "error": err})
                continue
            tested = alive = unsupported_to = skipped = rig_error = 0
            alive_ms = []
            for k in skeys:
                r = verdicts.get(k)
                if r is None:
                    skipped += 1
                    continue
                if r.get("reason") == "rig_error":
                    rig_error += 1
                elif r["alive"] is None:
                    unsupported_to += 1
                else:
                    tested += 1
                    alive += 1 if r["alive"] else 0
                    # latency: alive nodes' 204 dial ms only; dead nodes'
                    # ms (a timeout) is not a latency and is excluded.
                    if r["alive"] is True and isinstance(r.get("ms"), (int, float)):
                        alive_ms.append(r["ms"])
            # unique = distinct testable keys actually dialed (verdict, or
            # rig_error); to_outbound/invalid_config rejections land in
            # unsupported instead, so parsed == unique + unsupported +
            # garbage + skipped holds exactly.
            unique = tested + rig_error
            unsupported = parse_uns + unsupported_to
            rate = (alive / tested) if tested else None
            out["results"].append({"url": url, "grade": entry.get("grade"), "score": entry.get("score"),
                                   "parsed": parsed, "unique": unique,
                                   "tested": tested, "alive": alive,
                                   "unsupported": unsupported, "garbage": garbage,
                                   "skipped": skipped, "rig_error": rig_error,
                                   "alive_rate": rate,
                                   "latency_ms": aggregate_latency(alive_ms),
                                   "egress": egress.get(url) or _empty_egress()})
            if verbose:
                print(f"{url}: {alive}/{tested} alive (unsupported {unsupported}, "
                      f"garbage {garbage}, skipped {skipped}, rig_error {rig_error})")
        if out["errors"] and out["status"] == "ok":
            out["status"] = "partial"
        for p in (latest_path, dated_path):
            with open(p, "w") as f:
                json.dump(out, f, ensure_ascii=False, indent=1)
        # Node-level alive list, same save rhythm as the liveness doc
        # (every incremental/partial/error save rewrites it), mirroring
        # the final -- possibly demoted -- status/complete above.
        alive_doc = build_alive_nodes_doc(
            subs, all_nodes, verdicts, out["date"], out["tested_at"],
            out["sweep_id"], out["status"], out["complete"])
        alive_dir = os.path.dirname(alive_path)
        if alive_dir:
            os.makedirs(alive_dir, exist_ok=True)
        with open(alive_path, "w") as f:
            json.dump(alive_doc, f, ensure_ascii=False, indent=1)
        return out

    try:
        q = json.load(open(QUALITY_JSON))
        for entry in q["ranking"]:
            url = entry["url"]
            try:
                nodes, parse_uns, garbage = load_nodes(url)
            except Exception as e:
                subs.append((entry, url, [], 0, 0, 0, str(e)[:120]))
                print(f"{url}: FETCH ERROR {e}")
                continue
            skeys = []
            seen = set()
            for n in nodes:
                k = node_key(n)
                all_nodes.setdefault(k, n)
                if k not in seen:
                    seen.add(k)
                    skeys.append(k)
            parsed = len(seen) + parse_uns + garbage
            subs.append((entry, url, skeys, parse_uns, garbage, parsed, None))
            print(f"{url}: parsed {parsed} ({len(skeys)} unique testable, "
                  f"unsupported {parse_uns}, garbage {garbage})")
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
        # Egress sampling runs once, after the dial loop, only when enough
        # of the internal deadline is left (EGRESS_MIN_REMAINING_S) and
        # capped at EGRESS_BUDGET_S wall-clock inside probe_egress_batch,
        # so the sweep can never be pushed past DEADLINE_MINUTES.
        # A deadline-hit partial returns above, before this point.
        remaining = DEADLINE_MINUTES * 60 - (time.monotonic() - started_mono)
        if remaining >= EGRESS_MIN_REMAINING_S:
            try:
                egress = sample_egress(subs, all_nodes, verdicts)
            except Exception as e:
                print(f"egress sampling failed (ignored): {e}")
                egress = {}
        else:
            print(f"egress sampling skipped: only {remaining / 60:.1f} min "
                  f"left of the {DEADLINE_MINUTES} min deadline")
        save("ok", True, verbose=True)
        print("saved", latest_path, "and", dated_path, "and", alive_path)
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
            nodes, uns, gar = load_nodes(url)
            print(f"{label}: parsed {len(nodes) + uns + gar} "
                  f"({len(nodes)} testable, unsupported {uns}, garbage {gar})")
            nodes = spread_sample(nodes, k)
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
