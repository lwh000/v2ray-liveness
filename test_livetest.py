#!/usr/bin/env python3
"""Tests for livetest_direct.py (Phase 2: P1-8 / P1-9 / P1-7 / P1-10).

Plain `python3 test_livetest.py` -- no pytest, no network, no real dialing.
The only real xray use is `xray run -test` (read-only config validation)
against the sandbox binary on throwaway temp configs; it never touches
~/workspace/xray/config.json or any running process.

Run from this directory:  python3 test_livetest.py
"""
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import livetest_direct as ld

HERE = os.path.dirname(os.path.abspath(__file__))
SANDBOX_XRAY = os.path.expanduser("~/workspace/xray/xray")
GOAL = os.path.expanduser("~/workspace/goals/v2ray-clash-subscription-page")

PASS, FAIL = [], []

def check(name, cond, detail=""):
    if cond:
        PASS.append(name)
        print(f"PASS {name}")
    else:
        FAIL.append(name)
        print(f"FAIL {name}  {detail}")

def b64u(s):
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")

def vmess_uri(obj, fragment=None, urlsafe=False, query=None):
    raw = json.dumps(obj, separators=(",", ":"))
    b = base64.urlsafe_b64encode(raw.encode()).decode() if urlsafe else \
        base64.b64encode(raw.encode()).decode()
    if not urlsafe:
        b = b.rstrip("=")
    u = "vmess://" + b
    if query:
        u += "?" + query
    if fragment:
        u += "#" + fragment
    return u

VMESS_OBJ = {"v": "2", "ps": "HK-01", "add": "203.0.113.7", "port": "443",
             "id": "11111111-2222-3333-4444-555555555555", "aid": "0",
             "net": "ws", "type": "none", "host": "example.com",
             "path": "/ws", "tls": "tls", "sni": "example.com"}

# ---------------------------------------------------------------- P1-8 ---

def test_ss_three_forms():
    whole = "ss://" + base64.b64encode(b"aes-256-gcm:pass@1.2.3.4:8388").decode()
    b64ui = "ss://" + base64.b64encode(b"aes-256-gcm:pass").decode() + "@1.2.3.4:8388"
    plain = "ss://aes-256-gcm:pass@1.2.3.4:8388"
    at_pw = "ss://aes-256-gcm:p@ss@1.2.3.4:8388"
    v6 = "ss://aes-256-gcm:pass@[::1]:8388"
    v6_b64 = "ss://" + base64.b64encode(b"aes-256-gcm:pass@[::1]:8388").decode()
    nodes = [ld.parse_ss(x) for x in (whole, b64ui, plain)]
    check("ss/three-forms-parse", all(nodes),
          f"nodes={[bool(n) for n in nodes]}")
    check("ss/three-forms-equal",
          all(n["host"] == "1.2.3.4" and n["port"] == 8388
              and n["method"] == "aes-256-gcm" and n["password"] == "pass"
              for n in nodes if n))
    n = ld.parse_ss(at_pw)
    check("ss/password-with-@", n and n["password"] == "p@ss" and n["host"] == "1.2.3.4",
          f"got={n}")
    n6 = ld.parse_ss(v6)
    check("ss/ipv6-plain", n6 and n6["host"] == "::1" and n6["port"] == 8388, f"got={n6}")
    n6b = ld.parse_ss(v6_b64)
    check("ss/ipv6-b64", n6b and n6b["host"] == "::1" and n6b["port"] == 8388, f"got={n6b}")
    frag = ld.parse_ss(plain + "#my-node")
    check("ss/fragment-stripped", frag and frag["password"] == "pass", f"got={frag}")

def test_vmess_fragment_urlsafe():
    base = ld.parse_uri(vmess_uri(VMESS_OBJ))
    frag = ld.parse_uri(vmess_uri(VMESS_OBJ, fragment="HK-01"))
    safe = ld.parse_uri(vmess_uri(VMESS_OBJ, urlsafe=True))
    q = ld.parse_uri(vmess_uri(VMESS_OBJ, fragment="HK-01", query="x=1"))
    check("vmess/plain", base and base["host"] == "203.0.113.7"
          and base["uuid"] == "11111111-2222-3333-4444-555555555555", f"got={base}")
    check("vmess/fragment", frag and frag["host"] == "203.0.113.7"
          and frag["uuid"] == base["uuid"], f"got={frag}")
    check("vmess/urlsafe-b64", safe and safe["host"] == "203.0.113.7"
          and safe["uuid"] == base["uuid"], f"got={safe}")
    check("vmess/fragment+query", q and q["host"] == "203.0.113.7", f"got={q}")

def test_uri_list_comment_first_line():
    text = ("# profile-title: free nodes\n# update 2026-12-01\n"
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443"
            "?encryption=none&security=tls&sni=example.com&type=ws&path=%2Fws#n1\n"
            "trojan://sekrit@203.0.113.8:443#n2\n")
    check("try_b64/keeps-commented-list", ld.try_b64(text) == text.strip())
    nodes, uns, gar = ld._parse_uri_list(text)
    check("uri-list/comment-lines-skipped", len(nodes) == 2 and uns == 0 and gar == 0,
          f"nodes={len(nodes)} uns={uns} gar={gar}")
    blob = base64.b64encode(text.encode()).decode()
    check("try_b64/decodes-blob", "vless://" in ld.try_b64(blob))
    nodes2, _, _ = ld._parse_uri_list(ld.try_b64(blob))
    check("uri-list/b64-blob", len(nodes2) == 2, f"nodes={len(nodes2)}")

def test_txt_suffix_clash():
    yaml_text = """proxies:
- name: a
  type: vless
  server: 203.0.113.7
  port: 443
  uuid: 11111111-2222-3333-4444-555555555555
  tls: true
- name: b
  type: trojan
  server: 203.0.113.8
  port: 443
  password: sekrit
"""
    old_fetch = ld.fetch
    ld.fetch = lambda u: yaml_text
    try:
        nodes, uns, gar = ld.load_nodes("https://example.com/some-list.txt")
    finally:
        ld.fetch = old_fetch
    check("load_nodes/txt-suffix-clash", len(nodes) == 2 and uns == 0 and gar == 0,
          f"nodes={len(nodes)} uns={uns} gar={gar}")

def test_singbox_json():
    doc = {"outbounds": [
        {"type": "vless", "tag": "a", "server": "203.0.113.7", "server_port": 443,
         "uuid": "11111111-2222-3333-4444-555555555555",
         "tls": {"enabled": True, "server_name": "example.com"}},
        {"type": "vmess", "tag": "b", "server": "203.0.113.8", "server_port": 443,
         "uuid": "22222222-2222-3333-4444-555555555555"},
        {"type": "trojan", "tag": "c", "server": "203.0.113.9", "server_port": 443,
         "password": "sekrit"},
        {"type": "shadowsocks", "tag": "d", "server": "203.0.113.10",
         "server_port": 8388, "method": "aes-256-gcm", "password": "pass"},
        {"type": "hysteria2", "tag": "e", "server": "203.0.113.11", "server_port": 443,
         "password": "x"},
        {"type": "tuic", "tag": "f", "server": "203.0.113.12", "server_port": 443,
         "uuid": "33333333-2222-3333-4444-555555555555", "password": "x"},
        {"type": "anytls", "tag": "g", "server": "203.0.113.13", "server_port": 443,
         "password": "x"},
        {"type": "direct", "tag": "out"},
    ]}
    nodes, uns, gar = ld.parse_singbox(json.dumps(doc))
    protos = sorted(n["proto"] for n in nodes)
    check("singbox/testable-4", protos == ["ss", "trojan", "vless", "vmess"],
          f"protos={protos}")
    check("singbox/unsupported-3", uns == 3, f"uns={uns}")
    check("singbox/trojan-default-tls",
          any(n["proto"] == "trojan" and n["tls"] == "tls" for n in nodes))

def test_clash_http_socks_anytls():
    yaml_text = """proxies:
- {name: h, type: http, server: 203.0.113.20, port: 8080, username: u1, password: p1}
- {name: s, type: socks5, server: 203.0.113.21, port: 1080, username: u2, password: p2}
- {name: a, type: anytls, server: 203.0.113.22, port: 443, password: x}
- {name: y, type: hysteria2, server: 203.0.113.23, port: 443, password: x}
- {name: v, type: vless, server: 203.0.113.24, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true}
"""
    nodes, uns, gar = ld.parse_clash(yaml_text)
    protos = sorted(n["proto"] for n in nodes)
    check("clash/http-socks5-testable", protos == ["http", "socks5", "vless"],
          f"protos={protos}")
    check("clash/anytls-hysteria2-unsupported", uns == 2, f"uns={uns}")
    check("clash/http-outbound-builds",
          ld.to_outbound(nodes[protos.index("http")], "t") is not None)

def test_unsupported_uri_counted():
    nodes, uns, gar = ld._parse_uri_list(
        "hysteria2://pass@203.0.113.30:443\n"
        "tuic://11111111-2222-3333-4444-555555555555:pass@203.0.113.31:443\n"
        "anytls://pass@203.0.113.32:443\n"
        "ssr://abc\n"
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.33:443\n")
    check("uri/unsupported-counted", len(nodes) == 1 and uns == 4 and gar == 0,
          f"nodes={len(nodes)} uns={uns} gar={gar}")
    check("uri/garbage-counted",
          ld._parse_uri_list("not a uri at all\n")[2] == 1)

# ---------------------------------------------------------------- P1-9 ---

def test_trojan_default_tls():
    yaml_text = """proxies:
- {name: t, type: trojan, server: 203.0.113.40, port: 443, password: sekrit}
- {name: v, type: vless, server: 203.0.113.41, port: 443, uuid: 11111111-2222-3333-4444-555555555555}
"""
    nodes, _, _ = ld.parse_clash(yaml_text)
    tj = [n for n in nodes if n["proto"] == "trojan"][0]
    vl = [n for n in nodes if n["proto"] == "vless"][0]
    check("trojan/clash-no-tls-field->tls",
          ld.stream_settings(tj)["security"] == "tls", f"tls={tj['tls']}")
    check("vless/clash-no-tls-field-stays-none",
          ld.stream_settings(vl)["security"] == "none", f"tls={vl['tls']}")
    tj_uri = ld.parse_uri("trojan://sekrit@203.0.113.40:443#t")
    check("trojan/uri-no-security->tls",
          tj_uri and ld.stream_settings(tj_uri)["security"] == "tls",
          f"got={tj_uri}")
    vl_uri = ld.parse_uri(
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.41:443#v")
    check("vless/uri-no-security-stays-none",
          vl_uri and ld.stream_settings(vl_uri)["security"] == "none")

def test_allow_insecure_fingerprint_alpn():
    yaml_text = """proxies:
- name: t
  type: trojan
  server: 203.0.113.40
  port: 443
  password: sekrit
  skip-cert-verify: true
  client-fingerprint: chrome
  alpn: [h2, http/1.1]
"""
    nodes, _, _ = ld.parse_clash(yaml_text)
    ss = ld.stream_settings(nodes[0])["tlsSettings"]
    check("tls/skip-cert-verify->allowInsecure", ss.get("allowInsecure") is True,
          f"tlsSettings={ss}")
    check("tls/client-fingerprint", ss.get("fingerprint") == "chrome", f"tlsSettings={ss}")
    check("tls/alpn", ss.get("alpn") == ["h2", "http/1.1"], f"tlsSettings={ss}")
    uri = ld.parse_uri("trojan://sekrit@203.0.113.40:443"
                       "?security=tls&allowInsecure=1&fp=firefox&alpn=h2#t")
    ss2 = ld.stream_settings(uri)["tlsSettings"]
    check("tls/uri-allowInsecure-fp-alpn",
          ss2.get("allowInsecure") is True and ss2.get("fingerprint") == "firefox"
          and ss2.get("alpn") == ["h2"], f"tlsSettings={ss2}")

def test_ss_plugin_unsupported():
    yaml_text = """proxies:
- {name: p, type: ss, server: 203.0.113.50, port: 8388, cipher: aes-256-gcm,
   password: pass, plugin: v2ray-plugin, plugin-opts: {mode: websocket}}
- {name: q, type: ss, server: 203.0.113.51, port: 8388, cipher: aes-256-gcm,
   password: pass}
"""
    nodes, uns, _ = ld.parse_clash(yaml_text)
    check("ss/clash-plugin->unsupported", len(nodes) == 1 and uns == 1,
          f"nodes={len(nodes)} uns={uns}")
    plugin_uri = ("ss://" + base64.b64encode(b"aes-256-gcm:pass").decode()
                  + "@203.0.113.50:8388/?plugin=v2ray-plugin%3Btls%3Bhost%3Dexample.com")
    n = ld.parse_uri(plugin_uri)
    check("ss/uri-plugin-parsed-with-plugin-flag", n and n.get("plugin") != "",
          f"got={n}")
    check("ss/uri-plugin-never-dialled-as-plain-ss",
          n is not None and ld.to_outbound(n, "t") is None)
    nodes2, uns2, _ = ld._parse_uri_list(plugin_uri + "\n")
    check("ss/uri-plugin-counted-unsupported", nodes2 == [] and uns2 == 1,
          f"nodes={len(nodes2)} uns={uns2}")

# --------------------------------------------------------------- P1-10 ---

def _old_key(n):
    k = {kk: vv for kk, vv in n.items() if kk != "name"}
    return json.dumps(k, sort_keys=True, ensure_ascii=False)

def test_same_node_same_key_uri_yaml():
    uuid = "11111111-2222-3333-4444-555555555555"
    uri = ld.parse_uri(
        f"vless://{uuid}@203.0.113.60:443?encryption=none&security=tls"
        f"&sni=example.com&type=ws&path=%2Fws&flow=xtls-rprx-vision#n1")
    yaml_text = f"""proxies:
- name: n1
  type: vless
  server: 203.0.113.60
  port: 443
  uuid: {uuid}
  tls: true
  servername: example.com
  network: ws
  ws-opts: {{path: /ws}}
  flow: xtls-rprx-vision
"""
    nodes, _, _ = ld.parse_clash(yaml_text)
    y = nodes[0]
    check("key/uri-yaml-equal", ld.node_key(uri) == ld.node_key(y),
          f"uri={ld.node_key(uri)} yaml={ld.node_key(y)}")
    # field-set unification is what makes the keys agree: both parsers
    # emit exactly the same canonical fields (the old code's differing
    # field sets -- cipher/method/uuid:None -- are what diverged keys)
    check("key/field-sets-identical", set(uri.keys()) == set(y.keys())
          and set(uri.keys()) == set(ld._NODE_FIELDS))
    a = ld.parse_uri(f"vless://{uuid}@EXAMPLE.COM:443#x")
    b = ld.parse_uri(f"vless://{uuid}@example.com:443#y")
    check("key/host-case-insensitive", ld.node_key(a) == ld.node_key(b),
          f"a={ld.node_key(a)} b={ld.node_key(b)}")

def test_dedup_reduction_synthetic_and_quality_json():
    n_nodes = 500
    uuids = [f"00000000-0000-0000-0000-{i:012d}" for i in range(n_nodes)]
    hosts = [f"10.0.{i // 256}.{i % 256}" for i in range(n_nodes)]
    ports = [10000 + i for i in range(n_nodes)]
    uri_lines = [f"vless://{u}@{h}:{p}?encryption=none#n{i}"
                 for i, (u, h, p) in enumerate(zip(uuids, hosts, ports))]
    clash = "proxies:\n" + "".join(
        f"- {{name: n{i}, type: vless, server: {h}, port: {p}, uuid: {u}}}\n"
        for i, (u, h, p) in enumerate(zip(uuids, hosts, ports)))
    singbox = {"outbounds": [
        {"type": "vless", "tag": f"n{i}", "server": h, "server_port": p, "uuid": u}
        for i, (u, h, p) in enumerate(zip(uuids, hosts, ports))]}
    old_fetch = ld.fetch
    texts = {"https://x/configs.txt": "\n".join(uri_lines),
             "https://x/clash.yaml": clash,
             "https://x/singbox.json": json.dumps(singbox)}
    ld.fetch = lambda u: texts[u]
    try:
        per_file, all_keys = [], set()
        for u in texts:
            nodes, uns, gar = ld.load_nodes(u)
            per_file.append(len(nodes))
            all_keys |= {ld.node_key(x) for x in nodes}
    finally:
        ld.fetch = old_fetch
    check("dedup/synthetic-3-formats-each-500", per_file == [500, 500, 500],
          f"per_file={per_file}")
    check("dedup/synthetic-union-is-500-not-1500", len(all_keys) == 500,
          f"union={len(all_keys)}")
    # scale anchor from the real quality JSON (no network: local file only)
    q = json.load(open(os.path.join(HERE, "quality-screening-20261130.json")))
    by_url = {e["url"]: e for e in q["ranking"]}
    au = [e for e in q["ranking"] if "Au1rxx" in e["url"]]
    rad = [e for e in q["ranking"] if "0xRadikal" in e["url"]]
    check("dedup/quality-json-au1rxx-3-formats-same-set",
          sorted(e["unique_nodes"] for e in au) == [563, 563, 565]
          and sorted(e["raw"] for e in au) == [1751, 1751, 1754],
          f"au={[(e['unique_nodes'], e['raw']) for e in au]}")
    check("dedup/quality-json-0xradikal-2-formats-same-set",
          sorted(e["unique_nodes"] for e in rad) == [8131, 8134],
          f"rad={[(e['unique_nodes'], e['raw']) for e in rad]}")
    check("dedup/quality-json-implied-saving",
          sum(e["unique_nodes"] for e in au) - 565 == 1126
          and sum(e["unique_nodes"] for e in rad) - 8134 == 8131)

def test_dedup_real_residential_files():
    txt = open(os.path.join(GOAL, "hidden_files/residential-nodes-20261130.txt")).read()
    yam = open(os.path.join(GOAL, "hidden_files/residential-nodes-20261130.yaml")).read()
    t_nodes, _, _ = ld._parse_uri_list(txt)
    y_nodes, _, _ = ld.parse_clash(yam)
    new_t = {ld.node_key(n) for n in t_nodes}
    new_y = {ld.node_key(n) for n in y_nodes}
    old_t = {_old_key(n) for n in t_nodes}
    old_y = {_old_key(n) for n in y_nodes}
    check("dedup/residential-real-files-new-key-overlap",
          len(new_t & new_y) > 0,
          f"txt={len(new_t)} yaml={len(new_y)} overlap={len(new_t & new_y)}")
    # the old whole-dict key misses most shared nodes (ss cipher field
    # differs between URI and YAML parses), the canonical key finds them
    check("dedup/residential-new-key-finds-more-than-old-key",
          len(new_t & new_y) > len(old_t & old_y),
          f"old overlap={len(old_t & old_y)} new overlap={len(new_t & new_y)}")

# ---------------------------------------------------------------- P1-7 ---

class _FakeResult:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr

class _FakeProc:
    def __init__(self, poll_ret=None):
        self._poll = poll_ret
    def poll(self):
        return self._poll
    def terminate(self):
        pass
    def wait(self, timeout=None):
        return 0
    def kill(self):
        pass

class _FakeSocket:
    def close(self):
        pass

class _Patches:
    """Minimal monkeypatching (no pytest/unittest.mock dependency)."""
    def __init__(self):
        self.saved = []
    def set(self, obj, name, value):
        self.saved.append((obj, name, getattr(obj, name)))
        setattr(obj, name, value)
    def restore(self):
        for obj, name, value in reversed(self.saved):
            setattr(obj, name, value)
        self.saved = []

def _cfg_addresses(cfg_path):
    doc = json.load(open(cfg_path))
    addrs = []
    for ob in doc.get("outbounds", []):
        st = ob.get("settings", {})
        for v in st.get("vnext", []) + st.get("servers", []):
            addrs.append(v.get("address"))
    return addrs

def _make_run_mock(bad_host="bad.invalid", curl_by_port=None, poll_ret=None):
    """subprocess.run mock: xray -test by config content, curl by port."""
    def fake_run(args, **kw):
        if args and str(args[0]).endswith("xray") and "-test" in args:
            cfg_path = args[args.index("-config") + 1]
            addrs = _cfg_addresses(cfg_path)
            if len(addrs) > 1 or bad_host in addrs:
                return _FakeResult(1, "", "config validation failed")
            return _FakeResult(0, "", "")
        if args and args[0] == "curl":
            port = None
            for a in args:
                if a.startswith("127.0.0.1:"):
                    port = int(a.split(":")[1])
            if curl_by_port is not None and port in curl_by_port:
                rc, out = curl_by_port[port]
                return _FakeResult(rc, out, "")
            return _FakeResult(0, "204", "")
        raise AssertionError(f"unexpected subprocess.run call: {args}")
    def fake_popen(args, **kw):
        return _FakeProc(poll_ret)
    return fake_run, fake_popen

def test_bad_outbound_isolated():
    nodes = [
        ld.parse_uri("vless://11111111-2222-3333-4444-555555555555@10.0.0.1:443#good1"),
        ld.parse_uri("vless://22222222-2222-3333-4444-555555555555@bad.invalid:443#bad"),
        ld.parse_uri("trojan://sekrit@10.0.0.2:443#good2"),
    ]
    assert all(nodes)
    p = _Patches()
    fake_run, fake_popen = _make_run_mock()
    try:
        p.set(subprocess, "run", fake_run)
        p.set(subprocess, "Popen", fake_popen)
        p.set(socket, "create_connection", lambda *a, **k: _FakeSocket())
        res = ld.test_batch(nodes)
    finally:
        p.restore()
    by_host = {r["node"]["host"]: r for r in res}
    check("rig/bad-node-isolated-invalid_config",
          by_host["bad.invalid"]["alive"] is None
          and by_host["bad.invalid"]["reason"] == "invalid_config",
          f"got={by_host['bad.invalid']}")
    check("rig/good-nodes-still-tested",
          by_host["10.0.0.1"]["alive"] is True
          and by_host["10.0.0.2"]["alive"] is True,
          f"got={by_host}")

def test_xray_early_exit_is_rig_error():
    nodes = [ld.parse_uri(f"vless://11111111-2222-3333-4444-555555555555@10.0.0.{i}:443#n{i}")
             for i in (1, 2, 3)]
    p = _Patches()
    fake_run, fake_popen = _make_run_mock(poll_ret=1)
    try:
        p.set(subprocess, "run", fake_run)
        p.set(subprocess, "Popen", fake_popen)
        p.set(socket, "create_connection", lambda *a, **k: _FakeSocket())
        res = ld.test_batch(nodes)
    finally:
        p.restore()
    check("rig/early-exit-all-rig_error",
          all(r["alive"] is None and r["reason"] == "rig_error" for r in res),
          f"got={[(r['alive'], r.get('reason')) for r in res]}")
    check("rig/early-exit-none-counted-dead",
          all(r["alive"] is not False for r in res))

def test_curl_code_recorded_and_fast_fail():
    nodes = [ld.parse_uri(f"vless://11111111-2222-3333-4444-555555555555@10.0.0.{i}:443#n{i}")
             for i in range(1, 6)]
    ports = {ld.BASE_PORT + i: (0, "204") if i == 0 else (7, "")
             for i in range(5)}
    p = _Patches()
    fake_run, fake_popen = _make_run_mock(curl_by_port=ports)
    try:
        p.set(subprocess, "run", fake_run)
        p.set(subprocess, "Popen", fake_popen)
        p.set(socket, "create_connection", lambda *a, **k: _FakeSocket())
        res = ld.test_batch(nodes)
    finally:
        p.restore()
    alive = [r for r in res if r["alive"] is True]
    dead = [r for r in res if r["alive"] is False]
    check("curl/alive-has-code-0", len(alive) == 1 and alive[0].get("curl_code") == 0
          and alive[0].get("http") == "204", f"got={alive}")
    check("curl/dead-has-code-7", len(dead) == 4
          and all(r.get("curl_code") == 7 and r.get("reason") == "curl:7" for r in dead),
          f"got={[(r.get('curl_code'), r.get('reason')) for r in dead]}")
    # all-fast-fail -> rig_error, not dead
    ports_all_dead = {ld.BASE_PORT + i: (7, "") for i in range(5)}
    p = _Patches()
    fake_run, fake_popen = _make_run_mock(curl_by_port=ports_all_dead)
    try:
        p.set(subprocess, "run", fake_run)
        p.set(subprocess, "Popen", fake_popen)
        p.set(socket, "create_connection", lambda *a, **k: _FakeSocket())
        res2 = ld.test_batch(nodes)
    finally:
        p.restore()
    check("rig/fast-fail-all-rig_error",
          all(r["alive"] is None and r["reason"] == "rig_error" for r in res2),
          f"got={[(r['alive'], r.get('reason')) for r in res2]}")

def test_xray_test_real_binary():
    if not os.path.exists(SANDBOX_XRAY):
        print("SKIP xray-test-real-binary (no sandbox binary)")
        return
    cfg_json = os.path.expanduser("~/workspace/xray/config.json")
    mtime_before = os.path.getmtime(cfg_json) if os.path.exists(cfg_json) else None
    old_xray = ld.XRAY
    ld.XRAY = SANDBOX_XRAY
    try:
        good_node = ld.parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:1#t")
        good_cfg = ld._build_cfg([(0, ld.BASE_PORT, good_node)])
        bad_cfg = json.loads(json.dumps(good_cfg))
        bad_cfg["outbounds"] = [{"tag": "n0", "protocol": "bogus-proto",
                                 "settings": {}}]
        with tempfile.TemporaryDirectory() as d:
            gp, bp = os.path.join(d, "good.json"), os.path.join(d, "bad.json")
            json.dump(good_cfg, open(gp, "w"))
            json.dump(bad_cfg, open(bp, "w"))
            ok_good, _ = ld._xray_config_test(gp)
            ok_bad, tail_bad = ld._xray_config_test(bp)
        check("xray-test/real-binary-good-config-passes", ok_good is True)
        check("xray-test/real-binary-bad-config-fails",
              ok_bad is False and bool(tail_bad), f"tail={tail_bad[:120]}")
    finally:
        ld.XRAY = old_xray
    mtime_after = os.path.getmtime(cfg_json) if os.path.exists(cfg_json) else None
    check("xray-test/running-config-untouched", mtime_before == mtime_after)

# ------------------------------------------------- save() accounting ---

def _run_sweep_with_mocks(tmp, deadline_minutes):
    q = {"ranking": [
        {"url": "https://x/a.txt", "grade": "A", "score": 90},
        {"url": "https://x/b.yaml", "grade": "B", "score": 70},
    ]}
    qpath = os.path.join(tmp, "q.json")
    json.dump(q, open(qpath, "w"))
    texts = {
        "https://x/a.txt": (
            "vless://11111111-2222-3333-4444-555555555555@10.0.0.1:443#n1\n"
            "vless://11111111-2222-3333-4444-555555555555@10.0.0.1:443#n1-dup\n"
            "vless://22222222-2222-3333-4444-555555555555@10.0.0.2:443#n2\n"
            "hysteria2://pass@10.0.0.3:443\n"
            "garbage line here\n"),
        "https://x/b.yaml": (
            "proxies:\n"
            "- {name: t, type: trojan, server: 10.0.0.4, port: 443, password: sekrit}\n"
            "- {name: h, type: http, server: 10.0.0.5, port: 8080}\n"
            "- {name: a, type: anytls, server: 10.0.0.6, port: 443, password: x}\n"),
    }
    old_q, old_fetch, old_tb, old_dl, old_eg = (ld.QUALITY_JSON, ld.fetch,
                                        ld.test_batch, ld.DEADLINE_MINUTES,
                                        ld.sample_egress)
    ld.QUALITY_JSON, ld.DEADLINE_MINUTES = qpath, deadline_minutes
    ld.fetch = lambda u: texts[u]
    ld.test_batch = lambda nodes: [{"node": n, "alive": True, "ms": 100,
                                    "curl_code": 0} for n in nodes]
    # the real sampler would launch xray + curl ip-api: stub it out here;
    # test_save_latency_and_egress covers save() with canned egress.
    ld.sample_egress = lambda subs, all_nodes, verdicts: {}
    os.environ["OUT_JSON"] = os.path.join(tmp, "latest.json")
    os.environ["OUT_DATED"] = os.path.join(tmp, "dated.json")
    try:
        rc = ld.run_sweep()
        doc = json.load(open(os.path.join(tmp, "latest.json")))
    finally:
        ld.QUALITY_JSON, ld.fetch, ld.test_batch, ld.DEADLINE_MINUTES, ld.sample_egress = \
            old_q, old_fetch, old_tb, old_dl, old_eg
        os.environ.pop("OUT_JSON", None)
        os.environ.pop("OUT_DATED", None)
    return rc, doc

def test_save_accounting_complete():
    with tempfile.TemporaryDirectory() as tmp:
        rc, doc = _run_sweep_with_mocks(tmp, 24)
    check("save/schema_version-1", doc.get("schema_version") == 1,
          f"got={doc.get('schema_version')}")
    check("save/status-ok-complete", doc.get("status") == "ok"
          and doc.get("complete") is True and rc == 0,
          f"status={doc.get('status')} rc={rc}")
    by_url = {r["url"]: r for r in doc["results"]}
    a, b = by_url["https://x/a.txt"], by_url["https://x/b.yaml"]
    check("save/sub-a-fields",
          a["parsed"] == 4 and a["unique"] == 2 and a["tested"] == 2
          and a["alive"] == 2 and a["unsupported"] == 1 and a["garbage"] == 1
          and a["skipped"] == 0 and a["rig_error"] == 0,
          f"got={a}")
    check("save/sub-b-fields",
          b["parsed"] == 3 and b["unique"] == 2 and b["tested"] == 2
          and b["alive"] == 2 and b["unsupported"] == 1 and b["garbage"] == 0
          and b["skipped"] == 0 and b["rig_error"] == 0,
          f"got={b}")
    for url, r in by_url.items():
        ident = (r["unique"] + r["unsupported"] + r["garbage"] + r["skipped"])
        check(f"save/identity-{url.split('/')[-1]}", r["parsed"] == ident,
              f"parsed={r['parsed']} sum={ident} {r}")

def test_save_accounting_partial():
    with tempfile.TemporaryDirectory() as tmp:
        rc, doc = _run_sweep_with_mocks(tmp, 0)
    check("save/partial-status", doc.get("status") == "partial"
          and doc.get("complete") is False and rc == 0,
          f"status={doc.get('status')} rc={rc}")
    by_url = {r["url"]: r for r in doc["results"]}
    a = by_url["https://x/a.txt"]
    check("save/partial-sub-a-skipped",
          a["unique"] == 0 and a["skipped"] == 2 and a["tested"] == 0
          and a["unsupported"] == 1 and a["garbage"] == 1 and a["parsed"] == 4,
          f"got={a}")
    check("save/partial-identity",
          a["parsed"] == a["unique"] + a["unsupported"] + a["garbage"] + a["skipped"])

# ------------------------------------------- latency + egress (new) ---

def test_latency_aggregation():
    check("latency/empty-all-null",
          ld.aggregate_latency([]) == {"median": None, "p90": None,
                                       "min": None, "max": None, "n": 0},
          f"got={ld.aggregate_latency([])}")
    check("latency/single",
          ld.aggregate_latency([123]) == {"median": 123, "p90": 123,
                                          "min": 123, "max": 123, "n": 1})
    check("latency/odd-3",
          ld.aggregate_latency([300, 100, 200]) == {"median": 200, "p90": 300,
                                                    "min": 100, "max": 300, "n": 3},
          f"got={ld.aggregate_latency([300, 100, 200])}")
    check("latency/even-4-median-is-mean-of-middles",
          ld.aggregate_latency([100, 200, 300, 400]) == {"median": 250, "p90": 400,
                                                         "min": 100, "max": 400, "n": 4},
          f"got={ld.aggregate_latency([100, 200, 300, 400])}")
    check("latency/p90-nearest-rank-10",
          ld.aggregate_latency(list(range(100, 1100, 100)))["p90"] == 900,
          f"got={ld.aggregate_latency(list(range(100, 1100, 100)))}")

def test_egress_aggregation():
    samples = [
        {"hosting": False, "country": "US"},
        {"hosting": False, "country": "US"},
        {"hosting": True, "country": "NL"},
        {"hosting": False, "country": "JP"},
        {"hosting": None, "country": "US"},
        {"hosting": False, "country": ""},
    ]
    got = ld.aggregate_egress(samples)
    check("egress/counts",
          got["sampled"] == 6 and got["residential"] == 4 and got["hosting"] == 1,
          f"got={got}")
    check("egress/countries-ranked",
          got["countries"] == [["US", 3], ["JP", 1], ["NL", 1]], f"got={got}")
    check("egress/empty",
          ld.aggregate_egress([]) == {"sampled": 0, "residential": 0,
                                      "hosting": 0, "countries": []})

def _egress_subs(n_subs, n_alive_each):
    """Synthetic (subs, all_nodes, verdicts) for sample_egress tests."""
    uuid = "11111111-2222-3333-4444-555555555555"
    all_nodes, verdicts, subs = {}, {}, []
    for s in range(n_subs):
        skeys = []
        for i in range(n_alive_each):
            n = ld.parse_uri(f"vless://{uuid}@10.{s}.0.{i + 1}:443#s{s}n{i}")
            k = ld.node_key(n)
            all_nodes[k] = n
            skeys.append(k)
            verdicts[k] = {"node": n, "alive": True, "ms": 100, "curl_code": 0}
        subs.append(({"grade": "A", "score": 90}, f"https://x/s{s}.txt",
                     skeys, 0, 0, len(skeys), None))
    return subs, all_nodes, verdicts

def test_sample_egress_orchestration():
    subs, all_nodes, verdicts = _egress_subs(2, 7)
    # sub 0: 7 alive -> sample capped at 5, evenly spaced; add a dead node
    # that must never be sampled.
    dead = ld.parse_uri("vless://11111111-2222-3333-4444-555555555555@10.0.0.99:443#dead")
    dk = ld.node_key(dead)
    all_nodes[dk] = dead
    verdicts[dk] = {"node": dead, "alive": False, "ms": 8000, "curl_code": 0}
    subs[0][2].append(dk)
    # sub 1: trim to 2 alive nodes.
    for k in subs[1][2][2:]:
        del verdicts[k]
        del all_nodes[k]
    subs[1] = (subs[1][0], subs[1][1], subs[1][2][:2], 0, 0, 2, None)
    seen = []
    def fake_probe(nodes):
        seen.extend(nodes)
        out = []
        for n in nodes:
            octet = int(n["host"].rsplit(".", 1)[1])
            # the 10.1.0.2 node fails its ip-api query: not counted
            if n["host"] == "10.1.0.2":
                out.append({"node": n, "ok": False, "hosting": None,
                            "country": "", "as": "", "org": ""})
            else:
                out.append({"node": n, "ok": True,
                            "hosting": octet % 2 == 0,
                            "country": "US" if octet < 5 else "JP",
                            "as": "AS1", "org": "ISP"})
        return out
    old_probe = ld.probe_egress_batch
    ld.probe_egress_batch = fake_probe
    try:
        got = ld.sample_egress(subs, all_nodes, verdicts)
    finally:
        ld.probe_egress_batch = old_probe
    check("egress-orch/sampled-nodes-are-alive-only",
          len(seen) == 7 and all(n["host"] != "10.0.0.99" for n in seen),
          f"seen={[n['host'] for n in seen]}")
    a = got["https://x/s0.txt"]
    check("egress-orch/sub-a-5-sampled",
          a["sampled"] == 5 and a["residential"] + a["hosting"] == 5, f"got={a}")
    b = got["https://x/s1.txt"]
    check("egress-orch/failed-query-not-counted",
          b["sampled"] == 1 and b["residential"] + b["hosting"] == 1, f"got={b}")

def test_sample_egress_global_cap():
    # 40 subs x 5 alive = 200 candidates > 160 cap: per-sub sample shrinks
    # to 4, total exactly 160.
    subs, all_nodes, verdicts = _egress_subs(40, 5)
    seen = []
    old_probe = ld.probe_egress_batch
    ld.probe_egress_batch = lambda nodes: (seen.extend(nodes),
        [{"node": n, "ok": True, "hosting": False, "country": "US",
          "as": "AS1", "org": "ISP"} for n in nodes])[1]
    try:
        got = ld.sample_egress(subs, all_nodes, verdicts)
    finally:
        ld.probe_egress_batch = old_probe
    check("egress-cap/total-requests-capped-at-160", len(seen) == 160,
          f"seen={len(seen)}")
    check("egress-cap/per-sub-shrinks-to-4",
          all(v["sampled"] == 4 for v in got.values()), f"got={got}")

def test_egress_budget_constants():
    check("egress/budget-fits-inside-deadline",
          ld.EGRESS_MIN_REMAINING_S + ld.EGRESS_BUDGET_S
          <= ld.DEADLINE_MINUTES * 60,
          f"min_remaining={ld.EGRESS_MIN_REMAINING_S} budget={ld.EGRESS_BUDGET_S} "
          f"deadline={ld.DEADLINE_MINUTES}")
    check("egress/max-requests-160", ld.EGRESS_MAX_REQUESTS == 160,
          f"got={ld.EGRESS_MAX_REQUESTS}")
    check("egress/throttle-at-least-1.5s", ld.EGRESS_THROTTLE_S >= 1.5,
          f"got={ld.EGRESS_THROTTLE_S}")
    check("egress/sample-per-sub-5", ld.EGRESS_SAMPLE_PER_SUB == 5,
          f"got={ld.EGRESS_SAMPLE_PER_SUB}")
    check("egress/query-timeout-8", ld.EGRESS_TIMEOUT == 8,
          f"got={ld.EGRESS_TIMEOUT}")

def _run_sweep_latency_mocks(tmp):
    """3 subs: a (2 alive ms 100/300 + 1 dead ms 8000), b (1 alive ms 200),
    c (1 dead only). sample_egress is stubbed with canned egress."""
    q = {"ranking": [
        {"url": "https://x/a.txt", "grade": "A", "score": 90},
        {"url": "https://x/b.yaml", "grade": "B", "score": 70},
        {"url": "https://x/c.txt", "grade": "C", "score": 50},
    ]}
    qpath = os.path.join(tmp, "q.json")
    json.dump(q, open(qpath, "w"))
    texts = {
        "https://x/a.txt": (
            "vless://11111111-2222-3333-4444-555555555555@10.0.0.1:443#n1\n"
            "vless://22222222-2222-3333-4444-555555555555@10.0.0.2:443#n2\n"
            "vless://33333333-2222-3333-4444-555555555555@10.0.0.3:443#n3\n"
            "hysteria2://pass@10.0.0.9:443\n"
            "garbage line here\n"),
        "https://x/b.yaml": (
            "proxies:\n"
            "- {name: t, type: trojan, server: 10.0.0.4, port: 443, password: sekrit}\n"),
        "https://x/c.txt": (
            "vless://44444444-2222-3333-4444-555555555555@10.0.0.5:443#n5\n"),
    }
    ms = {"10.0.0.1": (True, 100), "10.0.0.2": (True, 300),
          "10.0.0.3": (False, 8000), "10.0.0.4": (True, 200),
          "10.0.0.5": (False, 8000)}
    old = (ld.QUALITY_JSON, ld.fetch, ld.test_batch, ld.DEADLINE_MINUTES,
           ld.sample_egress)
    ld.QUALITY_JSON, ld.DEADLINE_MINUTES = qpath, 60
    ld.fetch = lambda u: texts[u]
    ld.test_batch = lambda nodes: [{"node": n, "alive": ms[n["host"]][0],
                                    "ms": ms[n["host"]][1], "curl_code": 0}
                                   for n in nodes]
    # canned egress for a and b only; c gets the default empty egress.
    ld.sample_egress = lambda subs, all_nodes, verdicts: {
        "https://x/a.txt": {"sampled": 2, "residential": 2, "hosting": 0,
                            "countries": [["US", 2]]},
        "https://x/b.yaml": {"sampled": 1, "residential": 0, "hosting": 1,
                             "countries": [["NL", 1]]},
    }
    os.environ["OUT_JSON"] = os.path.join(tmp, "latest.json")
    os.environ["OUT_DATED"] = os.path.join(tmp, "dated.json")
    try:
        rc = ld.run_sweep()
        doc = json.load(open(os.path.join(tmp, "latest.json")))
    finally:
        (ld.QUALITY_JSON, ld.fetch, ld.test_batch, ld.DEADLINE_MINUTES,
         ld.sample_egress) = old
        os.environ.pop("OUT_JSON", None)
        os.environ.pop("OUT_DATED", None)
    return rc, doc

def test_save_latency_and_egress():
    with tempfile.TemporaryDirectory() as tmp:
        rc, doc = _run_sweep_latency_mocks(tmp)
    check("save-lat/status-ok", doc.get("status") == "ok" and rc == 0,
          f"status={doc.get('status')} rc={rc}")
    by_url = {r["url"]: r for r in doc["results"]}
    a, b, c = (by_url["https://x/a.txt"], by_url["https://x/b.yaml"],
               by_url["https://x/c.txt"])
    check("save-lat/sub-a-fields",
          a["parsed"] == 5 and a["unique"] == 3 and a["tested"] == 3
          and a["alive"] == 2 and a["unsupported"] == 1 and a["garbage"] == 1,
          f"got={a}")
    check("save-lat/sub-a-latency-alive-only",
          a["latency_ms"] == {"median": 200, "p90": 300, "min": 100,
                              "max": 300, "n": 2},
          f"got={a.get('latency_ms')}")
    check("save-lat/sub-a-egress",
          a["egress"] == {"sampled": 2, "residential": 2, "hosting": 0,
                          "countries": [["US", 2]]},
          f"got={a.get('egress')}")
    check("save-lat/sub-b-latency-single",
          b["latency_ms"] == {"median": 200, "p90": 200, "min": 200,
                              "max": 200, "n": 1},
          f"got={b.get('latency_ms')}")
    check("save-lat/sub-b-egress",
          b["egress"] == {"sampled": 1, "residential": 0, "hosting": 1,
                          "countries": [["NL", 1]]},
          f"got={b.get('egress')}")
    check("save-lat/sub-c-no-alive-latency-null",
          c["latency_ms"] == {"median": None, "p90": None, "min": None,
                              "max": None, "n": 0},
          f"got={c.get('latency_ms')}")
    check("save-lat/sub-c-no-alive-egress-empty",
          c["egress"] == {"sampled": 0, "residential": 0, "hosting": 0,
                          "countries": []},
          f"got={c.get('egress')}")
    for url, r in by_url.items():
        ident = (r["unique"] + r["unsupported"] + r["garbage"] + r["skipped"])
        check(f"save-lat/identity-{url.split('/')[-1]}", r["parsed"] == ident,
              f"parsed={r['parsed']} sum={ident} {r}")

# ------------------------------------------- alive-nodes export (new) ---

def test_alive_nodes_doc():
    uuid = "11111111-2222-3333-4444-555555555555"
    shared = ld.parse_uri(f"vless://{uuid}@10.9.0.1:443#shared")
    fast = ld.parse_uri("trojan://sekrit-pw@10.9.0.2:443#fast")
    ssnode = ld.parse_uri("ss://aes-256-gcm:ss-pw@10.9.0.3:8388#ss")
    dead = ld.parse_uri(f"vless://{uuid}@10.9.0.4:443#dead")
    rig = ld.parse_uri(f"vless://{uuid}@10.9.0.5:443#rig")
    noms = ld.parse_uri(f"vless://{uuid}@10.9.0.6:443#noms")
    nodes = [shared, fast, ssnode, dead, rig, noms]
    keys = {id(n): ld.node_key(n) for n in nodes}
    all_nodes = {keys[id(n)]: n for n in nodes}
    verdicts = {
        keys[id(shared)]: {"node": shared, "alive": True, "ms": 300},
        keys[id(fast)]: {"node": fast, "alive": True, "ms": 100},
        keys[id(ssnode)]: {"node": ssnode, "alive": True, "ms": 200},
        keys[id(dead)]: {"node": dead, "alive": False, "ms": 8000},
        keys[id(rig)]: {"node": rig, "alive": None, "reason": "rig_error"},
        keys[id(noms)]: {"node": noms, "alive": True},
    }
    # shared appears in both subs; src must be the first (ranking order).
    subs = [
        ({"grade": "A", "score": 90}, "https://x/a.txt",
         [keys[id(shared)], keys[id(ssnode)], keys[id(dead)],
          keys[id(rig)]], 0, 0, 4, None),
        ({"grade": "B", "score": 70}, "https://x/b.txt",
         [keys[id(shared)], keys[id(fast)], keys[id(noms)]], 0, 0, 3, None),
        ({"grade": "C", "score": 50}, "https://x/c.txt",
         [], 0, 0, 0, "fetch boom"),
    ]
    doc = ld.build_alive_nodes_doc(subs, all_nodes, verdicts, "2026-12-19",
                                   "2026-12-19T01:30:00+0800", "42-abcdef12",
                                   "partial", False)
    check("alive-doc/header-passthrough",
          doc["schema_version"] == 1 and doc["date"] == "2026-12-19"
          and doc["tested_at"] == "2026-12-19T01:30:00+0800"
          and doc["sweep_id"] == "42-abcdef12"
          and doc["status"] == "partial" and doc["complete"] is False,
          f"got={ {k: doc[k] for k in doc if k != 'nodes'} }")
    check("alive-doc/alive-only-count",
          doc["alive_count"] == 4 and len(doc["nodes"]) == 4,
          f"got={doc['alive_count']}")
    check("alive-doc/ms-ascending-noms-last",
          [e["ms"] for e in doc["nodes"]] == [100, 200, 300, None],
          f"got={[e['ms'] for e in doc['nodes']]}")
    check("alive-doc/proto-order",
          [e["proto"] for e in doc["nodes"]]
          == ["trojan", "ss", "vless", "vless"],
          f"got={[e['proto'] for e in doc['nodes']]}")
    expect_h = {hashlib.sha256(ld.node_key(n).encode("utf-8")).hexdigest()
                for n in (shared, fast, ssnode, noms)}
    check("alive-doc/hash-is-sha256-of-node-key",
          {e["h"] for e in doc["nodes"]} == expect_h
          and all(len(e["h"]) == 64 for e in doc["nodes"])
          and ld.node_key_hash(ld.node_key(shared))
          == hashlib.sha256(ld.node_key(shared).encode("utf-8")).hexdigest())
    by_h = {e["h"]: e for e in doc["nodes"]}
    shared_h = hashlib.sha256(ld.node_key(shared).encode("utf-8")).hexdigest()
    fast_h = hashlib.sha256(ld.node_key(fast).encode("utf-8")).hexdigest()
    check("alive-doc/src-first-subscription-wins",
          by_h[shared_h]["src"] == "https://x/a.txt"
          and by_h[fast_h]["src"] == "https://x/b.txt",
          f"shared={by_h[shared_h]} fast={by_h[fast_h]}")
    check("alive-doc/entry-keys-exact",
          all(set(e) == {"h", "ms", "proto", "src"} for e in doc["nodes"]),
          f"got={[sorted(e) for e in doc['nodes']]}")
    blob = json.dumps(doc)
    forbidden = ["10.9.0.1", "10.9.0.2", "10.9.0.3", uuid, "sekrit-pw",
                 "ss-pw", "aes-256-gcm", "password", "uuid", "host",
                 "8388"] + [ld.node_key(n) for n in nodes]
    leaked = [s for s in forbidden if s in blob]
    check("alive-doc/no-credentials-exported", not leaked,
          f"leaked={leaked}")

def _run_sweep_alive_mocks(tmp, deadline_minutes, include_error=False,
                           alive_override=False):
    """a: shared(300) + fast(100) + dead; b: shared again + trojan(200).
    Optionally a third sub whose fetch fails (demotes ok -> partial)."""
    uuid = "11111111-2222-3333-4444-555555555555"
    ranking = [{"url": "https://x/a.txt", "grade": "A", "score": 90},
               {"url": "https://x/b.txt", "grade": "B", "score": 70}]
    if include_error:
        ranking.append({"url": "https://x/err.txt", "grade": "C",
                        "score": 50})
    qpath = os.path.join(tmp, "q.json")
    json.dump({"ranking": ranking}, open(qpath, "w"))
    texts = {
        "https://x/a.txt": (
            f"vless://{uuid}@10.8.0.1:443#shared\n"
            f"vless://{uuid}@10.8.0.2:443#fast\n"
            f"vless://{uuid}@10.8.0.4:443#dead\n"),
        "https://x/b.txt": (
            f"vless://{uuid}@10.8.0.1:443#shared-again\n"
            "trojan://sekrit-pw@10.8.0.3:443#trojan\n"),
    }
    ms = {"10.8.0.1": (True, 300), "10.8.0.2": (True, 100),
          "10.8.0.3": (True, 200), "10.8.0.4": (False, 8000)}
    old = (ld.QUALITY_JSON, ld.fetch, ld.test_batch, ld.DEADLINE_MINUTES,
           ld.sample_egress)
    ld.QUALITY_JSON, ld.DEADLINE_MINUTES = qpath, deadline_minutes
    ld.fetch = lambda u: texts[u]
    ld.test_batch = lambda nodes: [{"node": n, "alive": ms[n["host"]][0],
                                    "ms": ms[n["host"]][1], "curl_code": 0}
                                   for n in nodes]
    ld.sample_egress = lambda subs, all_nodes, verdicts: {}
    os.environ["OUT_JSON"] = os.path.join(tmp, "latest.json")
    os.environ["OUT_DATED"] = os.path.join(tmp, "dated.json")
    alive_path = os.path.join(tmp, "alive-nodes-latest.json")
    if alive_override:
        alive_path = os.path.join(tmp, "custom", "alive.json")
        os.environ["OUT_ALIVE_JSON"] = alive_path
    try:
        rc = ld.run_sweep()
        doc = json.load(open(os.path.join(tmp, "latest.json")))
        alive_doc = json.load(open(alive_path))
    finally:
        (ld.QUALITY_JSON, ld.fetch, ld.test_batch, ld.DEADLINE_MINUTES,
         ld.sample_egress) = old
        for var in ("OUT_JSON", "OUT_DATED", "OUT_ALIVE_JSON"):
            os.environ.pop(var, None)
    return rc, doc, alive_doc

def test_alive_nodes_sweep_export():
    uuid = "11111111-2222-3333-4444-555555555555"
    with tempfile.TemporaryDirectory() as tmp:
        rc, doc, alive = _run_sweep_alive_mocks(tmp, 60)
    check("alive-sweep/complete-status-mirrors",
          rc == 0 and doc["status"] == "ok" and doc["complete"] is True
          and alive["status"] == "ok" and alive["complete"] is True
          and alive["date"] == doc["date"]
          and alive["tested_at"] == doc["tested_at"]
          and alive["sweep_id"] == doc["sweep_id"],
          f"doc={doc['status']}/{doc['complete']} "
          f"alive={alive['status']}/{alive['complete']}")
    check("alive-sweep/count-and-ms-order",
          alive["alive_count"] == 3
          and [e["ms"] for e in alive["nodes"]] == [100, 200, 300],
          f"got={alive['nodes']}")
    shared = ld.parse_uri(f"vless://{uuid}@10.8.0.1:443#shared")
    shared_h = hashlib.sha256(ld.node_key(shared).encode("utf-8")).hexdigest()
    by_h = {e["h"]: e for e in alive["nodes"]}
    check("alive-sweep/shared-node-once-src-first-sub",
          shared_h in by_h and by_h[shared_h]["src"] == "https://x/a.txt"
          and by_h[shared_h]["proto"] == "vless",
          f"got={by_h.get(shared_h)}")
    blob = json.dumps(alive)
    check("alive-sweep/no-credentials-exported",
          all(s not in blob for s in ("10.8.0.1", uuid, "sekrit-pw")),
          f"blob={blob[:200]}")
    # partial (deadline hit before any batch): file still written, empty,
    # status/complete mirror the liveness doc; OUT_ALIVE_JSON honored.
    with tempfile.TemporaryDirectory() as tmp:
        rc, doc, alive = _run_sweep_alive_mocks(tmp, 0, alive_override=True)
        default_written = os.path.exists(
            os.path.join(tmp, "alive-nodes-latest.json"))
    check("alive-sweep/partial-written-empty",
          rc == 0 and doc["status"] == "partial"
          and doc["complete"] is False
          and alive["status"] == "partial" and alive["complete"] is False
          and alive["alive_count"] == 0 and alive["nodes"] == [],
          f"alive={alive}")
    check("alive-sweep/out-alive-json-override",
          not default_written)
    # fetch error demotes ok -> partial in BOTH documents.
    with tempfile.TemporaryDirectory() as tmp:
        rc, doc, alive = _run_sweep_alive_mocks(tmp, 60, include_error=True)
    check("alive-sweep/fetch-error-demotion-mirrors",
          doc["status"] == "partial" and doc["complete"] is True
          and alive["status"] == "partial" and alive["complete"] is True
          and alive["alive_count"] == 3,
          f"doc={doc['status']}/{doc['complete']} "
          f"alive={alive['status']}/{alive['complete']}")

# ------------------------------------------------------------- constants ---

def test_constants_and_docstring():
    check("const/curl-timeout-8", ld.CURL_TIMEOUT == 8, f"got={ld.CURL_TIMEOUT}")
    check("const/deadline-60", ld.DEADLINE_MINUTES == 60,
          f"got={ld.DEADLINE_MINUTES}")
    check("const/batch-200", ld.BATCH == 200, f"got={ld.BATCH}")
    check("doc/up-to-200-nodes", "up to 200 nodes" in ld.__doc__
          and "up to 20 nodes" not in ld.__doc__)
    check("const/schema-version-1", ld.SCHEMA_VERSION == 1)

# ------------------------------------------------- supply-chain hardening ---

def test_build_cfg_listen_localhost():
    node = ld.parse_uri("vless://11111111-2222-3333-4444-555555555555@127.0.0.1:1#t")
    cfg = ld._build_cfg([(0, ld.BASE_PORT, node), (1, ld.BASE_PORT + 1, node)])
    check("hardening/build-cfg-listen-localhost",
          len(cfg["inbounds"]) == 2
          and all(i.get("listen") == "127.0.0.1" for i in cfg["inbounds"]),
          f"inbounds={cfg['inbounds']}")

def test_batch_cfg_not_in_workspace():
    src = open(os.path.join(HERE, "livetest_direct.py")).read()
    check("hardening/batch-cfg-not-in-workspace",
          'os.path.join(HERE, "batch-cfg.json")' not in src
          and 'os.path.join(HERE, "xray-stderr.log")' not in src
          and 'TemporaryDirectory(prefix="xray-cfg-")' in src)
    check("hardening/single-node-listen-localhost",
          src.count('"listen": "127.0.0.1"') == 2)
    gi = open(os.path.join(HERE, ".gitignore")).read()
    lines = [l for l in gi.splitlines() if l.strip() and not l.startswith("#")]
    check("hardening/gitignore-root-anchored",
          "/batch-cfg.json" in lines and "/xray-stderr.log" in lines
          and "/liveness-*.json" in lines
          and all(l.startswith("/") for l in lines))

def main():
    for fn in [test_ss_three_forms, test_vmess_fragment_urlsafe,
               test_uri_list_comment_first_line, test_txt_suffix_clash,
               test_singbox_json, test_clash_http_socks_anytls,
               test_unsupported_uri_counted, test_trojan_default_tls,
               test_allow_insecure_fingerprint_alpn, test_ss_plugin_unsupported,
               test_same_node_same_key_uri_yaml,
               test_dedup_reduction_synthetic_and_quality_json,
               test_dedup_real_residential_files, test_bad_outbound_isolated,
               test_xray_early_exit_is_rig_error,
               test_curl_code_recorded_and_fast_fail,
               test_xray_test_real_binary, test_save_accounting_complete,
               test_save_accounting_partial, test_latency_aggregation,
               test_egress_aggregation, test_sample_egress_orchestration,
               test_sample_egress_global_cap, test_egress_budget_constants,
               test_save_latency_and_egress, test_alive_nodes_doc,
               test_alive_nodes_sweep_export, test_constants_and_docstring,
               test_build_cfg_listen_localhost, test_batch_cfg_not_in_workspace]:
        try:
            fn()
        except Exception as e:
            import traceback
            FAIL.append(fn.__name__)
            print(f"FAIL {fn.__name__} raised {e!r}")
            traceback.print_exc()
    # tidy runtime artefacts the mocked batches wrote next to the script
    for f in ("batch-cfg.json", "xray-stderr.log"):
        p = os.path.join(HERE, f)
        if os.path.exists(p):
            os.remove(p)
    print(f"\n{len(PASS)} passed, {len(FAIL)} failed"
          + (f": {FAIL}" if FAIL else ""))
    return 1 if FAIL else 0

if __name__ == "__main__":
    sys.exit(main())
