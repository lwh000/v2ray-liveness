#!/usr/bin/env python3
"""Edgetunnel 面板每日优选 IP 优化(2026-12-31 落地)。

候选 = 面板现有 ADD.txt + LancelotRar/best-cf-ips top50 + CF 官方
IPv4 段采样,全部过滤到官方段内。用户家里宽带联通、手机电信
(2026-12-31 确认;此前浙江联通+杭州电信口径筛出的 IP 用户联通
直连全红)。Globalping 联通探针(ASN4837,浙江无联通探针,用
city 过滤实测 422,只用 ASN 过滤,城市由 Globalping 分配)TCP 443 全测 -> 杭州电信(ASN4134)
复核双通 -> 按联通延迟优先取前 15 写回面板 KV(youxuan)的
ADD.txt。只写 ADD.txt,不动 config.json/HOSTS/UUID。探针非用户
家宽实测,最终以用户直连测速为准。

护栏:
- 双通不足 10 个或联通探针错误率 >30%:不写回,保留上一版,exit 0。
- 双通 10-14 个:用联通单通最快者补齐 15,摘要中标注。
- 写回后回读 ADD.txt 并拉 edge 订阅验证 15 vless+UR,异常自动回滚
  旧 ADD.txt 并 exit 1。
- Globalping tests 自限 220/轮(无 token 限额 250/小时/IP)。
- 命名空间 id:优先 env EDT_KV_NAMESPACE_ID,否则用 CF API 按标题
  youxuan 发现(旧 KV_NAMESPACE_ID secret 指向已删 namespace,不用)。
"""
import ipaddress
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

GLOBALPING_URL = "https://api.globalping.io/v1/measurements"
PUBLIC_TOP50_URL = ("https://raw.githubusercontent.com/LancelotRar/"
                    "best-cf-ips/main/best-cf-ip-scanned-top50.txt")
CF_IPS_V4_URL = "https://www.cloudflare.com/ips-v4"
EDGE_SUB_URL = "https://edge.museai.ccwu.cc/sub"
KV_TITLE = "youxuan"
TARGET = 15
MIN_BOTH = 10
MAX_TESTS = 220
OFFICIAL_SAMPLE = 60
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# 注意:city+asn 组合过滤实测 422 no_probes_found(2026-12-31,探针
#  churn/IPv4 可用性),只用 country+asn,探针城市由 Globalping 分配
# (实测分到西安 ASN4837)。浙江无联通探针。
UNICOM_LOCS = [{"country": "CN", "asn": 4837}]
TELECOM_LOCS = [{"country": "CN", "city": "Hangzhou", "asn": 4134}]

PREV_POOL = ['104.16.192.199', '104.17.128.148', '104.17.139.17', '104.17.142.247', '104.17.145.228', '104.17.158.158', '104.17.188.128', '104.18.124.205', '104.18.185.138', '104.18.223.142', '104.19.2.249', '104.19.203.228', '104.19.212.231', '104.19.43.206', '104.19.9.123', '104.21.70.5', '104.24.11.114', '104.24.56.98', '104.25.225.156', '104.25.244.61', '104.27.113.188', '108.162.198.200', '162.159.14.206', '162.159.194.187', '162.159.3.241', '162.159.33.145', '172.65.135.203']  # 2026-12-31 前候选池
tests_used = 0
probe_cities = set()


def http(method, url, body=None, headers=None, timeout=30):
    req = urllib.request.Request(url, data=body, method=method,
                                 headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()


def fetch_text(url, timeout=30):
    _, data = http("GET", url, headers={"User-Agent": "edt-ip-optimize/1.0"},
                   timeout=timeout)
    return data.decode("utf-8", "replace")


# ---------- Cloudflare KV ----------
def cf_headers():
    token = os.environ.get("CF_API_TOKEN", "")
    if not token:
        raise RuntimeError("CF_API_TOKEN env missing")
    return {"Authorization": f"Bearer {token}",
            "User-Agent": "edt-ip-optimize/1.0"}


def kv_namespace_id(account_id):
    ns = os.environ.get("EDT_KV_NAMESPACE_ID", "").strip()
    if ns:
        return ns
    url = (f"https://api.cloudflare.com/client/v4/accounts/{account_id}"
           "/storage/kv/namespaces?per_page=100")
    _, data = http("GET", url, headers=cf_headers())
    d = json.loads(data)
    if not d.get("success"):
        raise RuntimeError(f"list KV namespaces failed: {d.get('errors')}")
    for n in d.get("result", []):
        if n.get("title") == KV_TITLE:
            return n["id"]
    raise RuntimeError(f"KV namespace titled {KV_TITLE} not found")


def kv_get(account_id, ns_id, key):
    url = (f"https://api.cloudflare.com/client/v4/accounts/{account_id}"
           f"/storage/kv/namespaces/{ns_id}/values/{key}")
    _, data = http("GET", url, headers=cf_headers())
    return data.decode("utf-8", "replace")


def kv_put(account_id, ns_id, key, value):
    url = (f"https://api.cloudflare.com/client/v4/accounts/{account_id}"
           f"/storage/kv/namespaces/{ns_id}/values/{key}")
    headers = dict(cf_headers(), **{"Content-Type": "text/plain"})
    _, data = http("PUT", url, body=value.encode(), headers=headers)
    d = json.loads(data)
    if not d.get("success"):
        raise RuntimeError(f"KV PUT {key} failed: {d.get('errors')}")


# ---------- 候选 ----------
def parse_ips(text):
    out, seen = [], set()
    for m in IP_RE.findall(text or ""):
        try:
            ip = str(ipaddress.IPv4Address(m))
        except ValueError:
            continue
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def official_networks():
    nets = []
    for line in fetch_text(CF_IPS_V4_URL).splitlines():
        line = line.strip()
        if line:
            nets.append(ipaddress.IPv4Network(line))
    if not nets:
        raise RuntimeError("empty CF official ranges")
    return nets


def in_official(ip, nets):
    addr = ipaddress.IPv4Address(ip)
    return any(addr in n for n in nets)


def sample_official(nets, count):
    # 按日期播种:同一天重跑候选一致,跨天轮换探索
    rng = random.Random(datetime.now(timezone.utc).strftime("%Y%m%d"))
    per = max(1, count // len(nets))
    out = []
    for net in nets:
        hosts = net.num_addresses
        for _ in range(per):
            offset = rng.randrange(1, max(2, hosts - 1))
            out.append(str(net.network_address + offset))
    rng.shuffle(out)
    return out[:count]


# ---------- Globalping ----------
def gp_measure(ip, locations, rotate=0):
    """TCP 443 ping,返回 (reachable, avg_ms, error)。"""
    global tests_used
    headers = {"Content-Type": "application/json",
               "User-Agent": "edt-ip-optimize/1.0"}
    token = os.environ.get("GLOBALPING_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    order = [locations[rotate % len(locations)]] + \
            [l for l in locations if l is not locations[rotate % len(locations)]]
    last_err = None
    for loc in order[:2]:  # 主探针+一个备用,省 tests 预算
        if tests_used >= MAX_TESTS:
            return False, None, "test budget exhausted"
        body = {"type": "ping", "target": ip,
                "locations": [dict(loc, limit=1)],
                "measurementOptions": {"protocol": "TCP", "port": 443,
                                       "packets": 3}}
        try:
            tests_used += 1
            _, data = http("POST", GLOBALPING_URL,
                           body=json.dumps(body).encode(), headers=headers,
                           timeout=60)
            mid = json.loads(data)["id"]
            m = None
            for _ in range(45):
                time.sleep(2)
                _, data = http("GET", f"{GLOBALPING_URL}/{mid}",
                               headers=headers, timeout=60)
                m = json.loads(data)
                if m.get("status") != "in-progress":
                    break
            results = (m or {}).get("results") or []
            if not results:
                last_err = "no probe results"
                continue
            st = (results[0].get("result") or {}).get("stats") or {}
            if st.get("loss") is None:
                last_err = "no loss stats"
                continue
            city = (results[0].get("probe") or {}).get("city")
            if city:
                probe_cities.add(city)
            return st["loss"] < 100, st.get("avg"), None
        except urllib.error.HTTPError as e:
            last_err = f"HTTP {e.code}"
            if e.code == 429:
                return False, None, "rate limited (429)"
            continue
        except Exception as e:  # noqa: BLE001
            last_err = f"{type(e).__name__}: {e}"[:120]
            continue
    return False, None, last_err


def probe_all(ips, locations):
    results = {}
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(gp_measure, ip, locations, i): ip
                for i, ip in enumerate(ips)}
        for f in as_completed(futs):
            results[futs[f]] = f.result()
    return results


# ---------- 主流程 ----------
def verify_subscription():
    for attempt in range(3):
        try:
            text = fetch_text(EDGE_SUB_URL, timeout=30)
            vless = len(re.findall(r"type:\s*vless", text))
            ur = 1 if "UR" in text else 0
            if vless == TARGET and ur:
                return True, vless, ur
            last = (vless, ur)
        except Exception as e:  # noqa: BLE001
            last = f"{type(e).__name__}: {e}"[:120]
        time.sleep(10)
    return False, last, None


def write_summary(summary):
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        lines = ["## Edgetunnel 优选 IP 每日优化", "",
                 f"- 结果: {summary['result']}",
                 f"- 候选 {summary['candidates']} / 联通可达 "
                 f"{summary['unicom_reachable']} / 双通 {summary['both']} / "
                 f"探针 tests {summary['tests_used']}", ""]
        if summary.get("selected"):
            lines += ["| IP | 来源 | 联通ms | 电信ms | 平均ms |",
                      "|---|---|---|---|---|"]
            for s in summary["selected"]:
                lines.append(f"| {s['ip']} | {s['source']} | "
                             f"{s['unicom_ms']} | {s['telecom_ms']} | "
                             f"{s['avg_ms']} |")
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")


def main():
    account_id = os.environ.get("CF_ACCOUNT_ID", "").strip()
    if not account_id:
        raise RuntimeError("CF_ACCOUNT_ID env missing")
    ns_id = kv_namespace_id(account_id)
    old_add = kv_get(account_id, ns_id, "ADD.txt")
    current = parse_ips(old_add)

    nets = official_networks()
    sources = {}
    for ip in current:
        sources.setdefault(ip, "current")
    try:
        for ip in parse_ips(fetch_text(PUBLIC_TOP50_URL))[:50]:
            sources.setdefault(ip, "public-top50")
    except Exception as e:  # noqa: BLE001
        print(f"public source fetch failed, continue: {e}", file=sys.stderr)
    for ip in PREV_POOL:
        sources.setdefault(ip, "prev-pool")
    for ip in sample_official(nets, OFFICIAL_SAMPLE):
        sources.setdefault(ip, "official-sample")
    candidates = [ip for ip in sources if in_official(ip, nets)]
    dropped = len(sources) - len(candidates)
    print(f"candidates={len(candidates)} dropped_non_official={dropped} "
          f"current={len(current)}")

    unicom = probe_all(candidates, UNICOM_LOCS)
    unicom_ok = {ip: ms for ip, (ok, ms, err) in unicom.items() if ok}
    unicom_err = sum(1 for ok, ms, err in unicom.values() if err)
    print(f"unicom reachable={len(unicom_ok)} errors={unicom_err}")

    summary = {"candidates": len(candidates),
               "unicom_reachable": len(unicom_ok),
               "unicom_errors": unicom_err, "both": 0,
               "tests_used": tests_used, "selected": []}
    if candidates and unicom_err / len(candidates) > 0.30:
        summary["result"] = "skipped: unicom probe error ratio >30%, kept previous"
        write_summary(summary)
        return 0

    # 电信复核:联通可达按延迟升序,受剩余预算封顶
    ranked_unicom = sorted(unicom_ok, key=lambda ip: unicom_ok[ip] or 9999)
    budget_left = MAX_TESTS - tests_used
    telecom = probe_all(ranked_unicom[:budget_left], TELECOM_LOCS)
    both = []
    for ip, (ok, ms, err) in telecom.items():
        if ok:
            m_ms = unicom_ok[ip] or 9999
            t_ms = ms or 9999
            both.append({"ip": ip, "source": sources[ip],
                         "unicom_ms": round(m_ms, 1),
                         "telecom_ms": round(t_ms, 1),
                         "avg_ms": round((m_ms + t_ms) / 2, 1)})
    both.sort(key=lambda s: s["unicom_ms"])
    summary["both"] = len(both)
    summary["probe_cities"] = sorted(probe_cities)
    summary["tests_used"] = tests_used
    print(f"both reachable={len(both)} tests_used={tests_used}")

    if len(both) < MIN_BOTH:
        summary["result"] = (f"skipped: both={len(both)} < {MIN_BOTH}, "
                             "kept previous ADD.txt")
        write_summary(summary)
        return 0

    selected = both[:TARGET]
    if len(selected) < TARGET:
        chosen = {s["ip"] for s in selected}
        for ip in ranked_unicom:
            if len(selected) >= TARGET:
                break
            if ip not in chosen:
                selected.append({"ip": ip, "source": sources[ip] + "+unicom-only",
                                 "unicom_ms": round(unicom_ok[ip] or 9999, 1),
                                 "telecom_ms": None,
                                 "avg_ms": round(unicom_ok[ip] or 9999, 1)})
    summary["selected"] = selected

    new_add = "\n".join(f"{s['ip']}:443#优选{i + 1:02d}"
                        for i, s in enumerate(selected)) + "\n"
    if new_add.strip() == old_add.strip():
        summary["result"] = "unchanged: selected equals current ADD.txt"
        write_summary(summary)
        return 0

    kv_put(account_id, ns_id, "ADD.txt", new_add)
    readback = kv_get(account_id, ns_id, "ADD.txt")
    ok, vless, ur = verify_subscription()
    if readback.strip() != new_add.strip() or not ok:
        kv_put(account_id, ns_id, "ADD.txt", old_add)
        summary["result"] = (f"rolled back: readback_match="
                             f"{readback.strip() == new_add.strip()} "
                             f"sub_vless={vless} sub_ur={ur}")
        write_summary(summary)
        return 1
    summary["result"] = (f"updated ADD.txt ({TARGET} IPs), subscription "
                         f"verified vless={vless} UR={ur}")
    write_summary(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
