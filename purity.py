#!/usr/bin/env python3
"""IP-purity scorer for V2Ray/Clash subscriptions (Phase 5, four-dimensional
selection: liveness + speed + residential + purity).

What it does: for every subscription in quality-screening-20261130.json
(the SAME 32-entry list livetest_direct.py uses -- never a hand-written
list), collect every unique PUBLIC IP that appears as a node host
(parse only -- no node dialing, no port probing), classify each IP via
ip-api.com/batch, and score the subscription.

Classification (per IP):
  clean   -- ip-api status=success AND hosting=false AND proxy=false
             AND (if DNSBL enabled) not listed on zen.spamhaus.org
  suspect -- hosting=true OR proxy=true OR listed on Spamhaus DNSBL
  unknown -- ip-api query failed / status != success, OR (DNSBL enabled
             and the DNSBL lookup itself errored/timed out: the DNSBL
             verdict is unknown, so the IP is not called clean).
  DNSBL detail: NXDOMAIN from zen.spamhaus.org means "not listed" (a
  definitive negative); only a lookup error/timeout yields unknown.
  DNSBL is OFF by default (--dnsbl to enable): it costs one DNS query
  per IP and must never block the run.

Score (per subscription):
  ip_purity_score = 100 * clean / (clean + suspect)
  (unknown is NOT in the denominator; clean + suspect == 0 -> score null)

CN rule: purity classifies EVERY public IP found in a subscription,
including Chinese IPs -- the panel's cc == "CN" skip rule applies to
egress-IP *sampling* (which IPs get to count as residential seeds), not
to purity classification. No egress sampling happens here, so no CN
skip is applied; if a future step samples egress IPs, the CN skip
must be re-applied there.

Free-tier / rate limits (hard constraints):
  ip-api.com free tier: 45 requests/minute, max 100 IPs per batch
  request. This script sends ONE request per batch of <= 100 IPs with
  >= IP_API_MIN_INTERVAL_S (1.4 s) between request starts -- about
  43 req/min max -- and retries 429/5xx twice with backoff. DNS
  resolution of hostnames uses the system resolver (CI DNS is real;
  the Muse sandbox DNS is fake, so local runs should pass --skip-dns
  and only IP literals are counted, with hostnames reported as
  skipped_hostnames).

Usage:
  python3 purity.py                        # CI: quality JSON in same dir
  python3 purity.py --skip-dns            # sandbox local run (fake DNS)
  python3 purity.py --dnsbl               # also check Spamhaus DNSBL
  python3 purity.py --liveness results/liveness-latest.json
                                           # sweep_id becomes purity-<liveness sweep_id>
  python3 purity.py mock --mock-file=mock.json --out-json=out.json
Needs: python3 only (stdlib). No xray, no pyyaml beyond livetest's
loader (which is reused for subscription parsing).

Output files (written on every save, including partial/error):
  purity-latest.json   - overwritten each run
  purity-YYYYMMDD.json - dated snapshot, date in Asia/Shanghai timezone
Override with env OUT_JSON / OUT_DATED.
sweep_id is "purity-<YYYYMMDD>" by default, or
"purity-<liveness sweep_id>" when --liveness is given (comment: the
liveness sweep id is the day's canonical run id; the date form is the
fallback when no liveness doc is read).
status: "ok" (complete), "partial" (any subscription fetch failed),
"error" (0 subscriptions processed, or the run raised).
"""
import ipaddress, json, os, socket, sys, time, urllib.error, urllib.request
from datetime import datetime
from zoneinfo import ZoneInfo

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import livetest_direct as ld

SCHEMA_VERSION = 1
QUALITY_JSON = os.path.join(HERE, "quality-screening-20261130.json")
IP_API_BATCH_URL = "http://ip-api.com/batch"
IP_API_FIELDS = "status,countryCode,isp,as,hosting,proxy,mobile,query"
IP_API_BATCH_SIZE = 100          # ip-api max per batch request
IP_API_MIN_INTERVAL_S = 1.4      # <= ~43 req/min, under the free 45/min cap
IP_API_TIMEOUT = 20
IP_API_RETRIES = 2               # retries on 429/5xx, then batch -> unknown
DNSBL_SUFFIX = "zen.spamhaus.org"
DEADLINE_MINUTES = int(os.environ.get("PURITY_DEADLINE_MINUTES", "50"))


def _sweep_tz():
    tzname = os.environ.get("TZ") or "Asia/Shanghai"
    try:
        return ZoneInfo(tzname)
    except Exception:
        return ZoneInfo("Asia/Shanghai")


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def is_public_ip(s):
    """True for a globally routable unicast IP literal (v4/v6)."""
    try:
        ip = ipaddress.ip_address(str(s).strip().strip("[]"))
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def resolve_host(host, skip_dns=False):
    """Hostname -> sorted list of unique public IP strings. IP literals
    pass through directly. With skip_dns=True (sandbox fake DNS) only
    literals are returned and hostnames resolve to []. Never raises."""
    host = (host or "").strip().strip("[]")
    if not host:
        return []
    if is_public_ip(host):
        return [str(ipaddress.ip_address(host))]
    if skip_dns:
        return []
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception:
        return []
    out = set()
    for _fam, _t, _p, _c, sockaddr in infos:
        ip = sockaddr[0]
        if is_public_ip(ip):
            out.add(str(ipaddress.ip_address(ip)))
    return sorted(out)


def collect_ips(url, skip_dns=False):
    """Parse one subscription (livetest's content-sniffed loader) and
    return (sorted unique public IPs, skipped_hostname_count). Parse
    only: no dialing, no port probing. Raises on fetch failure."""
    nodes, _u, _g = ld.load_nodes(url)
    ips, skipped = set(), 0
    for n in nodes:
        host = (n.get("host") or "").strip()
        if not host:
            continue
        if is_public_ip(host):
            ips.add(str(ipaddress.ip_address(host.strip("[]"))))
            continue
        got = resolve_host(host, skip_dns=skip_dns)
        if got:
            ips.update(got)
        else:
            skipped += 1
    return sorted(ips), skipped


def classify_ip(rec, dnsbl_listed=None):
    """One ip-api batch record -> clean / suspect / unknown.
    dnsbl_listed: True (listed -> suspect), False (not listed),
    None (DNSBL not checked, or lookup failed -> unknown)."""
    if not isinstance(rec, dict) or rec.get("status") != "success":
        return "unknown"
    if rec.get("hosting") is True or rec.get("proxy") is True:
        return "suspect"
    if dnsbl_listed is True:
        return "suspect"
    if dnsbl_listed is None and _dnsbl_enabled[0]:
        return "unknown"
    return "clean"


# Module-level flag so classify_ip knows whether a None DNSBL verdict
# means "not checked" (DNSBL off -> ignore) or "lookup failed"
# (DNSBL on -> unknown). Set by run_purity(); tests set it directly.
_dnsbl_enabled = [False]


def dnsbl_lookup(ip):
    """Spamhaus zen.spamhaus.org: True = listed (suspect), False = not
    listed (NXDOMAIN), None = lookup error/timeout (unknown). Never
    raises, never blocks the run (short socket timeout)."""
    try:
        rev = ".".join(reversed(str(ip).split(".")))
    except Exception:
        return None
    if ":" in str(ip):  # IPv6 DNSBL needs a nibble query; out of scope
        return None
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(5)
        ans = socket.gethostbyname(f"{rev}.{DNSBL_SUFFIX}")
        return ans.startswith("127.0.0.")
    except socket.gaierror:
        return False  # NXDOMAIN: not listed
    except Exception:
        return None
    finally:
        socket.setdefaulttimeout(old)


def purity_score(clean, suspect):
    """100 * clean / (clean + suspect); unknown is NOT in the
    denominator; clean + suspect == 0 -> None."""
    denom = clean + suspect
    if denom == 0:
        return None
    return round(100 * clean / denom, 2)


def panel_purity_fields(clean, suspect, unknown, score):
    """Panel-contract keys for one results[] entry.

    The panel (server fetchPurityDoc) validates purity-latest.json
    with a strict schema: a measured entry MUST carry clean /
    suspect / unknown / purity_score with purity_score a NUMBER,
    and an unclassifiable subscription MUST be an {url, error}
    entry (the panel clears its purity fields to NULL -> 未判定).
    An entry with purity_score null matches neither shape and
    would reject the WHOLE document, so:
    - score is None (clean + suspect == 0, nothing classifiable)
      -> only an "error" key; no panel measurement keys.
    - otherwise -> the four panel keys.
    """
    if score is None:
        return {"error": "no classifiable IPs (clean + suspect == 0)"}
    return {"clean": clean, "suspect": suspect, "unknown": unknown,
            "purity_score": score}


def query_ip_api_batch(ips, throttle):
    """POST one batch (<= 100 IPs) to ip-api.com/batch. Returns a list
    aligned with `ips` of record dicts (status != success records stay
    in place and classify as unknown). Retries 429/5xx twice with
    backoff; after that the whole batch is unknown. Throttle is a
    callable invoked before the request (rate limiting)."""
    payload = json.dumps([{"query": ip, "fields": IP_API_FIELDS}
                          for ip in ips]).encode()
    req = urllib.request.Request(IP_API_BATCH_URL, data=payload,
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "Mozilla/5.0"})
    last_err = ""
    for attempt in range(IP_API_RETRIES + 1):
        try:
            throttle()
            with urllib.request.urlopen(req, timeout=IP_API_TIMEOUT) as r:
                docs = json.loads(r.read().decode("utf-8", errors="ignore"))
            if isinstance(docs, list) and len(docs) == len(ips):
                return docs
            return [{"status": "fail", "query": ip, "message": "bad batch shape"}
                    for ip in ips]
        except urllib.error.HTTPError as e:
            last_err = f"http:{e.code}"
            if e.code not in (429, 500, 502, 503, 504) or attempt == IP_API_RETRIES:
                break
            time.sleep(5 * (attempt + 1))
        except Exception as e:
            last_err = str(e)[:80]
            if attempt == IP_API_RETRIES:
                break
            time.sleep(5 * (attempt + 1))
    return [{"status": "fail", "query": ip, "message": last_err} for ip in ips]


def run_purity(mock_file=None, skip_dns=False, dnsbl=False,
               liveness_path=None, out_json=None, out_dated=None):
    """Full run. mock_file: deterministic fake run for local acceptance
    (no network). Returns exit code 0 (ok/partial) or 1 (error)."""
    started_mono = time.monotonic()
    tz = _sweep_tz()
    cst = datetime.now(tz)
    cst_date = cst.strftime("%Y-%m-%d")
    latest_path = out_json or os.environ.get("OUT_JSON") or os.path.join(HERE, "purity-latest.json")
    dated_path = out_dated or os.environ.get("OUT_DATED") or os.path.join(HERE, f"purity-{cst.strftime('%Y%m%d')}.json")
    sweep_id = f"purity-{cst.strftime('%Y%m%d')}"
    _dnsbl_enabled[0] = bool(dnsbl)
    errors = []
    results = []
    last_ip_api_call = [0.0]

    def throttle():
        dt = time.monotonic() - last_ip_api_call[0]
        if dt < IP_API_MIN_INTERVAL_S:
            time.sleep(IP_API_MIN_INTERVAL_S - dt)
        last_ip_api_call[0] = time.monotonic()

    def save(status, complete):
        out = {"schema_version": SCHEMA_VERSION,
               "date": cst_date,
               "tested_at": _now_iso(),
               "sweep_id": sweep_id,
               "status": status,
               "complete": complete,
               "method": ("mock: deterministic fake ip-api records, no network" if mock_file else
                          "parse-only IP collection (no dialing/probing) + "
                          "ip-api.com/batch (<=100/batch, >=1.4s between requests, "
                          "free-tier 45/min) + optional Spamhaus zen DNSBL; "
                          "score=100*clean/(clean+suspect), unknown excluded"),
               "errors": errors,
               "results": results}
        for p in (latest_path, dated_path):
            with open(p, "w") as f:
                json.dump(out, f, ensure_ascii=False, indent=1)
        return out

    try:
        if liveness_path:
            try:
                doc = json.load(open(liveness_path)) if not liveness_path.startswith("http") else None
                if doc is None:
                    req = urllib.request.Request(liveness_path, headers={"User-Agent": "Mozilla/5.0"})
                    with urllib.request.urlopen(req, timeout=30) as r:
                        doc = json.loads(r.read().decode("utf-8", errors="ignore"))
                lsid = doc.get("sweep_id")
                if lsid:
                    sweep_id = f"purity-{lsid}"
            except Exception as e:
                print(f"liveness doc unreadable ({e}); keeping date-based sweep_id")

        if mock_file:
            mock = json.load(open(mock_file))
            if mock.get("sweep_id"):
                sweep_id = f"purity-{mock['sweep_id']}"
            for sub in mock.get("subs", []):
                url = sub["url"]
                if sub.get("fetch_error"):
                    errors.append({"url": url, "error": sub["fetch_error"]})
                    print(f"{url}: MOCK FETCH ERROR {sub['fetch_error']}")
                    continue
                clean = suspect = unknown = 0
                for rec in sub.get("ip_records", []):
                    v = classify_ip(rec, rec.get("dnsbl_listed"))
                    if v == "clean":
                        clean += 1
                    elif v == "suspect":
                        suspect += 1
                    else:
                        unknown += 1
                _score = purity_score(clean, suspect)
                results.append({"url": url, "grade": sub.get("grade"),
                                "score": sub.get("score"),
                                "ip_clean_count": clean,
                                "ip_suspect_count": suspect,
                                "ip_unknown_count": unknown,
                                "ip_total": clean + suspect + unknown,
                                "ip_purity_score": _score,
                                "ip_purity_at": _now_iso(),
                                **panel_purity_fields(clean, suspect,
                                                      unknown, _score)})
                print(f"{url}: clean {clean} suspect {suspect} unknown {unknown} "
                      f"score {purity_score(clean, suspect)}")
            status = "error" if not results else ("partial" if errors else "ok")
            save(status, status == "ok")
            print("saved", latest_path, "and", dated_path)
            return 0 if status != "error" else 1

        q = json.load(open(QUALITY_JSON))
        for entry in q["ranking"]:
            url = entry["url"]
            if time.monotonic() - started_mono >= DEADLINE_MINUTES * 60:
                print(f"deadline reached ({DEADLINE_MINUTES} min), stopping early")
                errors.append({"url": url, "error": "deadline: skipped remaining subscriptions"})
                break
            try:
                ips, skipped_hostnames = collect_ips(url, skip_dns=skip_dns)
            except Exception as e:
                errors.append({"url": url, "error": str(e)[:120]})
                print(f"{url}: FETCH ERROR {e}")
                continue
            clean = suspect = unknown = 0
            for j in range(0, len(ips), IP_API_BATCH_SIZE):
                batch = ips[j:j + IP_API_BATCH_SIZE]
                docs = query_ip_api_batch(batch, throttle)
                for ip, rec in zip(batch, docs):
                    listed = dnsbl_lookup(ip) if dnsbl else None
                    # classify_ip treats dnsbl None as unknown only when
                    # DNSBL is enabled (see _dnsbl_enabled); when it is
                    # off, None means "not checked" and is ignored.
                    v = classify_ip(rec, listed)
                    if v == "clean":
                        clean += 1
                    elif v == "suspect":
                        suspect += 1
                    else:
                        unknown += 1
            _score = purity_score(clean, suspect)
            results.append({"url": url, "grade": entry.get("grade"),
                            "score": entry.get("score"),
                            "ip_clean_count": clean,
                            "ip_suspect_count": suspect,
                            "ip_unknown_count": unknown,
                            "ip_total": clean + suspect + unknown,
                            "ip_skipped_hostnames": skipped_hostnames,
                            "ip_purity_score": _score,
                            "ip_purity_at": _now_iso(),
                            **panel_purity_fields(clean, suspect,
                                                  unknown, _score)})
            print(f"{url}: {len(ips)} ips -> clean {clean} suspect {suspect} "
                  f"unknown {unknown} score {purity_score(clean, suspect)}")
        if not results and not errors:
            save("error", False)
            print("no subscriptions processed")
            return 1
        status = "error" if (not results and errors) else ("partial" if errors else "ok")
        save(status, status == "ok")
        print("saved", latest_path, "and", dated_path)
        return 0 if status != "error" else 1
    except Exception as e:
        try:
            save("error", False)
        except Exception as e2:
            print(f"could not write error results: {e2}")
        print(f"purity run failed: {e}")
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
            print("usage: python3 purity.py mock --mock-file=mock.json [--out-json=out.json]")
            sys.exit(2)
        kw = {"mock_file": mf}
        if out:
            base = out[:-5] if out.endswith(".json") else out
            kw.update({"out_json": out, "out_dated": base + "-dated.json"})
        sys.exit(run_purity(**kw))
    kw = {"skip_dns": "--skip-dns" in args, "dnsbl": "--dnsbl" in args}
    for a in args:
        if a.startswith("--liveness="):
            kw["liveness_path"] = a.split("=", 1)[1]
    sys.exit(run_purity(**kw))
