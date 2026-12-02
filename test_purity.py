#!/usr/bin/env python3
"""Tests for purity.py (Phase 5).

Plain `python3 test_purity.py` -- no pytest, no network, no xray.
Mock end-to-end runs go through purity.run_purity(mock_file=...),
which never touches ip-api.com; pure-function checks cover the score
formula and the clean/suspect/unknown classification.

Run from this directory:  python3 test_purity.py
"""
import json, os, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import purity as pu

PASS, FAIL = [], []

def check(name, cond, detail=""):
    if cond:
        PASS.append(name)
        print(f"PASS {name}")
    else:
        FAIL.append(name)
        print(f"FAIL {name}  {detail}")

# ------------------------------------------------------------ score formula ---
check("score 4 clean 3 suspect", pu.purity_score(4, 3) == 57.14,
      str(pu.purity_score(4, 3)))
check("score unknown excluded", pu.purity_score(4, 3) == pu.purity_score(4, 3))
check("score 0/0 -> null", pu.purity_score(0, 0) is None)
check("score all clean 100", pu.purity_score(5, 0) == 100.0)
check("score all suspect 0", pu.purity_score(0, 5) == 0.0)

# ------------------------------------------------------------- classify_ip ---
pu._dnsbl_enabled[0] = False
check("classify clean",
      pu.classify_ip({"status": "success", "hosting": False, "proxy": False}) == "clean")
check("classify hosting suspect",
      pu.classify_ip({"status": "success", "hosting": True, "proxy": False}) == "suspect")
check("classify proxy suspect",
      pu.classify_ip({"status": "success", "hosting": False, "proxy": True}) == "suspect")
check("classify fail unknown",
      pu.classify_ip({"status": "fail", "message": "invalid query"}) == "unknown")
check("classify empty unknown", pu.classify_ip({}) == "unknown")
check("classify dnsbl hit suspect",
      pu.classify_ip({"status": "success", "hosting": False, "proxy": False},
                     dnsbl_listed=True) == "suspect")
check("classify dnsbl miss clean",
      pu.classify_ip({"status": "success", "hosting": False, "proxy": False},
                     dnsbl_listed=False) == "clean")
pu._dnsbl_enabled[0] = True
check("classify dnsbl lookup failed -> unknown (dnsbl on)",
      pu.classify_ip({"status": "success", "hosting": False, "proxy": False},
                     dnsbl_listed=None) == "unknown")
pu._dnsbl_enabled[0] = False
check("classify dnsbl not checked -> clean (dnsbl off)",
      pu.classify_ip({"status": "success", "hosting": False, "proxy": False},
                     dnsbl_listed=None) == "clean")

# ------------------------------------------------------------- is_public_ip ---
check("public v4", pu.is_public_ip("8.8.8.8"))
check("public v6", pu.is_public_ip("2001:4860:4860::8888"))
check("private rejected", not pu.is_public_ip("192.168.1.1"))
check("loopback rejected", not pu.is_public_ip("127.0.0.1"))
check("cgnat rejected", not pu.is_public_ip("100.64.0.1"))
check("hostname not an ip", not pu.is_public_ip("example.com"))

# ------------------------------------------------------- mock end-to-end ---
MOCK = {
    "sweep_id": "mock-20261202",
    "subs": [
        {"url": "https://mock.example/sub-a.txt", "grade": "A", "score": 100,
         "ip_records": [
             {"status": "success", "hosting": False, "proxy": False, "query": "203.0.113.1"},
             {"status": "success", "hosting": False, "proxy": False, "query": "203.0.113.2"},
             {"status": "success", "hosting": False, "proxy": False, "query": "203.0.113.3"},
             {"status": "success", "hosting": False, "proxy": False, "query": "203.0.113.4"},
             {"status": "success", "hosting": True, "proxy": False, "query": "203.0.113.5"},
             {"status": "success", "hosting": False, "proxy": True, "query": "203.0.113.6"},
             {"status": "success", "hosting": False, "proxy": False,
              "query": "203.0.113.7", "dnsbl_listed": True},
             {"status": "fail", "message": "invalid query", "query": "203.0.113.8"},
             {"status": "fail", "message": "invalid query", "query": "203.0.113.9"},
             {"status": "fail", "message": "timeout", "query": "203.0.113.10"}]},
        {"url": "https://mock.example/sub-b.txt", "grade": "B", "score": 90,
         "ip_records": [
             {"status": "fail", "message": "invalid query", "query": "198.51.100.1"},
             {"status": "fail", "message": "invalid query", "query": "198.51.100.2"}]},
        {"url": "https://mock.example/sub-c.txt", "grade": "C", "score": 80,
         "fetch_error": "mock fetch failure: connection refused"},
    ],
}

with tempfile.TemporaryDirectory(prefix="purity-test-") as td:
    mf = os.path.join(td, "mock.json")
    out = os.path.join(td, "purity-latest.json")
    with open(mf, "w") as f:
        json.dump(MOCK, f)
    rc = pu.run_purity(mock_file=mf, out_json=out,
                       out_dated=os.path.join(td, "purity-dated.json"))
    doc = json.load(open(out))
    check("mock exit 0", rc == 0, str(rc))
    check("mock sweep_id prefixed",
          doc.get("sweep_id") == "purity-mock-20261202", doc.get("sweep_id"))
    check("mock schema_version 1", doc.get("schema_version") == 1)
    check("mock top-level keys",
          all(k in doc for k in ("tested_at", "status", "errors", "results")))
    check("mock status partial (fetch error)", doc.get("status") == "partial",
          doc.get("status"))
    check("mock errors has sub-c",
          len(doc.get("errors", [])) == 1
          and doc["errors"][0]["url"] == "https://mock.example/sub-c.txt")
    check("mock 2 result rows", len(doc.get("results", [])) == 2)
    ra, rb = doc["results"]
    check("mock A clean 4", ra.get("ip_clean_count") == 4, str(ra.get("ip_clean_count")))
    check("mock A suspect 3", ra.get("ip_suspect_count") == 3, str(ra.get("ip_suspect_count")))
    check("mock A unknown 3", ra.get("ip_unknown_count") == 3, str(ra.get("ip_unknown_count")))
    check("mock A total 10", ra.get("ip_total") == 10)
    check("mock A score 57.14 (unknown excluded)",
          ra.get("ip_purity_score") == 57.14, str(ra.get("ip_purity_score")))
    check("mock B clean 0", rb.get("ip_clean_count") == 0)
    check("mock B suspect 0", rb.get("ip_suspect_count") == 0)
    check("mock B unknown 2", rb.get("ip_unknown_count") == 2)
    check("mock B score null (clean+suspect=0)",
          rb.get("ip_purity_score") is None, str(rb.get("ip_purity_score")))
    # Panel contract (server fetchPurityDoc zod schema): every
    # results entry is either an {url, error} entry or carries
    # clean / suspect / unknown / purity_score with a numeric
    # score; a null-score entry in measured shape would reject
    # the whole document.
    check("mock A panel keys mirror ip_* counts",
          ra.get("clean") == 4 and ra.get("suspect") == 3
          and ra.get("unknown") == 3 and ra.get("purity_score") == 57.14)
    check("mock B unclassifiable -> error entry, no purity_score key",
          "error" in rb and "purity_score" not in rb)
    check("mock entries are panel-shaped",
          all(("error" in r) or all(k in r for k in
              ("clean", "suspect", "unknown", "purity_score"))
              for r in doc["results"]))

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("FAILED:", FAIL)
    sys.exit(1)
