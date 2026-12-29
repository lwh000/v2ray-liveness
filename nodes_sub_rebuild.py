#!/usr/bin/env python3
# CI 移植版(2026-12-30):源头是沙箱 ~/workspace/nodes-sub/rebuild.py,
# 本文件是其整份拷贝 + CI 适配(环境变量密钥/本地 results/KV 死名单),
# 改选择逻辑先改源头再同步本文件,勿只改一边。适配点搜 "CI 适配"。
"""精选节点订阅重建:从 v2ray-liveness 的订阅级指标里挑最好的源,
抓源原文解析、过滤、去重、限额,生成三格式订阅文件。

输出(~/workspace/nodes-sub/out/):
  clash.yaml   Clash/mihomo(ClashBox、Karing)
  sub.txt      base64 URI 列表(小火箭 Shadowrocket、Karing)
  qx.txt       Quantumult X server 行(纯行,无 [server_local] 头,
               可直接作 server_remote 订阅/snippet)
  summary.json 本次重建汇总(无节点凭据)

两种模式:
  alive        alive-nodes-latest.json 拉到且新鲜(date 为今天/昨天,
               Asia/Shanghai)时:只留 sha256(node_key) 命中的实测活节点,
               按 ms 升序、单源上限内截断到总数上限。
  subscription 拉不到/过期/结构不对时降级:只按订阅级指标选源,
               节点按地区均衡 + 源排名贪心选取。summary 里注明模式与原因。

解析器复用 ci-repo/livetest_direct.py 的 load_nodes / node_key,不复制逻辑。
沙箱 DNS 是假的:本脚本绝不做逐节点 TCP 探测,只抓订阅原文。

发布(可插拔):private/publish.json 存在时按其中字段 PUT 到 Cloudflare KV,
否则只写本地 out/ 并在 summary 注明未发布。已对齐托管那路的 schema:
  {
    "account_id": "<Cloudflare account id>",
    "kv_namespace_id": "<KV namespace id>",
    "keys": {"clash": "clash", "sub": "sub", "qx": "qx"},
    "connector": "custom.cloudflare",   // 凭据走连接器 surrogate,不落盘
    "host": "<订阅域名>", "worker": "<Worker 名>"   // 本脚本不用,仅记录
  }
也兼容带 "kv_api_token" 的直连写法(kv_account_id + kv_api_token +
keys 以文件名为键)。private/ 目录 0700,publish.json 应 0600;
token 不进 summary/日志。

健壮性:全部内容先在内存构建并回读校验(yaml 可 load、base64 可解、
圈X行格式),节点数 >= MIN_NODES 才用临时文件 + os.replace 替换 out/ 上一版;
任何异常都不覆盖上一版,summary 只打到 stdout 并以非零码退出。
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

# ---------------------------------------------------------------------------
# 参数(全部进 summary.json 的 params)
# ---------------------------------------------------------------------------
BASE = os.path.dirname(os.path.abspath(__file__))
# CI 适配:路径全部可由环境变量覆盖;CI 里脚本与 livetest_direct.py 同目录,
# private/out 放 runner 临时目录,不进仓库。
OUT_DIR = os.environ.get("NODES_SUB_OUT_DIR") or os.path.join(BASE, "out")
PRIVATE_DIR = os.environ.get("NODES_SUB_PRIVATE_DIR") or os.path.join(
    BASE, "private")
PARSER_DIR = os.environ.get("NODES_SUB_PARSER_DIR") or (
    BASE if os.path.exists(os.path.join(BASE, "livetest_direct.py"))
    else os.path.expanduser(
        "~/workspace/goals/v2ray-clash-subscription-page/ci-repo"))
RESULTS_DIR = os.environ.get("RESULTS_DIR")  # CI 适配:本地 results/ 优先
RESULTS_BASE = "https://cdn.jsdelivr.net/gh/lwh000/v2ray-liveness@main/results"
LIVENESS_URL = RESULTS_BASE + "/liveness-latest.json"
SPEED_URL = RESULTS_BASE + "/speed-latest.json"
PURITY_URL = RESULTS_BASE + "/purity-latest.json"
ALIVE_NODES_URL = RESULTS_BASE + "/alive-nodes-latest.json"

TOP_SOURCES = 29         # alive 模式抓全部有活节点的源(分散版须扩大源池)
MAX_SOURCE_ATTEMPTS = 32  # 最多尝试抓几条候选源
MIN_SOURCE_ALIVE = 20    # 源本身 alive 数下限
MIN_SOURCE_ALIVE_RATE = 0.30
RELAXED_ALIVE_RATE = 0.15  # 达标源不足 TOP_SOURCES 时放宽到此值
DUP_SOURCE_OVERLAP = 0.90  # 与已选源节点集重叠率 > 此值视为同一源的镜像,跳过
PER_SOURCE_CAP = 16      # 单源节点硬上限(分散版,防单源主导)
TOTAL_CAP = 60           # 总节点上限(2026-12-21 紧急恢复 60 个分散版)
# 校准规则(2026-12-19 用户 Karing 实测第一版 16/60):活的 13 vmess
# tcp+tls(同一 provider 批次)+2 vless reality+1 ss;ss 22/23、trojan 6/6、
# ws 9/9 近乎全灭。选节点以协议/传输分层为主:vmess tcp+tls > vless
# reality > vless tcp+tls;ss/trojan/ws 只留探针名额探测恢复,其余名额
# 全给优选协议。批次上限防单点全灭。优选池不够时逐级放宽(地区软上限
# ->单源->探针->批次)用次优补齐,放宽次数进 counters。
# 2026-12-20 改版:探针名额清零(ss/trojan/ws 两轮全死,不再进 30 个;
# 代码保留,配额改回正数即可恢复探针)
PROBE_CAPS = {"ss": 6, "trojan": 6, "ws": 6}  # 多样性名额(按类别,硬上限)
# 第二轮校准(2026-12-19 18:25 复测约 23/60):未知-vmess 11 个全灭,
# 核对为同一批次(端口 1270/11371 与活批次相同,但 SNI 是 IP 本身、无
# 域名 SNI)——SNI=IP 的 vmess/vless tcp+tls 在用户网络下全死,改为硬
# 要求域名 SNI 直接剔除(不占探针名额);新加坡/韩国 vmess 活了,证明
# 近地区死因是协议不是地区;reality 约一半活(cloudflare.com 家族内
# IP 级封锁);ss/trojan/ws 探针全死符合预期,探针机制保留。未知地区
# 上限 12->3;SNI 家族/端口+协议上限 20->25 给活批次更多名额(防单点
# 全灭底线仍在:单家族最多占 25/60)。
# 2026-12-21 紧急校准:30 个纯优选版在用户 Karing 全灭,构成只有
# xmfhlpy.com 家族 18 + cloudflare.com reality 12,单点全灭真实发生。
# 恢复 60 个并强制分散:任何 SNI 家族 <=8、端口+协议 <=10;xmfhlpy /
# cloudflare 不清零但降权且同样 <=8。协议重新放开,多样性本身作探针:
# vmess tcp+tls 18 + reality 14 + vless tcp+tls 10 为主,trojan/ss/ws
# 各恢复真实名额 6。用户反馈死的 server:port 进 private/
# dead-exclusions.json,保留 14 天后自动过期。
SNI_FAMILY_CAP = 8       # 同一 servername/SNI 家族硬上限(任何家族)
SNI_FAMILY_CAPS = {"xmfhlpy.com": 8, "cloudflare.com": 8}
DOWNWEIGHT_FAMILIES = {"xmfhlpy.com", "cloudflare.com"}
PORT_PROTO_CAP = 10      # 同一端口+协议硬上限
TIER_TARGETS = {0: 18, 1: 14, 2: 10}
CATEGORY_TARGETS = {"ss": 6, "trojan": 6, "ws": 6}
DEAD_EXCLUSIONS_PATH = os.path.join(PRIVATE_DIR, "dead-exclusions.json")
DEAD_EXCLUSION_RETENTION_DAYS = 14
REALITY_GOOD_REGIONS = {"台湾", "德国", "法国", "荷兰", "英国", "瑞士",
                        "瑞典", "芬兰", "西班牙", "意大利", "比利时",
                        "波兰", "奥地利", "捷克", "乌克兰", "挪威",
                        "丹麦", "匈牙利", "希腊", "葡萄牙", "保加利亚",
                        "冰岛", "卢森堡"}
REALITY_BAD_REGIONS = {"香港", "新加坡", "美国", "澳大利亚", "爱尔兰",
                       "罗马尼亚"}
CALIBRATION_NOTE = ("2026-12-19 Karing 校准两轮(16/60->约23/60);"
                    "2026-12-20 的 30 个纯优选版于 2026-12-21 在用户 "
                    "Karing 全灭(xmfhlpy 18+cloudflare reality 12 "
                    "两家族单点全灭);紧急恢复 60 个分散版:任何 SNI "
                    "家族<=8、端口+协议<=10,两大家族降权,vmess "
                    "tcp+tls 18+reality 14+vless tcp+tls 10 为主,"
                    "trojan/ss/ws 各<=6,域名 SNI 硬要求保留,alive "
                    "模式保留,死 server:port 排除名单保留 14 天;"
                    "2026-12-22 多运营商共识版 18 个用户杭州实活 5 个"
                    "(4 vless+1 vmess,366-1961ms),问题转为延迟太高:"
                    "终选以浙江移动探针 TCP 延迟为第一权重(50ms "
                    "分桶内 reality 优先),CI 延迟只作参考;候选预选"
                    "近地区优先、CI>1500ms 降权")
MIN_NODES = 10           # 低于此数不覆盖上一版
# 中国 TCP 可达过滤(2026-12-21 回测后新增,默认关,--china-filter 开):
# CI 美国测活证明不了用户杭州能连(12-21 上午 30 个全灭、下午 60 个
# 只活 2 个)。Globalping 杭州探针 TCP ping 回测:上午全灭 30 个
# 0/30 可达,下午 60 个 9/60 可达(用户实活 2 个,TCP 可达!=协议能用,
# 但能剔掉绝大多数死节点)。无认证限额 250 tests/小时/IP
# (1 test=1 探针测 1 目标),故候选 240 x 1 探针封顶;有
# GLOBALPING_TOKEN 环境变量时按认证限额 500 放宽到 480。
# 探测大面积失败或可达数低于下限时整轮中止、保留上一版不发布。
CHINA_FILTER_CANDIDATES = 900
CHINA_FILTER_PROBES = 1
CHINA_MIN_REACHABLE = 15
CHINA_MAX_ERROR_RATIO = 0.20
GLOBALPING_URL = "https://api.globalping.io/v1/measurements"
# 多运营商共识(2026-12-21 晚:杭州阿里云+电信双过滤版 12 个用户实活
# 仅 2 个,探针运营商与用户家宽不一致是主要嫌疑)。2026-12-21 查证
# Globalping 探针清单 + 实测定向:浙江移动湖州/嘉兴(ASN 56041,
# eyeball)可用,宁波移动在清单内但无 IPv4 探针可用(422
# no_probes_found);杭州电信骨干 Chinanet Backbone(ASN 4134)、
# 杭州阿里云(ASN 37963,机房)可用;浙江联通无探针。入选要求至少
# 2 个不同运营商 TCP 可达 + TLS 二段通过。额度按滚动 1 小时自限
# 240 tests(无 token)/480(有 token),分批连夜跑,结果缓存 6 小时
# 供中断续跑;幸存者不足目标时扩测救援(电信测移动失败者、阿里云
# 复核电信幸存者,凑电信+阿里云共识)。
CHINA_OPERATORS = [
    {"id": "zhejiang-mobile", "label": "浙江移动",
     "locations": [{"country": "CN", "city": "Huzhou", "asn": 56041},
                   {"country": "CN", "city": "Jiaxing", "asn": 56041}]},
    {"id": "hangzhou-telecom", "label": "杭州电信",
     "locations": [{"country": "CN", "city": "Hangzhou", "asn": 4134}]},
    {"id": "hangzhou-alibaba", "label": "杭州阿里云",
     "locations": [{"country": "CN", "city": "Hangzhou", "asn": 37963}]},
]
CHINA_PROBE_CACHE_PATH = os.path.join(PRIVATE_DIR, "china-probe-cache.json")
CHINA_PROBE_CACHE_TTL_S = 6 * 3600
CHINA_TARGET_FINAL = 30
CHINA_MAX_TESTS = 1800
CHINA_DEADLINE_MINUTES = 600
# 综合分 = 活率*W_ALIVE + 延迟分*W_LATENCY + 速度分*W_SPEED(满分 100)
# 延迟分 = clamp(1 - median_ms/2000),速度分 = clamp(mbps/30);
# 缺测时该项按 NEUTRAL 计。纯净度只作同分(四舍五入到 0.1)时的 tiebreaker。
W_ALIVE, W_LATENCY, W_SPEED = 60, 25, 15
NEUTRAL = 0.3
ALLOWED_PROTOS = ("vless", "vmess", "trojan", "ss")
ALLOWED_NETS = ("tcp", "ws")  # grpc/xhttp 等三格式表达不一致,直接剔
# 无 TLS 的 vless/vmess 剔除(明文);ss 本无 TLS 概念,保留但排序靠后;
# trojan 按定义即 TLS。
REGION_PRIORITY = ["香港", "台湾", "日本", "新加坡", "韩国", "美国"]
NEAR_REGIONS = {"香港", "台湾", "日本", "新加坡", "韩国"}
CANDIDATE_CI_SLOW_MS = 1500  # 中国候选预选:CI 延迟高于此值降权
# 地区软上限:优选六区优先,但只在优选协议内凑,不许为地区多样性塞
# 死协议;软上限不够凑满时逐级放宽(见校准规则)。优选池里未知地区占
# 近半,旧硬配额(未知 3/其他 2)会把优选协议挡在门外,故改为软上限。
REGION_QUOTA_PREFERRED = 8
REGION_QUOTA_OTHER = 5
REGION_QUOTA_UNKNOWN = 12  # 分散版软上限;未知不许再整批主导
# 贪心权重:优选地区以约 4 倍速率被选,其余地区作补充
REGION_WEIGHT_PREFERRED = 4.0
REGION_WEIGHT_OTHER = 1.0
REGION_WEIGHT_UNKNOWN = 0.7
TZ = ZoneInfo("Asia/Shanghai")

sys.path.insert(0, PARSER_DIR)
import livetest_direct as lt  # noqa: E402  (load_nodes / node_key / fetch)

# ---------------------------------------------------------------------------
# 地区识别:只从节点名关键词识别,识别不了 = 未知,不编造
# ---------------------------------------------------------------------------
_REGION_KEYWORDS = [
    ("香港", ["香港", "hong kong", "hongkong", "🇭🇰"]),
    ("台湾", ["台湾", "台灣", "taiwan", "taipei", "台北", "🇹🇼"]),
    ("日本", ["日本", "japan", "tokyo", "东京", "東京", "osaka", "大阪", "🇯🇵"]),
    ("新加坡", ["新加坡", "singapore", "狮城", "🇸🇬"]),
    ("韩国", ["韩国", "韓國", "korea", "seoul", "首尔", "首爾", "🇰🇷"]),
    ("美国", ["美国", "美國", "united states", "usa", "los angeles", "洛杉矶",
              "san jose", "圣何塞", "seattle", "西雅图", "new york", "纽约",
              "chicago", "芝加哥", "dallas", "达拉斯", "🇺🇸"]),
    ("英国", ["英国", "united kingdom", "london", "伦敦", "🇬🇧"]),
    ("德国", ["德国", "germany", "frankfurt", "法兰克福", "🇩🇪"]),
    ("法国", ["法国", "france", "paris", "巴黎", "🇫🇷"]),
    ("荷兰", ["荷兰", "netherlands", "amsterdam", "阿姆斯特丹", "🇳🇱"]),
    ("加拿大", ["加拿大", "canada", "toronto", "多伦多", "vancouver", "温哥华", "🇨🇦"]),
    ("澳大利亚", ["澳大利亚", "澳洲", "australia", "sydney", "悉尼", "🇦🇺"]),
    ("印度", ["印度", "india", "mumbai", "孟买", "🇮🇳"]),
    ("越南", ["越南", "vietnam", "🇻🇳"]),
    ("泰国", ["泰国", "thailand", "bangkok", "曼谷", "🇹🇭"]),
    ("马来西亚", ["马来西亚", "malaysia", "🇲🇾"]),
    ("印度尼西亚", ["印度尼西亚", "印尼", "indonesia", "jakarta", "雅加达", "🇮🇩"]),
    ("菲律宾", ["菲律宾", "philippines", "manila", "马尼拉", "🇵🇭"]),
    ("俄罗斯", ["俄罗斯", "russia", "moscow", "莫斯科", "🇷🇺"]),
    ("土耳其", ["土耳其", "turkey", "türkiye", "istanbul", "伊斯坦布尔", "🇹🇷"]),
    ("巴西", ["巴西", "brazil", "🇧🇷"]),
    ("阿根廷", ["阿根廷", "argentina", "🇦🇷"]),
    ("瑞士", ["瑞士", "switzerland", "zurich", "苏黎世", "🇨🇭"]),
    ("瑞典", ["瑞典", "sweden", "stockholm", "斯德哥尔摩", "🇸🇪"]),
    ("芬兰", ["芬兰", "finland", "helsinki", "赫尔辛基", "🇫🇮"]),
    ("挪威", ["挪威", "norway", "🇳🇴"]),
    ("丹麦", ["丹麦", "denmark", "🇩🇰"]),
    ("西班牙", ["西班牙", "spain", "madrid", "马德里", "🇪🇸"]),
    ("意大利", ["意大利", "italy", "milan", "米兰", "🇮🇹"]),
    ("波兰", ["波兰", "poland", "warsaw", "华沙", "🇵🇱"]),
    ("乌克兰", ["乌克兰", "ukraine", "kyiv", "基辅", "🇺🇦"]),
    ("阿联酋", ["阿联酋", "迪拜", "dubai", "🇦🇪"]),
    ("南非", ["南非", "south africa", "🇿🇦"]),
    ("墨西哥", ["墨西哥", "mexico", "🇲🇽"]),
    ("智利", ["智利", "chile", "🇨🇱"]),
    ("新西兰", ["新西兰", "new zealand", "🇳🇿"]),
    ("爱尔兰", ["爱尔兰", "ireland", "dublin", "都柏林", "🇮🇪"]),
    ("奥地利", ["奥地利", "austria", "vienna", "维也纳", "🇦🇹"]),
    ("比利时", ["比利时", "belgium", "🇧🇪"]),
    ("捷克", ["捷克", "czech", "prague", "布拉格", "🇨🇿"]),
    ("罗马尼亚", ["罗马尼亚", "romania", "🇷🇴"]),
    ("保加利亚", ["保加利亚", "bulgaria", "🇧🇬"]),
    ("匈牙利", ["匈牙利", "hungary", "🇭🇺"]),
    ("希腊", ["希腊", "greece", "🇬🇷"]),
    ("葡萄牙", ["葡萄牙", "portugal", "🇵🇹"]),
    ("冰岛", ["冰岛", "iceland", "🇮🇸"]),
    ("卢森堡", ["卢森堡", "luxembourg", "🇱🇺"]),
    ("中国", ["中国", "中國", "china", "🇨🇳"]),
]
# 两字母代码只在词边界上匹配,避免 "us" 命中普通单词
_REGION_CODES = [("香港", "HK"), ("台湾", "TW"), ("日本", "JP"),
                 ("新加坡", "SG"), ("韩国", "KR"), ("美国", "US"),
                 ("英国", "UK"), ("德国", "DE"), ("法国", "FR"),
                 ("荷兰", "NL"), ("加拿大", "CA"), ("澳大利亚", "AU"),
                 ("印度", "IN"), ("越南", "VN"), ("泰国", "TH")]


def detect_region(name):
    low = (name or "").lower()
    for region, kws in _REGION_KEYWORDS:
        if any(k in low for k in kws):
            return region
    for region, code in _REGION_CODES:
        if re.search(r"(?<![A-Za-z])" + code + r"(?![A-Za-z])", name or ""):
            return region
    return "未知"


def region_rank(region):
    if region in REGION_PRIORITY:
        return REGION_PRIORITY.index(region)
    if region == "未知":
        return 99
    return 50


# ---------------------------------------------------------------------------
# 名站域名冒充 / 无效 host
# ---------------------------------------------------------------------------
_FAMOUS_SUFFIXES = (
    "ucdavis.edu", "speedtest.net", "google.com", "googleapis.com",
    "gstatic.com", "youtube.com", "apple.com", "icloud.com",
    "microsoft.com", "windows.net", "bing.com", "amazon.com",
    "amazonaws.com", "facebook.com", "instagram.com", "netflix.com",
    "yahoo.com", "wikipedia.org", "github.com", "cloudflare.com",
    "adobe.com", "oracle.com", "ibm.com", "cisco.com", "webex.com",
    "zoom.us", "mozilla.org", "example.com", "example.org",
)
_PRIVATE_PREFIXES = ("127.", "10.", "192.168.", "0.", "169.254.")


def host_reject_reason(host):
    h = (host or "").strip().lower()
    if not h or h == "localhost" or h == "::1":
        return "invalid_host"
    if h.startswith(_PRIVATE_PREFIXES):
        return "invalid_host"
    m = re.match(r"^172\.(\d+)\.", h)
    if m and 16 <= int(m.group(1)) <= 31:
        return "invalid_host"
    # 大学/政府/军队域名当代理 server 基本是 SNI 冒充的死节点
    if h.endswith((".edu", ".gov", ".mil")):
        return "famous_domain"
    for suf in _FAMOUS_SUFFIXES:
        if h == suf or h.endswith("." + suf):
            return "famous_domain"
    return None


# ---------------------------------------------------------------------------
# 指标抓取与选源
# ---------------------------------------------------------------------------
def fetch_json(url):
    # CI 适配:RESULTS_DIR 里有同名文件就读本地(当日测活刚产出,
    # 比 jsDelivr 新且不依赖沙箱/ CDN 出口),没有才走网络。
    if RESULTS_DIR:
        local = os.path.join(RESULTS_DIR, url.rsplit("/", 1)[-1])
        if os.path.exists(local):
            with open(local, encoding="utf-8") as f:
                return json.load(f)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode("utf-8", errors="ignore"))


def clamp01(x):
    return max(0.0, min(1.0, x))


def source_score(s):
    lat = s.get("latency_median_ms")
    lat_score = clamp01(1 - lat / 2000) if isinstance(lat, (int, float)) else NEUTRAL
    spd = s.get("download_median_mbps")
    spd_score = clamp01(spd / 30) if isinstance(spd, (int, float)) else NEUTRAL
    return round((s.get("alive_rate") or 0) * W_ALIVE
                 + lat_score * W_LATENCY + spd_score * W_SPEED, 2)


def merge_sources(liveness, speed, purity):
    speed_by = {r["url"]: r for r in (speed or {}).get("results", []) if r.get("url")}
    purity_by = {r["url"]: r for r in (purity or {}).get("results", []) if r.get("url")}
    out = []
    for r in liveness.get("results", []):
        url = r.get("url")
        if not url:
            continue
        lat = (r.get("latency_ms") or {}).get("median")
        sp = speed_by.get(url) or {}
        pu = purity_by.get(url) or {}
        s = {
            "url": url,
            "alive": r.get("alive") or 0,
            "tested": r.get("tested") or 0,
            "alive_rate": r.get("alive_rate"),
            "latency_median_ms": lat,
            "latency_p90_ms": (r.get("latency_ms") or {}).get("p90"),
            "download_median_mbps": sp.get("median_download_mbps"),
            "purity_score": pu.get("purity_score"),
        }
        s["score"] = source_score(s)
        out.append(s)
    # 纯净度只作 tiebreaker:综合分四舍五入到 0.1 后同分才比纯净度
    out.sort(key=lambda s: (-round(s["score"], 1),
                            -(s["purity_score"] if s["purity_score"] is not None else -1),
                            -s["score"], -(s["alive_rate"] or 0)))
    return out


def candidate_sources(merged, alive_mode=False):
    # alive 模式下节点逐个实测过滤,低活率源里的活节点同样可用;
    # 为家族/协议多样性抓全部 alive>0 的源。订阅级降级时仍只用
    # 高活率源,避免低质量源污染。
    if alive_mode:
        return [s for s in merged if s["alive"] > 0], False
    strict = [s for s in merged
              if s["alive"] >= MIN_SOURCE_ALIVE
              and (s["alive_rate"] or 0) >= MIN_SOURCE_ALIVE_RATE]
    if len(strict) >= TOP_SOURCES:
        return strict, False
    relaxed = [s for s in merged
               if s["alive"] >= MIN_SOURCE_ALIVE
               and (s["alive_rate"] or 0) >= RELAXED_ALIVE_RATE]
    return relaxed, True


def fetch_alive_nodes():
    """返回 (alive_map 或 None, 说明)。alive_map: sha256hex -> ms。"""
    try:
        doc = fetch_json(ALIVE_NODES_URL)
    except Exception as e:
        return None, f"alive-nodes 拉取失败({type(e).__name__}),降级订阅级"
    if not isinstance(doc, dict) or not isinstance(doc.get("nodes"), list):
        return None, "alive-nodes 结构不对(无 nodes 列表),降级订阅级"
    date = str(doc.get("date") or "")[:10]
    today = datetime.now(TZ).date()
    fresh = {today.isoformat(), (today - timedelta(days=1)).isoformat()}
    if date not in fresh:
        return None, f"alive-nodes 日期 {date or '(缺失)'} 非今天/昨天,降级订阅级"
    alive_map = {}
    for e in doc["nodes"]:
        if isinstance(e, dict) and e.get("h"):
            ms = e.get("ms")
            alive_map[str(e["h"]).lower()] = ms if isinstance(ms, (int, float)) else 999999
    if not alive_map:
        return None, "alive-nodes 为空,降级订阅级"
    return alive_map, f"alive-nodes 新鲜(date={date},活节点 {len(alive_map)} 个)"


# ---------------------------------------------------------------------------
# 节点过滤与选取(选取分层见 node_tier 校准规则;reality 在圈X版省略,
# 但用户实测 reality 能活,优先级按实测,不再为圈X覆盖率降权)


def _is_ip(s):
    s = (s or "").strip().strip("[]")
    if not s:
        return False
    if ":" in s:  # IPv6
        return all(c in "0123456789abcdefABCDEF:." for c in s)
    parts = s.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255
                                   for p in parts)


# CI 适配:Cloudflare 凭据走环境变量(GitHub Secrets),死名单持久化在
# 同一 KV namespace 的 "dead-exclusions" key(Worker 只对外服务
# clash/sub/qx 三 key,此 key 不暴露)。沙箱本地文件与 KV 合并去重,
# 每轮把修剪后的合并名单写回 KV,两边不丢。
def _cf_env():
    token = os.environ.get("CF_API_TOKEN")
    account = os.environ.get("CF_ACCOUNT_ID")
    ns = os.environ.get("KV_NAMESPACE_ID")
    if token and account and ns:
        return token, account, ns
    return None


def _kv_url(key):
    _, account, ns = _cf_env()
    return (f"https://api.cloudflare.com/client/v4/accounts/{account}"
            f"/storage/kv/namespaces/{ns}/values/"
            f"{urllib.parse.quote(key, safe='')}")


def _kv_get_text(key):
    token, _, _ = _cf_env()
    req = urllib.request.Request(
        _kv_url(key), headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", errors="ignore")


def _kv_put_text(key, text):
    token, _, _ = _cf_env()
    req = urllib.request.Request(
        _kv_url(key), data=text.encode(), method="PUT",
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "text/plain; charset=utf-8"})
    with urllib.request.urlopen(req, timeout=30) as r:
        body = json.loads(r.read().decode(errors="ignore") or "{}")
    if not body.get("success"):
        raise RuntimeError(f"KV PUT {key} failed: {body.get('errors')}")


def _sync_dead_exclusions_kv():
    """CI 适配:本地死名单与 KV 合并去重后写回两边;无 CF 环境变量
    时什么都不做(沙箱旧行为)。KV 读不到(404=尚无)按空处理,
    其他错误抛给上层记 warning,不挡重建。"""
    if not _cf_env():
        return "no-cf-env"
    local_entries = []
    if os.path.exists(DEAD_EXCLUSIONS_PATH):
        try:
            doc = json.load(open(DEAD_EXCLUSIONS_PATH, encoding="utf-8"))
            if isinstance(doc.get("entries"), list):
                local_entries = doc["entries"]
        except Exception:
            local_entries = []
    kv_entries = []
    try:
        doc = json.loads(_kv_get_text("dead-exclusions"))
        if isinstance(doc.get("entries"), list):
            kv_entries = doc["entries"]
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    merged, seen = [], set()
    for e in local_entries + kv_entries:
        k = (str(e.get("server")), e.get("port"),
             str(e.get("reported_at")))
        if k not in seen:
            seen.add(k)
            merged.append(e)
    out_doc = {"version": 1,
               "retention_days": DEAD_EXCLUSION_RETENTION_DAYS,
               "entries": merged}
    text = json.dumps(out_doc, ensure_ascii=False, indent=1) + "\n"
    os.makedirs(PRIVATE_DIR, exist_ok=True)
    tmp = DEAD_EXCLUSIONS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, DEAD_EXCLUSIONS_PATH)
    _kv_put_text("dead-exclusions", text)
    return f"merged local={len(local_entries)} kv={len(kv_entries)} -> {len(merged)}"


def load_dead_exclusions():
    """读取用户反馈死节点排除名单(private/dead-exclusions.json)。

    每条含 server/port/reported_at/source/expires_at;保留 14 天,
    到期自动忽略并从文件修剪。文件损坏时抛错停下,避免把已确认
    全灭的节点重新发布。返回 (active_set, info)。
    """
    info = {"path": "private/dead-exclusions.json",
            "retention_days": DEAD_EXCLUSION_RETENTION_DAYS,
            "active": 0, "expired_pruned": 0, "invalid": 0}
    if not os.path.exists(DEAD_EXCLUSIONS_PATH):
        return set(), info
    with open(DEAD_EXCLUSIONS_PATH, encoding="utf-8") as f:
        doc = json.load(f)
    entries = doc.get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise ValueError("dead-exclusions.json 结构不对:缺 entries 列表")
    today = datetime.now(TZ).date()
    active, kept = set(), []
    for e in entries:
        try:
            server = str(e["server"]).strip()
            port = int(e["port"])
            reported = datetime.strptime(
                str(e["reported_at"]), "%Y-%m-%d").date()
            expires_raw = e.get("expires_at")
            expires = (datetime.strptime(str(expires_raw), "%Y-%m-%d").date()
                       if expires_raw else
                       reported + timedelta(
                           days=DEAD_EXCLUSION_RETENTION_DAYS))
        except Exception:
            info["invalid"] += 1
            continue
        if today >= expires:
            info["expired_pruned"] += 1
            continue
        kept.append(e)
        active.add((server, port))
    if info["expired_pruned"] or info["invalid"]:
        doc["entries"] = kept
        tmp = DEAD_EXCLUSIONS_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=1)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, DEAD_EXCLUSIONS_PATH)
    info["active"] = len(active)
    return active, info


def filter_nodes(raw_nodes, counters):
    """raw_nodes: [(node, source_rank)]。返回过滤后列表(未去重)。"""
    kept = []
    for n, rank in raw_nodes:
        proto = n.get("proto")
        if proto not in ALLOWED_PROTOS:
            counters["proto_not_allowed"] += 1
            continue
        if n.get("plugin"):
            counters["ss_plugin"] += 1
            continue
        if not n.get("host") or not n.get("port"):
            counters["invalid_host"] += 1
            continue
        reason = host_reject_reason(n["host"])
        if reason:
            counters[reason] += 1
            continue
        if proto in ("vless", "vmess") and not n.get("uuid"):
            counters["missing_credential"] += 1
            continue
        if proto == "trojan" and not n.get("password"):
            counters["missing_credential"] += 1
            continue
        if proto == "ss" and not (n.get("password") and (n.get("method") or n.get("cipher"))):
            counters["missing_credential"] += 1
            continue
        if (n.get("net") or "tcp") not in ALLOWED_NETS:
            counters["unsupported_transport"] += 1
            continue
        if proto in ("vless", "vmess") and n.get("tls") not in ("tls", "reality"):
            counters["no_tls"] += 1
            continue
        # 第二轮校准硬要求:vmess/vless tcp+tls(含 reality)须域名 SNI,
        # SNI 为 IP 或缺失直接剔除(不占探针名额;ws 探针/ss/trojan 不受此限)
        if proto in ("vless", "vmess") and (n.get("net") or "tcp") == "tcp" \
                and n.get("tls") in ("tls", "reality"):
            sni = (n.get("sni") or "").strip()
            if not sni or _is_ip(sni):
                counters["sni_ip_or_missing"] += 1
                continue
        if n.get("tls") == "reality" and not n.get("pbk"):
            counters["reality_no_pbk"] += 1
            continue
        n = dict(n)
        if proto == "ss" and not n.get("method"):
            n["method"] = n.get("cipher") or ""
        n["_src_rank"] = rank
        n["_region"] = detect_region(n.get("name"))
        kept.append(n)
    return kept


def dedupe(nodes, counters):
    seen, out = set(), []
    for n in nodes:
        k = lt.node_key(n)
        if k in seen:
            counters["duplicate"] += 1
            continue
        seen.add(k)
        n["_key"] = k
        out.append(n)
    return out


def node_tier(n):
    """校准分层:返回 (层级, 类别)。层级越小越优先;类别用于探针名额。
    vmess tcp+tls(0) > vless/vmess reality(1) > vless tcp+tls(2) >
    其余优选(3) > ss 探针(4) > trojan 探针(5) > ws 探针(6)。"""
    if (n.get("net") or "tcp") == "ws":
        return 6, "ws"
    proto = n["proto"]
    if proto == "ss":
        return 4, "ss"
    if proto == "trojan":
        return 5, "trojan"
    if proto == "vmess" and n.get("tls") == "tls":
        return 0, "preferred"
    if n.get("tls") == "reality":
        return 1, "preferred"
    if proto == "vless" and n.get("tls") == "tls":
        return 2, "preferred"
    return 3, "preferred"


def sni_family(n):
    """servername/SNI 家族:取主机名最后两段;IP 原样。"""
    sni = (n.get("sni") or n["host"] or "").lower().strip(".")
    parts = sni.split(".")
    if len(parts) > 2 and not all(p.isdigit() for p in parts):
        return ".".join(parts[-2:])
    return sni


def select_china_candidates(nodes, alive_map, counters, cap):
    """多运营商扩测的候选池:alive 节点里按校准质量 + 多样性贪心取 cap 个。

    与终选不同,候选池要广:家族上限放宽到 16(不够再逐级放宽),
    单源/地区/类别都有上限防整批同源同家族把额度吃光。降权家族
    (xmfhlpy/cloudflare)排序靠后但不排除——共识过滤会裁定。
    """
    pool = []
    for n in nodes:
        if alive_map is not None:
            h = hashlib.sha256(n["_key"].encode()).hexdigest()
            if h not in alive_map:
                counters["not_alive"] += 1
                continue
            n["_ms"] = alive_map[h]
        n["_tier"], n["_category"] = node_tier(n)
        n["_sni_family"] = sni_family(n)
        n.setdefault("_ms", 999999)
        pool.append(n)

    def sort_key(n):
        reality_pen = 0
        if n["_tier"] == 1:
            if n["_region"] in REALITY_BAD_REGIONS:
                reality_pen = 2
            elif n["_region"] not in REALITY_GOOD_REGIONS:
                reality_pen = 1
        # 2026-12-22:幸存者多是欧洲远节点、用户实测延迟 366-1961ms。
        # 候选预选先让近地区进探测池,再在同类地区内压低 CI 慢节点;
        # CI 只是预选参考,终选以浙江移动探针延迟为准。已知全灭家族
        # 仍排在最后,避免近地区名额被单点家族吃光。
        near_rank = (0 if n["_region"] in NEAR_REGIONS
                     else 2 if n["_region"] == "未知" else 1)
        slow_rank = (0 if n["_ms"] <= CANDIDATE_CI_SLOW_MS
                     else 1 if n["_ms"] <= 3000 else 2)
        return (1 if n["_sni_family"] in DOWNWEIGHT_FAMILIES else 0,
                near_rank, slow_rank, n["_tier"], reality_pen,
                region_rank(n["_region"]),
                min(n["_ms"], 3000) // 500, n["_src_rank"], n["_ms"])

    pool.sort(key=sort_key)
    picked, picked_ids = [], set()
    for fam_cap, src_cap, region_mult, cat_cap in (
            (16, 70, 1, 70), (32, 120, 2, 120), (64, 100000, 100, 100000)):
        fam_cnt = Counter(n["_sni_family"] for n in picked)
        src_cnt = Counter(n["_src_rank"] for n in picked)
        region_cnt = Counter(n["_region"] for n in picked)
        cat_cnt = Counter(n["_category"] for n in picked)
        pp_cnt = Counter((n["port"], n["proto"]) for n in picked)
        for n in pool:
            if len(picked) >= cap:
                break
            if id(n) in picked_ids:
                continue
            region_cap = (220 if n["_region"] == "未知" else 90) * region_mult
            if fam_cnt[n["_sni_family"]] >= fam_cap:
                continue
            if src_cnt[n["_src_rank"]] >= src_cap:
                continue
            if region_cnt[n["_region"]] >= region_cap:
                continue
            if n["_category"] in PROBE_CAPS and cat_cnt[n["_category"]] >= cat_cap:
                continue
            if pp_cnt[(n["port"], n["proto"])] >= 60 * region_mult:
                continue
            picked.append(n)
            picked_ids.add(id(n))
            fam_cnt[n["_sni_family"]] += 1
            src_cnt[n["_src_rank"]] += 1
            region_cnt[n["_region"]] += 1
            cat_cnt[n["_category"]] += 1
            pp_cnt[(n["port"], n["proto"])] += 1
        if len(picked) >= cap:
            break
    counters["china_candidate_pool_alive"] = len(pool)
    counters["china_candidate_near_region"] = sum(
        1 for n in picked if n["_region"] in NEAR_REGIONS)
    counters["china_candidate_ci_over_1500"] = sum(
        1 for n in picked if n["_ms"] > CANDIDATE_CI_SLOW_MS)
    return picked


def select_nodes(nodes, alive_map, counters, total_cap=None, scale=1,
                 family_scale=None):
    """60 个紧急分散版选取。

    构成目标:vmess tcp+tls 18 + reality 14 + vless tcp+tls 10 为主,
    ss/trojan/ws 各 6 作真实多样性名额;某类池子不够时由优选协议补齐,
    但 ss/trojan/ws 各 <=6、任何 SNI 家族 <=8、端口+协议 <=10 均为
    硬线,放宽阶段也不突破。xmfhlpy/cloudflare 两大家族降权。地区
    贪心分散、近地区优先;只放宽地区软上限和单源上限。
    """
    if alive_map is not None:
        pool = []
        for n in nodes:
            h = hashlib.sha256(n["_key"].encode()).hexdigest()
            if h in alive_map:
                n["_ms"] = alive_map[h]
                pool.append(n)
            else:
                counters["not_alive"] += 1
    else:
        pool = list(nodes)
    for n in pool:
        n["_tier"], n["_category"] = node_tier(n)
        n["_sni_family"] = sni_family(n)
        n.setdefault("_ms", 999999)
    # 多运营商幸存者带浙江移动探针延迟时,终选改走延迟优先:
    # 浙江延迟第一权重,CI 延迟只作同等条件下的参考。救援共识
    # (电信+阿里云、移动不可达)没有浙江延迟,排在移动幸存者之后。
    china_latency_first = any(
        isinstance(n.get("_china_zhejiang_ms"), (int, float))
        for n in pool)

    def region_cap(region):
        if region in REGION_PRIORITY:
            return REGION_QUOTA_PREFERRED
        if region == "未知":
            return REGION_QUOTA_UNKNOWN
        return REGION_QUOTA_OTHER

    def region_weight(region):
        if region in REGION_PRIORITY:
            return REGION_WEIGHT_PREFERRED
        if region == "未知":
            return REGION_WEIGHT_UNKNOWN
        return REGION_WEIGHT_OTHER

    cap = total_cap or TOTAL_CAP
    probe_caps = {k: v * scale for k, v in PROBE_CAPS.items()}
    tier_targets = {k: v * scale for k, v in TIER_TARGETS.items()}
    category_targets = {k: v * scale for k, v in CATEGORY_TARGETS.items()}
    per_source_cap = PER_SOURCE_CAP * scale
    port_proto_cap = PORT_PROTO_CAP * scale
    picked, picked_ids = [], set()
    per_src, region_cnt = Counter(), Counter()
    family_cnt, port_proto_cnt, probe_cnt = Counter(), Counter(), Counter()

    def family_cap(fam):
        return min(SNI_FAMILY_CAP,
                   SNI_FAMILY_CAPS.get(fam, SNI_FAMILY_CAP)) * (
                       scale if family_scale is None else family_scale)

    def eligible(n, stage):
        # stage 0 全上限;1 放宽地区;2 再放宽单源。类别/家族/端口
        # 上限是硬线,任何 stage 都不突破。
        if n["_category"] in probe_caps \
                and probe_cnt[n["_category"]] >= probe_caps[n["_category"]]:
            return False
        if not china_latency_first and n["_tier"] == 1 \
                and n["_region"] in REALITY_BAD_REGIONS and stage < 2:
            return False
        # 地区硬上限:命名地区 <=10、未知 <=12(stage1 只把 other
        # 软上限 5 放宽到 10);单源 <=16 硬线,防低分大源整批主导。
        hard_region_cap = (12 if n["_region"] == "未知" else 10) * scale
        if region_cnt[n["_region"]] >= hard_region_cap:
            return False
        if not china_latency_first and stage < 1 \
                and region_cnt[n["_region"]] >= region_cap(n["_region"]) * scale:
            return False
        if per_src[n["_src_rank"]] >= per_source_cap:
            return False
        # CI 延迟 >2.5s 的节点大概率在用户侧超时,最后放宽阶段才许补;
        # 中国延迟优先模式已有浙江实测延迟,不再用 CI 延迟一票否决
        # (用户实活节点里就有 CI 3398/4371ms 的)。
        if not china_latency_first and stage < 2 and n["_ms"] > 2500:
            return False
        if family_cnt[n["_sni_family"]] >= family_cap(n["_sni_family"]) \
                or port_proto_cnt[(n["port"], n["proto"])] >= port_proto_cap:
            return False
        return True

    def reality_region_penalty(n):
        if n["_tier"] != 1:
            return 0
        if n["_region"] in REALITY_GOOD_REGIONS:
            return 0
        if n["_region"] in REALITY_BAD_REGIONS:
            return 2
        return 1

    def greedy_key(item):
        i, n = item
        if china_latency_first:
            zj_ms = n.get("_china_zhejiang_ms")
            has_zj = isinstance(zj_ms, (int, float))
            return (
                0 if has_zj else 1,
                int(zj_ms // 50) if has_zj else 999999,
                # 同一 50ms 延迟桶内 reality 优先(用户实活 4/5 vless,
                # 且 reality 是其中主力),再按浙江精确延迟排。
                0 if n.get("tls") == "reality" else 1,
                zj_ms if has_zj else 999999,
                n["_tier"],
                family_cnt[n["_sni_family"]],
                1 if n["_sni_family"] in DOWNWEIGHT_FAMILIES else 0,
                region_cnt[n["_region"]] / region_weight(n["_region"]),
                reality_region_penalty(n),
                region_rank(n["_region"]),
                min(n["_ms"], 3000) // 500,
                per_src[n["_src_rank"]],
                n["_ms"],
                n["_src_rank"],
                i,
            )
        return (
            1 if n["_sni_family"] in DOWNWEIGHT_FAMILIES else 0,
            family_cnt[n["_sni_family"]],
            region_cnt[n["_region"]] / region_weight(n["_region"]),
            reality_region_penalty(n),
            region_rank(n["_region"]),
            (int(n["_china_ms"]) // 200 if n.get("_china_ms") else 9),
            min(n["_ms"], 3000) // 500,
            per_src[n["_src_rank"]],
            n["_ms"],
            n["_src_rank"],
            i,
        )

    def take(n, stage):
        picked.append(n)
        picked_ids.add(id(n))
        per_src[n["_src_rank"]] += 1
        region_cnt[n["_region"]] += 1
        family_cnt[n["_sni_family"]] += 1
        port_proto_cnt[(n["port"], n["proto"])] += 1
        if n["_category"] in probe_caps:
            probe_cnt[n["_category"]] += 1
        if stage > 0:
            counters[f"relaxed_stage{stage}"] += 1

    def fill_one(stage, predicate):
        if len(picked) >= cap:
            return False
        best = None
        for item in enumerate(pool):
            n = item[1]
            if id(n) in picked_ids or not predicate(n):
                continue
            if not eligible(n, stage):
                continue
            key = greedy_key(item)
            if best is None or key < best[0]:
                best = (key, n)
        if best is None:
            return False
        take(best[1], stage)
        return True

    def tier_count(tier):
        return sum(1 for n in picked if n["_tier"] == tier)

    # 轮转填充各构成目标,避免某一类先吃光家族/地区/单源名额。
    target_specs = [
        ("tier", 0, tier_targets[0]),
        ("tier", 1, tier_targets[1]),
        ("tier", 2, tier_targets[2]),
        ("category", "ss", category_targets["ss"]),
        ("category", "trojan", category_targets["trojan"]),
        ("category", "ws", category_targets["ws"]),
    ]

    def spec_count(kind, value):
        return tier_count(value) if kind == "tier" else probe_cnt[value]

    def spec_predicate(kind, value):
        if kind == "tier":
            return lambda n: n["_category"] == "preferred" and n["_tier"] == value
        return lambda n: n["_category"] == value

    if china_latency_first:
        # 中国幸存者终选不再按构成目标轮转:浙江延迟全局优先,
        # 只保留家族/端口+协议/类别/单源/地区硬上限防单点主导。
        while len(picked) < cap and fill_one(2, lambda n: True):
            pass
    else:
        for stage in (0, 1, 2):
            progressed = True
            while progressed and len(picked) < cap:
                progressed = False
                for kind, value, target in target_specs:
                    if spec_count(kind, value) >= target:
                        continue
                    if fill_one(stage, spec_predicate(kind, value)):
                        progressed = True
                    if len(picked) >= cap:
                        break
            if len(picked) >= cap:
                break

        # 构成目标实在凑不满时,优选协议超额补齐;ss/trojan/ws 的 <=6
        # 硬上限不突破。tier 顺序仍是 vmess > reality > vless tls > 其余。
        if len(picked) < cap:
            for tier in (0, 1, 2, 3):
                while len(picked) < cap and fill_one(
                        2, spec_predicate("tier", tier)):
                    pass

    for n in pool:
        if id(n) in picked_ids:
            continue
        if n["_category"] in probe_caps \
                and probe_cnt[n["_category"]] >= probe_caps[n["_category"]]:
            counters["over_probe_cap"] += 1
        elif family_cnt[n["_sni_family"]] >= family_cap(n["_sni_family"]) \
                or port_proto_cnt[(n["port"], n["proto"])] >= port_proto_cap:
            counters["over_batch_cap"] += 1
        elif per_src[n["_src_rank"]] >= per_source_cap:
            counters["over_per_source_cap"] += 1
        elif region_cnt[n["_region"]] >= region_cap(n["_region"]) * scale:
            counters["over_region_quota"] += 1
        else:
            counters["over_total_cap"] += 1
    if china_latency_first:
        picked.sort(key=lambda n: (
            0 if isinstance(n.get("_china_zhejiang_ms"), (int, float)) else 1,
            n.get("_china_zhejiang_ms")
            if isinstance(n.get("_china_zhejiang_ms"), (int, float))
            else 999999,
            0 if n.get("tls") == "reality" else 1,
            n["_tier"], n["_ms"], n["_src_rank"]))
    else:
        picked.sort(key=lambda n: (n["_tier"], region_rank(n["_region"]),
                                   n["_region"], n["_ms"], n["_src_rank"]))
    return picked


def assign_names(nodes):
    cnt = Counter()
    for n in nodes:
        key = (n["_region"], n["proto"])
        cnt[key] += 1
        n["_name"] = f"{n['_region']}-{n['proto']}-{cnt[key]:02d}"


# ---------------------------------------------------------------------------
# 三格式生成
# ---------------------------------------------------------------------------
def hostport(n):
    h = n["host"]
    if ":" in h and not h.startswith("["):
        h = f"[{h}]"
    return f"{h}:{n['port']}"


def build_clash(nodes):
    import yaml
    proxies = []
    for n in nodes:
        p = {"name": n["_name"], "type": n["proto"],
             "server": n["host"], "port": n["port"], "udp": True}
        sni = n.get("sni") or n["host"]
        if n["proto"] == "vless":
            p["uuid"] = n["uuid"]
            p["tls"] = n["tls"] in ("tls", "reality")
            if p["tls"]:
                p["servername"] = sni
            if n.get("flow"):
                p["flow"] = n["flow"]
            if n["tls"] == "reality":
                p["reality-opts"] = {"public-key": n["pbk"],
                                     "short-id": n.get("sid") or ""}
                p["client-fingerprint"] = n.get("fingerprint") or "chrome"
            elif n.get("fingerprint"):
                p["client-fingerprint"] = n["fingerprint"]
        elif n["proto"] == "vmess":
            p["uuid"] = n["uuid"]
            p["alterId"] = 0
            p["cipher"] = n.get("cipher") or "auto"
            p["tls"] = n["tls"] in ("tls", "reality")
            if p["tls"]:
                p["servername"] = sni
            if n["tls"] == "reality":
                p["reality-opts"] = {"public-key": n["pbk"],
                                     "short-id": n.get("sid") or ""}
                p["client-fingerprint"] = n.get("fingerprint") or "chrome"
            elif n.get("fingerprint"):
                p["client-fingerprint"] = n["fingerprint"]
        elif n["proto"] == "trojan":
            p["password"] = n["password"]
            p["sni"] = sni
            if n["tls"] == "reality":
                p["reality-opts"] = {"public-key": n["pbk"],
                                     "short-id": n.get("sid") or ""}
            if n.get("fingerprint"):
                p["client-fingerprint"] = n["fingerprint"]
        elif n["proto"] == "ss":
            p["cipher"] = n["method"]
            p["password"] = n["password"]
        if n.get("net") == "ws" and n["proto"] != "ss":
            p["network"] = "ws"
            ws = {"path": n.get("path") or "/"}
            host_hdr = n.get("host_hdr") or n.get("sni")
            if host_hdr:
                ws["headers"] = {"Host": host_hdr}
            p["ws-opts"] = ws
        if n.get("alpn"):
            p["alpn"] = [a.strip() for a in n["alpn"].split(",") if a.strip()]
        if n.get("allow_insecure") and n["proto"] != "ss":
            p["skip-cert-verify"] = True
        proxies.append(p)
    doc = {
        "proxies": proxies,
        "proxy-groups": [{"name": "精选节点", "type": "select",
                          "proxies": [p["name"] for p in proxies]}],
        "rules": ["MATCH,精选节点"],
    }
    return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)


def _q(v):
    return urllib.parse.quote(str(v), safe="")


def node_uri(n):
    name = _q(n["_name"])
    hp = hostport(n)
    sni = n.get("sni") or n["host"]
    if n["proto"] == "ss":
        ui = base64.urlsafe_b64encode(
            f"{n['method']}:{n['password']}".encode()).decode().rstrip("=")
        return f"ss://{ui}@{hp}#{name}"
    if n["proto"] == "vmess":
        j = {"v": "2", "ps": n["_name"], "add": n["host"],
             "port": str(n["port"]), "id": n["uuid"], "aid": "0",
             "scy": n.get("cipher") or "auto", "net": n.get("net") or "tcp",
             "type": "none", "host": n.get("host_hdr") or "",
             "path": n.get("path") or "",
             "tls": "tls" if n["tls"] in ("tls", "reality") else "",
             "sni": sni if n["tls"] in ("tls", "reality") else ""}
        if n.get("alpn"):
            j["alpn"] = n["alpn"]
        if n.get("fingerprint"):
            j["fp"] = n["fingerprint"]
        return "vmess://" + base64.b64encode(
            json.dumps(j, ensure_ascii=False).encode()).decode()
    # vless / trojan
    params = []
    if n["proto"] == "vless":
        params.append(("encryption", "none"))
    params.append(("security", n["tls"] if n["tls"] in ("tls", "reality") else "none"))
    params.append(("type", n.get("net") or "tcp"))
    if n["tls"] in ("tls", "reality"):
        params.append(("sni", sni))
    if n.get("net") == "ws":
        params.append(("path", n.get("path") or "/"))
        if n.get("host_hdr"):
            params.append(("host", n["host_hdr"]))
    if n["tls"] == "reality":
        params.append(("pbk", n["pbk"]))
        if n.get("sid"):
            params.append(("sid", n["sid"]))
    if n.get("flow"):
        params.append(("flow", n["flow"]))
    if n.get("fingerprint"):
        params.append(("fp", n["fingerprint"]))
    if n.get("alpn"):
        params.append(("alpn", n["alpn"]))
    if n.get("allow_insecure"):
        params.append(("allowInsecure", "1"))
    qs = "&".join(f"{k}={_q(v)}" for k, v in params)
    cred = _q(n["uuid"] if n["proto"] == "vless" else n["password"])
    return f"{n['proto']}://{cred}@{hp}?{qs}#{name}"


def build_sub(nodes):
    text = "\n".join(node_uri(n) for n in nodes)
    return base64.b64encode(text.encode()).decode() + "\n"


def qx_line(n):
    """返回 (行, None) 或 (None, 省略原因)。格式按 Quantumult X 官方
    sample.conf;vless 用新版 vless=/method=none 写法。reality 在
    1.5.5 测试版才有 reality-base64-pubkey,为兼容已发布版省略。"""
    if n["tls"] == "reality":
        return None, "reality_unsupported"
    if n.get("flow"):
        return None, "flow_unsupported"
    cred = n.get("password") or n.get("uuid") or ""
    if "," in cred or "," in (n.get("path") or ""):
        return None, "comma_in_field"
    hp = hostport(n)
    sni = n.get("sni") or n["host"]
    insecure = ", tls-verification=false" if n.get("allow_insecure") else ""
    if n["proto"] == "ss":
        return (f"shadowsocks={hp}, method={n['method']}, "
                f"password={n['password']}, udp-relay=true, tag={n['_name']}"), None
    if n["proto"] == "trojan":
        if n.get("net") == "ws":
            host_hdr = n.get("host_hdr") or sni
            return (f"trojan={hp}, password={n['password']}, obfs=wss, "
                    f"obfs-host={host_hdr}, obfs-uri={n.get('path') or '/'}{insecure}, "
                    f"udp-relay=true, tag={n['_name']}"), None
        return (f"trojan={hp}, password={n['password']}, over-tls=true, "
                f"tls-host={sni}{insecure}, udp-relay=true, tag={n['_name']}"), None
    # vmess / vless
    if n["proto"] == "vmess":
        cipher = (n.get("cipher") or "auto").lower()
        method = {"auto": "chacha20-poly1305",
                  "chacha20-ietf-poly1305": "chacha20-poly1305"}.get(cipher, cipher)
        if method not in ("none", "aes-128-gcm", "chacha20-poly1305"):
            return None, "vmess_cipher_unsupported"
        head = f"vmess={hp}, method={method}, password={n['uuid']}"
    else:
        head = f"vless={hp}, method=none, password={n['uuid']}"
    if n.get("net") == "ws":
        host_hdr = n.get("host_hdr") or sni
        obfs = "wss" if n["tls"] == "tls" else "ws"
        return (f"{head}, obfs={obfs}, obfs-host={host_hdr}, "
                f"obfs-uri={n.get('path') or '/'}{insecure}, "
                f"udp-relay=true, tag={n['_name']}"), None
    if n["tls"] == "tls":
        return (f"{head}, obfs=over-tls, obfs-host={sni}{insecure}, "
                f"udp-relay=true, tag={n['_name']}"), None
    return f"{head}, udp-relay=true, tag={n['_name']}", None


def build_qx(nodes):
    lines, omitted = [], Counter()
    for n in nodes:
        line, reason = qx_line(n)
        if line:
            lines.append(line)
        else:
            omitted[reason] += 1
    return ("\n".join(lines) + "\n" if lines else ""), omitted


# ---------------------------------------------------------------------------
# 回读校验(不通过绝不覆盖上一版)
# ---------------------------------------------------------------------------
def validate(clash_text, sub_text, qx_text, expect_nodes, expect_qx):
    import yaml
    doc = yaml.safe_load(clash_text)
    proxies = (doc or {}).get("proxies") or []
    if len(proxies) != expect_nodes:
        raise ValueError(f"clash proxies {len(proxies)} != {expect_nodes}")
    names = [p["name"] for p in proxies]
    if len(set(names)) != len(names):
        raise ValueError("clash 节点名重复")
    uris = base64.b64decode(sub_text).decode().splitlines()
    if len(uris) != expect_nodes or not all("://" in u for u in uris):
        raise ValueError(f"sub URI 数 {len(uris)} != {expect_nodes}")
    # URI 必须能被原解析器读回(同一套逻辑,保证小火箭/Karing 可解析)
    for u in uris:
        if lt.parse_uri(u) is None:
            raise ValueError("sub 中有解析器读不回的 URI")
    qx_lines = [ln for ln in qx_text.splitlines() if ln.strip()]
    if len(qx_lines) != expect_qx:
        raise ValueError(f"qx 行数 {len(qx_lines)} != {expect_qx}")
    for ln in qx_lines:
        if not re.match(r"^(shadowsocks|vmess|vless|trojan)=[^,]+:\d+, .+, tag=.+$", ln):
            raise ValueError("qx 行格式不合规")
    return {"clash_proxies": len(proxies), "sub_uris": len(uris),
            "qx_lines": len(qx_lines)}



# ---------------------------------------------------------------------------
# 中国 TCP 可达过滤(Globalping 杭州探针,默认关)
# ---------------------------------------------------------------------------
def _globalping_call(method, url, body=None, timeout=60):
    headers = {"Content-Type": "application/json",
               "User-Agent": "nodes-sub-rebuild/1.0"}
    token = os.environ.get("GLOBALPING_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        url, data=json.dumps(body).encode() if body else None,
        method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def china_tcp_filter(candidates, probes=1):
    """用杭州探针 TCP ping 候选 endpoint,返回 (可达节点, stats)。

    可达 = 任一探针 loss<100。给节点写 _china_ms(可达探针最小 avg)。
    请求量封顶:候选数 x 探针数 <= 240(无 token)/480(有 token),
    超出部分截断并在 stats 注明。并发 8,单 endpoint 3 包。
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed
    budget = 480 if os.environ.get("GLOBALPING_TOKEN") else 240
    max_candidates = max(1, budget // max(1, probes))
    trimmed = 0
    if len(candidates) > max_candidates:
        trimmed = len(candidates) - max_candidates
        candidates = candidates[:max_candidates]
    stats = {"service": "globalping", "probe_city": "Hangzhou",
             "probes_per_endpoint": probes, "candidates": len(candidates),
             "trimmed_by_budget": trimmed, "tests_budget": budget}

    def measure(n):
        body = {"type": "ping", "target": str(n["host"]),
                "locations": [{"country": "CN", "city": "Hangzhou"}],
                "limit": probes,
                "measurementOptions": {"protocol": "TCP",
                                       "port": int(n["port"]),
                                       "packets": 3}}
        try:
            d = _globalping_call("POST", GLOBALPING_URL, body)
            mid = d["id"]
            m = None
            for _ in range(30):
                time.sleep(2)
                m = _globalping_call("GET", f"{GLOBALPING_URL}/{mid}")
                if m.get("status") != "in-progress":
                    break
            avgs, losses = [], []
            for r in (m or {}).get("results", []):
                st = (r.get("result") or {}).get("stats") or {}
                if st.get("loss") is not None:
                    losses.append(st["loss"])
                if st.get("avg"):
                    avgs.append(st["avg"])
            if not losses:
                return n, None, "no probe results"
            if any(l < 100 for l in losses):
                return n, (min(avgs) if avgs else 9999), None
            return n, False, None
        except Exception as e:
            return n, None, f"{type(e).__name__}: {e}"[:160]

    reachable, errors = [], []
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(measure, n) for n in candidates]
        for f in as_completed(futs):
            n, res, err = f.result()
            if err:
                errors.append(err)
            elif res:
                n["_china_ms"] = res
                reachable.append(n)
    stats.update({
        "reachable": len(reachable),
        "unreachable": len(candidates) - len(reachable) - len(errors),
        "errors": len(errors),
        "error_ratio": round(len(errors) / max(1, len(candidates)), 3),
        "elapsed_s": round(time.time() - t0),
        "sample_errors": errors[:3],
    })
    return reachable, stats



class _ChinaBudgetExhausted(Exception):
    pass


class _GlobalpingPacer:
    """滚动 1 小时自限额度:无 token 240 tests/小时,有 token 480。

    不依赖服务端 remaining(沙箱出口 IP 会变),按自己发出的
    measurement 数记账;超额就等到窗口滑出。max_tests/deadline
    任一触顶抛 _ChinaBudgetExhausted,由上层决定用已有幸存者
    发布还是中止保留上一版。
    """

    def __init__(self, max_tests, deadline_ts):
        import threading
        self.budget = 480 if os.environ.get("GLOBALPING_TOKEN") else 240
        self.max_tests = max_tests
        self.deadline_ts = deadline_ts
        self.used = 0
        self.waited_s = 0
        self._stamps = []
        self._lock = threading.Lock()

    def acquire(self):
        while True:
            with self._lock:
                now = time.time()
                self._stamps = [t for t in self._stamps if now - t < 3600]
                if self.used >= self.max_tests:
                    raise _ChinaBudgetExhausted(
                        f"max_tests {self.max_tests} reached")
                if now >= self.deadline_ts:
                    raise _ChinaBudgetExhausted("deadline reached")
                if len(self._stamps) < self.budget:
                    self._stamps.append(now)
                    self.used += 1
                    return
                wait = 3600 - (now - self._stamps[0]) + 2
                if now + wait > self.deadline_ts:
                    raise _ChinaBudgetExhausted(
                        "rate-limit wait would pass deadline")
            print(f"[china] 额度窗口满,等待 {int(wait)}s "
                  f"(已用 {self.used} tests)", flush=True)
            self.waited_s += wait
            time.sleep(min(wait, 60))


def _load_probe_cache():
    try:
        data = json.load(open(CHINA_PROBE_CACHE_PATH))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_probe_cache(cache):
    os.makedirs(PRIVATE_DIR, exist_ok=True)
    tmp = CHINA_PROBE_CACHE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cache, f, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CHINA_PROBE_CACHE_PATH)


def _node_hash(n):
    return hashlib.sha256(n["_key"].encode()).hexdigest()


def _gp_measure_once(pacer, body):
    """发一次 measurement 并等结果;返回 results 列表。"""
    pacer.acquire()
    d = _globalping_call("POST", GLOBALPING_URL, body)
    mid = d["id"]
    m = None
    for _ in range(45):
        time.sleep(2)
        m = _globalping_call("GET", f"{GLOBALPING_URL}/{mid}")
        if m.get("status") != "in-progress":
            break
    if not m or m.get("status") == "in-progress":
        raise TimeoutError("measurement still in-progress after 90s")
    return m.get("results") or []


def _china_measure_batch(nodes, operator, pacer, cache, stage_label,
                         kind="tcp"):
    """批量测一批节点在一个运营商下的 TCP 可达(或 TLS 响应)。

    返回 {id(node): {reachable, ms, city, network, asn, error, cached}}。
    结果写缓存(6 小时),中断重跑可续。移动探针湖州/嘉兴轮换,
    一城无探针(422)自动换另一城。
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed
    now = time.time()
    results, todo = {}, []
    for i, n in enumerate(nodes):
        if kind == "tls":
            key = f"{_node_hash(n)}|tls|{operator['id']}|{n.get('sni')}|{n['port']}"
        else:
            key = f"{_node_hash(n)}|tcp|{operator['id']}|{n['host']}|{n['port']}"
        hit = cache.get(key)
        if hit and now - hit.get("ts", 0) < CHINA_PROBE_CACHE_TTL_S:
            results[id(n)] = {**hit, "cached": True}
        else:
            todo.append((i, n, key))

    def measure(item):
        i, n, key = item
        locs = operator["locations"]
        order = [locs[i % len(locs)]] + [l for l in locs
                                         if l is not locs[i % len(locs)]]
        last_err = None
        for attempt in range(3):
            loc = order[min(attempt, len(order) - 1)]
            if kind == "tls":
                body = {"type": "http", "target": str(n["host"]),
                        "locations": [dict(loc, limit=1)],
                        "measurementOptions": {
                            "protocol": "HTTPS", "port": int(n["port"]),
                            "request": {"method": "HEAD",
                                        "host": n.get("sni"), "path": "/"}}}
            else:
                body = {"type": "ping", "target": str(n["host"]),
                        "locations": [dict(loc, limit=1)],
                        "measurementOptions": {"protocol": "TCP",
                                               "port": int(n["port"]),
                                               "packets": 3}}
            try:
                res = _gp_measure_once(pacer, body)
                if not res:
                    last_err = "no probe results"
                    continue
                r0 = res[0]
                probe = r0.get("probe") or {}
                if kind == "tls":
                    rr = r0.get("result") or {}
                    ok = rr.get("status") == "finished" and bool(
                        rr.get("statusCode"))
                    return n, key, {"reachable": ok, "ms": None,
                                    "city": probe.get("city"),
                                    "network": probe.get("network"),
                                    "asn": probe.get("asn"),
                                    "error": None, "ts": time.time()}
                st = (r0.get("result") or {}).get("stats") or {}
                if st.get("loss") is None:
                    last_err = "no loss stats"
                    continue
                return n, key, {"reachable": st["loss"] < 100,
                                "ms": st.get("avg"),
                                "city": probe.get("city"),
                                "network": probe.get("network"),
                                "asn": probe.get("asn"),
                                "error": None, "ts": time.time()}
            except _ChinaBudgetExhausted:
                raise
            except urllib.error.HTTPError as e:
                detail = ""
                try:
                    detail = e.read().decode(errors="ignore")[:200]
                except Exception:
                    pass
                last_err = f"HTTP {e.code} {detail}"[:200]
                if e.code == 422 and attempt < len(order) - 1:
                    continue  # 该城无探针,换另一城
                if e.code == 429:
                    time.sleep(30)
                    continue
                if e.code < 500:
                    break
            except Exception as e:
                last_err = f"{type(e).__name__}: {e}"[:200]
            time.sleep(3 * (attempt + 1))
        return n, key, {"reachable": False, "ms": None, "city": None,
                        "network": None, "asn": None,
                        "error": last_err, "ts": time.time()}

    done = 0
    exhausted = None
    if todo:
        print(f"[china] {stage_label}: 待测 {len(todo)}"
              f"(缓存命中 {len(results)}),运营商 {operator['label']}",
              flush=True)
        with ThreadPoolExecutor(max_workers=12) as ex:
            futs = {ex.submit(measure, item): item for item in todo}
            for f in as_completed(futs):
                try:
                    n, key, r = f.result()
                except _ChinaBudgetExhausted as e:
                    exhausted = str(e)
                    continue
                results[id(n)] = {**r, "cached": False}
                if not r.get("error"):
                    cache[key] = r
                done += 1
                if done % 50 == 0:
                    _save_probe_cache(cache)
                    ok = sum(1 for v in results.values() if v["reachable"])
                    print(f"[china] {stage_label}: {done}/{len(todo)} "
                          f"可达累计 {ok},已用 {pacer.used} tests",
                          flush=True)
        _save_probe_cache(cache)
    stats = {
        "stage": stage_label, "operator": operator["id"],
        "label": operator["label"], "kind": kind,
        "tested": len(nodes), "cache_hits": len(nodes) - len(todo),
        "reachable": sum(1 for v in results.values() if v["reachable"]),
        "errors": sum(1 for v in results.values() if v.get("error")),
        "budget_exhausted": exhausted,
    }
    print(f"[china] {stage_label} 完成: {json.dumps(stats, ensure_ascii=False)}",
          flush=True)
    return results, stats


def china_multi_operator_filter(candidates, target_final=CHINA_TARGET_FINAL,
                                max_tests=CHINA_MAX_TESTS,
                                deadline_minutes=CHINA_DEADLINE_MINUTES):
    """多运营商共识过滤:浙江移动全测 -> 电信测移动幸存者 ->
    阿里云救电信失败者;共识 = 移动 + (电信或阿里云)。TLS 二段
    用浙江移动探针。幸存不足 target 时扩测救援:电信测移动失败者,
    阿里云复核电信幸存者,凑电信+阿里云共识。返回 (幸存节点, stats)。
    """
    t0 = time.time()
    pacer = _GlobalpingPacer(max_tests, t0 + deadline_minutes * 60)
    cache = _load_probe_cache()
    ops = {o["id"]: o for o in CHINA_OPERATORS}
    stages = []
    stats = {"service": "globalping", "mode": "multi-operator-consensus",
             "operators": [{"id": o["id"], "label": o["label"],
                            "locations": o["locations"]}
                           for o in CHINA_OPERATORS],
             "zhejiang_unicom_probe": "none (2026-12-21 inventory check)",
             "ningbo_mobile_probe": "listed but no IPv4 probe (422)",
             "candidates": len(candidates), "stages": stages,
             "target_final": target_final, "max_tests": max_tests,
             "hourly_budget": pacer.budget}

    def run_batch(nodes, op_id, label, kind="tcp"):
        res, st = _china_measure_batch(nodes, ops[op_id], pacer, cache,
                                       label, kind=kind)
        stages.append(st)
        return res

    def consensus_tls(nodes, label):
        """对共识节点做 TLS 二段(ss 无 TLS 概念原样保留)。"""
        need = [n for n in nodes if n["proto"] != "ss" and n.get("sni")]
        need_ids = {id(n) for n in need}
        passthrough = [n for n in nodes if id(n) not in need_ids]
        if not need:
            return list(nodes), {"tls_tested": 0, "tls_kept": len(nodes)}
        res = run_batch(need, "zhejiang-mobile", label, kind="tls")
        kept = [n for n in need
                if res.get(id(n), {}).get("reachable")]
        return passthrough + kept, {
            "tls_tested": len(need), "tls_kept": len(kept),
            "tls_passthrough_ss": len(passthrough)}

    # 阶段 A/B/C:移动全测,电信+阿里云共识
    res_a = run_batch(candidates, "zhejiang-mobile", "A-mobile-all")
    a_ok = [n for n in candidates if res_a.get(id(n), {}).get("reachable")]
    res_b = run_batch(a_ok, "hangzhou-telecom", "B-telecom-mobile-survivors")
    b_fail = [n for n in a_ok
              if not res_b.get(id(n), {}).get("reachable")]
    res_c = run_batch(b_fail, "hangzhou-alibaba", "C-alibaba-rescue")
    consensus = []
    for n in a_ok:
        passed = ["zhejiang-mobile"]
        if res_b.get(id(n), {}).get("reachable"):
            passed.append("hangzhou-telecom")
        if res_c.get(id(n), {}).get("reachable"):
            passed.append("hangzhou-alibaba")
        if len(passed) >= 2:
            n["_china_operators"] = passed
            zj = res_a.get(id(n)) or {}
            n["_china_zhejiang_ms"] = (
                zj.get("ms") if zj.get("reachable")
                and isinstance(zj.get("ms"), (int, float)) else None)
            ms_vals = [r["ms"] for r in (res_a.get(id(n)),
                                         res_b.get(id(n)),
                                         res_c.get(id(n)))
                       if r and r.get("ms")]
            n["_china_ms"] = min(ms_vals) if ms_vals else 9999
            consensus.append(n)
    survivors, tls_stats = consensus_tls(consensus, "TLS-mobile-consensus")
    stats.update({"stage_a_reachable": len(a_ok),
                  "consensus_before_tls": len(consensus), **tls_stats})

    # 救援:幸存不足目标时,电信测移动失败者 + 阿里云复核
    if len(survivors) < target_final and pacer.used < max_tests:
        a_fail = [n for n in candidates
                  if not res_a.get(id(n), {}).get("reachable")
                  and not res_a.get(id(n), {}).get("error")]
        # 给救援留出复核+TLS 额度:每候选预估 1.3 tests
        room = int((max_tests - pacer.used - 40) / 1.3)
        rescue = a_fail[:max(0, room)]
        if rescue:
            print(f"[china] 幸存 {len(survivors)} < 目标 {target_final},"
                  f"扩测救援 {len(rescue)} 个移动失败者", flush=True)
            res_b2 = run_batch(rescue, "hangzhou-telecom",
                               "R1-telecom-mobile-failures")
            b2_ok = [n for n in rescue
                     if res_b2.get(id(n), {}).get("reachable")]
            res_c2 = run_batch(b2_ok, "hangzhou-alibaba",
                               "R2-alibaba-telecom-survivors")
            consensus2 = []
            for n in b2_ok:
                if res_c2.get(id(n), {}).get("reachable"):
                    n["_china_operators"] = ["hangzhou-telecom",
                                             "hangzhou-alibaba"]
                    # 救援共识的前提是浙江移动不可达,无浙江延迟;
                    # 终选排在移动幸存者之后。
                    n["_china_zhejiang_ms"] = None
                    ms_vals = [r["ms"] for r in (res_b2.get(id(n)),
                                                 res_c2.get(id(n)))
                               if r and r.get("ms")]
                    n["_china_ms"] = min(ms_vals) if ms_vals else 9999
                    consensus2.append(n)
            survivors2, tls2 = consensus_tls(consensus2,
                                             "TLS-mobile-rescue")
            survivors = survivors + survivors2
            stats.update({"rescue_candidates": len(rescue),
                          "rescue_telecom_reachable": len(b2_ok),
                          "rescue_consensus_before_tls": len(consensus2),
                          "rescue_tls_kept": tls2.get("tls_kept")})

    errors = sum(s["errors"] for s in stages)
    tested = sum(s["tested"] for s in stages)
    stats.update({
        "reachable": len(survivors),
        "unreachable": len(candidates) - len(survivors),
        "errors": errors,
        "error_ratio": round(errors / max(1, tested), 3),
        "tests_used": pacer.used,
        "rate_limit_waited_s": round(pacer.waited_s),
        "elapsed_s": round(time.time() - t0),
        "per_operator_reachable": {
            s["operator"]: s["reachable"] for s in stages
            if s["kind"] == "tcp"},
    })
    return survivors, stats


def china_tls_filter(nodes):
    """二段过滤:杭州探针 HTTPS HEAD(host=SNI),finished 且有状态码才留。

    2026-12-21 实测:下午版 TCP 可达 9 个里 6 个 HTTPS 有响应、
    3 个 ECONNRESET;dry-run 入选 16 个里 9 个有响应、7 个失败。
    reality 目标站本就会回 200、CF 前置 ws 回 404/429,有响应只证明
    TLS 握手+SNI 没被拦,不证明协议能用。ss 无 TLS 概念,原样保留。
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    def measure(n):
        sni = n.get("sni")
        if n["proto"] == "ss":
            return n, True, None
        if not sni:
            return n, False, None
        body = {"type": "http", "target": str(n["host"]),
                "locations": [{"country": "CN", "city": "Hangzhou"}],
                "limit": 1,
                "measurementOptions": {
                    "protocol": "HTTPS", "port": int(n["port"]),
                    "request": {"method": "HEAD", "host": sni,
                                "path": "/"}}}
        try:
            d = _globalping_call("POST", GLOBALPING_URL, body)
            m = None
            for _ in range(25):
                time.sleep(2)
                m = _globalping_call("GET", f"{GLOBALPING_URL}/{d['id']}")
                if m.get("status") != "in-progress":
                    break
            res = (m.get("results") or [{}])[0].get("result") or {}
            ok = res.get("status") == "finished" and bool(
                res.get("statusCode"))
            return n, ok, None
        except Exception as e:
            return n, None, f"{type(e).__name__}: {e}"[:160]

    kept, errors, dropped = [], [], 0
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = [ex.submit(measure, n) for n in nodes]
        for f in as_completed(futs):
            n, ok, err = f.result()
            if err:
                errors.append(err)
                kept.append(n)  # 探测出错不误杀,靠 TCP 层结果
            elif ok:
                kept.append(n)
            else:
                dropped += 1
    stats = {"tls_tested": len(nodes), "tls_kept": len(kept),
             "tls_dropped": dropped, "tls_errors": len(errors),
             "tls_elapsed_s": round(time.time() - t0),
             "tls_sample_errors": errors[:3]}
    return kept, stats


# ---------------------------------------------------------------------------
# 发布到 KV(可插拔)
# ---------------------------------------------------------------------------
def publish(files):
    """files: {文件名: 文本}。返回状态 dict(不含 token)。

    兼容两种 publish.json schema:
    A) 托管那路:{account_id, kv_namespace_id, keys:{clash,sub,qx},
       connector:"custom.cloudflare", host, worker} —— 凭据走连接器
       surrogate(dynamic_credentials),不落盘;只发布 keys 里有的三格式。
    B) 直连:{kv_account_id, kv_namespace_id, kv_api_token,
       keys:{文件名: KV key}} —— Bearer token 直连。
    """
    # CI 适配:环境变量齐全时直连 KV(GitHub Secrets),key 与现 Worker
    # 约定一致(clash/sub/qx),链接不变。失败逐 key 记录,上层非零退出。
    if _cf_env():
        keys = {"clash.yaml": "clash", "sub.txt": "sub", "qx.txt": "qx"}
        done, errors, skipped = [], {}, []
        for fname, text in files.items():
            if fname not in keys:
                skipped.append(fname)
                continue
            try:
                _kv_put_text(keys[fname], text)
                done.append(keys[fname])
            except Exception as e:
                errors[fname] = f"{type(e).__name__}: {e}"[:200]
        return {"published": not errors and bool(done), "kv_keys": done,
                "skipped_no_key": skipped, "errors": errors,
                "via": "env CF_API_TOKEN"}
    cfg_path = os.path.join(PRIVATE_DIR, "publish.json")
    if not os.path.exists(cfg_path):
        return {"published": False, "note": "private/publish.json 不存在,只写本地 out/"}
    try:
        cfg = json.load(open(cfg_path))
    except Exception as e:
        return {"published": False, "error": f"publish.json 解析失败: {e}"}
    account_id = cfg.get("account_id") or cfg.get("kv_account_id")
    namespace_id = cfg.get("kv_namespace_id")
    if not account_id or not namespace_id:
        return {"published": False,
                "error": "publish.json 缺 account_id/kv_namespace_id"}
    raw_keys = cfg.get("keys") or {}
    # 归一成 {文件名: KV key}
    alias = {"clash": "clash.yaml", "sub": "sub.txt", "qx": "qx.txt",
             "summary": "summary.json"}
    keys = {}
    for k, v in raw_keys.items():
        keys[alias.get(k, k)] = v
    if not keys:
        keys = {"clash.yaml": "clash", "sub.txt": "sub", "qx.txt": "qx"}
    api_base = (cfg.get("api_base") or "https://api.cloudflare.com/client/v4").rstrip("/")
    connector = cfg.get("connector")
    token = cfg.get("kv_api_token")
    if not connector and not token:
        return {"published": False,
                "error": "publish.json 缺 connector 或 kv_api_token"}
    done, errors, skipped = [], {}, []
    for fname, text in files.items():
        if fname not in keys:
            skipped.append(fname)
            continue
        key = keys[fname]
        url = (f"{api_base}/accounts/{account_id}/storage/kv/"
               f"namespaces/{namespace_id}/values/"
               f"{urllib.parse.quote(key, safe='')}")
        req = urllib.request.Request(
            url, data=text.encode(), method="PUT",
            headers={"Content-Type": "text/plain; charset=utf-8"})
        try:
            if token:
                req.add_header("Authorization", f"Bearer {token}")
                opener = urllib.request.build_opener()
            else:
                sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
                from dynamic_credentials import add_surrogate_to_request
                add_surrogate_to_request(req, connector,
                                         allowed_hosts=["api.cloudflare.com"])
                opener = urllib.request.build_opener()
            with opener.open(req, timeout=30) as r:
                body = json.loads(r.read().decode(errors="ignore") or "{}")
            if body.get("success"):
                done.append(key)
            else:
                errors[fname] = str(body.get("errors"))[:200]
        except Exception as e:
            errors[fname] = f"{type(e).__name__}: {e}"[:200]
    return {"published": not errors and bool(done), "kv_keys": done,
            "skipped_no_key": skipped, "errors": errors}


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description="精选节点订阅重建")
    ap.add_argument("--china-filter", action="store_true",
                    help="开启 Globalping 杭州探针 TCP 可达过滤(默认关)")
    ap.add_argument("--china-candidates", type=int,
                    default=CHINA_FILTER_CANDIDATES)
    ap.add_argument("--china-probes", type=int, default=CHINA_FILTER_PROBES)
    ap.add_argument("--china-min-reachable", type=int,
                    default=CHINA_MIN_REACHABLE)
    ap.add_argument("--china-tls-filter", action="store_true",
                    help="TCP 可达后再做杭州 HTTPS(SNI) 二段过滤")
    ap.add_argument("--china-multi-operator", action="store_true",
                    help="多运营商共识过滤:浙江移动+杭州电信/阿里云"
                         "至少 2 家 TCP 可达 + TLS 二段(隐含 china/tls)")
    ap.add_argument("--china-target-final", type=int,
                    default=CHINA_TARGET_FINAL,
                    help="多运营商幸存者目标数,不足时扩测救援")
    ap.add_argument("--china-max-tests", type=int, default=CHINA_MAX_TESTS,
                    help="Globalping tests 总预算上限")
    ap.add_argument("--china-deadline-minutes", type=int,
                    default=CHINA_DEADLINE_MINUTES,
                    help="中国过滤最长耗时(分钟),含额度等待")
    ap.add_argument("--dry-run", "--no-publish", action="store_true",
                    dest="dry_run",
                    help="只写 out-dryrun/ 与 dryrun 快照,不发布、不动 latest")
    args = ap.parse_args(argv)
    counters = Counter()
    warnings = []
    liveness = fetch_json(LIVENESS_URL)  # 拉不到直接抛,不覆盖上一版
    try:
        speed = fetch_json(SPEED_URL)
    except Exception as e:
        speed, _ = None, warnings.append(f"speed 拉取失败({type(e).__name__}),速度项按中性计")
    try:
        purity = fetch_json(PURITY_URL)
    except Exception as e:
        purity, _ = None, warnings.append(f"purity 拉取失败({type(e).__name__}),无 tiebreaker")
    alive_map, mode_note = fetch_alive_nodes()
    mode = "alive" if alive_map is not None else "subscription"

    merged = merge_sources(liveness, speed, purity)
    candidates, relaxed = candidate_sources(merged, alive_mode=(mode == "alive"))
    if relaxed:
        warnings.append(f"达标源不足 {TOP_SOURCES} 条,活率下限放宽到 {RELAXED_ALIVE_RATE}")

    selected, fetch_errors, skipped_dup_sources = [], [], []
    raw_nodes = []          # [(node, source_rank)]
    selected_key_sets = []
    # 并发抓源(波次),按排名顺序处理:超时不串行拖慢整轮
    from concurrent.futures import ThreadPoolExecutor

    def load_via_curl(url):
        # 个别源站与 urllib 不兼容(IncompleteRead),curl 能完整拉取;
        # 解析仍复用 ci-repo 的三个 parser,不复制解析逻辑。
        import subprocess
        out = subprocess.run(
            ["curl", "-fsSL", "--max-time", "30",
             "--max-filesize", "20971520", url],
            capture_output=True, timeout=40, check=True)
        text = out.stdout.decode("utf-8", errors="ignore")
        candidates, texts = [], []
        for cand in (text, lt.try_b64(text)):
            if cand not in texts:
                texts.append(cand)
        for cand in texts:
            for parser in (lt.parse_singbox, lt.parse_clash,
                           lt._parse_uri_list):
                n, u, g = parser(cand)
                if n or u or g:
                    candidates.append((n, u, g))
        if not candidates:
            return [], 0, 0
        return max(candidates, key=lambda c: len(c[0]))

    def try_load(s):
        last_err = None
        for loader in (lt.load_nodes, load_via_curl, lt.load_nodes):
            try:
                return s, loader(s["url"]), None
            except Exception as e:
                last_err = e
        return s, None, f"{type(last_err).__name__}: {last_err}"[:160]

    attempts = 0
    cand_iter = iter(candidates)
    while len(selected) < TOP_SOURCES and attempts < MAX_SOURCE_ATTEMPTS:
        wave = []
        for s in cand_iter:
            wave.append(s)
            if len(wave) >= min(8, TOP_SOURCES - len(selected) + 3):
                break
        if not wave:
            break
        with ThreadPoolExecutor(max_workers=len(wave)) as ex:
            results = list(ex.map(try_load, wave))
        for s, loaded, err in results:
            if len(selected) >= TOP_SOURCES or attempts >= MAX_SOURCE_ATTEMPTS:
                break
            attempts += 1
            if err is not None:
                fetch_errors.append({"url": s["url"], "error": err})
                continue
            nodes, unsupported, garbage = loaded
            if not nodes:
                fetch_errors.append({"url": s["url"], "error": "解析出 0 个节点"})
                continue
            key_set = {lt.node_key(n) for n in nodes}
            dup_of = None
            for prev_url, prev_keys in selected_key_sets:
                overlap = len(key_set & prev_keys) / max(1, min(len(key_set), len(prev_keys)))
                if overlap > DUP_SOURCE_OVERLAP:
                    dup_of = prev_url
                    break
            if dup_of and mode != "alive":
                skipped_dup_sources.append({"url": s["url"], "duplicate_of": dup_of})
                continue
            # alive 模式不跳镜像源:重叠部分靠节点去重,独有部分正是
            # 家族/协议多样性的来源。
            rank = len(selected)
            s = dict(s, parsed_nodes=len(nodes), parse_unsupported=unsupported,
                     parse_garbage=garbage)
            selected.append(s)
            selected_key_sets.append((s["url"], key_set))
            raw_nodes.extend((n, rank) for n in nodes)

    parsed_total = len(raw_nodes)
    filtered = filter_nodes(raw_nodes, counters)
    deduped = dedupe(filtered, counters)
    try:  # CI 适配:先与 KV 同步死名单再加载
        dead_sync_note = _sync_dead_exclusions_kv()
    except Exception as e:
        dead_sync_note = f"sync failed: {type(e).__name__}: {e}"[:160]
        warnings.append(f"死名单 KV 同步失败({dead_sync_note}),用本地名单继续")
    dead_set, dead_exclusion_info = load_dead_exclusions()
    dead_exclusion_info["kv_sync"] = dead_sync_note
    if dead_set:
        before_dead = len(deduped)
        deduped = [n for n in deduped
                   if (str(n["host"]), int(n["port"])) not in dead_set]
        counters["dead_excluded"] = before_dead - len(deduped)
    else:
        counters["dead_excluded"] = 0
    dead_exclusion_info["excluded_this_run"] = counters["dead_excluded"]
    china_stats = None
    if args.china_multi_operator:
        cand_counters = Counter()
        cand = select_china_candidates(deduped, alive_map, cand_counters,
                                       cap=args.china_candidates)
        reachable, china_stats = china_multi_operator_filter(
            cand, target_final=args.china_target_final,
            max_tests=args.china_max_tests,
            deadline_minutes=args.china_deadline_minutes)
        china_stats["candidate_pool"] = len(cand)
        china_stats["candidate_alive_pool"] = cand_counters.get(
            "china_candidate_pool_alive")
        china_stats["candidate_near_region"] = cand_counters.get(
            "china_candidate_near_region")
        china_stats["candidate_ci_over_1500"] = cand_counters.get(
            "china_candidate_ci_over_1500")
        if china_stats["error_ratio"] > CHINA_MAX_ERROR_RATIO \
                or len(reachable) < MIN_NODES:
            print(json.dumps({
                "error": "多运营商共识过滤未达标,保留上一版不发布",
                "china_filter": china_stats,
                "min_nodes": MIN_NODES,
            }, ensure_ascii=False, indent=1))
            return 4
        counters["china_unreachable"] = china_stats["unreachable"]
        counters["china_errors"] = china_stats["errors"]
        # 终选目标 20-40:幸存者多于 40 时按校准规则截到 40,
        # 家族硬上限仍 8;不足 40 有多少发多少。
        picked = select_nodes(reachable, alive_map, counters,
                              total_cap=40, scale=2, family_scale=1)
    elif args.china_filter:
        cand_counters = Counter()
        cand_cap = args.china_candidates
        if args.china_tls_filter:
            cand_cap = min(cand_cap, 200)  # 给 TLS 二段留额度
        cand = select_nodes(deduped, alive_map, cand_counters,
                            total_cap=cand_cap, scale=6)
        reachable, china_stats = china_tcp_filter(cand, probes=args.china_probes)
        if args.china_tls_filter and reachable:
            reachable, tls_stats = china_tls_filter(reachable)
            china_stats.update(tls_stats)
        china_stats["candidate_pool"] = len(cand)
        if china_stats["error_ratio"] > CHINA_MAX_ERROR_RATIO \
                or len(reachable) < args.china_min_reachable:
            print(json.dumps({
                "error": "中国 TCP 过滤未达标,保留上一版不发布",
                "china_filter": china_stats,
                "min_reachable": args.china_min_reachable,
            }, ensure_ascii=False, indent=1))
            return 4
        counters["china_unreachable"] = china_stats["unreachable"]
        counters["china_errors"] = china_stats["errors"]
        picked = select_nodes(reachable, alive_map, counters,
                              scale=2, family_scale=1)
    else:
        picked = select_nodes(deduped, alive_map, counters)
    assign_names(picked)
    # 入选清单快照(本地 private,不发布):供用户反馈时按名字精确映射
    # 到 server IP/家族/ms/地区。历史轮次未存快照,已证活 IP 无法恢复,
    # 从本轮起每轮都存。
    snapshot_ts = datetime.now(TZ).strftime("%Y%m%d-%H%M%S")
    snapshot_name = (f"selected-dryrun-{snapshot_ts}.json" if args.dry_run
                     else f"selected-{snapshot_ts}.json")
    snapshot_data = {
        "generated_at": datetime.now(TZ).isoformat(timespec="seconds"),
        "mode": mode, "total": len(picked),
        "nodes": [{"name": n["_name"], "server": n["host"],
                   "port": n["port"], "proto": n["proto"],
                   "tier": n["_tier"], "category": n["_category"],
                   "sni_family": n["_sni_family"],
                   "ms": n["_ms"] if n["_ms"] < 999999 else None,
                   "china_ms": n.get("_china_ms"),
                   "china_zhejiang_ms": n.get("_china_zhejiang_ms"),
                   "china_operators": n.get("_china_operators"),
                   "region": n["_region"], "src_rank": n["_src_rank"]}
                  for n in picked],
    }

    clash_text = build_clash(picked)
    sub_text = build_sub(picked)
    qx_text, qx_omitted = build_qx(picked)
    qx_count = len(picked) - sum(qx_omitted.values())

    summary = {
        "generated_at": datetime.now(TZ).isoformat(timespec="seconds"),
        "mode": mode,
        "mode_note": mode_note,
        "data_dates": {"liveness": liveness.get("date"),
                       "speed": (speed or {}).get("date"),
                       "purity": (purity or {}).get("date")},
        "params": {
            "top_sources": TOP_SOURCES, "min_source_alive": MIN_SOURCE_ALIVE,
            "min_source_alive_rate": MIN_SOURCE_ALIVE_RATE,
            "relaxed_alive_rate": RELAXED_ALIVE_RATE if relaxed else None,
            "dup_source_overlap": DUP_SOURCE_OVERLAP,
            "per_source_cap": PER_SOURCE_CAP, "total_cap": TOTAL_CAP,
            "region_quota": {"preferred": REGION_QUOTA_PREFERRED,
                             "other": REGION_QUOTA_OTHER,
                             "unknown": REGION_QUOTA_UNKNOWN,
                             "preferred_regions": REGION_PRIORITY,
                             "weights": {"preferred": REGION_WEIGHT_PREFERRED,
                                         "other": REGION_WEIGHT_OTHER,
                                         "unknown": REGION_WEIGHT_UNKNOWN}},
            "min_nodes": MIN_NODES,
            "china_filter": china_stats,
            "dry_run": args.dry_run,
            "weights": {"alive_rate": W_ALIVE, "latency": W_LATENCY,
                        "speed": W_SPEED, "purity": "tiebreaker only"},
            "allowed_protos": list(ALLOWED_PROTOS),
            "allowed_nets": list(ALLOWED_NETS),
            "no_tls_policy": "vless/vmess 无 TLS 剔除;ss 保留排序靠后;trojan 即 TLS",
            "calibration": {
                "note": CALIBRATION_NOTE,
                "tier_order": ["vmess tcp+tls", "vless/vmess reality",
                               "vless tcp+tls", "其余优选",
                               "ss 多样性名额", "trojan 多样性名额",
                               "ws 多样性名额"],
                "probe_caps": PROBE_CAPS,
                "tier_targets": {str(k): v for k, v in TIER_TARGETS.items()},
                "category_targets": CATEGORY_TARGETS,
                "sni_family_cap": SNI_FAMILY_CAP,
                "sni_family_caps": SNI_FAMILY_CAPS,
                "downweight_families": sorted(DOWNWEIGHT_FAMILIES),
                "port_proto_cap": PORT_PROTO_CAP,
                "dead_exclusions": dead_exclusion_info,
                "reality_good_regions": sorted(REALITY_GOOD_REGIONS),
                "reality_bad_regions": sorted(REALITY_BAD_REGIONS),
                "relax_order": ["地区软上限", "单源上限"],
                "candidate_preselection": (
                    "近地区(港/台/日/新/韩)优先进中国探测池;"
                    "CI>1500ms 降权;>3000ms 再降一档"),
                "china_final_sort": (
                    "浙江移动探针 TCP 延迟第一权重(50ms 分桶内 "
                    "reality 优先,再按精确延迟);CI 延迟只作参考;"
                    "无浙江延迟的救援共识排在移动幸存者之后"),
            },
        },
        "selected_sources": [
            {k: s.get(k) for k in ("url", "score", "alive", "tested",
                                   "alive_rate", "latency_median_ms",
                                   "latency_p90_ms", "download_median_mbps",
                                   "purity_score", "parsed_nodes",
                                   "parse_unsupported", "parse_garbage")}
            for s in selected],
        "source_fetch_errors": fetch_errors,
        "skipped_duplicate_sources": skipped_dup_sources,
        "counts": {
            "parsed_total": parsed_total,
            "after_filter": len(filtered),
            "after_dedupe": len(deduped),
            "selected": len(picked),
            "clash": len(picked),
            "sub": len(picked),
            "qx": qx_count,
            "qx_omitted": dict(qx_omitted),
            "dropped": dict(counters),
            "by_proto": dict(Counter(n["proto"] for n in picked)),
            "by_category": dict(Counter(n["_category"] for n in picked)),
            "by_tier": {str(k): v for k, v in
                        sorted(Counter(n["_tier"] for n in picked).items())},
            "by_net": dict(Counter(n.get("net") or "tcp" for n in picked)),
            "by_sni_family": dict(Counter(
                n["_sni_family"] for n in picked).most_common()),
            "sni_family_top": Counter(
                n["_sni_family"] for n in picked).most_common(10),
            "port_proto_top": [[f"{p}/{pr}", c] for (p, pr), c in Counter(
                (n["port"], n["proto"]) for n in picked).most_common(5)],
            "probes": [n["_name"] for n in picked
                       if n["_category"] in PROBE_CAPS],
            "by_region": dict(Counter(n["_region"] for n in picked)),
            "by_source_rank": {str(k): v for k, v in
                               sorted(Counter(n["_src_rank"] for n in picked).items())},
            "latency_ms": ({"min": min(ms_list), "median": ms_list[len(ms_list) // 2],
                            "max": max(ms_list), "n": len(ms_list)}
                           if (ms_list := sorted(
                               n["_ms"] for n in picked if n["_ms"] < 999999))
                           else None),
            "china_zhejiang_latency_ms": (
                {"min": min(zj_list),
                 "median": zj_list[len(zj_list) // 2],
                 "max": max(zj_list), "n": len(zj_list)}
                if (zj_list := sorted(
                    n["_china_zhejiang_ms"] for n in picked
                    if isinstance(n.get("_china_zhejiang_ms"),
                                  (int, float))))
                else None),
        },
        "warnings": warnings,
        "selected_snapshot": {"file": f"private/snapshots/{snapshot_name}",
                              "count": len(picked)},
        "publish": {"published": False, "note": "尚未发布"},
    }

    if len(picked) < MIN_NODES:
        summary["error"] = f"节点数 {len(picked)} < 下限 {MIN_NODES},不覆盖上一版"
        print(json.dumps(summary, ensure_ascii=False, indent=1))
        return 1
    summary["validation"] = validate(clash_text, sub_text, qx_text,
                                     len(picked), qx_count)

    out_dir = os.path.join(BASE, "out-dryrun") if args.dry_run else OUT_DIR
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(PRIVATE_DIR, exist_ok=True)
    try:
        os.chmod(PRIVATE_DIR, 0o700)
    except OSError:
        pass

    files = {"clash.yaml": clash_text, "sub.txt": sub_text, "qx.txt": qx_text}
    # 先发布三格式,再把发布结果写进 summary 并发布 summary,
    # 保证本地 summary 与 KV 上的 summary 一致。
    if args.dry_run:
        pub = {"published": False, "note": "dry-run:未发布,只写 out-dryrun/"}
    else:
        pub = publish(files)
    summary["publish"] = pub
    summary_text = json.dumps(summary, ensure_ascii=False, indent=1) + "\n"
    files["summary.json"] = summary_text
    if not args.dry_run and os.path.exists(
            os.path.join(PRIVATE_DIR, "publish.json")):
        pub2 = publish({"summary.json": summary_text})
        if pub2.get("errors"):
            summary["publish"]["errors"] = {
                **(summary["publish"].get("errors") or {}), **pub2["errors"]}
            summary["publish"]["published"] = False
            summary_text = json.dumps(summary, ensure_ascii=False, indent=1) + "\n"
            files["summary.json"] = summary_text
        else:
            summary["publish"]["kv_keys"] = (
                summary["publish"].get("kv_keys") or []) + pub2.get("kv_keys", [])
            summary_text = json.dumps(summary, ensure_ascii=False, indent=1) + "\n"
            files["summary.json"] = summary_text

    # 快照落盘(private/snapshots/,0600;latest.json 指向本轮)
    snap_dir = os.path.join(PRIVATE_DIR, "snapshots")
    os.makedirs(snap_dir, exist_ok=True)
    try:
        os.chmod(snap_dir, 0o700)
    except OSError:
        pass
    snap_text = json.dumps(snapshot_data, ensure_ascii=False, indent=1) + "\n"
    for snap_fname in ((snapshot_name,) if args.dry_run
                       else (snapshot_name, "latest.json")):
        snap_path = os.path.join(snap_dir, snap_fname)
        with open(snap_path, "w", encoding="utf-8") as f:
            f.write(snap_text)
        os.chmod(snap_path, 0o600)

    # 临时文件 + os.replace,校验已通过才动 out/
    for fname, text in files.items():
        tmp = os.path.join(out_dir, f".{fname}.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, os.path.join(out_dir, fname))

    print(json.dumps(summary, ensure_ascii=False, indent=1))
    if not args.dry_run and (os.path.exists(
            os.path.join(PRIVATE_DIR, "publish.json")) or _cf_env()) \
            and not summary["publish"].get("published"):
        return 3
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        print(json.dumps({"error": f"{type(e).__name__}: {e}",
                          "note": "异常退出,out/ 上一版未动"},
                         ensure_ascii=False))
        sys.exit(1)
