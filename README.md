# v2ray-liveness

Daily liveness sweep of public V2Ray / Clash subscription links.

## What it does

`livetest_direct.py` takes the subscription list from
`quality-screening-20261130.json`, loads every node in every subscription,
dedups them globally (the same server shows up in several lists) and dials
each unique node once directly with xray (local test client, localhost-only
SOCKS inbounds), checking `http://www.gstatic.com/generate_204` through it.
A `204` counts as alive. Results land in `results/` as
`liveness-YYYYMMDD.json` plus `liveness-latest.json`. A full sweep is about
31,000 unique nodes and takes roughly 20–30 minutes; results are written
incrementally, so an interrupted run still leaves a partial file marked
`complete: false`.

No proxy service is run or published. Nothing here serves traffic to anyone;
it only measures whether public nodes answer.

## Schedule

GitHub Actions, daily at 01:30 CST (`30 17 * * *` UTC), plus on push to the
script/workflow and manual dispatch.

## Results

`results/liveness-latest.json` — one entry per subscription: `url`, `tested`,
`alive`, `unsupported`, `alive_rate`. A `tested` of 0 means the subscription
could not be parsed that day, not that it is dead.
