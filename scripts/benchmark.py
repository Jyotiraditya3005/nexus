"""
Measures a running NEXUS in demo mode, over HTTP, with real MCP calls.

    ./run.sh --demo                      # in one terminal
    backend/venv/bin/python scripts/benchmark.py --requests 1000 --concurrency 10
"""
import argparse
import asyncio
import json
import os
import platform
import statistics
import time
from pathlib import Path

import httpx

parser = argparse.ArgumentParser()
parser.add_argument("--url", default="http://127.0.0.1:8000")
parser.add_argument("--requests", type=int, default=1000)
parser.add_argument("--concurrency", type=int, default=10)
parser.add_argument("--credentials", default="backend/.data-demo/demo-credentials.json")
args = parser.parse_args()


async def main() -> None:
    key = json.loads(Path(args.credentials).read_text())["agents"]["code-review-agent"]
    body = {"server_name": "docs", "tool_name": "search_docs", "arguments": {"query": "fraud"}}
    results, queue = [], asyncio.Queue()
    for _ in range(args.requests):
        queue.put_nowait(None)

    async with httpx.AsyncClient(base_url=args.url, headers={"Authorization": f"Bearer {key}"}, timeout=60,
                                 limits=httpx.Limits(max_connections=args.concurrency)) as client:
        for _ in range(20):
            (await client.post("/api/tools/execute", json=body)).raise_for_status()

        async def worker() -> None:
            while not queue.empty():
                queue.get_nowait()
                start = time.perf_counter()
                r = await client.post("/api/tools/execute", json=body)
                total = (time.perf_counter() - start) * 1000
                out = r.json() if r.status_code == 200 else {}
                results.append((total, out.get("gateway_ms"), out.get("duration_ms"), out.get("status")))

        started = time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(args.concurrency)))
        elapsed = time.perf_counter() - started

    ok = [r for r in results if r[3] == "success"]
    print(f"{platform.machine()}, {os.cpu_count()} CPUs, Python {platform.python_version()}")
    print(f"{len(ok)}/{len(results)} succeeded, concurrency {args.concurrency}, {len(results) / elapsed:.0f} calls/s\n")
    print(f"{'milliseconds':<28}{'p50':>8}{'p95':>8}{'p99':>8}")
    for label, i in (("end to end", 0), ("policy, risk, audit (NEXUS)", 1), ("upstream MCP call", 2)):
        q = statistics.quantiles([r[i] for r in ok], n=100)
        print(f"{label:<28}{q[49]:>8.1f}{q[94]:>8.1f}{q[98]:>8.1f}")


asyncio.run(main())
