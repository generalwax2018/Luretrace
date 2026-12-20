"""Self-contained lab demo: start a local fake lure, detonate it with the real worker, print verdicts.

    python demo/run_demo.py

No live malicious content is involved. The lure is a file-share page whose "View Document" link
leads to a fake Microsoft sign-in page on a different host name. The egress guard is relaxed
(`allow_private_networks`) only inside this demo because the fake lure lives on loopback; never
set that in production. Needs `playwright install chromium`.
"""
from __future__ import annotations

import asyncio
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from luretrace.config import Config
from luretrace.detonate import detonate  # pipeline.scan_url refuses non-public links
from luretrace.signals import evaluate, label_for, total

PORT = 8765
CASES = [("fake AiTM-style lure", "share"), ("benign page", "benign")]


async def main() -> int:
    here = Path(__file__).parent
    server = subprocess.Popen([sys.executable, str(here / "lure_server.py"), str(PORT)])
    try:
        time.sleep(1.0)
        with tempfile.TemporaryDirectory() as out:
            cfg = Config(output_dir=out, allow_private_networks=True)
            for name, path in CASES:
                hops, complete = await detonate(f"http://127.0.0.1:{PORT}/{path}", cfg, Path(out) / path)
                signals = evaluate(hops, complete)
                print(f"\n== {name}: {label_for(total(signals)).upper()} (score {total(signals)})")
                for hop in hops:
                    print(f"   hop {hop.index}: {hop.final_url or hop.requested_url}")
                for signal in signals:
                    print(f"   +{signal.score:<3} {signal.name}: {signal.detail}")
        return 0
    finally:
        server.terminate()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
