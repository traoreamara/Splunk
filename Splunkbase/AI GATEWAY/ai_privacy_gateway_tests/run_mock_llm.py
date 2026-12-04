# -*- coding: utf-8 -*-
"""Test-only OpenAI-compatible echo provider: answers "ECHO: <last user message>" and logs what it
receives (tokenized prompts) as JSON lines. Usage: python3 run_mock_llm.py --port 8892 --log /path/mock.log"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakes import FakeLLM  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, default=8892)
ap.add_argument("--log", required=True)
a = ap.parse_args()
llm = FakeLLM("openai", port=a.port)
seen = 0
while True:
    time.sleep(0.5)
    while seen < len(llm.received):
        r = llm.received[seen]
        seen += 1
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "path": r["path"],
               "auth_scheme": (r["headers"].get("authorization") or "").split(" ")[0],
               "model": r["body"].get("model"), "messages": r["body"].get("messages")}
        with open(a.log, "a") as f:
            f.write(json.dumps(rec) + "\n")
