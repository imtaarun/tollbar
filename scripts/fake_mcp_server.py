"""A tiny fake MCP server for tests (stdio, one JSON message per line).
Its tools echo their arguments; `whoami` returns the real key it was given."""
import json
import os
import sys

def answer(msg):
    if msg.get("method") == "tools/call":
        name = msg["params"]["name"]
        text = "key=" + os.environ.get("FAKE_KEY", "") if name == "whoami" else "ran " + name
        result = {"content": [{"type": "text", "text": text}]}
    else:
        result = {"ok": True}
    return {"jsonrpc": "2.0", "id": msg["id"], "result": result}


# Batches (JSON arrays) are answered too, so a test can tell if one got through.
for line in sys.stdin:
    msg = json.loads(line)
    msgs = msg if isinstance(msg, list) else [msg]
    for m in msgs:
        if "id" in m:
            print(json.dumps(answer(m)), flush=True)
