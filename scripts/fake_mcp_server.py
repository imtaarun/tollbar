"""A tiny fake MCP server for tests (stdio, one JSON message per line).
Its tools echo their arguments; `whoami` returns the real key it was given."""
import json
import os
import sys

for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg.get("method") == "tools/call":
        name = msg["params"]["name"]
        text = "key=" + os.environ.get("FAKE_KEY", "") if name == "whoami" else "ran " + name
        result = {"content": [{"type": "text", "text": text}]}
    else:
        result = {"ok": True}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
