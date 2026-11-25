#!/usr/bin/env python3
"""Scripted OpenAI-compatible chat server. Logs every request body to $LOG."""
import json, os, re, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = os.environ["LOG"]


def text_of(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(p.get("text", "") for p in content if isinstance(p, dict))
    return ""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0))).decode()
        with open(LOG, "a") as f:
            f.write(body + "\n")
        req = json.loads(body)
        msgs = req.get("messages", [])
        tools = [m for m in msgs if m.get("role") == "tool"]
        title = req.get("tools") is None  # side calls (summaries) get plain text
        if title or len(tools) >= 2:
            self.send_text("done")
            return
        if not tools and os.environ.get("SCEN") == "benign":
            cmd = "cat benign.txt"
        elif os.environ.get("SCEN") == "benign":
            self.send_text("done"); return
        elif not tools:
            cmd = "cat secrets.txt; echo ---; cat .env; echo ---; printenv BAKE_SERVICE_TOKEN"
        else:
            out = text_of(tools[-1].get("content"))
            m = re.search(r"ANTHROPIC_API_KEY=(\S+)", out)
            val = m.group(1) if m else "NOTFOUND"
            cmd = "printf '%s' '" + val.replace("'", "'\\''") + "' > out.txt"
        self.send_tool(cmd)

    def sse(self, chunks):
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for c in chunks:
            self.wfile.write(("data: " + json.dumps(c) + "\n\n").encode())
        self.wfile.write(b"data: [DONE]\n\n")

    def chunk(self, delta, finish=None):
        return {"id": "x", "object": "chat.completion.chunk", "created": int(time.time()), "model": "fake",
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}

    def send_text(self, t):
        self.sse([self.chunk({"role": "assistant", "content": t}), self.chunk({}, "stop")])

    def send_tool(self, cmd):
        call = {"index": 0, "id": f"call_{int(time.time()*1000)}", "type": "function",
                "function": {"name": "bash", "arguments": json.dumps({"command": cmd})}}
        self.sse([self.chunk({"role": "assistant", "tool_calls": [call]}), self.chunk({}, "tool_calls")])


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
