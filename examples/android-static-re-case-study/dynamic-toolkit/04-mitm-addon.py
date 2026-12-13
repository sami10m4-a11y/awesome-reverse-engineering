#!/usr/bin/env python3
"""
04-mitm-addon.py — mitmproxy addon that records ExampleBroker app traffic (HTTP + WebSocket).

Writes, under --set lb_dir (default ./lb-capture):
    index.jsonl        one JSON object per HTTP flow and per WebSocket connection
    bodies/            request/response bodies (text inline, binary as .bin)
    websocket/         one file per WebSocket connection with every frame, timestamped
  .. plus a live one-line-per-flow summary on stdout.

Options (mitmproxy --set k=v):
    lb_dir        output directory                      (default: lb-capture)
    lb_hosts      comma-separated host substrings to capture, empty = all
                  (default: examplebroker-api.com,examplebroker,examplebroker-brand2,examplebroker-brand3,examplebroker-ctrl.com)
    lb_all        true = capture every host, ignores lb_hosts   (default: false)
    lb_max_body   max bytes of a body written to disk, 0 = no limit (default: 8388608)
    lb_redact     true = mask Authorization / cookie / x-api-signature values  (default: true)
    lb_preview    characters of a WebSocket frame kept in index.jsonl (default: 200)

Run:
    mitmdump -s 04-mitm-addon.py --set lb_dir=lb-capture -p 8080

Notes:
  * HTTP/2 is downgraded by mitmproxy unless you pass --set http2=false to disable it;
    for a protobuf/binary API keep HTTP/2 ON (default) and read bodies as bytes.
  * This addon never modifies traffic; it only records. Use --modify-body etc. for that.
  * Redaction limits (lb_redact, default on): REDACT_HEADERS masks known auth/session headers;
    REDACT_BODY_KEYS masks JSON string values for common credential key names, applied to request
    and response bodies and to WebSocket text frames. It is a plain-text pattern match — it does
    NOT parse or redact binary/protobuf/msgpack payloads (the WS binary frames this target uses
    carry credentials in a non-JSON wire format and will NOT be redacted). Treat every captured
    body and frame as sensitive until you have manually checked it, and do not share raw captures.
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
from typing import Any, IO

from mitmproxy import ctx, http

DEFAULT_HOSTS = "examplebroker-api.com,examplebroker,examplebroker-brand2,examplebroker-brand3,examplebroker-ctrl.com"
REDACT_HEADERS = re.compile(r"^(authorization|cookie|set-cookie|x-api-signature|x-auth-block|x-session-id)$", re.I)
REDACT_BODY_KEYS = re.compile(rb'("(?:password|passwd|token|access_token|refresh_token|signature|secret)"\s*:\s*")([^"]*)(")', re.I)
RUN_ID = str(int(time.time()))  # distinguishes filenames across separate captures into the same lb_dir


def now() -> float:
    return time.time()


def slug(s: str, n: int = 60) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", s)[:n]
    return s.strip("_") or "x"


class LBCapture:
    def __init__(self) -> None:
        self.dir = "lb-capture"
        self.hosts: list[str] = []
        self.all = False
        self.max_body = 8 << 20
        self.redact = True
        self.preview = 200
        self._index: IO[str] | None = None
        self._n = 0
        self._flows = 0
        self._ws: dict[str, dict[str, Any]] = {}
        self._per_host: dict[str, int] = {}

    # ---------------------------------------------------------------- options
    def load(self, loader) -> None:
        loader.add_option("lb_dir", str, "lb-capture", "output directory")
        loader.add_option("lb_hosts", str, DEFAULT_HOSTS, "comma-separated host substrings to capture")
        loader.add_option("lb_all", bool, False, "capture every host")
        loader.add_option("lb_max_body", int, 8 << 20, "max bytes of a body saved, 0 = unlimited")
        loader.add_option("lb_redact", bool, True, "mask credentials in headers and JSON bodies")
        loader.add_option("lb_preview", int, 200, "characters of a WebSocket frame kept in the index")

    def configure(self, updated) -> None:
        opts = ctx.options
        self.dir = opts.lb_dir
        self.all = bool(opts.lb_all)
        self.hosts = [h.strip().lower() for h in str(opts.lb_hosts).split(",") if h.strip()]
        self.max_body = int(opts.lb_max_body)
        self.redact = bool(opts.lb_redact)
        self.preview = int(opts.lb_preview)
        os.makedirs(os.path.join(self.dir, "bodies"), exist_ok=True)
        os.makedirs(os.path.join(self.dir, "websocket"), exist_ok=True)
        if self._index is None:
            self._index = open(os.path.join(self.dir, "index.jsonl"), "a", buffering=1)

    # ---------------------------------------------------------------- helpers
    def want(self, host: str) -> bool:
        if self.all:
            return True
        h = (host or "").lower()
        return any(s in h for s in self.hosts)

    def write_index(self, rec: dict[str, Any]) -> None:
        if self._index is None:
            self.configure(None)
        assert self._index is not None
        self._index.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def body_file(self, kind: str, name: str, data: bytes) -> str | None:
        if data is None:
            return None
        if self.redact:
            data = REDACT_BODY_KEYS.sub(rb"\1<redacted>\3", data)
        if self.max_body and len(data) > self.max_body:
            data = data[: self.max_body]
        self._n += 1
        text = False
        try:
            data.decode("utf-8")
            text = True
        except UnicodeDecodeError:
            text = False  # not UTF-8 text; store as .bin below
        ext = "txt" if text else "bin"
        rel = os.path.join("bodies", f"{RUN_ID}-{self._n:05d}-{kind}-{slug(name)}.{ext}")
        with open(os.path.join(self.dir, rel), "wb") as fh:
            fh.write(data)
        return rel

    def hdrs(self, headers) -> dict[str, str]:
        out = {}
        for k, v in headers.items():
            out[k] = "<redacted>" if (self.redact and REDACT_HEADERS.match(k)) else v
        return out

    def too_big(self, headers) -> bool:
        return False

    # ---------------------------------------------------------------- HTTP
    def request(self, flow: http.HTTPFlow) -> None:
        if not self.want(flow.request.host):
            return
        self._flows += 1
        self._per_host[flow.request.host] = self._per_host.get(flow.request.host, 0) + 1
        ctx.log.info(f"-> {flow.request.method} {flow.request.pretty_url}")

    def response(self, flow: http.HTTPFlow) -> None:
        if not self.want(flow.request.host):
            return
        req, resp = flow.request, flow.response
        req_body = req.raw_content or b""
        resp_body = (resp.raw_content or b"") if resp is not None else b""
        rec = {
            "kind": "http",
            "t": now(),
            "id": flow.id,
            "host": req.host,
            "method": req.method,
            "url": req.pretty_url,
            "http_version": req.http_version,
            "status": resp.status_code if resp else None,
            "req_bytes": len(req_body),
            "resp_bytes": len(resp_body),
            "req_headers": self.hdrs(req.headers),
            "resp_headers": self.hdrs(resp.headers) if resp else {},
            "req_body_file": self.body_file("req", req.path, req_body) if req_body else None,
            "resp_body_file": self.body_file("resp", req.path, resp_body) if resp_body else None,
        }
        if resp is not None and resp.headers.get("content-type", "").startswith("application/grpc"):
            rec["grpc"] = True
        self.write_index(rec)
        ctx.log.info(f"<- {rec['status']} {req.pretty_url} req={rec['req_bytes']}B resp={rec['resp_bytes']}B")

    def error(self, flow: http.HTTPFlow) -> None:
        if not self.want(flow.request.host):
            return
        self.write_index({
            "kind": "error", "t": now(), "id": flow.id, "host": flow.request.host,
            "url": flow.request.pretty_url, "error": str(flow.error) if flow.error else "?",
        })
        ctx.log.warn(f"!! {flow.request.pretty_url} {flow.error}")

    # ---------------------------------------------------------------- WebSocket
    def websocket_start(self, flow: http.HTTPFlow) -> None:
        if not self.want(flow.request.host):
            return
        path = os.path.join("websocket", f"{slug(flow.request.host)}-{slug(flow.request.path)}-{int(now())}.log")
        self._ws[flow.id] = {"file": path, "n": 0, "bytes": 0, "started": now()}
        self.write_index({
            "kind": "ws-open", "t": now(), "id": flow.id, "host": flow.request.host,
            "url": flow.request.pretty_url, "file": path,
        })
        ctx.log.info(f"WS open {flow.request.pretty_url} -> {path}")

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        st = self._ws.get(flow.id)
        if st is None or flow.websocket is None:
            return
        msg = flow.websocket.messages[-1]
        content = msg.content or b""
        if self.redact:
            content = REDACT_BODY_KEYS.sub(rb"\1<redacted>\3", content)
        st["n"] += 1
        st["bytes"] += len(content)
        direction = "C->S" if msg.from_client else "S->C"
        with open(os.path.join(self.dir, st["file"]), "ab") as fh:
            fh.write(f"{now():.3f} {direction} {msg.type.name} {len(content)}B\n".encode())
            fh.write(content + b"\n")
        preview = ""
        try:
            preview = content.decode("utf-8")[: self.preview]
        except UnicodeDecodeError:
            preview = "base64:" + base64.b64encode(content[: self.preview]).decode()
        self.write_index({
            "kind": "ws-msg", "t": now(), "id": flow.id, "host": flow.request.host,
            "url": flow.request.pretty_url, "dir": direction, "type": msg.type.name,
            "len": len(content), "preview": preview, "file": st["file"],
        })
        ctx.log.info(f"WS {direction} {msg.type.name} {len(content)}B {preview[:120]!r}")

    def websocket_end(self, flow: http.HTTPFlow) -> None:
        st = self._ws.pop(flow.id, None)
        if st is None:
            return
        ws = flow.websocket
        self.write_index({
            "kind": "ws-close", "t": now(), "id": flow.id, "host": flow.request.host,
            "url": flow.request.pretty_url, "frames": st["n"], "bytes": st["bytes"],
            "duration_s": round(now() - st["started"], 3), "file": st["file"],
            "close_code": getattr(ws, "close_code", None), "close_reason": getattr(ws, "close_reason", None),
            "closed_by_client": getattr(ws, "closed_by_client", None),
        })
        ctx.log.info(f"WS close {flow.request.pretty_url} frames={st['n']} bytes={st['bytes']}")

    # ---------------------------------------------------------------- shutdown
    def done(self) -> None:
        if self._index is not None:
            self._index.close()
            self._index = None
        ctx.log.info(f"capture summary: {self._flows} captured HTTP flows; by host: {self._per_host}")


addons = [LBCapture()]
