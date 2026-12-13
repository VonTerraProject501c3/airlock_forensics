"""Garbled model replies are failed answers everywhere (task 4I.4).

On 2026-11-29 the model ran on a GPU path that produced ``[]([]([]...`` for every prompt; the
ask window refused to run it as SQL, but nothing named the fault.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from airlock_ai import describe, llm

JUNK = "[]([]([]([]([]([]([]([]([]([]([]([]([]([]([]([]9{}"


@pytest.mark.parametrize(
    "text",
    [
        JUNK,
        "{}{}{}{}{}{}{}{}{}{}{}{}{}{}",
        "!!!???!!!???!!!???",
        "the the the the the the the the the",
    ],
)
def test_garbled(text: str) -> None:
    assert llm.garbled(text)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[]",
        "A grey square on a white background. It has no text.",
        "SELECT COUNT(*) AS n FROM v_files WHERE deleted = 1 AND type LIKE 'video/%'",
        "Two people stand next to a red car; a sign reads 'OPEN 9-5'.",
        "F-000123, F-000124 and F-000125 are deleted videos from the same folder.",
    ],
)
def test_readable(text: str) -> None:
    assert not llm.garbled(text)


class _Server(BaseHTTPRequestHandler):
    def log_message(self, *_a: object) -> None:
        pass

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        body = json.dumps(
            {"choices": [{"message": {"content": JUNK}, "finish_reason": "length"}]}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_chat_marks_a_garbled_reply_and_drops_its_text() -> None:
    srv = HTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        client = llm.LlamaClient(base_url=f"http://127.0.0.1:{srv.server_port}")
        reply = client.chat("system", text="data", seed=1, max_tokens=8)
    finally:
        srv.shutdown()
    assert reply.garbled and reply.declined and reply.text == ""
    assert reply.raw_excerpt.startswith("[]([]")


def test_a_garbled_description_is_an_error_not_a_refusal(airlock_env: Path) -> None:
    class Client:
        def chat(self, *_a: object, **_k: object) -> llm.Reply:
            return llm.Reply("", True, "length", JUNK, garbled=True)

    info = llm.ModelInfo("M", "/m", "0" * 64)
    d = describe.Describer(Client(), info=info, tier="tier2")  # type: ignore[arg-type]
    img = airlock_env / "a.png"
    img.write_bytes(b"\x89PNG\r\n\x1a\n")
    res = d.image(img, "1" * 64)
    assert res.status == "error" and res.description == ""
    assert "not readable text" in res.detail
