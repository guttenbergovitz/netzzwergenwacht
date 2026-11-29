#!/usr/bin/env python3
"""Reproducible competitive benchmark harness for NetzZwergenWacht, SquirrelScan, and SiteOne Crawler.

Starts a local HTTP fixture server that independently counts total requests,
conditional requests, HTTP 304 responses, HTTP 200 responses, and transferred bytes,
then executes each available tool with LLM features disabled and writes a
machine-readable JSON report to `target/benchmark-results.json`.
"""

import http.server
import json
import os
import platform
import shutil
import socketserver
import subprocess
import tempfile
import threading
import time
from pathlib import Path

TINY_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)


class FixtureMetrics:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self.lock:
            self.total_requests = 0
            self.conditional_requests = 0
            self.responses_200 = 0
            self.responses_304 = 0
            self.transferred_bytes = 0


METRICS = FixtureMetrics()


class FixtureHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        inm = self.headers.get("If-None-Match")
        with METRICS.lock:
            METRICS.total_requests += 1
            if inm:
                METRICS.conditional_requests += 1

        if self.path == "/robots.txt":
            body = b"User-agent: *\nAllow: /\n"
            ctype = "text/plain"
            etag = None
        elif self.path == "/app.css":
            body = b"body { color: #111; }"
            ctype = "text/css"
            etag = '"css-v1"'
        elif self.path == "/hero.png":
            body = TINY_PNG
            ctype = "image/png"
            etag = '"png-v1"'
        elif inm == '"page-v1"' and self.path in ("/", "/about", "/defective"):
            with METRICS.lock:
                METRICS.responses_304 += 1
            self.send_response(304)
            self.send_header("ETag", '"page-v1"')
            self.end_headers()
            return
        elif self.path == "/about":
            body = (
                b'<!doctype html><html lang="en"><head><title>About Us</title>'
                b'<link rel="stylesheet" href="/app.css"></head>'
                b'<body><h1>About</h1><a href="/defective">Defective</a></body></html>'
            )
            ctype = "text/html"
            etag = '"page-v1"'
        elif self.path == "/defective":
            fake_key = b"".join([b"sk", b"_live_", b"TESTONLY1234567890abcdef"])
            body = (
                b'<!doctype html><html><head><title>Bad</title></head>'
                b'<body><img src="/hero.png">' + fake_key + b"</body></html>"
            )
            ctype = "text/html"
            etag = '"page-v1"'
        else:
            body = (
                b'<!doctype html><html lang="en"><head><title>Home Page</title>'
                b'<link rel="stylesheet" href="/app.css"></head>'
                b'<body><h1>Home</h1><img src="/hero.png" width="1" height="1" alt="hero">'
                b'<a href="/about">About</a></body></html>'
            )
            ctype = "text/html"
            etag = '"page-v1"'

        with METRICS.lock:
            METRICS.responses_200 += 1
            METRICS.transferred_bytes += len(body)

        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if etag:
            self.send_header("ETag", etag)
        self.end_headers()
        self.wfile.write(body)


def measure_cmd(cmd: list[str]) -> dict:
    METRICS.reset()
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    with METRICS.lock:
        net = {
            "total_requests": METRICS.total_requests,
            "conditional_requests": METRICS.conditional_requests,
            "responses_200": METRICS.responses_200,
            "responses_304": METRICS.responses_304,
            "transferred_bytes": METRICS.transferred_bytes,
        }
    return {
        "command": cmd,
        "exit_code": proc.returncode,
        "duration_ms": elapsed_ms,
        "network": net,
        "stdout_bytes": len(proc.stdout.encode()),
        "stderr_tail": proc.stderr.splitlines()[-5:],
    }


def main() -> None:
    repo = Path(__file__).resolve().parent.parent
    nzw_bin = repo / "target" / "debug" / "nzw"
    if not nzw_bin.exists():
        nzw_bin = Path(shutil.which("nzw") or "nzw")

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), FixtureHandler) as srv:
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{port}/"

        with tempfile.TemporaryDirectory(prefix="nzw-bench-") as tmpdir:
            ev_dir = Path(tmpdir) / "evidence"
            nzw_version = subprocess.run(
                [str(nzw_bin), "--version"], capture_output=True, text=True, check=False
            ).stdout.strip()

            nzw_cold = measure_cmd([
                str(nzw_bin), "scan", base_url, "--allow-private", "--no-auto-instruments",
                "--fail-on", "critical", "--format", "json", "--evidence-dir", str(ev_dir),
            ])
            nzw_warm = measure_cmd([
                str(nzw_bin), "scan", base_url, "--allow-private", "--no-auto-instruments",
                "--fail-on", "critical", "--format", "json", "--evidence-dir", str(ev_dir),
            ])

            squirrel_bin = shutil.which("squirrel")
            if squirrel_bin:
                sq_ver = subprocess.run(
                    [squirrel_bin, "--version"], capture_output=True, text=True, check=False
                ).stdout.strip()
                squirrel_res = {
                    "status": "executed",
                    "version": sq_ver,
                    "cold": measure_cmd([squirrel_bin, "audit", base_url, "--format", "json"]),
                }
            else:
                squirrel_res = {"status": "unverified", "reason": "squirrel binary not found"}

            siteone_bin = shutil.which("crawler") or shutil.which("siteone-crawler")
            if siteone_bin:
                siteone_res = {
                    "status": "executed",
                    "cold": measure_cmd([siteone_bin, f"--url={base_url}", "--output-type=json"]),
                }
            else:
                siteone_res = {"status": "unverified", "reason": "siteone-crawler binary not found on PATH"}

        srv.shutdown()

    out = {
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
        },
        "nzw": {
            "status": "executed",
            "version": nzw_version,
            "cold": nzw_cold,
            "warm": nzw_warm,
        },
        "squirrelscan": squirrel_res,
        "siteone_crawler": siteone_res,
    }
    out_path = repo / "target" / "benchmark-results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
