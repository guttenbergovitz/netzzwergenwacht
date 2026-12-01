#!/usr/bin/env python3
"""Crawl scale measurement at 100, 1,000 and 10,000 pages on a deterministic local site.

The fixture is a tree: page i links to pages 10i+1 .. 10i+10, so depth grows with size and the
breadth-first frontier gets wide. Every page references two shared assets (to measure resource
deduplication) and one image of its own (to reach the resource bound at larger sizes).

For each size the script runs the release `nzw scan` binary:
  cold      fresh evidence store, full crawl (repeated --reps times)
  warm      the same store again, so unchanged pages revalidate with 304
  recovery  fresh store, killed half-way through a cold run, then resumed to completion
  deadline  fresh store with an audit timeout of about a third of the cold wall time

and records wall time, CPU, peak RSS, throughput, coverage exactly as reported (including URLs
skipped at the page bound, the frontier bound and the resource bound), evidence-store size on
disk, scan and persistence time, and the requests the fixture served.

Measurements describe this machine and this fixture only; they are not product capabilities.
Usage: python3 scripts/benchmark/scale.py [--sizes 100,1000,10000] [--reps 3]
"""

from __future__ import annotations

import argparse
import http.server
import json
import math
import os
import platform
import signal
import socketserver
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))
from run import MEASURE, TINY_PNG  # noqa: E402  (shared measuring wrapper)

BRANCHING = 10
CSS = b"body { font-family: sans-serif; color: #111; } main { max-width: 60rem; }"
JS = b"document.documentElement.dataset.ready = 'yes';"


class ScaleServer:
    def __init__(self) -> None:
        self.pages = 0
        self.padding = ""
        self.requests = 0
        self.not_modified = 0
        self.lock = threading.Lock()
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                with server.lock:
                    server.requests += 1
                status, ctype, body = server.respond(self.path.split("?", 1)[0])
                etag = f'"{len(body)}-{hash(body) & 0xFFFFFFFF:08x}"'
                if status == 200 and self.headers.get("If-None-Match") == etag:
                    with server.lock:
                        server.not_modified += 1
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.end_headers()
                    return
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                if status == 200:
                    self.send_header("ETag", etag)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.httpd.request_queue_size = 256
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}/"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def respond(self, path: str) -> tuple[int, str, bytes]:
        if path == "/robots.txt":
            return 200, "text/plain", b"User-agent: *\nAllow: /\n"
        if path == "/assets/site.css":
            return 200, "text/css", CSS
        if path == "/assets/app.js":
            return 200, "application/javascript", JS
        if path.startswith("/img/"):
            return 200, "image/png", TINY_PNG
        index = 0 if path == "/" else int(path[3:]) if path.startswith("/p/") and path[3:].isdigit() else -1
        if not 0 <= index < self.pages:
            return 404, "text/plain", b"not found"
        children = range(BRANCHING * index + 1, min(BRANCHING * index + BRANCHING, self.pages - 1) + 1)
        links = "".join(f'<li><a href="/p/{c}">Page {c}</a></li>' for c in children)
        html = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>Scale fixture page number {index} overview</title>"
            f'<meta name="description" content="Page {index} of the deterministic scale fixture.">'
            '<link rel="stylesheet" href="/assets/site.css"></head><body><main>'
            f"<h1>Page {index}</h1><p>Deterministic content for page {index}.</p>{self.padding}"
            f'<img src="/img/{index}.png" alt="Illustration {index}" width="1" height="1">'
            f"<ul>{links}</ul></main><script src=\"/assets/app.js\"></script></body></html>"
        )
        return 200, "text/html; charset=utf-8", html.encode()

    def counts(self) -> dict:
        with self.lock:
            return {"requests": self.requests, "responses_304": self.not_modified}

    def reset(self) -> None:
        with self.lock:
            self.requests = 0
            self.not_modified = 0


def store_bytes(evidence: Path) -> int:
    return sum(p.stat().st_size for p in evidence.glob("evidence.db*") if p.is_file())


def scan_cmd(binary: Path, base: str, pages: int, evidence: Path, timeout_secs: int) -> list[str]:
    return [str(binary), "scan", base, "--allow-private", "--no-auto-instruments",
            "--strategy", "http", "--max-pages", str(pages), "--max-depth", "10",
            "--audit-timeout-secs", str(timeout_secs), "--format", "json",
            "--evidence-dir", str(evidence)]


def measured(cmd: list[str], work: Path, label: str, server: ScaleServer,
             timeout: float) -> dict:
    server.reset()
    out, err = work / f"{label}.json", work / f"{label}.stderr"
    proc = subprocess.run(
        [sys.executable, "-c", MEASURE, json.dumps(cmd), str(timeout), str(out), str(err),
         json.dumps(dict(os.environ))],
        capture_output=True, text=True, check=False)
    metrics = json.loads(proc.stdout)
    record = {**metrics, "fixture": server.counts()}
    try:
        report = json.loads(out.read_bytes())
    except (OSError, ValueError) as error:
        record["status"] = "timeout" if metrics["timed_out"] else "failed"
        record["reason"] = str(error)
        return record
    cov = report["coverage"]
    record["status"] = "ok"
    record["coverage"] = {k: cov[k] for k in (
        "discovered_urls", "fetched_urls", "analysed_urls", "failed_urls", "skipped_budget_urls",
        "cancelled_urls", "reused_evidence_urls", "queue_rejections", "complete",
        "deadline_reached")}
    record["coverage"]["resources"] = cov["resources"]
    record["timings"] = report.get("timings")
    record["store_error"] = report.get("store_error")
    record["acceptance"] = report["acceptance"]["outcome"]
    record["pages_per_s"] = cov["analysed_urls"] / metrics["wall_s"] if metrics["wall_s"] else None
    return record


def kill_half_way(cmd: list[str], after_s: float) -> dict:
    """Starts a scan and SIGKILLs it after `after_s`, as a crash would."""
    with open(os.devnull, "wb") as sink:
        proc = subprocess.Popen(cmd, stdout=sink, stderr=sink, start_new_session=True)
        time.sleep(after_s)
        alive = proc.poll() is None
        if alive:
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
    return {"killed_after_s": after_s, "was_running": alive}


def median(records: list[dict], key) -> float | None:
    values = [key(r) for r in records if r.get("status") == "ok"]
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sizes", default="100,1000,10000")
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--page-kib", type=int, default=0,
                        help="pad every page to roughly this many KiB of HTML (real pages are "
                             "often 30 to 200 KiB)")
    args = parser.parse_args()

    subprocess.run(["cargo", "build", "--release", "--locked", "--bin", "nzw"], cwd=REPO,
                   check=True)
    binary = REPO / "target" / "release" / "nzw"
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO,
                            capture_output=True, text=True, check=False).stdout.strip()
    version = subprocess.run([str(binary), "--version"], capture_output=True, text=True,
                             check=False).stdout.strip()
    server = ScaleServer()
    if args.page_kib:
        paragraph = "<p>Representative body copy that pads the page to a realistic size.</p>"
        server.padding = paragraph * (args.page_kib * 1024 // len(paragraph))
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out_dir = REPO / "target" / "benchmark" / f"scale-{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)
    results = {"environment": {"platform": platform.platform(), "cpu_count": os.cpu_count(),
                               "nzw": f"{version} ({commit})", "started_utc": stamp,
                               "branching": BRANCHING, "reps": args.reps,
                               "page_kib": args.page_kib},
               "sizes": {}}

    for size in (int(s) for s in args.sizes.split(",")):
        server.pages = size
        timeout_secs = 1800
        entry: dict = {}
        print(f"== {size} pages", flush=True)
        cold_runs = []
        with tempfile.TemporaryDirectory(prefix="nzw-scale-") as tmp:
            work = Path(tmp)
            for rep in range(args.reps):
                evidence = work / f"cold-{rep}"
                evidence.mkdir()
                cmd = scan_cmd(binary, server.base, size, evidence, timeout_secs)
                record = measured(cmd, work, f"cold-{rep}", server, timeout_secs + 60)
                record["store_bytes"] = store_bytes(evidence)
                cold_runs.append(record)
                print(f"   cold {rep}: {record['status']} {record.get('wall_s', 0):.1f}s "
                      f"analysed={record.get('coverage', {}).get('analysed_urls')}", flush=True)
            entry["cold"] = cold_runs
            cold_wall = median(cold_runs, lambda r: r["wall_s"]) or 1.0

            evidence = work / "cold-0"
            warm = measured(scan_cmd(binary, server.base, size, evidence, timeout_secs), work,
                            "warm", server, timeout_secs + 60)
            warm["store_bytes_after"] = store_bytes(evidence)
            entry["warm"] = warm
            print(f"   warm: {warm['status']} {warm.get('wall_s', 0):.1f}s "
                  f"304={warm['fixture']['responses_304']}", flush=True)

            evidence = work / "recovery"
            evidence.mkdir()
            cmd = scan_cmd(binary, server.base, size, evidence, timeout_secs)
            kill = kill_half_way(cmd, cold_wall / 2)
            resumed = measured(cmd, work, "resumed", server, timeout_secs + 60)
            entry["recovery"] = {**kill, "resumed": resumed}
            print(f"   recovery: killed={kill['was_running']} resumed "
                  f"{resumed.get('wall_s', 0):.1f}s analysed="
                  f"{resumed.get('coverage', {}).get('analysed_urls')}", flush=True)

            evidence = work / "deadline"
            evidence.mkdir()
            short = max(1, math.ceil(cold_wall / 3))
            deadline = measured(scan_cmd(binary, server.base, size, evidence, short), work,
                                "deadline", server, short + 60)
            deadline["audit_timeout_secs"] = short
            entry["deadline"] = deadline
            print(f"   deadline {short}s: {deadline['status']} {deadline.get('wall_s', 0):.1f}s "
                  f"analysed={deadline.get('coverage', {}).get('analysed_urls')} "
                  f"reached={deadline.get('coverage', {}).get('deadline_reached')}", flush=True)
        results["sizes"][str(size)] = entry

    (out_dir / "results.json").write_text(json.dumps(results, indent=2))
    summary = render(results)
    (out_dir / "summary.md").write_text(summary)
    print(f"\nresults: {out_dir / 'results.json'}\n")
    print(summary)
    return 0


def render(results: dict) -> str:
    env = results["environment"]
    lines = [f"# Crawl scale {env['started_utc']}", "",
             f"{env['platform']}, {env['cpu_count']} CPUs, {env['nzw']}, branching "
             f"{env['branching']}, {env['reps']} cold repetitions.", "",
             "| pages | cold wall s | CPU s | peak RSS MiB | pages/s | analysed | skipped | "
             "queue rejections | complete | resources fetched/discovered | store MiB | "
             "persist ms | warm wall s | warm 304 | resumed wall s | resumed analysed | "
             "deadline (s): analysed, reached, store error |",
             "|" + "---|" * 17]
    for size, e in results["sizes"].items():
        ok = [r for r in e["cold"] if r["status"] == "ok"]
        if not ok:
            lines.append(f"| {size} | failed | " + "| " * 15)
            continue
        c = ok[0]
        cov = c["coverage"]
        res = cov["resources"]
        med = lambda k: statistics.median(k(r) for r in ok)  # noqa: E731
        w, rec, d = e["warm"], e["recovery"]["resumed"], e["deadline"]
        lines.append(
            f"| {size} | {med(lambda r: r['wall_s']):.2f} | "
            f"{med(lambda r: r['user_s'] + r['sys_s']):.2f} | "
            f"{med(lambda r: r['max_rss_bytes']) / 2**20:.0f} | "
            f"{med(lambda r: r['pages_per_s']):.0f} | {cov['analysed_urls']} | "
            f"{cov['skipped_budget_urls']} | {cov['queue_rejections']} | {cov['complete']} | "
            f"{res['fetched_resources']}/{res['discovered_resources']} | "
            f"{med(lambda r: r['store_bytes']) / 2**20:.1f} | "
            f"{med(lambda r: (r['timings'] or {}).get('persistence_ms', 0)):.0f} | "
            f"{w.get('wall_s', 0):.2f} | {w['fixture']['responses_304']} | "
            f"{rec.get('wall_s', 0):.2f} | {rec.get('coverage', {}).get('analysed_urls')} | "
            f"{d['audit_timeout_secs']}: {d.get('coverage', {}).get('analysed_urls')}, "
            f"{d.get('coverage', {}).get('deadline_reached')}, "
            f"{'yes' if d.get('store_error') else 'no'} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
