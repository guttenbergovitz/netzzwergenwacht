#!/usr/bin/env python3
"""Reproducible fixture benchmark: detection correctness and resource cost, per tool.

Serves nine controlled fixture sites (scenarios.json) from a local server, runs each tool
several times per scenario in a fresh, isolated cache, and records for every run the wall
time, CPU time, peak RSS, the requests the fixture answered, and the raw output. Detection
is scored against the seeded ground truth as TP/FP/FN per defect class (classes.json).

Honesty rules this script enforces:
- A run that times out or produces no parsable output is a failed run, never a result.
- A tool that is missing, or whose version differs from tools.json, is reported as
  unverified rather than skipped silently.
- A scenario a tool cannot run as specified (for example rendering) is reported as
  unverified for that tool, not as zero findings.
- Only classes a tool has a mapping for are scored for that tool; the report says which.
- Results are measurements on these fixtures only. They do not support claims about other
  sites, and comparing tools is only meaningful where both ran the same scenario.

Peak RSS is that of the largest single process of the run (for a rendered nzw scan this is
usually the browser), not the sum of all processes.

Standard library only. Usage: python3 scripts/benchmark/run.py [--reps N] [--tools nzw,squirrel]
[--scenarios a,b] [--self-test]
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import re
import http.server
import json
import os
import platform
import shutil
import socketserver
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SECRET = "sk" + "_live_" + "BENCHMARKONLY0123456789abcd"
RUN_TIMEOUT_SECS = 180

# A measured child process. Runs in its own interpreter so ru_maxrss covers this run only.
MEASURE = r"""
import json, os, resource, signal, subprocess, sys, time
cmd = json.loads(sys.argv[1]); timeout = float(sys.argv[2]); out = sys.argv[3]; err = sys.argv[4]
env = json.loads(sys.argv[5])
t0 = time.perf_counter()
with open(out, "wb") as so, open(err, "wb") as se:
    p = subprocess.Popen(cmd, stdout=so, stderr=se, env=env, start_new_session=True)
    timed_out = False
    try:
        code = p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(p.pid, signal.SIGKILL)
        code = p.wait()
wall = time.perf_counter() - t0
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
rss = ru.ru_maxrss if sys.platform == "darwin" else ru.ru_maxrss * 1024
print(json.dumps({"exit_code": code, "timed_out": timed_out, "wall_s": wall,
                  "user_s": ru.ru_utime, "sys_s": ru.ru_stime, "max_rss_bytes": rss}))
"""


# ---------------------------------------------------------------- fixture site


def page_html(path: str, spec: dict, base: str) -> str:
    name = path.strip("/") or "home"
    # Lengths sit inside every tool's recommended range (titles 30-60, descriptions 120-160),
    # so a clean page is clean by each tool's own standard.
    title = spec.get("title", f"Example Store {name.capitalize()} Section Overview Page")
    head = ['<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">']
    if not spec.get("no_title"):
        head.append(f"<title>{title}</title>")
    if not spec.get("no_description"):
        desc = spec.get(
            "description",
            f"Everything about the {name} section of the example store, written to give every "
            f"visitor a clear, complete and genuinely useful summary of it.",
        )
        head.append(f'<meta name="description" content="{desc}">')
    if spec.get("noindex"):
        head.append('<meta name="robots" content="noindex">')
    canonical_href = f"{base}{spec['canonical_to'].lstrip('/')}" if "canonical_to" in spec else f"{base}{path.lstrip('/')}"
    head.append(f'<link rel="canonical" href="{canonical_href}">')
    if spec.get("assets"):
        head.append('<link rel="stylesheet" href="/assets/large.css">')
        head.append('<script type="module" src="/assets/app.js"></script>')
    body = []
    if not spec.get("no_h1"):
        body.append(f"<h1>{name.capitalize()} section</h1>")
    body.append(
        f"<p>This is the {name} section. It explains the products, delivery options and "
        "support that the example store offers to its customers in plain language.</p>"
    )
    alt = "" if spec.get("img_no_alt") else ' alt="Example store logo"'
    body.append(f'<img src="/logo.png"{alt} width="1" height="1">')
    if spec.get("secret"):
        body.append(f"<p>config: {SECRET}</p>")
    for link in spec.get("links", []):
        body.append(f'<a href="{link}">Go to {link.strip("/") or "home"}</a>')
    lang = "" if spec.get("no_lang") else ' lang="en"'
    return (f"<!doctype html><html{lang}><head>{''.join(head)}</head>"
            f"<body><main>{''.join(body)}</main></body></html>")


def spa_html(spec: dict) -> str:
    links = "".join(f'<a href="{link}">Open {link.strip("/")}</a>' for link in spec["links"])
    script = (f"document.getElementById('nav').innerHTML = '{links}';")
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>Example Store Client Application Home</title>"
        '<meta name="description" content="The client-rendered home of the example store, '
        'whose navigation only appears once the page script has run in the browser of the visitor.">'
        "</head><body><main><h1>Client application</h1>"
        "<p>The navigation of this page is inserted by script after it loads.</p>"
        f'<nav id="nav"></nav></main><script>{script}</script></body></html>'
    )


# A well-formed error page, so a 404 seeds only the broken link and nothing else.
NOT_FOUND = (
    b'<!doctype html><html lang="en"><head><meta charset="utf-8">'
    b'<meta name="viewport" content="width=device-width, initial-scale=1">'
    b"<title>Example Store Page Not Found Notice</title>"
    b'<meta name="description" content="The page you asked for does not exist in the example '
    b'store; please use the navigation or the home page link to find what you were after.">'
    b"</head><body><main><h1>Page not found</h1>"
    b'<p>The page does not exist. <a href="/">Return to the home page</a>.</p>'
    b"</main></body></html>"
)
MINIMAL_NOT_FOUND = b"<!doctype html><html><body><h1>Not Found</h1></body></html>"

TINY_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c636000010000050001a5f645400000000049454e44ae426082"
)


def build_large_css() -> bytes:
    """Valid CSS > 64 KiB for testing truncated compressed subresource handling."""
    rules = [
        f".card-v{i} {{ color: #111111; margin: 0.5rem; padding: 0.5rem; border: 1px solid #ddd; }}\n"
        for i in range(950)
    ]
    return "".join(rules).encode("utf-8")


def build_site(scenario: dict, base: str) -> dict[str, tuple[int, dict, bytes]]:
    site: dict[str, tuple[int, dict, bytes]] = {
        "/robots.txt": (200, {"Content-Type": "text/plain"}, b"User-agent: *\nAllow: /\n"),
        "/logo.png": (200, {"Content-Type": "image/png"}, TINY_PNG),
    }
    routes = dict(scenario["routes"])
    if scenario.get("generate_pages"):
        count = int(scenario["generate_pages"])
        home_links = list(routes.get("/", {}).get("links", []))
        for idx in range(1, count + 1):
            p = f"/item-{idx:02d}"
            if p not in routes:
                routes[p] = {"kind": "page"}
            if idx <= 10 and p not in home_links:
                home_links.append(p)
        # Chain remaining pages across depth 2-3 so crawlers walk a 50+ page graph.
        for idx in range(11, count + 1):
            parent = f"/item-{(idx - 1) // 5:02d}"
            if parent in routes:
                routes[parent].setdefault("links", []).append(f"/item-{idx:02d}")
        if "/" in routes:
            routes["/"]["links"] = home_links
    for path, spec in routes.items():
        kind = spec["kind"]
        if kind == "page":
            html = page_html(path, spec, base).encode()
            site[path] = (200, {"Content-Type": "text/html; charset=utf-8"}, html)
        elif kind == "spa":
            site[path] = (200, {"Content-Type": "text/html; charset=utf-8"},
                          spa_html(spec).encode())
        elif kind == "redirect":
            site[path] = (301, {"Location": spec["to"]}, b"")
        elif kind == "missing":
            body = MINIMAL_NOT_FOUND if spec.get("minimal") else NOT_FOUND
            site[path] = (404, {"Content-Type": "text/html; charset=utf-8"}, body)
        elif kind == "soft_404":
            site[path] = (200, {"Content-Type": "text/html; charset=utf-8"}, NOT_FOUND)
        elif kind == "gzip_css":
            compressed = gzip.compress(build_large_css())
            site[path] = (
                200,
                {"Content-Type": "text/css; charset=utf-8", "Content-Encoding": "gzip"},
                compressed,
            )
        elif kind == "gzip_js":
            js = b"export const version = '1.0.0';\nexport function ready() { return true; }\n"
            site[path] = (
                200,
                {
                    "Content-Type": "application/javascript; charset=utf-8",
                    "Content-Encoding": "gzip",
                },
                gzip.compress(js),
            )
    return site


@dataclass
class Counters:
    requests: int = 0
    conditional: int = 0
    not_modified: int = 0
    bytes_sent: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def snapshot(self) -> dict:
        with self.lock:
            return {"requests": self.requests, "conditional_requests": self.conditional,
                    "responses_304": self.not_modified, "body_bytes_sent": self.bytes_sent}


class FixtureServer:
    """Serves the current scenario. ETags are content hashes, so revalidation is honest."""

    def __init__(self) -> None:
        self.site: dict = {}
        self.fallback = (404, {"Content-Type": "text/html; charset=utf-8"}, NOT_FOUND)
        self.counters = Counters()
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802 (stdlib name)
                path = self.path.split("?", 1)[0]
                status, headers, body = server.site.get(path, server.fallback)
                etag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
                inm = self.headers.get("If-None-Match")
                with server.counters.lock:
                    server.counters.requests += 1
                    if inm:
                        server.counters.conditional += 1
                if status == 200 and inm == etag:
                    with server.counters.lock:
                        server.counters.not_modified += 1
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.end_headers()
                    return
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                if status == 200:
                    self.send_header("ETag", etag)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                with server.counters.lock:
                    server.counters.bytes_sent += len(body)

        self.httpd = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}/"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def serve(self, scenario: dict) -> None:
        self.site = build_site(scenario, self.base)
        if scenario.get("catch_all_soft_404"):
            self.fallback = (200, {"Content-Type": "text/html; charset=utf-8"}, NOT_FOUND)
        else:
            self.fallback = (404, {"Content-Type": "text/html; charset=utf-8"}, NOT_FOUND)

    def reset_counters(self) -> None:
        self.counters = Counters()


# ---------------------------------------------------------------- tools


def path_of(url: str, base: str) -> str:
    rest = url[len(base) - 1:] if url.startswith(base[:-1]) else url
    return rest or "/"


def require(condition: bool, message: str) -> None:
    """Output that does not match the expected schema fails the run; it is never scored."""
    if not condition:
        raise ValueError(message)


class Tool:
    name = ""
    version = ""
    unverified_reason: str | None = None

    def command(self, url: str, work: Path, scenario: dict, phase: str) -> list[str] | None:
        raise NotImplementedError

    def env(self, work: Path) -> dict:
        return dict(os.environ)

    def rules_by_page(self, output: bytes, base: str) -> set[tuple[str, str | None]]:
        """Reported (rule id, page path or None for site-level) pairs."""
        raise NotImplementedError

    def cannot_run(self, scenario: dict) -> str | None:
        return None


class Nzw(Tool):
    name = "nzw"

    def __init__(self) -> None:
        # Always build, so the measured binary is the current checkout (a no-op when fresh).
        subprocess.run(["cargo", "build", "--release", "--locked", "--bin", "nzw"],
                       cwd=REPO, check=True)
        self.binary = REPO / "target" / "release" / "nzw"
        self.version = subprocess.run([str(self.binary), "--version"], capture_output=True,
                                      text=True, check=False).stdout.strip()
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO,
                                capture_output=True, text=True, check=False).stdout.strip()
        self.version = f"{self.version} ({commit})"

    def command(self, url: str, work: Path, scenario: dict, phase: str) -> list[str]:
        strategy = "rendered" if scenario.get("requires_rendering") else "http"
        max_pages = str(scenario.get("max_pages", 20))
        return [str(self.binary), "scan", url, "--allow-private", "--no-auto-instruments",
                "--strategy", strategy, "--max-pages", max_pages, "--max-depth", "3",
                "--format", "json", "--evidence-dir", str(work / "evidence")]

    def rules_by_page(self, output: bytes, base: str) -> set[tuple[str, str | None]]:
        report = json.loads(output)
        require(isinstance(report.get("run_id"), str), "nzw report has no run_id")
        coverage = report.get("coverage")
        require(isinstance(coverage, dict) and isinstance(coverage.get("analysed_urls"), int),
                "nzw report has no coverage.analysed_urls")
        require(coverage["analysed_urls"] >= 1, "nzw analysed no page")
        require(isinstance(report.get("page_diagnostics"), list), "nzw report has no page list")
        require(isinstance(report.get("graph_results", []), list), "nzw graph_results not a list")
        for page in report["page_diagnostics"]:
            require(isinstance(page.get("url"), str) and isinstance(page.get("findings"), list),
                    "nzw page entry lacks url or findings")
        found: set[tuple[str, str | None]] = set()
        for page in report.get("page_diagnostics", []):
            for finding in page.get("findings", []):
                found.add((finding["rule_id"], path_of(page["url"], base)))
        for analyser in report.get("graph_results", []):
            for finding in analyser.get("findings", []):
                found.add((finding["rule_id"], None))
        return found


class Squirrel(Tool):
    name = "squirrel"

    def __init__(self, pinned: dict) -> None:
        self.schema_version = pinned["schema_version"]
        self.binary = shutil.which(pinned["command"])
        if not self.binary:
            self.unverified_reason = "binary not found on PATH"
            return
        out = subprocess.run([self.binary, "--version"], capture_output=True, text=True,
                             check=False).stdout.strip()
        self.version = out.splitlines()[0] if out else "unknown"
        if self.version != pinned["version"]:
            self.unverified_reason = f"version {self.version} differs from pinned {pinned['version']}"

    def command(self, url: str, work: Path, scenario: dict, phase: str) -> list[str]:
        max_pages = str(scenario.get("max_pages", 20))
        return [self.binary, "audit", url, "-f", "json", "-o", str(work / f"{phase}.json"),
                "--no-publish", "--offline", "--http", "--allow-private-hosts",
                "-m", max_pages, "--max-depth", "3"]

    def env(self, work: Path) -> dict:
        env = dict(os.environ)
        env["SQUIRREL_CONTENT_STORE_PATH"] = str(work / "content-store.db")
        env["HOME"] = str(work / "home")
        (work / "home").mkdir(exist_ok=True)
        return env

    def output_file(self, work: Path, phase: str) -> Path:
        return work / f"{phase}.json"

    def cannot_run(self, scenario: dict) -> str | None:
        if scenario.get("requires_rendering"):
            return "rendering requires the cloud service (login and credits)"
        return None

    def rules_by_page(self, output: bytes, base: str) -> set[tuple[str, str | None]]:
        report = json.loads(output)
        meta = report.get("meta")
        require(isinstance(meta, dict), "squirrel report has no meta")
        require(meta.get("schemaVersion") == self.schema_version,
                f"squirrel schema {meta.get('schemaVersion')} differs from pinned "
                f"{self.schema_version}")
        require(isinstance(meta.get("totalPages"), int) and meta["totalPages"] >= 1,
                "squirrel audited no page")
        require(isinstance(report.get("issues"), list), "squirrel report has no issue list")
        for issue in report["issues"]:
            require(isinstance(issue.get("ruleId"), str) and isinstance(issue.get("checks"), list),
                    "squirrel issue lacks ruleId or checks")
        found: set[tuple[str, str | None]] = set()
        for issue in report.get("issues", []):
            for check in issue.get("checks", []):
                # A warning is a reported finding, as every nzw severity is.
                if check.get("status") not in ("fail", "warn"):
                    continue
                pages = check.get("affectedPages") or [None]
                for page in pages:
                    where = path_of(page, base) if page else None
                    found.add((issue["ruleId"], where))
                    found.add((f"{issue['ruleId']}#{check.get('name')}", where))
        return found


class SiteOne(Tool):
    """SiteOne Crawler adapter pinned via `scripts/benchmark/tools.json`."""

    name = "siteone"

    def __init__(self, pinned: dict) -> None:
        self.binary = shutil.which(pinned["command"]) or shutil.which("crawler")
        if not self.binary:
            self.unverified_reason = "binary not found on PATH"
            return
        out = subprocess.run([self.binary, "--version"], capture_output=True, text=True,
                             check=False).stdout.strip()
        first = out.splitlines()[0] if out else "unknown"
        clean = re.sub(r"\x1b\[[0-9;]*m", "", first)
        self.version = clean.removeprefix("Version:").strip()
        if self.version != pinned["version"]:
            self.unverified_reason = (
                f"version {self.version} differs from pinned {pinned['version']}"
            )

    def command(self, url: str, work: Path, scenario: dict, phase: str) -> list[str]:
        max_pages = str(scenario.get("max_pages", 20))
        out_file = work / f"{phase}.json"
        # Pass --no-cache on cold runs; warm runs keep the scenario-scoped cache dir.
        cache_args = (
            ["--no-cache"]
            if phase == "cold"
            else [f"--http-cache-dir={work / 'siteone-cache'}"]
        )
        return [
            self.binary,
            f"--url={url}",
            *cache_args,
            f"--max-visited-urls={max_pages}",
            "--max-depth=3",
            "--timeout=5",
            f"--output-json-file={out_file}",
            "--output-html-report=",
            "--output-text-file=",
        ]

    def output_file(self, work: Path, phase: str) -> Path:
        return work / f"{phase}.json"

    def cannot_run(self, scenario: dict) -> str | None:
        if scenario.get("requires_rendering"):
            return "HTTP-only crawler; cannot render client-side SPA links"
        return None

    def rules_by_page(self, output: bytes, base: str) -> set[tuple[str, str | None]]:
        report = json.loads(output)
        tables = report.get("tables")
        require(isinstance(tables, dict), "siteone report has no tables")
        stats = report.get("stats")
        require(
            isinstance(stats, dict) and isinstance(stats.get("totalUrls"), int)
            and stats["totalUrls"] >= 1,
            "siteone crawled no URL",
        )
        found: set[tuple[str, str | None]] = set()
        for row in tables.get("seo", {}).get("rows", []):
            where = path_of(row.get("urlPathAndQuery", ""), base)
            if not (row.get("title") or "").strip():
                found.add(("siteone/seo#missing-title", where))
            if not (row.get("description") or "").strip():
                found.add(("siteone/seo#missing-description", where))
            if not (row.get("h1") or "").strip():
                found.add(("siteone/seo#missing-h1", where))
        if tables.get("404", {}).get("rows"):
            found.add(("siteone/404", None))
        if tables.get("redirects", {}).get("rows"):
            found.add(("siteone/redirects", None))
        if tables.get("non-unique-titles", {}).get("rows"):
            found.add(("siteone/non-unique-titles", None))
        return found


# ---------------------------------------------------------------- scoring


def predicted(found: set, classes: dict, tool: str) -> set[tuple[str, str | None]]:
    out = set()
    for cls, spec in classes.items():
        rules = set(spec.get(tool, []))
        for rule, page in found:
            if rule in rules:
                out.add((cls, page if spec["scope"] == "page" else None))
    return out


def truth_set(scenario: dict, classes: dict) -> set[tuple[str, str | None]]:
    return {(t["class"], t.get("page") if classes[t["class"]]["scope"] == "page" else None)
            for t in scenario["truth"]}


def score(pred: set, truth: set, classes: dict, tool: str) -> dict:
    scored = {c for c, s in classes.items() if s.get(tool)}
    pred = {p for p in pred if p[0] in scored}
    truth = {t for t in truth if t[0] in scored}
    return {"tp": sorted(map(list, pred & truth)), "fp": sorted(map(list, pred - truth)),
            "fn": sorted(map(list, truth - pred))}


def prf(tp: int, fp: int, fn: int) -> dict:
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else (0.0 if precision == 0 or recall == 0 else None))
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}


def distribution(values: list[float]) -> dict | None:
    if not values:
        return None
    return {"median": statistics.median(values), "min": min(values), "max": max(values),
            "n": len(values)}


# ---------------------------------------------------------------- runner


def run_once(tool: Tool, server: FixtureServer, scenario: dict, work: Path, phase: str,
             raw: Path) -> dict:
    cmd = tool.command(server.base, work, scenario, phase)
    raw.mkdir(parents=True, exist_ok=True)
    stdout, stderr = raw / f"{phase}.stdout", raw / f"{phase}.stderr"
    server.reset_counters()
    measured = subprocess.run(
        [sys.executable, "-c", MEASURE, json.dumps(cmd), str(RUN_TIMEOUT_SECS), str(stdout),
         str(stderr), json.dumps(tool.env(work))],
        capture_output=True, text=True, check=False)
    metrics = json.loads(measured.stdout)
    record = {"phase": phase, "command": cmd, **metrics, "network": server.counters.snapshot()}
    output_path = tool.output_file(work, phase) if hasattr(tool, "output_file") else stdout
    if metrics["timed_out"]:
        record["status"] = "timeout"
        return record
    try:
        output = output_path.read_bytes()
        found = tool.rules_by_page(output, server.base)
    except (OSError, ValueError, KeyError) as error:
        record["status"] = "failed"
        record["reason"] = f"no parsable output: {error}"
        return record
    if output_path != stdout:
        shutil.copy(output_path, raw / f"{phase}.json")
    record["status"] = "ok"
    record["found"] = sorted([r, p] for r, p in ((r, p or "") for r, p in found))
    record["_found"] = found
    return record


def self_test() -> None:
    """Fails if scoring stops separating TP, FP and FN, or reads a warning as a different class."""
    classes = {"missing_title": {"scope": "page", "t": ["title#missing"]},
               "broken": {"scope": "site", "t": ["links"]},
               "unmapped": {"scope": "page"}}
    found = {("title#missing", "/a"), ("title#too-short", "/b"), ("links", "/"),
             ("other", "/c")}
    truth = {("missing_title", "/a"), ("missing_title", "/z"), ("broken", None),
             ("unmapped", "/q")}
    result = score(predicted(found, classes, "t"), truth, classes, "t")
    assert result == {"tp": [["broken", None], ["missing_title", "/a"]], "fp": [],
                      "fn": [["missing_title", "/z"]]}, result
    assert prf(2, 0, 1)["recall"] == 2 / 3
    assert prf(0, 0, 0)["precision"] is None, "no evidence must not read as perfect"
    print("self-test passed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true", help="check scoring and exit")
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--tools", default="nzw,squirrel,siteone")
    parser.add_argument("--scenarios", default="")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0

    scenarios = json.loads((HERE / "scenarios.json").read_text())["scenarios"]
    if args.scenarios:
        wanted = set(args.scenarios.split(","))
        scenarios = [s for s in scenarios if s["name"] in wanted]
    classes = json.loads((HERE / "classes.json").read_text())["classes"]
    pinned = json.loads((HERE / "tools.json").read_text())
    tools: list[Tool] = []
    for name in args.tools.split(","):
        if name == "nzw":
            tools.append(Nzw())
        elif name == "squirrel":
            tools.append(Squirrel(pinned["squirrel"]))
        else:
            tools.append(SiteOne(pinned["siteone"]))

    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out_dir = REPO / "target" / "benchmark" / stamp
    server = FixtureServer()
    results: dict = {
        "environment": {"platform": platform.platform(), "machine": platform.machine(),
                        "python": platform.python_version(), "cpu_count": os.cpu_count(),
                        "started_utc": stamp, "reps": args.reps},
        "tools": {}, "scenarios": [s["name"] for s in scenarios],
    }
    for tool in tools:
        entry: dict = {"version": tool.version, "unverified": tool.unverified_reason,
                       "scenarios": {}}
        results["tools"][tool.name] = entry
        if tool.unverified_reason and not getattr(tool, "binary", None):
            continue
        totals = {"tp": 0, "fp": 0, "fn": 0}
        for scenario in scenarios:
            reason = tool.cannot_run(scenario)
            if reason:
                entry["scenarios"][scenario["name"]] = {"status": "unverified", "reason": reason}
                continue
            server.serve(scenario)
            phases = ["cold", "warm"] if scenario.get("warm") else ["cold"]
            runs = []
            for rep in range(args.reps):
                with tempfile.TemporaryDirectory(prefix=f"nzw-bench-{tool.name}-") as tmp:
                    work = Path(tmp)
                    for phase in phases:
                        raw = out_dir / "raw" / tool.name / scenario["name"] / f"rep{rep}"
                        runs.append(run_once(tool, server, scenario, work, phase, raw))
            truth = truth_set(scenario, classes)
            ok = [r for r in runs if r["status"] == "ok"]
            scores = [score(predicted(r["_found"], classes, tool.name), truth, classes, tool.name)
                      for r in ok]
            stable = all(s == scores[0] for s in scores) if scores else None
            result = {
                "status": "ok" if len(ok) == len(runs) else ("partial" if ok else "failed"),
                "runs_ok": len(ok), "runs_total": len(runs),
                "score": scores[0] if scores else None,
                "score_stable_across_runs": stable,
                "metrics": {
                    phase: {
                        "wall_s": distribution([r["wall_s"] for r in ok if r["phase"] == phase]),
                        "cpu_s": distribution([r["user_s"] + r["sys_s"] for r in ok
                                               if r["phase"] == phase]),
                        "max_rss_mib": distribution([r["max_rss_bytes"] / 2**20 for r in ok
                                                     if r["phase"] == phase]),
                        "requests": distribution([r["network"]["requests"] for r in ok
                                                  if r["phase"] == phase]),
                        "responses_304": distribution([r["network"]["responses_304"]
                                                       for r in ok if r["phase"] == phase]),
                    } for phase in phases
                },
                "failures": [{k: v for k, v in r.items() if k != "_found"}
                             for r in runs if r["status"] != "ok"],
            }
            if scores and stable:
                for key in totals:
                    totals[key] += len(scores[0][key])
            entry["scenarios"][scenario["name"]] = result
            for r in runs:
                r.pop("_found", None)
            (out_dir / "raw" / tool.name / scenario["name"]).mkdir(parents=True, exist_ok=True)
            (out_dir / "raw" / tool.name / scenario["name"] / "runs.json").write_text(
                json.dumps(runs, indent=2))
            print(f"{tool.name:9} {scenario['name']:20} {result['status']:8} "
                  f"score={result['score'] and {k: len(v) for k, v in result['score'].items()}}",
                  flush=True)
        entry["detection"] = prf(**totals)
        entry["scored_classes"] = sorted(c for c, s in classes.items() if s.get(tool.name))

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.json").write_text(json.dumps(results, indent=2))
    (out_dir / "summary.md").write_text(render_summary(results))
    print(f"\nresults: {out_dir / 'results.json'}")
    print(render_summary(results))
    return 0


def fmt(value, digits: int = 2) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def render_summary(results: dict) -> str:
    lines = [f"# Fixture benchmark {results['environment']['started_utc']}", "",
             f"{results['environment']['platform']}, {results['environment']['cpu_count']} CPUs, "
             f"{results['environment']['reps']} repetitions per scenario.", "",
             "Measurements on the fixtures in `scripts/benchmark/scenarios.json` only.", ""]
    for name, tool in results["tools"].items():
        lines.append(f"## {name} {tool['version']}")
        if tool["unverified"]:
            lines.append(f"Unverified: {tool['unverified']}.")
        det = tool.get("detection")
        if det:
            lines.append(f"Detection over scored classes: TP {det['tp']}, FP {det['fp']}, "
                         f"FN {det['fn']}, precision {fmt(det['precision'])}, "
                         f"recall {fmt(det['recall'])}, F1 {fmt(det['f1'])}.")
        lines += ["", "| scenario | status | TP | FP | FN | stable | cold wall s (median) | "
                  "cold CPU s | cold RSS MiB | cold requests | warm 304 |",
                  "|---|---|---|---|---|---|---|---|---|---|---|"]
        for scen, r in tool["scenarios"].items():
            if r["status"] == "unverified":
                lines.append(f"| {scen} | unverified: {r['reason']} | | | | | | | | | |")
                continue
            s = r["score"] or {"tp": [], "fp": [], "fn": []}
            cold = r["metrics"].get("cold", {})
            warm = r["metrics"].get("warm", {})
            med = lambda d, k: fmt(d.get(k) and d[k]["median"])  # noqa: E731
            lines.append(
                f"| {scen} | {r['status']} {r['runs_ok']}/{r['runs_total']} | {len(s['tp'])} | "
                f"{len(s['fp'])} | {len(s['fn'])} | {r['score_stable_across_runs']} | "
                f"{med(cold, 'wall_s')} | {med(cold, 'cpu_s')} | {med(cold, 'max_rss_mib')} | "
                f"{med(cold, 'requests')} | {med(warm, 'responses_304') if warm else ''} |")
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
