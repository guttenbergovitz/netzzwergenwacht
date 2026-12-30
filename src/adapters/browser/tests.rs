use super::*;

#[test]
fn parses_browser_evidence_json_fixture() {
    let raw = r#"{
        "final_url": "https://example.org/",
        "browser_version": "HeadlessChrome/131.0",
        "console_errors": [
            { "level": "error", "text": "Uncaught TypeError" }
        ],
        "failed_requests": [
            { "url": "https://example.org/missing.js", "error_text": "HTTP 404", "status_code": 404 }
        ],
        "viewports": [
            {
                "viewport_name": "mobile",
                "width": 390,
                "height": 844,
                "has_horizontal_overflow": true,
                "broken_images": [{ "src": "/broken.png", "natural_width": 0 }],
                "screenshot_path": null
            }
        ]
    }"#;

    let parsed = parse_browser_json(raw).unwrap();
    assert_eq!(parsed.final_url, "https://example.org/");
    assert_eq!(parsed.console_errors.len(), 1);
    assert_eq!(parsed.failed_requests.len(), 1);
    assert_eq!(parsed.viewports.len(), 1);
    assert!(parsed.viewports[0].has_horizontal_overflow);
}

#[test]
fn rejects_empty_final_url() {
    let raw = r#"{
        "final_url": "   ",
        "browser_version": null,
        "console_errors": [],
        "failed_requests": [],
        "viewports": []
    }"#;
    assert!(parse_browser_json(raw).is_err());
    assert!(matches!(
        parse_browser_outcome(raw),
        CollectorOutcome::Failed { .. }
    ));
}

#[test]
fn load_timed_out_produces_partial_outcome_with_warning() {
    let raw = r#"{
        "final_url": "https://example.org/",
        "browser_version": "HeadlessChrome/131.0",
        "load_timed_out": true,
        "console_errors": [],
        "failed_requests": [],
        "viewports": []
    }"#;
    match parse_browser_outcome(raw) {
        CollectorOutcome::Partial { data, warnings } => {
            assert_eq!(data.final_url, "https://example.org/");
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains("Page.loadEventFired timed out"));
        }
        other => panic!("expected Partial outcome, got {other:?}"),
    }
}

#[test]
fn load_completed_produces_captured_outcome() {
    let raw = r#"{
        "final_url": "https://example.org/",
        "browser_version": "HeadlessChrome/131.0",
        "load_timed_out": false,
        "console_errors": [],
        "failed_requests": [],
        "viewports": []
    }"#;
    assert!(matches!(
        parse_browser_outcome(raw),
        CollectorOutcome::Captured { .. }
    ));
}

#[test]
fn truncated_resources_or_images_produce_partial_outcome() {
    let raw = r#"{
        "final_url": "https://example.org/",
        "browser_version": "HeadlessChrome/131.0",
        "load_timed_out": false,
        "resources_truncated": true,
        "rendered_images_truncated": true,
        "console_errors": [],
        "failed_requests": [],
        "viewports": []
    }"#;
    match parse_browser_outcome(raw) {
        CollectorOutcome::Partial { data, warnings } => {
            assert!(data.resources_truncated);
            assert!(data.rendered_images_truncated);
            assert_eq!(warnings.len(), 2);
        }
        other => panic!("expected Partial outcome, got {other:?}"),
    }
}

#[test]
fn parse_browser_json_gates_inp_on_observer_and_interaction_count() {
    let no_interaction = r#"{
        "final_url": "https://example.org/",
        "console_errors": [],
        "failed_requests": [],
        "viewports": [],
        "performance": {
            "event_timing_observer_installed": true,
            "inp_ms": 0,
            "interaction_count": 0,
            "inp_event_type": "click"
        }
    }"#;
    let parsed = parse_browser_json(no_interaction).expect("valid JSON");
    let perf = parsed.performance.expect("performance");
    assert!(perf.event_timing_observer_installed);
    assert_eq!(perf.inp_ms, None);
    assert_eq!(perf.inp_event_type, None);

    let with_interaction = r#"{
        "final_url": "https://example.org/",
        "console_errors": [],
        "failed_requests": [],
        "viewports": [],
        "performance": {
            "event_timing_observer_installed": true,
            "inp_ms": 245,
            "interaction_count": 2,
            "inp_event_type": "click",
            "inp_target": "button#go"
        }
    }"#;
    let parsed = parse_browser_json(with_interaction).expect("valid JSON");
    let perf = parsed.performance.expect("performance");
    assert_eq!(perf.inp_ms, Some(245));
    assert_eq!(perf.interaction_count, Some(2));
    assert_eq!(perf.inp_event_type.as_deref(), Some("click"));
    assert_eq!(perf.inp_target.as_deref(), Some("button#go"));
}

mod subresource_guard_tests {
    use super::*;
    use crate::domain::TargetPolicy;
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn node_available() -> bool {
        std::process::Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
    }

    fn guard_block() -> &'static str {
        let js = include_str!("../cdp_harness.js");
        let (_, after_begin) = js
            .split_once("// BEGIN SUBRESOURCE IP GUARD")
            .expect("guard begin marker");
        let (block, _) = after_begin
            .split_once("// END SUBRESOURCE IP GUARD")
            .expect("guard end marker");
        block
    }

    fn run_node_script(script: &str) -> serde_json::Value {
        let output = std::process::Command::new("node")
            .arg("-e")
            .arg(script)
            .output()
            .expect("run node");
        assert!(
            output.status.success(),
            "node failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("valid JSON from node")
    }

    #[test]
    fn js_ip_guard_matches_rust_is_forbidden_ip_and_blocks_mapped_hex() {
        if !node_available() {
            eprintln!("skipping JS parity test: node not available");
            return;
        }
        let ips = [
            "93.184.216.34",
            "8.8.8.8",
            "0.0.0.0",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "172.32.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "100.128.0.1",
            "198.18.0.1",
            "198.20.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "feff::1",
            "ff00::1",
            "ff02::1",
            "64:ff9b::1",
            "64:ff9b:0:0:0:0:0:1",
            "64:ff9b:1::1",
            "64:ff9b:0001::1",
            "64:ff9b:1:abcd::1",
            "64:ff9b:2::1",
            "2002::1",
            "2002:7f00:1::1",
            "::ffff:93.184.216.34",
            "::ffff:5db9:d822",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "::FFFF:7F00:1",
            "::ffff:10.0.0.1",
            "::ffff:a00:1",
            "::ffff:172.16.0.1",
            "::ffff:ac10:1",
            "::ffff:169.254.169.254",
            "::ffff:a9fe:a9fe",
            "::ffff:100.64.0.1",
            "::ffff:6440:1",
            "::ffff:198.18.0.1",
            "::7f00:1",
            "::127.0.0.1",
        ];
        let block_json = serde_json::to_string(guard_block()).unwrap();
        let ips_json = serde_json::to_string(&ips.to_vec()).unwrap();
        let script = format!(
            "const vm = require('node:vm'); const box = {{ URL }}; \
             vm.runInNewContext({block_json} + '\\nthis.check = isForbiddenIpLiteral;', box); \
             process.stdout.write(JSON.stringify({ips_json}.map((ip) => box.check(ip))));"
        );
        let values: Vec<bool> =
            serde_json::from_value(run_node_script(&script)).expect("array of booleans");
        assert_eq!(values.len(), ips.len());
        for (ip, js_forbidden) in ips.iter().zip(&values) {
            let addr: IpAddr = ip.parse().expect("valid ip literal");
            let rust_forbidden = crate::domain::is_forbidden_ip(addr);
            assert_eq!(
                rust_forbidden, *js_forbidden,
                "Rust/JS SSRF verdict mismatch for {ip}: rust={rust_forbidden}, js={js_forbidden}"
            );
        }
        for exploit in [
            "::ffff:7f00:1",
            "::ffff:a00:1",
            "::ffff:a9fe:a9fe",
            "64:ff9b:1::1",
        ] {
            let js = ips.iter().position(|ip| *ip == exploit).unwrap();
            assert!(values[js], "known SSRF literal {exploit} must be blocked");
        }
        for allowed in ["93.184.216.34", "::ffff:5db9:d822", "64:ff9b:2::1"] {
            let idx = ips.iter().position(|ip| *ip == allowed).unwrap();
            assert!(!values[idx], "public address {allowed} must not be blocked");
        }
    }

    #[test]
    fn subresource_guard_fails_closed_on_dns_errors_and_never_caches_allowed() {
        if !node_available() {
            eprintln!("skipping JS guard test: node not available");
            return;
        }
        let block_json = serde_json::to_string(guard_block()).unwrap();
        let script = format!(
            r"
            const vm = require('node:vm');
            const box = {{ URL }};
            vm.runInNewContext({block_json} + '\nthis.makeGuard = createSubresourceGuard;', box);
            (async () => {{
                const out = {{}};
                let lookupCalls = 0;
                let rebindingCalls = 0;
                const publicGuard = box.makeGuard({{
                    sessionPolicy: 'public_only',
                    lookup: async (h) => {{
                        lookupCalls++;
                        if (h === 'dns-fails.example') throw new Error('resolver down');
                        if (h === 'dns-empty.example') return [];
                        if (h === 'mapped-dns.example') return ['::ffff:7f00:1'];
                        if (h === 'nat64-local.example') return ['64:ff9b:1::1'];
                        if (h === 'rebinding.example') {{
                            return rebindingCalls++ === 0 ? ['93.184.216.34'] : ['127.0.0.1'];
                        }}
                        return ['93.184.216.34'];
                    }},
                }});
                out.publicHostAllowed = !(await publicGuard.isForbiddenSubresourceUrl('http://cdn.example/app.js'));
                out.dnsErrorBlocked = await publicGuard.isForbiddenSubresourceUrl('http://dns-fails.example/a');
                out.dnsEmptyBlocked = await publicGuard.isForbiddenSubresourceUrl('http://dns-empty.example/a');
                out.mappedDnsBlocked = await publicGuard.isForbiddenSubresourceUrl('http://mapped-dns.example/a');
                out.nat64LocalBlocked = await publicGuard.isForbiddenSubresourceUrl('http://nat64-local.example/a');
                out.rebindingSecondBlocked = (await publicGuard.isForbiddenSubresourceUrl('http://rebinding.example/1')) === false
                    && (await publicGuard.isForbiddenSubresourceUrl('http://rebinding.example/2')) === true
                    && rebindingCalls === 2;
                const beforeLiterals = lookupCalls;
                const hexNav = await publicGuard.isForbiddenSubresourceUrl('http://[::ffff:7f00:1]:8080/x');
                const shorthandLoopback = await publicGuard.isForbiddenSubresourceUrl('http://127.1/x');
                const octalShorthand = await publicGuard.isForbiddenSubresourceUrl('http://0x7f.1/x');
                out.hexAndShorthandBlocked = hexNav && shorthandLoopback && octalShorthand;
                out.localNamesBlocked = (await publicGuard.isForbiddenSubresourceUrl('http://foo.localhost/a'))
                    && (await publicGuard.isForbiddenSubresourceUrl('http://x.local/a'))
                    && (await publicGuard.isForbiddenSubresourceUrl('http://x.internal/a'))
                    && (await publicGuard.isForbiddenSubresourceUrl('http://x.corp/a'))
                    && (await publicGuard.isForbiddenSubresourceUrl('http://x.home.arpa/a'));
                out.wsAndSpecialRangesBlocked = (await publicGuard.isForbiddenSubresourceUrl('ws://127.0.0.1:9000/s'))
                    && (await publicGuard.isForbiddenSubresourceUrl('wss://[::1]:9000/s'))
                    && (await publicGuard.isForbiddenSubresourceUrl('http://192.0.0.1/a'))
                    && (await publicGuard.isForbiddenSubresourceUrl('http://[2001:0000::1]/a'))
                    && (await publicGuard.isForbiddenSubresourceUrl('ftp://example.com/a'))
                    && (await publicGuard.isForbiddenSubresourceUrl('file:///etc/passwd'));
                out.dataUrlAllowed = !(await publicGuard.isForbiddenSubresourceUrl('data:text/plain,ok'));
                out.literalDnsCallsZero = lookupCalls === beforeLiterals;
                out.publicWsAllowed = !(await publicGuard.isForbiddenSubresourceUrl('wss://cdn.example/live'));

                const privateGuard = box.makeGuard({{
                    sessionPolicy: 'allow_private',
                    lookup: async () => ['127.0.0.1'],
                }});
                out.allowPrivatePermits = !(await privateGuard.isForbiddenSubresourceUrl('http://[::ffff:7f00:1]/a'))
                    && !(await privateGuard.isForbiddenSubresourceUrl('http://anything.example/a'));
                process.stdout.write(JSON.stringify(out));
            }})().catch((err) => {{ console.error(err); process.exit(1); }});
            "
        );
        let res = run_node_script(&script);
        for key in [
            "publicHostAllowed",
            "dnsErrorBlocked",
            "dnsEmptyBlocked",
            "mappedDnsBlocked",
            "nat64LocalBlocked",
            "rebindingSecondBlocked",
            "hexAndShorthandBlocked",
            "localNamesBlocked",
            "wsAndSpecialRangesBlocked",
            "publicWsAllowed",
            "dataUrlAllowed",
            "literalDnsCallsZero",
            "allowPrivatePermits",
        ] {
            assert_eq!(
                res.get(key).and_then(serde_json::Value::as_bool),
                Some(true),
                "guard check `{key}` failed: {res}"
            );
        }
    }

    async fn spawn_loopback_server() -> (
        std::net::SocketAddr,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let handle = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 1024];
                    if let Ok(Ok(n)) = tokio::time::timeout(
                        std::time::Duration::from_millis(1500),
                        socket.read(&mut buf),
                    )
                    .await
                        && n > 0
                    {
                        counter.fetch_add(1, Ordering::SeqCst);
                        let reply = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                        let _ = socket.write_all(reply.as_bytes()).await;
                    }
                });
            }
        });
        (addr, hits, handle)
    }

    #[tokio::test]
    #[ignore = "requires local Chromium and Node.js"]
    async fn cdp_fetch_guard_blocks_hex_mapped_loopback_before_connecting() {
        // Hex form of ::ffff:127.0.0.1 — WHATWG URL keeps it hex and the old string check missed it.
        let (addr_a, hits_a, handle_a) = spawn_loopback_server().await;
        let url_a = format!("http://[::ffff:7f00:1]:{}/", addr_a.port());
        let target_a = AuditTarget::parse(&url_a, TargetPolicy::AllowPrivate).unwrap();
        let _ = run_browser_with_policy(
            &target_a,
            std::time::Duration::from_secs(8),
            TargetPolicy::AllowPrivate,
        )
        .await;
        handle_a.abort();
        assert!(
            hits_a.load(Ordering::SeqCst) > 0,
            "positive control failed: AllowPrivate browser never reached the fixture"
        );

        let (addr_b, hits_b, handle_b) = spawn_loopback_server().await;
        let url_b = format!("http://[::ffff:7f00:1]:{}/", addr_b.port());
        let target_b = AuditTarget::parse(&url_b, TargetPolicy::AllowPrivate).unwrap();
        let _ = run_browser_with_policy(
            &target_b,
            std::time::Duration::from_secs(8),
            TargetPolicy::PublicOnly,
        )
        .await;
        handle_b.abort();
        assert_eq!(
            hits_b.load(Ordering::SeqCst),
            0,
            "public_only Fetch guard allowed Chromium to connect to hex-mapped loopback"
        );
    }

    const SECONDARY_TARGET_MATRIX_JS: &str = r#"
const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");

const harness = process.env.NZW_HARNESS_SRC;
const guardSrc = harness.split("// BEGIN SUBRESOURCE IP GUARD")[1].split("// END SUBRESOURCE IP GUARD")[0];
const createSubresourceGuard = new Function("dns", guardSrc + "\nreturn createSubresourceGuard;")(require("dns"));
const chromeBin = [
  process.env.NZW_CHROMIUM_BIN,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/opt/homebrew/bin/chromium",
  "/usr/bin/chromium",
  "/usr/bin/google-chrome",
].find((p) => p && fs.existsSync(p));
if (!chromeBin) throw new Error("no Chromium/Chrome binary found");

async function runCase(guardOn) {
  const hits = {};
  const srv = http.createServer((req, res) => {
    const key = req.url.split("?")[0];
    hits[key] = (hits[key] || 0) + 1;
    if (key === "/redirect") {
      res.writeHead(302, { Location: `http://127.0.0.1:${port}/redirect-target` });
      return res.end();
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("ok");
  });
  srv.on("upgrade", (req, socket) => {
    const key = req.url.split("?")[0];
    hits[key] = (hits[key] || 0) + 1;
    socket.destroy();
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;

  const workerCode = `fetch("http://127.0.0.1:${port}/worker"); new WebSocket("ws://127.0.0.1:${port}/worker-ws");`;
  const html = `<!doctype html><html><body>
    <img src="http://127.0.0.1:${port}/img">
    <img src="http://127.0.0.1:${port}/redirect">
    <iframe src="http://127.0.0.1:${port}/frame"></iframe>
    <script>
      try { window.open("http://127.0.0.1:${port}/popup"); } catch {}
      try { new Worker(URL.createObjectURL(new Blob([${JSON.stringify(workerCode)}], { type: "application/javascript" }))); } catch {}
      try { new WebSocket("ws://127.0.0.1:${port}/ws"); } catch {}
    </script></body></html>`;

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nzw-matrix-"));
  const chrome = spawn(chromeBin, [
    "--headless=new", "--disable-gpu", "--disable-dev-shm-usage",
    "--disable-features=LocalNetworkAccessChecks,PrivateNetworkAccessRespectPreflightResults",
    "--disable-popup-blocking",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-background-networking", "--disable-component-update",
    "--remote-debugging-port=0", `--user-data-dir=${dir}`, "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  let bws, pws;
  try {
    const wsUrl = await new Promise((resolve, reject) => {
      let s = "";
      chrome.stderr.on("data", (c) => {
        s += c.toString();
        const m = s.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) resolve(m[1]);
      });
      chrome.once("exit", (c) => reject(new Error("exit " + c)));
    });
    const base = wsUrl.replace(/^ws:/, "http:").replace(/\/devtools\/browser\/.*$/, "");
    const targets = await (await fetch(`${base}/json/list`)).json();
    const page = targets.find((t) => t.type === "page") || targets[0];
    const { isForbiddenSubresourceUrl } = createSubresourceGuard({
      sessionPolicy: guardOn ? "public_only" : "allow_private",
      lookup: async (h) => (await require("dns").promises.lookup(h, { all: true })).map((e) => e.address),
    });

    const mk = async (url, isPage) => {
      const ws = new WebSocket(url);
      await new Promise((r, j) => { ws.addEventListener("open", r, { once: true }); ws.addEventListener("error", j, { once: true }); });
      let id = 1;
      const pend = new Map();
      const send = (method, params = {}, sessionId) => new Promise((r, j) => {
        const i = id++;
        pend.set(i, { r, j });
        ws.send(JSON.stringify(sessionId ? { id: i, sessionId, method, params } : { id: i, method, params }));
      });
      const lockJs = `(() => {
        const deny = (name) => {
          try {
            const Blocked = function () { throw new DOMException(name + " blocked under public_only policy", "SecurityError"); };
            Object.defineProperty(globalThis, name, { value: Blocked, writable: false, configurable: false });
          } catch {}
        };
        for (const name of ["WebSocket", "WebTransport", "RTCPeerConnection", "webkitRTCPeerConnection"]) deny(name);
      })();`;
      ws.addEventListener("message", async (ev) => {
        const m = JSON.parse(ev.data);
        if (m.id && pend.has(m.id)) {
          const { r, j } = pend.get(m.id); pend.delete(m.id);
          return m.error ? j(new Error(m.error.message)) : r(m.result);
        }
        if (m.method === "Target.attachedToTarget" && guardOn) {
          const sid = m.params?.sessionId;
          if (!sid) return;
          try {
            if (isPage || m.params?.targetInfo?.targetId !== page.id) {
              try { await send("Page.addScriptToEvaluateOnNewDocument", { source: lockJs }, sid); } catch {}
              try { await send("Runtime.evaluate", { expression: lockJs }, sid); } catch {}
              try { await send("Fetch.enable", { patterns: [{ urlPattern: "*" }] }, sid); } catch {}
              try { await send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, sid); } catch {}
            }
          } finally {
            try { await send("Runtime.runIfWaitingForDebugger", {}, sid); } catch {}
          }
        }
        if (m.method === "Fetch.requestPaused") {
          const reqUrl = m.params?.request?.url || "";
          if (reqUrl === "http://nzw-test.example/") {
            await send("Fetch.fulfillRequest", {
              requestId: m.params.requestId,
              responseCode: 200,
              responseHeaders: [{ name: "Content-Type", value: "text/html" }],
              body: Buffer.from(html).toString("base64"),
            }, m.sessionId);
            return;
          }
          const blocked = guardOn ? await isForbiddenSubresourceUrl(reqUrl) : false;
          const cmd = blocked
            ? { method: "Fetch.failRequest", params: { requestId: m.params.requestId, errorReason: "BlockedByClient" } }
            : { method: "Fetch.continueRequest", params: { requestId: m.params.requestId } };
          ws.send(JSON.stringify(m.sessionId ? { id: id++, sessionId: m.sessionId, ...cmd } : { id: id++, ...cmd }));
        }
      });
      return { ws, send, lockJs };
    };

    bws = await mk(wsUrl, false);
    pws = await mk(page.webSocketDebuggerUrl, true);
    await pws.send("Page.enable");
    await pws.send("Network.enable");
    await pws.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
    if (guardOn) {
      await pws.send("Page.addScriptToEvaluateOnNewDocument", { source: pws.lockJs });
      await pws.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
      await bws.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
    }
    await pws.send("Page.navigate", { url: "http://nzw-test.example/" });
    await new Promise((r) => setTimeout(r, 2000));
  } finally {
    if (bws) bws.ws.close();
    if (pws) pws.ws.close();
    chrome.kill("SIGKILL");
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    srv.close();
  }
  return hits;
}

(async () => {
  const control = await runCase(false);
  const guarded = await runCase(true);
  process.stdout.write(JSON.stringify({ control, guarded }));
})().catch((err) => { console.error(err); process.exit(1); });
"#;

    #[tokio::test]
    #[ignore = "requires local Chromium and Node.js"]
    async fn cdp_fetch_guard_blocks_secondary_targets_and_websocket_under_public_only() {
        let out = tokio::process::Command::new("node")
            .arg("-e")
            .arg(SECONDARY_TARGET_MATRIX_JS)
            .env("NZW_HARNESS_SRC", include_str!("../cdp_harness.js"))
            .output()
            .await
            .expect("run matrix test");
        assert!(
            out.status.success(),
            "matrix script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("parse matrix JSON");
        let control = parsed["control"].as_object().expect("control object");
        for vector in [
            "/img",
            "/redirect",
            "/redirect-target",
            "/frame",
            "/popup",
            "/worker",
            "/ws",
            "/worker-ws",
        ] {
            assert!(
                control
                    .get(vector)
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
                    > 0,
                "positive control missed vector `{vector}`: {parsed}"
            );
        }
        let guarded = parsed["guarded"].as_object().expect("guarded object");
        assert!(
            guarded.is_empty(),
            "public_only CDP guard leaked connections: {parsed}"
        );
    }
}
