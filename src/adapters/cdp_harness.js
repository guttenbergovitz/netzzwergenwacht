
const { spawn } = require('node:child_process');
const { createHash } = require('node:crypto');
const sha256Hex = (str) => createHash('sha256').update(String(str ?? '').normalize('NFC'), 'utf8').digest('hex');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const targetUrl = process.argv[2];
// Explicit arguments from the Rust parent take precedence over inherited
// environment variables, because the parent clears the child environment to a
// safe allow-list before spawning.
const sessionPolicy = process.argv[4] || process.env.NZW_BROWSER_POLICY || '';
const sessionLoadTimeoutMs = Number(process.argv[3] || process.env.NZW_LOAD_TIMEOUT_MS || 15000);
// Passive observation is the default (ADR 0018). Active DOM clicks require an
// explicit operator opt-in via NZW_ALLOW_INTERACTIVE_PROBES=1.
const allowInteractiveProbes = process.env.NZW_ALLOW_INTERACTIVE_PROBES === '1';
if (!targetUrl) {
  console.error('missing target URL');
  process.exit(2);
}

const explicitCandidates = [
  process.env.NZW_CHROMIUM_BIN,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/opt/homebrew/bin/chromium',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
].filter(Boolean);

function findInPath(cmd) {
  const pathEnv = process.env.PATH || '';
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, cmd);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch (_) {}
  }
  return null;
}

function findBrowser() {
  for (const bin of explicitCandidates) {
    if (bin.includes(path.sep)) {
      if (fs.existsSync(bin)) return bin;
    } else {
      const resolved = findInPath(bin);
      if (resolved) return resolved;
    }
  }
  for (const cmd of ['chromium', 'chromium-browser', 'google-chrome']) {
    const resolved = findInPath(cmd);
    if (resolved) return resolved;
  }
  return 'chromium';
}

/**
 * Removes the browser profile. The helper processes of the browser can still write to it for a
 * moment after the main process is killed, so the removal is retried. A directory that cannot be
 * removed must never turn a capture that was already printed into a failure, so the error is only
 * reported.
 */
function removeProfile(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  } catch (err) {
    console.error(`nzw: could not remove the browser profile ${dir}: ${err?.message || err}`);
  }
}

(async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nzw-chrome-'));
  const downloadDir = path.join(userDataDir, 'downloads');
  fs.mkdirSync(downloadDir, { recursive: true });
  const chromeArgs = [
    '--headless=new',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--disable-background-networking',
    '--disable-component-update',
    '--disable-extensions',
    '--disable-sync',
    '--disable-default-apps',
    '--metrics-recording-only',
    '--no-first-run',
    '--remote-debugging-port=0',
    `--user-data-dir=${userDataDir}`,
    'about:blank',
  ];
  if (process.env.NZW_ALLOW_UNSAFE_BROWSER_SANDBOX === '1') {
    chromeArgs.splice(1, 0, '--no-sandbox');
  }
  const chrome = spawn(findBrowser(), chromeArgs, { stdio: ['ignore', 'ignore', 'pipe'] });

  let ws;
  let guardBrowserWs;
  try {
    const wsUrl = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Chromium DevTools startup timed out')), 10000);
      let stderr = '';
      chrome.stderr.on('data', (chunk) => {
        stderr += chunk.toString();
        const match = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (match) {
          clearTimeout(timer);
          resolve(match[1]);
        }
      });
      chrome.once('error', (err) => { clearTimeout(timer); reject(err); });
      chrome.once('exit', (code) => { clearTimeout(timer); reject(new Error(`Chromium exited early (${code}): ${stderr.trim()}`)); });
    });

    const baseHttp = wsUrl.replace(/^ws:/, 'http:').replace(/\/devtools\/browser\/.*$/, '');
    const versionRes = await fetch(`${baseHttp}/json/version`);
    const versionJson = versionRes.ok ? await versionRes.json() : {};
    const browserVersion = versionJson.Browser || null;

    const listRes = await fetch(`${baseHttp}/json/list`);
    const targets = await listRes.json();
    const pageTarget = targets.find((t) => t.type === 'page') || targets[0];
    if (!pageTarget || !pageTarget.webSocketDebuggerUrl) {
      throw new Error('No page target found in Chromium DevTools');
    }

    ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener('open', resolve, { once: true });
      ws.addEventListener('error', (e) => reject(new Error('CDP WebSocket error')), { once: true });
    });

    let nextId = 1;
    const pending = new Map();
    const consoleErrors = [];
    const hydrationErrors = [];
    const failedRequests = [];
    const reqUrls = new Map();
    const reqMeta = new Map();
    const resourcesByReqId = new Map();
    const stylesheetUrls = new Map();
    const timeline = createBrowserTimeline();
    let mainResponseHeaders = {};
    let mainStatusCode = null;
    let navStartTs = null;
    let loadResolve = null;

    ws.addEventListener('message', async (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && pending.has(msg.id)) {
        const { resolve, reject } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || 'CDP error'));
        else resolve(msg.result);
        return;
      }
      timeline.observe(msg.method, msg.params || {});
      if (msg.method === 'Runtime.consoleAPICalled' && (msg.params?.type === 'error' || msg.params?.type === 'warning')) {
        const text = (msg.params.args || []).map((a) => a.value ?? a.description ?? '').join(' ').trim();
        const lower = text.toLowerCase();
        if (lower.includes('hydration') || lower.includes('did not match')) {
          hydrationErrors.push(text || 'hydration mismatch');
        }
        if (msg.params?.type === 'error') {
          const isCsp = lower.includes('content security policy') || lower.includes('refused to ');
          timeline.runtime(msg.params, isCsp ? 'csp_violation' : 'console_error');
          consoleErrors.push({
            level: 'error',
            text: text || 'console.error',
            error_kind: isCsp ? 'csp_violation' : 'console_error',
            source_url: msg.params?.stackTrace?.callFrames?.[0]?.url || null,
            line_number: typeof msg.params?.stackTrace?.callFrames?.[0]?.lineNumber === 'number'
              ? msg.params.stackTrace.callFrames[0].lineNumber + 1
              : null,
          });
        }
      } else if (msg.method === 'Runtime.exceptionThrown') {
        const details = msg.params?.exceptionDetails || {};
        const text = details.exception?.description || details.text || 'Uncaught exception';
        const lower = text.toLowerCase();
        if (lower.includes('hydration') || lower.includes('did not match')) {
          hydrationErrors.push(text);
        }
        const isRejection = (details.text || '').toLowerCase().includes('in promise') || lower.includes('unhandledrejection');
        timeline.runtime(msg.params, isRejection ? 'unhandled_rejection' : 'uncaught_exception');
        consoleErrors.push({
          level: 'exception',
          text,
          error_kind: isRejection ? 'unhandled_rejection' : 'uncaught_exception',
          source_url: details.url || null,
          line_number: typeof details.lineNumber === 'number' ? details.lineNumber + 1 : null,
        });
      } else if (msg.method === 'Network.requestWillBeSent') {
        if (navStartTs === null && typeof msg.params.timestamp === 'number') {
          navStartTs = msg.params.timestamp;
        }
        if (msg.params?.requestId) {
          inFlightRequestIds.add(msg.params.requestId);
        }
        reqUrls.set(msg.params.requestId, msg.params.request?.url || '');
        reqMeta.set(msg.params.requestId, {
          initiator_type: msg.params.initiator?.type ? String(msg.params.initiator.type).toLowerCase() : null,
          initiator_url: msg.params.initiator?.url || msg.params.initiator?.stack?.callFrames?.[0]?.url || null,
          start_time_ms: (navStartTs !== null && typeof msg.params.timestamp === 'number')
            ? Math.max(0, Math.round((msg.params.timestamp - navStartTs) * 1000))
            : null,
          priority: msg.params.request?.initialPriority || null,
          start_ts: typeof msg.params.timestamp === 'number' ? msg.params.timestamp : null,
        });
      } else if (msg.method === 'CSS.styleSheetAdded') {
        const hdr = msg.params?.header;
        if (hdr?.styleSheetId) {
          stylesheetUrls.set(hdr.styleSheetId, hdr.sourceURL || 'inline');
        }
      } else if (msg.method === 'Network.loadingFailed') {
        if (msg.params?.requestId) {
          inFlightRequestIds.delete(msg.params.requestId);
        }
        failedRequests.push({
          url: reqUrls.get(msg.params.requestId) || '',
          error_text: msg.params.errorText || 'loading failed',
          status_code: null,
        });
      } else if (msg.method === 'Network.responseReceived') {
        const resp = msg.params?.response;
        const rUrl = resp?.url || '';
        const meta = reqMeta.get(msg.params.requestId) || {};
        if (resp?.status >= 400) {
          failedRequests.push({
            url: rUrl,
            error_text: `HTTP ${resp.status}`,
            status_code: resp.status,
          });
        }
        const headers = Object.fromEntries(
          Object.entries(resp?.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)])
        );
        const resType = String(msg.params?.type || 'other').toLowerCase();
        if (resType === 'document' && mainStatusCode === null) {
          mainResponseHeaders = headers;
          mainStatusCode = typeof resp?.status === 'number' ? resp.status : null;
        }
        resourcesByReqId.set(msg.params.requestId, {
          url: rUrl,
          endpoint_path: sanitizeEndpointPath(rUrl),
          resource_type: resType,
          request_id: msg.params.requestId || null,
          initiator_type: meta.initiator_type || null,
          initiator_url: meta.initiator_url || null,
          start_time_ms: meta.start_time_ms ?? null,
          status_code: typeof resp?.status === 'number' ? resp.status : null,
          priority: meta.priority || null,
          mime_type: resp?.mimeType || null,
          transfer_size: null,
          duration_ms: null,
          protocol: resp?.protocol || null,
          cache_control: headers['cache-control'] || null,
          content_encoding: headers['content-encoding'] || null,
          cache_source: classifyCacheSource(resp),
          timing: extractPhaseTimings(resp?.timing),
        });
      } else if (msg.method === 'Network.loadingFinished') {
        if (msg.params?.requestId) {
          inFlightRequestIds.delete(msg.params.requestId);
        }
        const rec = resourcesByReqId.get(msg.params.requestId);
        const meta = reqMeta.get(msg.params.requestId);
        if (rec) {
          if (typeof msg.params.encodedDataLength === 'number') {
            rec.transfer_size = Math.max(0, Math.round(msg.params.encodedDataLength));
          }
          if (meta?.start_ts !== null && typeof msg.params.timestamp === 'number') {
            rec.duration_ms = Math.max(0, Math.round((msg.params.timestamp - meta.start_ts) * 1000));
          }
        }
      } else if (msg.method === 'Fetch.requestPaused') {
        const reqUrl = msg.params?.request?.url || '';
        const blocked = await isForbiddenSubresourceUrl(reqUrl);
        if (blocked) {
          timeline.policyBlock(msg.params);
          failedRequests.push({ url: reqUrl, error_text: 'BlockedByPolicy', status_code: null });
          ws.send(JSON.stringify({
            id: nextId++,
            method: 'Fetch.failRequest',
            params: { requestId: msg.params.requestId, errorReason: 'BlockedByClient' },
          }));
        } else {
          ws.send(JSON.stringify({
            id: nextId++,
            method: 'Fetch.continueRequest',
            params: { requestId: msg.params.requestId },
          }));
        }
      } else if (msg.method === 'Page.loadEventFired' && loadResolve) {
        if (inFlightRequestIds.size === 0) {
          loadResolve();
          loadResolve = null;
        } else {
          const settle = setTimeout(() => {
            if (loadResolve) {
              loadResolve();
              loadResolve = null;
            }
          }, 350);
          if (typeof settle.unref === 'function') settle.unref();
        }
      }
    });

    const call = (method, params = {}) => new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });

    const dns = require('dns');
    // BEGIN SUBRESOURCE IP GUARD
    // Mirrors crate::domain::is_forbidden_ip numerically; parity is tested from Rust.
    const parseIpv4Octets = (value) => {
      const parts = String(value).split('.');
      if (parts.length !== 4) return null;
      const octets = [];
      for (const part of parts) {
        if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) return null;
        const n = Number(part);
        if (n > 255) return null;
        octets.push(n);
      }
      return octets;
    };
    const parseIpv6Segments = (value) => {
      const raw = String(value).trim().toLowerCase().replace(/^\[|\]$/g, '');
      if (!raw.includes(':')) return null;
      let text = raw;
      if (text.includes('.')) {
        const lastColon = text.lastIndexOf(':');
        if (lastColon < 0) return null;
        const v4 = parseIpv4Octets(text.slice(lastColon + 1));
        if (!v4) return null;
        const h1 = ((v4[0] << 8) | v4[1]).toString(16);
        const h2 = ((v4[2] << 8) | v4[3]).toString(16);
        text = `${text.slice(0, lastColon + 1)}${h1}:${h2}`;
      }
      const halves = text.split('::');
      if (halves.length > 2) return null;
      const parseHalf = (part) => {
        if (part === '') return [];
        const tokens = part.split(':');
        const out = [];
        for (const token of tokens) {
          if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
          out.push(parseInt(token, 16));
        }
        return out;
      };
      const head = parseHalf(halves[0]);
      if (!head) return null;
      if (halves.length === 1) return head.length === 8 ? head : null;
      const tail = parseHalf(halves[1]);
      if (!tail) return null;
      const zeros = 8 - head.length - tail.length;
      if (zeros < 1) return null;
      return [...head, ...Array(zeros).fill(0), ...tail];
    };
    const isForbiddenIpv4Octets = (o) => o[0] === 0
      || o[0] === 127
      || o[0] === 10
      || (o[0] === 172 && o[1] >= 16 && o[1] <= 31)
      || (o[0] === 192 && o[1] === 0 && o[2] === 0)
      || (o[0] === 192 && o[1] === 168)
      || (o[0] === 169 && o[1] === 254)
      || (o[0] === 100 && o[1] >= 64 && o[1] <= 127)
      || (o[0] === 198 && (o[1] === 18 || o[1] === 19))
      || o[0] >= 224;
    const isForbiddenIpLiteral = (ip) => {
      const lower = String(ip ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '');
      if (lower.includes(':')) {
        const s = parseIpv6Segments(lower);
        if (!s) return true;
        const allZeroHead = s.slice(0, 7).every((v) => v === 0);
        if (allZeroHead) return true; // :: (unspecified) and ::1 (loopback)
        if (s[0] === 0 && s[1] === 0 && s[2] === 0 && s[3] === 0 && s[4] === 0 && s[5] === 0xffff) {
          return isForbiddenIpv4Octets([s[6] >> 8, s[6] & 255, s[7] >> 8, s[7] & 255]);
        }
        if ((s[0] & 0xff00) === 0xff00) return true; // multicast
        if ((s[0] & 0xfe00) === 0xfc00) return true; // unique local fc00::/7
        if ((s[0] & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
        if ((s[0] & 0xffc0) === 0xfec0) return true; // site-local fec0::/10
        if (s[0] === 0x0064 && s[1] === 0xff9b && s[2] === 0 && s[3] === 0 && s[4] === 0 && s[5] === 0) return true;
        if (s[0] === 0x0064 && s[1] === 0xff9b && s[2] === 1) return true; // local-use NAT64 /48
        if (s[0] === 0x2001 && s[1] === 0x0000) return true; // Teredo 2001::/32
        if (s[0] === 0x2002) return true; // 6to4
        return false;
      }
      const octets = parseIpv4Octets(lower);
      return octets ? isForbiddenIpv4Octets(octets) : true;
    };
    const createSubresourceGuard = ({ sessionPolicy: policy, lookup }) => {
      const isForbiddenSubresourceUrl = async (raw) => {
        if (policy !== 'public_only') return false;
        try {
          const u = new URL(raw);
          if (u.protocol === 'data:' || u.protocol === 'blob:' || u.protocol === 'about:') return false;
          if (u.protocol !== 'http:' && u.protocol !== 'https:' && u.protocol !== 'ws:' && u.protocol !== 'wss:') {
            return true;
          }
          const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
          if (!h) return true;
          if (
            h === 'localhost'
            || h.endsWith('.localhost')
            || h.endsWith('.local')
            || h.endsWith('.internal')
            || h.endsWith('.corp')
            || h.endsWith('.home.arpa')
          ) return true;
          if (h.includes(':') || parseIpv4Octets(h)) return isForbiddenIpLiteral(h);
          let addrs;
          try {
            addrs = await lookup(h);
          } catch {
            // Fail closed: letting Chromium resolve after a failed lookup opens a rebinding path.
            return true;
          }
          if (!Array.isArray(addrs) || addrs.length === 0) return true;
          // Never cache "allowed" decisions across requests so each navigation is re-checked.
          // Chromium still resolves again on Fetch.continueRequest; this guard narrows, but does not
          // by itself eliminate, the cross-process DNS-to-connect window.
          return addrs.some((addr) => isForbiddenIpLiteral(addr));
        } catch {
          return true;
        }
      };
      return { isForbiddenSubresourceUrl };
    };
    // END SUBRESOURCE IP GUARD
    const { isForbiddenSubresourceUrl } = createSubresourceGuard({
      sessionPolicy,
      lookup: async (hostname) => (await dns.promises.lookup(hostname, { all: true })).map((entry) => entry.address),
    });

    await call('Page.enable');
    await call('Runtime.enable');
    await call('Network.enable');
    try {
      await call('Browser.setDownloadBehavior', { behavior: 'deny', downloadPath: downloadDir });
    } catch {
      try {
        await call('Page.setDownloadBehavior', { behavior: 'deny', downloadPath: downloadDir });
      } catch {}
    }
    try {
      await call('Profiler.enable');
      await call('Profiler.setSamplingInterval', { interval: 1000 });
      await call('Profiler.start');
      await call('Profiler.startPreciseCoverage', { callCount: false, detailed: true });
    } catch {}
    try {
      await call('DOM.enable');
      await call('CSS.enable');
      await call('CSS.startRuleUsageTracking');
    } catch {}
    await call('Page.addScriptToEvaluateOnNewDocument', {
      source: `window.__nzwCspViolations = [];
      window.addEventListener('securitypolicyviolation', (e) => { if (window.__nzwCspViolations.length < 50) window.__nzwCspViolations.push({ directive: e.violatedDirective || '', blocked_uri: e.blockedURI || '', source_file: e.sourceFile || null, line_number: e.lineNumber || null }); });
      window.__nzwPerf = { lcpMs: null, lcpRenderMs: null, lcpLoadMs: null, lcpSizePxSq: null, lcpElement: null, lcpUrl: null, clsMaxWindow: 0, clsWindowCount: 0, clsWindows: [], clsWindowsTruncated: false, shiftCount: 0, shifts: [], shiftsTruncated: false, errors: 0, longTaskCount: 0, longTaskTotalMs: 0, maxLongTaskMs: 0, inpMs: null, interactionCount: 0, inpEventType: null, inpTarget: null, loafCount: 0, loafTotalBlockingMs: 0, maxLoafMs: 0, domNodesAtDcl: null, lcpObserverInstalled: false, clsObserverInstalled: false, longTaskObserverInstalled: false, eventTimingObserverInstalled: false, loafObserverInstalled: false };
      window.addEventListener('DOMContentLoaded', () => { try { window.__nzwPerf.domNodesAtDcl = document.getElementsByTagName('*').length; } catch {} }, { once: true });
      window.addEventListener('error', () => { window.__nzwPerf.errors += 1; }, true);
      window.addEventListener('unhandledrejection', () => { window.__nzwPerf.errors += 1; });
      const nzwNodePath = (node) => {
        const parts = [];
        let cur = node;
        let guard = 0;
        while (cur && cur.tagName && guard < 8) {
          parts.unshift(cur.tagName.toLowerCase());
          cur = cur.parentElement;
          guard += 1;
        }
        return parts.join('>');
      };
      try {
        new PerformanceObserver((list) => {
          for (const e of list.getEntries()) {
            window.__nzwPerf.lcpMs = Math.round(e.startTime || 0);
            window.__nzwPerf.lcpRenderMs = typeof e.renderTime === 'number' && e.renderTime >= 0 ? Math.round(e.renderTime) : null;
            window.__nzwPerf.lcpLoadMs = typeof e.loadTime === 'number' && e.loadTime >= 0 ? Math.round(e.loadTime) : null;
            window.__nzwPerf.lcpSizePxSq = typeof e.size === 'number' && e.size >= 0 ? Math.round(e.size) : null;
            window.__nzwPerf.lcpElement = e.element ? (e.element.tagName.toLowerCase() + (e.element.id ? '#' + e.element.id : '')) : null;
            window.__nzwPerf.lcpUrl = e.url || null;
          }
        }).observe({ type: 'largest-contentful-paint', buffered: true });
        window.__nzwPerf.lcpObserverInstalled = true;
      } catch {}
      try {
        let currentWindow = null;
        new PerformanceObserver((list) => {
          for (const e of list.getEntries()) {
            if (e.hadRecentInput) continue;
            const start = Math.round(e.startTime || 0);
            const value = Number(e.value || 0);
            window.__nzwPerf.shiftCount += 1;
            if (!currentWindow || (start - currentWindow.lastStartMs) >= 1000 || (start - currentWindow.firstStartMs) > 5000) {
              currentWindow = {
                window_index: window.__nzwPerf.clsWindowCount,
                firstStartMs: start,
                lastStartMs: start,
                score: 0,
                shiftCount: 0,
              };
              window.__nzwPerf.clsWindowCount += 1;
              if (window.__nzwPerf.clsWindows.length < 16) {
                window.__nzwPerf.clsWindows.push({
                  window_index: currentWindow.window_index,
                  start_time_ms: start,
                  end_time_ms: start,
                  score: 0,
                  shift_count: 0,
                });
              } else {
                window.__nzwPerf.clsWindowsTruncated = true;
              }
            }
            currentWindow.lastStartMs = start;
            currentWindow.score += value;
            currentWindow.shiftCount += 1;
            const retainedWin = window.__nzwPerf.clsWindows[currentWindow.window_index];
            if (retainedWin) {
              retainedWin.end_time_ms = start;
              retainedWin.score = currentWindow.score;
              retainedWin.shift_count = currentWindow.shiftCount;
            }
            if (currentWindow.score > window.__nzwPerf.clsMaxWindow) {
              window.__nzwPerf.clsMaxWindow = currentWindow.score;
            }
            if (window.__nzwPerf.shifts.length < 16) {
              const src = (e.sources && e.sources[0]) || null;
              const node = src && src.node ? src.node : null;
              window.__nzwPerf.shifts.push({
                value,
                start_time: start,
                window_index: window.__nzwPerf.clsWindowCount - 1,
                tag: node && node.tagName ? node.tagName.toLowerCase() : null,
                node_path: node && node.tagName ? nzwNodePath(node) : null,
              });
            } else {
              window.__nzwPerf.shiftsTruncated = true;
            }
          }
        }).observe({ type: 'layout-shift', buffered: true });
        window.__nzwPerf.clsObserverInstalled = true;
      } catch {}
      try {
        new PerformanceObserver((list) => {
          for (const e of list.getEntries()) {
            const d = Math.round(e.duration || 0);
            window.__nzwPerf.longTaskCount++;
            window.__nzwPerf.longTaskTotalMs += d;
            if (d > window.__nzwPerf.maxLongTaskMs) window.__nzwPerf.maxLongTaskMs = d;
          }
        }).observe({ type: 'longtask', buffered: true });
        window.__nzwPerf.longTaskObserverInstalled = true;
      } catch {}
      try {
        const seenInteractions = new Set();
        new PerformanceObserver((list) => {
          for (const e of list.getEntries()) {
            if (typeof e.interactionId !== 'number' || e.interactionId <= 0) continue;
            seenInteractions.add(e.interactionId);
            window.__nzwPerf.interactionCount = seenInteractions.size;
            const d = Math.round(e.duration || 0);
            if (window.__nzwPerf.inpMs === null || d > window.__nzwPerf.inpMs) {
              window.__nzwPerf.inpMs = d;
              window.__nzwPerf.inpEventType = e.name || null;
              window.__nzwPerf.inpTarget = e.target && e.target.tagName
                ? (e.target.tagName.toLowerCase() + (e.target.id ? '#' + e.target.id : ''))
                : null;
            }
          }
        }).observe({ type: 'event', buffered: true, durationThreshold: 16 });
        window.__nzwPerf.eventTimingObserverInstalled = true;
      } catch {}
      try {
        const supported = Array.isArray(PerformanceObserver.supportedEntryTypes) && PerformanceObserver.supportedEntryTypes.includes('long-animation-frame');
        if (supported) {
          new PerformanceObserver((list) => {
            for (const e of list.getEntries()) {
              const d = Math.round(e.duration || 0);
              const blk = Math.round(e.blockingDuration || 0);
              window.__nzwPerf.loafCount++;
              window.__nzwPerf.loafTotalBlockingMs += blk;
              if (d > window.__nzwPerf.maxLoafMs) window.__nzwPerf.maxLoafMs = d;
            }
          }).observe({ type: 'long-animation-frame', buffered: true });
          window.__nzwPerf.loafObserverInstalled = true;
        }
      } catch {}`,
    });
    if (sessionPolicy === 'public_only') {
      // Chromium's Fetch domain does not intercept ws:/wss: upgrades (it rejects
      // resourceType:'WebSocket') and Network.setBlockedURLs did not block ws: in live testing.
      // Lock down WebSocket, WebTransport and WebRTC APIs inside every attached realm under
      // public_only before page/worker scripts execute.
      const socketLockSource = `(() => {
        const deny = (name) => {
          try {
            const Blocked = function () {
              throw new DOMException(name + ' blocked under public_only policy', 'SecurityError');
            };
            Object.defineProperty(globalThis, name, {
              value: Blocked,
              writable: false,
              configurable: false,
            });
          } catch {}
        };
        for (const name of ['WebSocket', 'WebTransport', 'RTCPeerConnection', 'webkitRTCPeerConnection']) {
          deny(name);
        }
      })();`;
      const armSecondarySession = async (sendFn, sid) => {
        try {
          try { await sendFn('Page.addScriptToEvaluateOnNewDocument', { source: socketLockSource }, sid); } catch {}
          try { await sendFn('Runtime.evaluate', { expression: socketLockSource }, sid); } catch {}
          try { await sendFn('Fetch.enable', { patterns: [{ urlPattern: '*' }] }, sid); } catch {}
          try {
            await sendFn('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, sid);
          } catch {}
        } finally {
          try { await sendFn('Runtime.runIfWaitingForDebugger', {}, sid); } catch {}
        }
      };

      await call('Page.addScriptToEvaluateOnNewDocument', { source: socketLockSource });
      await call('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
      // Arm page-level auto-attach so in-process dedicated blob: Workers are locked before running.
      ws.addEventListener('message', async (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.method === 'Target.attachedToTarget' && msg.params?.sessionId) {
          const sid = msg.params.sessionId;
          await armSecondarySession(
            (method, params = {}, sessionId = undefined) => new Promise((resolve, reject) => {
              const id = nextId++;
              pending.set(id, { resolve, reject });
              const payload = sessionId ? { id, sessionId, method, params } : { id, method, params };
              ws.send(JSON.stringify(payload));
            }),
            sid,
          );
        } else if (msg.method === 'Fetch.requestPaused' && msg.sessionId) {
          const reqUrl = msg.params?.request?.url || '';
          const blocked = await isForbiddenSubresourceUrl(reqUrl);
          const cmd = blocked
            ? { method: 'Fetch.failRequest', params: { requestId: msg.params.requestId, errorReason: 'BlockedByClient' } }
            : { method: 'Fetch.continueRequest', params: { requestId: msg.params.requestId } };
          ws.send(JSON.stringify({ id: nextId++, sessionId: msg.sessionId, ...cmd }));
        }
      });
      await call('Target.setAutoAttach', {
        autoAttach: true,
        waitForDebuggerOnStart: true,
        flatten: true,
      });

      // Arm browser-level auto-attach for popups, OOPIFs, shared workers and service workers.
      // Residual cross-process DNS-to-connect TOCTOU window still requires a local egress proxy
      // or resolver pinning decision.
      guardBrowserWs = new WebSocket(wsUrl);
      await new Promise((resolve, reject) => {
        guardBrowserWs.addEventListener('open', resolve, { once: true });
        guardBrowserWs.addEventListener('error', () => reject(new Error('CDP browser guard WebSocket error')), { once: true });
      });
      let guardNextId = 1;
      const guardPending = new Map();
      const guardCall = (method, params = {}, sessionId = undefined) => new Promise((resolve, reject) => {
        const id = guardNextId++;
        guardPending.set(id, { resolve, reject });
        const payload = sessionId ? { id, sessionId, method, params } : { id, method, params };
        guardBrowserWs.send(JSON.stringify(payload));
      });
      guardBrowserWs.addEventListener('message', async (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.id && guardPending.has(msg.id)) {
          const { resolve, reject } = guardPending.get(msg.id);
          guardPending.delete(msg.id);
          if (msg.error) reject(new Error(msg.error.message || 'CDP guard error'));
          else resolve(msg.result);
          return;
        }
        if (msg.method === 'Target.attachedToTarget') {
          const sid = msg.params?.sessionId;
          const tInfo = msg.params?.targetInfo;
          if (!sid) return;
          if (tInfo?.targetId !== pageTarget.targetId) {
            await armSecondarySession(guardCall, sid);
          } else {
            try {
              await guardCall('Runtime.runIfWaitingForDebugger', {}, sid);
            } catch {}
          }
        } else if (msg.method === 'Fetch.requestPaused' && msg.sessionId) {
          const reqUrl = msg.params?.request?.url || '';
          const blocked = await isForbiddenSubresourceUrl(reqUrl);
          const cmd = blocked
            ? { method: 'Fetch.failRequest', params: { requestId: msg.params.requestId, errorReason: 'BlockedByClient' } }
            : { method: 'Fetch.continueRequest', params: { requestId: msg.params.requestId } };
          guardBrowserWs.send(JSON.stringify({ id: guardNextId++, sessionId: msg.sessionId, ...cmd }));
        }
      });
      await guardCall('Target.setAutoAttach', {
        autoAttach: true,
        waitForDebuggerOnStart: true,
        flatten: true,
      });
    }

    let loadTimedOut = false;
    let loadTimer;
    const inFlightRequestIds = new Set();
    const loadTimeoutMs = Math.max(1000, Math.min(15000, Number.isFinite(sessionLoadTimeoutMs) ? sessionLoadTimeoutMs : 15000));
    const loaded = new Promise((resolve) => {
      loadResolve = resolve;
      loadTimer = setTimeout(() => {
        loadTimedOut = true;
        resolve();
      }, loadTimeoutMs);
    });
    try {
      await call('Page.navigate', { url: targetUrl });
      await loaded;
    } finally {
      clearTimeout(loadTimer);
      loadResolve = null;
    }
    const pendingRequestsAtLoadEnd = inFlightRequestIds.size;

    const finalRes = await call('Runtime.evaluate', { expression: 'window.location.href', returnByValue: true });
    const finalUrl = finalRes?.result?.value || targetUrl;

    const viewports = [];
    for (const vp of [
      { name: 'mobile', width: 390, height: 844 },
      { name: 'desktop', width: 1280, height: 720 },
    ]) {
      await call('Emulation.setDeviceMetricsOverride', {
        width: vp.width,
        height: vp.height,
        deviceScaleFactor: 1,
        mobile: false,
      });
      const evalRes = await call('Runtime.evaluate', {
        expression: `(() => {
          let smallText = 0;
          for (const el of Array.from(document.querySelectorAll('p, span, a, li, td, label, button')).slice(0, 250)) {
            if (!el.textContent || !el.textContent.trim()) continue;
            const r = el.getBoundingClientRect();
            if (r.width <= 0 || r.height <= 0) continue;
            const fs = parseFloat(getComputedStyle(el).fontSize || '16');
            if (fs > 0 && fs < 12) smallText++;
          }
          let smallTap = 0;
          let offscreenControls = 0;
          let visibleControls = 0;
          const controls = [];
          for (const el of Array.from(document.querySelectorAll('a[href], button, input:not([type=hidden]), select, textarea')).slice(0, 200)) {
            const r = el.getBoundingClientRect();
            const cs = getComputedStyle(el);
            if (cs.display !== 'none' && cs.visibility !== 'hidden' && Number(cs.opacity) !== 0 && r.width > 0 && r.height > 0) {
              visibleControls++;
              if (r.right < 0 || r.left > window.innerWidth) offscreenControls++;
              let inlineInText = false;
              if (el.tagName === 'A' && cs.display === 'inline') {
                const block = el.closest('p, li, td, th, dd, dt, blockquote, figcaption');
                if (block) {
                  const blockText = (block.textContent || '').trim();
                  const elText = (el.textContent || '').trim();
                  if (blockText.length > elText.length + 2) {
                    inlineInText = true;
                  }
                }
              }
              controls.push({
                left: r.left,
                right: r.right,
                top: r.top,
                bottom: r.bottom,
                width: r.width,
                height: r.height,
                inlineInText,
              });
            }
          }
          const radius = 12;
          const eps = 0.01;
          for (let i = 0; i < controls.length; i++) {
            const c = controls[i];
            if (c.width >= 24 && c.height >= 24) continue;
            if (c.inlineInText) continue;
            const cx = (c.left + c.right) / 2;
            const cy = (c.top + c.bottom) / 2;
            let intersects = false;
            for (let j = 0; j < controls.length; j++) {
              if (i === j) continue;
              const o = controls[j];
              const nearestX = Math.max(o.left, Math.min(cx, o.right));
              const nearestY = Math.max(o.top, Math.min(cy, o.bottom));
              const distToBox = Math.hypot(cx - nearestX, cy - nearestY);
              if (distToBox < radius - eps) {
                intersects = true;
                break;
              }
              if (o.width < 24 || o.height < 24) {
                const ox = (o.left + o.right) / 2;
                const oy = (o.top + o.bottom) / 2;
                if (Math.hypot(cx - ox, cy - oy) < 24 - eps) {
                  intersects = true;
                  break;
                }
              }
            }
            if (intersects) smallTap++;
          }
          let fixedTopHeight = 0;
          for (const el of Array.from(document.querySelectorAll('header, nav, [role=banner], div')).slice(0, 120)) {
            const cs = getComputedStyle(el);
            if (cs.position === 'fixed' || cs.position === 'sticky') {
              const r = el.getBoundingClientRect();
              if (r.top <= 40 && r.height > 0 && r.width > window.innerWidth * 0.5) {
                if (r.height > fixedTopHeight) fixedTopHeight = r.height;
              }
            }
          }
          const fixedPct = window.innerHeight > 0 ? Math.min(100, Math.round((fixedTopHeight / window.innerHeight) * 100)) : 0;
          const docScrollW = Math.max(window.innerWidth || 0, Math.round(document.documentElement?.scrollWidth || 0));
          const hOverflowPx = Math.max(0, docScrollW - (window.innerWidth || 0));
          return {
            has_horizontal_overflow: hOverflowPx > 0,
            scroll_width: docScrollW,
            horizontal_overflow_px: hOverflowPx,
            visible_controls: visibleControls,
            broken_images: Array.from(document.images)
              .filter((img) => img.complete && img.naturalWidth === 0)
              .map((img) => ({ src: img.currentSrc || img.getAttribute('src') || '', natural_width: 0 })),
            small_text_nodes: smallText,
            small_tap_targets: smallTap,
            offscreen_controls: offscreenControls,
            fixed_header_height_pct: fixedPct,
          };
        })()`,
        returnByValue: true,
      });
      const val = evalRes?.result?.value || { has_horizontal_overflow: false, scroll_width: vp.width, horizontal_overflow_px: 0, visible_controls: 0, broken_images: [], small_text_nodes: 0, small_tap_targets: 0, offscreen_controls: 0, fixed_header_height_pct: 0 };
      viewports.push({
        name: vp.name,
        viewport_name: vp.name,
        width: vp.width,
        height: vp.height,
        scroll_width: Number(val.scroll_width || vp.width),
        horizontal_overflow_px: Number(val.horizontal_overflow_px || 0),
        small_touch_targets_count: Number(val.small_tap_targets || 0),
        visible_controls: Number(val.visible_controls || 0),
        has_horizontal_overflow: Boolean(val.has_horizontal_overflow),
        broken_images: Array.isArray(val.broken_images) ? val.broken_images : [],
        small_text_nodes: Number(val.small_text_nodes || 0),
        small_tap_targets: Number(val.small_tap_targets || 0),
        offscreen_controls: Number(val.offscreen_controls || 0),
        fixed_header_height_pct: Number(val.fixed_header_height_pct || 0),
        screenshot_path: null,
      });
    }

    const domAndImagesRes = await call('Runtime.evaluate', {
      expression: `(async () => {
        const vh = window.innerHeight || 720;
        const vw = window.innerWidth || 1280;
        const imgs = Array.from(document.images).slice(0, 100).map((img) => {
          const r = img.getBoundingClientRect();
          const inVp = r.width > 0 && r.height > 0 && r.top < vh && r.bottom > 0 && r.left < vw && r.right > 0;
          return {
            src: img.currentSrc || img.getAttribute('src') || '',
            natural_width: Math.round(img.naturalWidth || 0),
            natural_height: Math.round(img.naturalHeight || 0),
            rendered_width: Math.round(r.width || 0),
            rendered_height: Math.round(r.height || 0),
            in_initial_viewport: inVp,
            loading: img.getAttribute('loading') || null,
          };
        });
        const renderedText = (document.body?.innerText || '').trim();
        const renderedWords = renderedText ? renderedText.split(/\s+/).length : 0;
        const visibleBusyIndicators = Array.from(
          document.querySelectorAll('[aria-busy=true], [role=progressbar]')
        ).filter((el) => {
          // Determinate progressbars (wizard steps, upload meters) carry numeric aria-valuenow
          // and must not be reported as stuck indeterminate loading spinners (WAI-ARIA 1.2).
          if (el.getAttribute('role') === 'progressbar') {
            const now = el.getAttribute('aria-valuenow');
            if (now !== null && now.trim() !== '' && Number.isFinite(Number(now))) {
              return false;
            }
          }
          const r = el.getBoundingClientRect();
          const st = getComputedStyle(el);
          return r.width > 0 && r.height > 0 && st.display !== 'none' && st.visibility !== 'hidden';
        }).length;
        const crashPhrases = [
          'application error: a client-side exception has occurred',
          'unexpected application error!',
          'minified react error #',
          'chunkloaderror: loading chunk',
        ];
        const lowerText = renderedText.toLowerCase();
        const renderedErrorMarker = crashPhrases.find((phrase) => lowerText.includes(phrase)) || null;
        const primaryControls = Array.from(
          document.querySelectorAll('main button, main a[href], form button, form input[type=submit]')
        ).slice(0, 12);
        const occludedPrimaryControls = [];
        for (const el of primaryControls) {
          const r = el.getBoundingClientRect();
          const st = getComputedStyle(el);
          if (r.width < 8 || r.height < 8 || st.display === 'none' || st.visibility === 'hidden') continue;
          const cx = Math.round(r.left + r.width / 2);
          const cy = Math.round(r.top + r.height / 2);
          if (cx < 0 || cy < 0 || cx >= vw || cy >= vh) continue;
          const hit = document.elementFromPoint(cx, cy);
          if (hit && !el.contains(hit) && !hit.contains(el)) {
            const label = (el.textContent || el.value || el.getAttribute('aria-label') || el.tagName).trim().slice(0, 40);
            const blocker = (hit.tagName || 'el').toLowerCase() + (hit.id ? '#' + hit.id : '');
            occludedPrimaryControls.push(el.tagName.toLowerCase() + ' [' + label + '] covered by ' + blocker);
          }
        }
        const deadCtaLinks = [];
        const ctaAnchors = Array.from(document.querySelectorAll('main a[href], nav a[href], header a[href]')).slice(0, 40);
        for (const a of ctaAnchors) {
          if (deadCtaLinks.length >= 10) break;
          const r = a.getBoundingClientRect();
          const st = getComputedStyle(a);
          if (r.width < 8 || r.height < 8 || st.display === 'none' || st.visibility === 'hidden') continue;
          if ((a.getAttribute('role') || '').toLowerCase() === 'button') continue;
          const rawHref = (a.getAttribute('href') || '').trim();
          const lowerHref = rawHref.toLowerCase();
          if (rawHref === '' || rawHref === '#' || rawHref === '#!' || lowerHref.startsWith('javascript:')) {
            const label = (a.textContent || a.getAttribute('aria-label') || 'link').trim().slice(0, 40);
            if (label) {
              deadCtaLinks.push('a [' + label + '] href=' + (rawHref || '(empty)'));
            }
          }
        }
        const parseRgba = (raw) => {
          if (!raw) return null;
          const open = raw.indexOf('(');
          const close = raw.lastIndexOf(')');
          if (open < 0 || close <= open) return null;
          const parts = raw.slice(open + 1, close).split(',').map((s) => Number(s.trim()));
          if (parts.length < 3 || parts.slice(0, 3).some((n) => Number.isNaN(n))) return null;
          const a = parts.length >= 4 && !Number.isNaN(parts[3]) ? parts[3] : 1;
          return [parts[0], parts[1], parts[2], a];
        };
        const blendOver = (fg, bg) => {
          const a = fg[3];
          return [
            fg[0] * a + bg[0] * (1 - a),
            fg[1] * a + bg[1] * (1 - a),
            fg[2] * a + bg[2] * (1 - a),
            1,
          ];
        };
        const relLum = (rgb) => {
          const chan = (v) => {
            const c = v / 255;
            return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
          };
          return 0.2126 * chan(rgb[0]) + 0.7152 * chan(rgb[1]) + 0.0722 * chan(rgb[2]);
        };
        const effectiveBg = (el) => {
          const layers = [];
          let cur = el;
          while (cur && cur.nodeType === 1) {
            const st = getComputedStyle(cur);
            if (st.backgroundImage && st.backgroundImage !== 'none') return null;
            const c = parseRgba(st.backgroundColor);
            if (c && c[3] > 0) {
              layers.push(c);
              if (c[3] >= 0.999) break;
            }
            cur = cur.parentElement;
          }
          let acc = [255, 255, 255, 1];
          for (let i = layers.length - 1; i >= 0; i--) {
            acc = blendOver(layers[i], acc);
          }
          return acc;
        };
        const lowContrastElements = [];
        const contrastNodes = Array.from(
          document.querySelectorAll('main h1, main h2, main h3, main p, main a, main button, form label, form button, form input[type=submit]')
        ).slice(0, 40);
        for (const el of contrastNodes) {
          if (lowContrastElements.length >= 10) break;
          const r = el.getBoundingClientRect();
          const st = getComputedStyle(el);
          if (r.width < 4 || r.height < 4 || st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
          const text = (el.textContent || el.value || '').trim();
          if (!text) continue;
          const fgRaw = parseRgba(st.color);
          if (!fgRaw || fgRaw[3] <= 0.01) continue;
          const bg = effectiveBg(el);
          if (!bg) continue;
          const fg = fgRaw[3] < 0.999 ? blendOver(fgRaw, bg) : fgRaw;
          const l1 = relLum(fg);
          const l2 = relLum(bg);
          const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
          const fs = parseFloat(st.fontSize) || 16;
          const fw = parseInt(st.fontWeight, 10) || (st.fontWeight === 'bold' ? 700 : 400);
          const isLarge = fs >= 24 || (fs >= 18.66 && fw >= 700);
          const minRatio = isLarge ? 3.0 : 4.5;
          if (ratio < minRatio) {
            lowContrastElements.push(
              el.tagName.toLowerCase() + ' [' + text.slice(0, 32) + '] contrast ' + ratio.toFixed(2) + ':1 < ' + minRatio.toFixed(1) + ':1'
            );
          }
        }
        const nav = performance.getEntriesByType('navigation')[0];
        const p = window.__nzwPerf || {};
        const pos = (v) => (typeof v === 'number' && v >= 0 ? Math.round(v) : null);
        const perfObs = nav ? {
          dns_ms: pos(nav.domainLookupEnd - nav.domainLookupStart),
          tcp_ms: pos(nav.connectEnd - nav.connectStart),
          tls_ms: nav.secureConnectionStart > 0 ? pos(nav.connectEnd - nav.secureConnectionStart) : null,
          ttfb_ms: pos(nav.responseStart - nav.requestStart),
          download_ms: pos(nav.responseEnd - nav.responseStart),
          dom_interactive_ms: pos(nav.domInteractive),
          dom_content_loaded_ms: pos(nav.domContentLoadedEventEnd),
          load_event_ms: pos(nav.loadEventEnd),
          lcp_ms: p.lcpObserverInstalled ? (p.lcpMs ?? null) : null,
          lcp_render_ms: p.lcpObserverInstalled ? (p.lcpRenderMs ?? null) : null,
          lcp_load_ms: p.lcpObserverInstalled ? (p.lcpLoadMs ?? null) : null,
          lcp_size_px_sq: p.lcpObserverInstalled ? (p.lcpSizePxSq ?? null) : null,
          lcp_element: p.lcpElement || null,
          lcp_url: p.lcpUrl || null,
          cls_thousandths: p.clsObserverInstalled ? Math.round((p.clsMaxWindow || 0) * 1000) : null,
          layout_shift_count: p.clsObserverInstalled ? p.shiftCount : null,
          cls_window_count: p.clsObserverInstalled ? p.clsWindowCount : null,
          lcp_observer_installed: Boolean(p.lcpObserverInstalled),
          cls_observer_installed: Boolean(p.clsObserverInstalled),
          long_task_observer_installed: Boolean(p.longTaskObserverInstalled),
          shift_regions: Array.isArray(p.shifts) ? p.shifts : [],
          shifts_truncated: Boolean(p.shiftsTruncated),
          cls_windows: Array.isArray(p.clsWindows) ? p.clsWindows : [],
          cls_windows_truncated: Boolean(p.clsWindowsTruncated),
          runtime_error_count: p.errors,
          resource_entry_count: performance.getEntriesByType('resource').length,
          long_task_count: p.longTaskObserverInstalled ? p.longTaskCount : null,
          long_task_total_ms: p.longTaskObserverInstalled ? p.longTaskTotalMs : null,
          max_long_task_ms: p.longTaskObserverInstalled ? p.maxLongTaskMs : null,
          event_timing_observer_installed: Boolean(p.eventTimingObserverInstalled),
          inp_ms: p.eventTimingObserverInstalled && p.interactionCount > 0 ? p.inpMs : null,
          interaction_count: p.eventTimingObserverInstalled ? p.interactionCount : null,
          inp_event_type: p.eventTimingObserverInstalled && p.interactionCount > 0 ? (p.inpEventType || null) : null,
          inp_target: p.eventTimingObserverInstalled && p.interactionCount > 0 ? (p.inpTarget || null) : null,
          loaf_observer_installed: Boolean(p.loafObserverInstalled),
          loaf_count: p.loafObserverInstalled ? p.loafCount : null,
          loaf_total_blocking_ms: p.loafObserverInstalled ? p.loafTotalBlockingMs : null,
          max_loaf_ms: p.loafObserverInstalled ? p.maxLoafMs : null,
          js_heap_used_bytes: (performance.memory && typeof performance.memory.usedJSHeapSize === 'number') ? Math.round(performance.memory.usedJSHeapSize) : null,
          dom_node_delta: typeof p.domNodesAtDcl === 'number' ? (document.getElementsByTagName('*').length - p.domNodesAtDcl) : null,
        } : null;
        let safeCount = (fn) => { try { return fn(); } catch { return 0; } };
        const storageSummary = {
          local_storage_keys: safeCount(() => window.localStorage.length),
          session_storage_keys: safeCount(() => window.sessionStorage.length),
          document_cookie_count: safeCount(() => document.cookie ? document.cookie.split(';').filter((c) => c.trim().length > 0).length : 0),
        };
        const consentBanner = await (async () => {
          const vis = (el) => { const r = el.getBoundingClientRect(); const st = getComputedStyle(el); return r.width > 120 && r.height > 30 && st.visibility !== 'hidden' && st.display !== 'none'; };
          const banner = Array.from(document.querySelectorAll('[id*=cookie],[class*=cookie],[id*=consent],[class*=consent],[aria-label*=cookie i],[aria-label*=consent i]')).find(vis);
          if (!banner) return { banner_detected: false, has_accept_action: false, has_reject_action: false };
          const btns = Array.from(banner.querySelectorAll('button, a[role=button], input[type=button], input[type=submit]'));
          const textOf = (el) => ((el.textContent || '') + ' ' + (el.getAttribute('aria-label') || '') + ' ' + (el.value || '')).trim();
          const hasAccept = btns.some((b) => /accept|allow|agree|akzeptieren|zustimmen|alle annehmen|zgadzam|akceptuj/i.test(textOf(b)));
          const rejectBtn = btns.find((b) => /reject|decline|deny|refuse|necessary only|essential|ablehnen|nur notwendige|odrzuc|odrzuć/i.test(textOf(b)));
          const hasReject = Boolean(rejectBtn);
          let bannerDismissedAfterReject = null;
          let cookiesAfterReject = null;
          let localStorageAfterReject = null;
          if (
            ${allowInteractiveProbes ? 'true' : 'false'} &&
            rejectBtn &&
            typeof rejectBtn.click === 'function' &&
            !rejectBtn.matches('input[type=submit], button[type=submit]') &&
            !rejectBtn.closest('form')
          ) {
            try { rejectBtn.click(); } catch (_) {}
            await new Promise((r) => setTimeout(r, 350));
            bannerDismissedAfterReject = !document.contains(banner) || !vis(banner);
            cookiesAfterReject = safeCount(() => document.cookie ? document.cookie.split(';').filter((c) => c.trim().length > 0).length : 0);
            localStorageAfterReject = safeCount(() => window.localStorage.length);
          }
          return {
            banner_detected: true,
            has_accept_action: hasAccept,
            has_reject_action: hasReject,
            banner_dismissed_after_reject: bannerDismissedAfterReject,
            cookies_after_reject: cookiesAfterReject,
            local_storage_after_reject: localStorageAfterReject,
          };
        })();
        return {
          rendered_dom_elements: document.querySelectorAll('*').length,
          rendered_images: imgs,
          rendered_images_truncated: document.images.length > 100,
          rendered_word_count: renderedWords,
          visible_busy_indicators: visibleBusyIndicators,
          rendered_error_marker: renderedErrorMarker,
          occluded_primary_controls: occludedPrimaryControls,
          dead_cta_links: deadCtaLinks,
          low_contrast_elements: lowContrastElements,
          scroll_locked: (() => {
            const root = document.documentElement;
            const body = document.body;
            const rootSt = root ? getComputedStyle(root) : null;
            const bodySt = body ? getComputedStyle(body) : null;
            const locked = Boolean(
              (rootSt && (rootSt.overflowY === 'hidden' || rootSt.overflow === 'hidden')) ||
              (bodySt && (bodySt.overflowY === 'hidden' || bodySt.overflow === 'hidden'))
            );
            const scrollable = root ? root.scrollHeight > vh + 100 : false;
            const openModal = Boolean(document.querySelector('dialog[open], [role=dialog][aria-modal=true]'));
            return locked && scrollable && !openModal;
          })(),
          csp_violations: Array.isArray(window.__nzwCspViolations) ? window.__nzwCspViolations : [],
          performance: perfObs,
          storage_summary: storageSummary,
          consent_banner: consentBanner,
          rendered_signals: {
            title: (document.title || '').trim() || null,
            h1: (document.querySelector('h1')?.textContent || '').trim() || null,
            canonical_url: (document.querySelector('link[rel~=canonical]')?.getAttribute('href') || '').trim() || null,
            meta_robots: (document.querySelector('meta[name=robots i]')?.getAttribute('content') || '').trim() || null,
          },
        };
      })()`,
      returnByValue: true,
      awaitPromise: true,
    });
    const domAndImages = domAndImagesRes?.result?.value || {};
    let renderedContent = null;
    try {
      const { frameTree } = await call('Page.getFrameTree');
      const { executionContextId } = await call('Page.createIsolatedWorld', {
        frameId: frameTree.frame.id,
        worldName: 'nzw-rendered-content',
      });
      const result = await call('Runtime.evaluate', {
        expression: '({ url: location.href, content: (' + collectRenderedContent.toString() + ')() })',
        contextId: executionContextId,
        returnByValue: true,
      });
      const measurement = result?.result?.value;
      if (measurement?.url === finalUrl && measurement.content) {
        const captured = measurement.content;
        captured.page_key = createHash('sha256').update(finalUrl, 'utf8').digest('hex');
        const textCoverageComplete = !loadTimedOut
          && !captured.limits.nodes && !captured.limits.depth && !captured.limits.blocks;
        for (const block of captured.blocks) {
          const id = block.identity.id;
          if (id.key !== undefined) {
            id.key = createHash('sha256').update(id.key, 'utf16le').digest('hex');
          }
          if (textCoverageComplete && block.visibility === 'visible' && !block.text_truncated) {
            block.text_fingerprint = {
              version: 1,
              digest: createHash('sha256').update(block.visible_text.normalize('NFC'), 'utf8').digest('hex'),
            };
          }
        }
        renderedContent = captured;
      }
    } catch {}
    let axTreeSummary = null;
    let axNodeInventory = null;
    try {
      await call('Accessibility.enable');
      const axRes = await call('Accessibility.getFullAXTree');
      const nodes = Array.isArray(axRes?.nodes) ? axRes.nodes : [];
      axNodeInventory = buildAxNodeInventoryFromCdp(nodes, sha256Hex);
      const capped = nodes.slice(0, 5000);
      const interactiveRoles = new Set(['button', 'link', 'textbox', 'checkbox', 'radio', 'combobox', 'menuitem', 'tab', 'switch', 'slider']);
      let ignoredNodes = 0;
      let interactiveWithoutName = 0;
      let hiddenFocusable = 0;
      for (const n of capped) {
        if (n.ignored) ignoredNodes++;
        const role = String(n.role?.value || '').toLowerCase();
        const name = String(n.name?.value || '').trim();
        if (!n.ignored && interactiveRoles.has(role) && !name) interactiveWithoutName++;
        const isFocusable = Array.isArray(n.properties) && n.properties.some((pr) => pr.name === 'focusable' && pr.value?.value === true);
        if (n.ignored && isFocusable) hiddenFocusable++;
      }
      axTreeSummary = {
        total_nodes: capped.length,
        ignored_nodes: ignoredNodes,
        interactive_without_name: interactiveWithoutName,
        hidden_focusable_count: hiddenFocusable,
        truncated: nodes.length > 5000,
      };
    } catch {}
    const computeDisjointUsedBytes = (flatRanges) => {
      if (flatRanges.length === 0) return 0;
      flatRanges.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
      const stack = [];
      let pos = 0;
      let used = 0;
      for (const r of flatRanges) {
        while (stack.length > 0 && stack[stack.length - 1].end <= r.start) {
          const top = stack.pop();
          if (top.end > pos && top.count > 0) used += (top.end - pos);
          if (top.end > pos) pos = top.end;
        }
        if (stack.length > 0 && r.start > pos) {
          if (stack[stack.length - 1].count > 0) used += (r.start - pos);
          pos = r.start;
        } else if (r.start > pos) {
          pos = r.start;
        }
        stack.push(r);
      }
      while (stack.length > 0) {
        const top = stack.pop();
        if (top.end > pos && top.count > 0) used += (top.end - pos);
        if (top.end > pos) pos = top.end;
      }
      return used;
    };
    let cpuProfileSummary = null;
    try {
      const cpuRes = await call('Profiler.stop');
      const prof = cpuRes?.profile;
      const nodes = Array.isArray(prof?.nodes) ? prof.nodes : [];
      if (nodes.length > 0) {
        const byUrl = new Map();
        let scriptEvalMs = 0;
        let totalSampledMs = 0;
        const totalUs = (typeof prof.startTime === 'number' && typeof prof.endTime === 'number' && prof.endTime > prof.startTime)
          ? (prof.endTime - prof.startTime) : 0;
        const totalHits = nodes.reduce((acc, n) => acc + Number(n.hitCount || 0), 0);
        const msPerHit = totalHits > 0 && totalUs > 0 ? (totalUs / 1000) / totalHits : 1;
        for (const n of nodes) {
          const hits = Number(n.hitCount || 0);
          if (hits <= 0) continue;
          const fnName = n.callFrame?.functionName || '';
          const url = n.callFrame?.url || '';
          const ms = Math.round(hits * msPerHit);
          if (fnName !== '(idle)') totalSampledMs += ms;
          if (url && (url.startsWith('http://') || url.startsWith('https://'))) {
            scriptEvalMs += ms;
            const prev = byUrl.get(url) || { url, self_ms: 0, hit_count: 0 };
            prev.self_ms += ms;
            prev.hit_count += hits;
            byUrl.set(url, prev);
          }
        }
        const topCpu = Array.from(byUrl.values()).sort((a, b) => b.self_ms - a.self_ms).slice(0, 10);
        cpuProfileSummary = { script_eval_ms: scriptEvalMs, total_sampled_ms: totalSampledMs, top_cpu_scripts: topCpu };
      }
    } catch {}
    let coverageSummary = {
      js_total_bytes: 0,
      js_used_bytes: 0,
      css_total_bytes: 0,
      css_used_bytes: 0,
      js_scripts_sampled: 0,
      css_rules_sampled: 0,
      top_unused_scripts: [],
      top_unused_stylesheets: [],
    };
    let hasCoverage = false;
    try {
      const jsCov = await call('Profiler.takePreciseCoverage');
      const scripts = Array.isArray(jsCov?.result) ? jsCov.result : [];
      const perScript = [];
      for (const s of scripts) {
        let maxEnd = 0;
        const flat = [];
        for (const fn of Array.isArray(s.functions) ? s.functions : []) {
          for (const r of Array.isArray(fn.ranges) ? fn.ranges : []) {
            if (typeof r.startOffset === 'number' && typeof r.endOffset === 'number' && r.endOffset > r.startOffset) {
              if (r.endOffset > maxEnd) maxEnd = r.endOffset;
              flat.push({ start: r.startOffset, end: r.endOffset, count: Number(r.count || 0) });
            }
          }
        }
        if (maxEnd > 0) {
          const used = computeDisjointUsedBytes(flat);
          coverageSummary.js_scripts_sampled++;
          coverageSummary.js_total_bytes += maxEnd;
          coverageSummary.js_used_bytes += used;
          perScript.push({ url: s.url || 'inline', total_bytes: maxEnd, used_bytes: used });
        }
      }
      perScript.sort((a, b) => (b.total_bytes - b.used_bytes) - (a.total_bytes - a.used_bytes));
      coverageSummary.top_unused_scripts = perScript.slice(0, 15);
      await call('Profiler.stopPreciseCoverage');
      hasCoverage = true;
    } catch {}
    try {
      const cssCov = await call('CSS.stopRuleUsageTracking');
      const rules = Array.isArray(cssCov?.ruleUsage) ? cssCov.ruleUsage : [];
      const bySheet = new Map();
      for (const r of rules) {
        if (typeof r.startOffset === 'number' && typeof r.endOffset === 'number' && r.endOffset > r.startOffset) {
          const len = r.endOffset - r.startOffset;
          coverageSummary.css_rules_sampled++;
          coverageSummary.css_total_bytes += len;
          if (r.used) coverageSummary.css_used_bytes += len;
          const sid = r.styleSheetId || 'inline';
          const entry = bySheet.get(sid) || { url: stylesheetUrls.get(sid) || 'inline', total_bytes: 0, used_bytes: 0 };
          entry.total_bytes += len;
          if (r.used) entry.used_bytes += len;
          bySheet.set(sid, entry);
        }
      }
      const perSheet = Array.from(bySheet.values());
      perSheet.sort((a, b) => (b.total_bytes - b.used_bytes) - (a.total_bytes - a.used_bytes));
      coverageSummary.top_unused_stylesheets = perSheet.slice(0, 15);
      hasCoverage = true;
    } catch {}
    let behaviouralA11y = null;
    let behObs = {
      tab_stops_observed: 0,
      tabbable_candidates: 0,
      focus_trap_detected: false,
      missing_focus_indicator_count: 0,
      open_dialogs_count: 0,
      dialog_escape_closed: null,
      focus_sequence: [],
      tab_budget_exhausted: false,
      modal_focus_escaped: false,
      obscured_focus_count: 0,
      focus_lost_after_dialog_close: null,
      skip_link_effective: null,
      unfocusable_aria_controls_count: 0,
    };
    let hasBeh = false;
    try {
      const preBehRes = await call('Runtime.evaluate', {
        expression: `(() => {
          const vis = (el) => { const r = el.getBoundingClientRect(); const st = getComputedStyle(el); return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none'; };
          const candidates = Array.from(document.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]):not([type=hidden]), select:not([disabled]), textarea:not([disabled]), [tabindex]')).filter((el) => el.getAttribute('tabindex') !== '-1' && vis(el)).length;
          const dialogs = Array.from(document.querySelectorAll('dialog[open], [aria-modal=true]')).filter(vis).length;
          const unfocusableAria = Array.from(document.querySelectorAll('[role=button], [role=link]')).filter((el) => {
            if (!vis(el)) return false;
            const tag = el.tagName.toLowerCase();
            if (tag === 'button' || (tag === 'a' && el.hasAttribute('href')) || tag === 'input' || tag === 'summary') return false;
            const ti = el.getAttribute('tabindex');
            return ti === null || Number(ti) < 0;
          }).length;
          return { candidates, dialogs, unfocusableAria };
        })()`,
        returnByValue: true,
      });
      const preBeh = preBehRes?.result?.value || {};
      behObs.tabbable_candidates = Number(preBeh.candidates || 0);
      behObs.open_dialogs_count = Number(preBeh.dialogs || 0);
      behObs.unfocusable_aria_controls_count = Number(preBeh.unfocusableAria || 0);
      const seenStops = new Set();
      const seq = [];
      let trappedInModalOnly = true;
      let tabPresses = 0;
      let brokeEarly = false;
      for (let step = 0; step < 25; step++) {
        tabPresses++;
        await call('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9 });
        await call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9 });
        const focusRes = await call('Runtime.evaluate', {
          expression: `(() => {
            const el = document.activeElement;
            if (!el || el === document.body || el === document.documentElement) return null;
            const idPart = el.id ? '#' + el.id : '';
            const rect = el.getBoundingClientRect();
            const key = el.tagName.toLowerCase() + idPart + '@' + Math.round(rect.left) + ',' + Math.round(rect.top);
            const st = getComputedStyle(el);
            const focusVis = el.matches(':focus-visible');
            const noOutline = st.outlineStyle === 'none' || parseFloat(st.outlineWidth || '0') === 0;
            const noShadow = !st.boxShadow || st.boxShadow === 'none';
            const noBorder = st.borderTopStyle === 'none' || parseFloat(st.borderTopWidth || '0') === 0 || st.borderTopColor === 'rgba(0, 0, 0, 0)';
            const inDialog = Boolean(el.closest('dialog[open], [aria-modal=true]'));
            let obscured = false;
            if (rect.width > 2 && rect.height > 2) {
              const pts = [
                [rect.left + rect.width / 2, rect.top + rect.height / 2],
                [rect.left + 2, rect.top + 2],
                [rect.right - 2, rect.bottom - 2],
              ];
              let blocked = 0;
              for (const [px, py] of pts) {
                const cx = Math.min(Math.max(px, 0), window.innerWidth - 1);
                const cy = Math.min(Math.max(py, 0), window.innerHeight - 1);
                const hit = document.elementFromPoint(cx, cy);
                if (hit && !el.contains(hit) && !hit.contains(el)) blocked++;
              }
              if (blocked >= 2) obscured = true;
            }
            return { key, missingIndicator: Boolean(focusVis && noOutline && noShadow && noBorder), inDialog, obscured };
          })()`,
          returnByValue: true,
        });
        const info = focusRes?.result?.value;
        if (info && info.key) {
          if (behObs.open_dialogs_count > 0 && !info.inDialog) {
            behObs.modal_focus_escaped = true;
          }
          if (!info.inDialog) trappedInModalOnly = false;
          if (!seenStops.has(info.key)) {
            seenStops.add(info.key);
            if (info.missingIndicator) behObs.missing_focus_indicator_count++;
            if (info.obscured) behObs.obscured_focus_count++;
          }
          seq.push(info.key);
          if (seq.length >= 4 && seq.slice(-3).every((k) => k === info.key)) {
            if (!(behObs.open_dialogs_count > 0 && trappedInModalOnly)) behObs.focus_trap_detected = true;
            brokeEarly = true;
            break;
          }
          if (seq.length >= 6 && new Set(seq.slice(-6)).size <= 2 && behObs.tabbable_candidates > 3) {
            if (!(behObs.open_dialogs_count > 0 && trappedInModalOnly)) behObs.focus_trap_detected = true;
            brokeEarly = true;
            break;
          }
        }
      }
      behObs.focus_sequence = seq;
      behObs.tab_budget_exhausted = tabPresses === 25 && !brokeEarly;
      behObs.tab_stops_observed = seenStops.size;
      if (behObs.open_dialogs_count > 0) {
        await call('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 });
        await call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 });
        const afterEsc = await call('Runtime.evaluate', {
          expression: `(() => {
            const openCount = Array.from(document.querySelectorAll('dialog[open], [aria-modal=true]')).filter((el) => { const r = el.getBoundingClientRect(); const st = getComputedStyle(el); return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none'; }).length;
            const ae = document.activeElement;
            const lostFocus = !ae || ae === document.body || ae === document.documentElement;
            return { openCount, lostFocus };
          })()`,
          returnByValue: true,
        });
        const escInfo = afterEsc?.result?.value || {};
        behObs.dialog_escape_closed = Number(escInfo.openCount || 0) < behObs.open_dialogs_count;
        if (behObs.dialog_escape_closed) {
          behObs.focus_lost_after_dialog_close = Boolean(escInfo.lostFocus);
        }
      }
      const skipRes = await call('Runtime.evaluate', {
        expression: `(() => {
          const links = Array.from(document.querySelectorAll('a[href]')).filter((a) => (a.getAttribute('href') || '').startsWith('#')).slice(0, 5);
          const skip = links.find((a) => /skip|main|content|sprung|inhalt/i.test((a.textContent || '') + ' ' + (a.getAttribute('aria-label') || '')));
          if (!skip) return null;
          const targetId = (skip.getAttribute('href') || '').slice(1);
          const target = targetId ? document.getElementById(targetId) : null;
          if (!${allowInteractiveProbes ? 'true' : 'false'}) return null;
          if (!target) return false;
          const prevY = window.scrollY;
          skip.click();
          const ae = document.activeElement;
          return target === ae || target.contains(ae) || window.scrollY !== prevY;
        })()`,
        returnByValue: true,
      });
      if (typeof skipRes?.result?.value === 'boolean') {
        behObs.skip_link_effective = skipRes.result.value;
      }
      hasBeh = true;
    } catch {}
    for (const v of Array.isArray(domAndImages.csp_violations) ? domAndImages.csp_violations : []) {
      consoleErrors.push({
        level: 'error',
        text: `CSP violation (${v.directive}): blocked ${v.blocked_uri}`,
        error_kind: 'csp_violation',
        source_url: v.source_file || null,
        line_number: typeof v.line_number === 'number' && v.line_number > 0 ? v.line_number : null,
      });
    }
    const allResources = Array.from(resourcesByReqId.values());
    const resourcesTruncated = allResources.length > 200;
    const resources = allResources.slice(0, 200);

    let sensoryBundle = null;
    let cdpCookies = [];
    let cookiesEnumerated = false;
    let layoutMetrics = null;
    let screenshotSha256 = null;
    let swInfo = { controller_present: false, registrations: [], cache_names: [], caches_truncated: false };
    try {
      const sensoryRes = await call('Runtime.evaluate', {
        expression: `window.__nzwAllowInteractiveProbes = ${allowInteractiveProbes ? 'true' : 'false'}; (` + collectInPageSensoryBundle.toString() + ')()',
        returnByValue: true,
        awaitPromise: true,
      });
      sensoryBundle = sensoryRes?.result?.value || null;
    } catch {}
    try {
      const cookieRes = await call('Network.getCookies');
      cdpCookies = Array.isArray(cookieRes?.cookies) ? cookieRes.cookies : [];
      cookiesEnumerated = true;
    } catch {}
    try {
      const lmRes = await call('Page.getLayoutMetrics');
      const vp = lmRes?.cssVisualViewport || lmRes?.visualViewport || {};
      const cs = lmRes?.cssContentSize || lmRes?.contentSize || {};
      layoutMetrics = {
        width: Math.max(0, Math.round(vp.clientWidth || 1280)),
        height: Math.max(0, Math.round(vp.clientHeight || 720)),
        contentWidth: Math.max(0, Math.round(cs.width || 1280)),
        contentHeight: Math.max(0, Math.round(cs.height || 720)),
      };
    } catch {}
    let screenshotByteLen = 0;
    const maxShotBytes = 5 * 1024 * 1024;
    try {
      const shotRes = await call('Page.captureScreenshot', { format: 'png' });
      if (typeof shotRes?.data === 'string' && shotRes.data.length > 0) {
        const buf = Buffer.from(shotRes.data, 'base64');
        screenshotByteLen = buf.length;
        screenshotSha256 = createHash('sha256').update(buf).digest('hex');
        const shotOutPath = process.env.NZW_SCREENSHOT_OUT_PATH;
        if (shotOutPath && buf.length > 0 && buf.length <= maxShotBytes) {
          try {
            fs.writeFileSync(shotOutPath, buf, { flag: 'wx', mode: 0o600 });
          } catch {}
        }
      }
    } catch {}
    const fullShotOutPath = process.env.NZW_SCREENSHOT_FULL_PAGE_OUT_PATH;
    if (fullShotOutPath) {
      try {
        const fullRes = await call('Page.captureScreenshot', {
          format: 'png',
          captureBeyondViewport: true,
        });
        if (typeof fullRes?.data === 'string' && fullRes.data.length > 0) {
          const fullBuf = Buffer.from(fullRes.data, 'base64');
          if (fullBuf.length > 0 && fullBuf.length <= maxShotBytes) {
            fs.writeFileSync(fullShotOutPath, fullBuf, { flag: 'wx', mode: 0o600 });
          }
        }
      } catch {}
    }
    let indexedDbInfo = { databases: [], enumerated: false };
    try {
      const idbRes = await call('Runtime.evaluate', {
        expression: `(async () => {
          if (typeof window.indexedDB?.databases !== 'function') {
            return { databases: [], enumerated: false };
          }
          try {
            const dbs = await window.indexedDB.databases();
            const names = Array.isArray(dbs)
              ? dbs.map((d) => String(d?.name || '').trim()).filter(Boolean).slice(0, 32)
              : [];
            return { databases: names, enumerated: true };
          } catch {
            return { databases: [], enumerated: false };
          }
        })()`,
        awaitPromise: true,
        returnByValue: true,
      });
      if (idbRes?.result?.value) indexedDbInfo = idbRes.result.value;
    } catch {}
    try {
      const swRes = await call('Runtime.evaluate', {
        expression: `(async () => {
          const controllerPresent = Boolean(navigator.serviceWorker?.controller);
          let registrations = [];
          try {
            if (navigator.serviceWorker?.getRegistrations) {
              const regs = await navigator.serviceWorker.getRegistrations();
              registrations = regs.slice(0, 8).map((r) => {
                let scopeOrigin = null;
                let scopePath = null;
                try {
                  const u = new URL(r.scope);
                  scopeOrigin = u.origin.toLowerCase();
                  scopePath = u.pathname;
                } catch {}
                const worker = r.active || r.waiting || r.installing;
                let scriptPath = null;
                try {
                  if (worker?.scriptURL) scriptPath = new URL(worker.scriptURL).pathname;
                } catch {}
                return {
                  scope_origin: scopeOrigin,
                  scope_path: scopePath,
                  state: r.active ? 'activated' : (r.waiting ? 'installed' : (r.installing ? 'installing' : 'unknown')),
                  script_path: scriptPath,
                };
              });
            }
          } catch {}
          let cacheNames = [];
          let cachesTruncated = false;
          try {
            if (window.caches?.keys) {
              const keys = await window.caches.keys();
              cachesTruncated = keys.length > 32;
              cacheNames = keys.slice(0, 32).map((k) => String(k).slice(0, 128));
            }
          } catch {}
          return { controller_present: controllerPresent, registrations, cache_names: cacheNames, caches_truncated: cachesTruncated };
        })()`,
        awaitPromise: true,
        returnByValue: true,
      });
      if (swRes?.result?.value) swInfo = swRes.result.value;
    } catch {}

    const sensory = assembleSensoryInventories({
      bundle: sensoryBundle,
      finalUrl,
      mainResponseHeaders,
      mainStatusCode,
      resources,
      cookies: cdpCookies,
      cookiesEnumerated,
      viewports,
      perfObs: domAndImages.performance || null,
      screenshotSha256,
      screenshotByteLen,
      layoutMetrics,
      swInfo,
      indexedDbInfo,
      loadTimedOut,
      pendingRequestsCount: pendingRequestsAtLoadEnd,
    }, sha256Hex);
    if (hasBeh) {
      behObs.escape_dismissed_modal = behObs.dialog_escape_closed;
      behObs.focus_restored_after_modal = typeof behObs.focus_lost_after_dialog_close === 'boolean'
        ? !behObs.focus_lost_after_dialog_close
        : null;
      behObs.live_region_count = Number(sensory.beh_extra?.live_region_count ?? 0);
      behObs.aria_invalid_count = Number(sensory.beh_extra?.aria_invalid_count ?? 0);
    }

    const provenance = {
      viewport: 'mobile (390x844), desktop (1280x720)',
      throttling_profile: 'unthrottled',
      origin: 'lab',
      captured_at: new Date().toISOString(),
    };
    if (sensory.performance_attribution) {
      sensory.performance_attribution.provenance = provenance;
    }

    process.stdout.write(JSON.stringify({
      final_url: finalUrl,
      browser_version: browserVersion,
      load_timed_out: loadTimedOut,
      timeline: timeline.finish(loadTimedOut),
      rendered_content: renderedContent,
      rendered_content_unavailable: renderedContent === null,
      console_errors: consoleErrors,
      hydration_errors: hydrationErrors,
      failed_requests: failedRequests,
      viewports,
      resources,
      resources_truncated: resourcesTruncated,
      rendered_images: Array.isArray(domAndImages.rendered_images) ? domAndImages.rendered_images : [],
      rendered_images_truncated: Boolean(domAndImages.rendered_images_truncated),
      rendered_dom_elements: typeof domAndImages.rendered_dom_elements === 'number' ? domAndImages.rendered_dom_elements : null,
      rendered_word_count: typeof domAndImages.rendered_word_count === 'number' ? domAndImages.rendered_word_count : null,
      visible_busy_indicators: typeof domAndImages.visible_busy_indicators === 'number' ? domAndImages.visible_busy_indicators : null,
      rendered_error_marker: typeof domAndImages.rendered_error_marker === 'string' && domAndImages.rendered_error_marker ? domAndImages.rendered_error_marker : null,
      occluded_primary_controls: Array.isArray(domAndImages.occluded_primary_controls) ? domAndImages.occluded_primary_controls.slice(0, 12) : null,
      dead_cta_links: Array.isArray(domAndImages.dead_cta_links) ? domAndImages.dead_cta_links.slice(0, 10) : null,
      low_contrast_elements: Array.isArray(domAndImages.low_contrast_elements) ? domAndImages.low_contrast_elements.slice(0, 10) : null,
      scroll_locked: typeof domAndImages.scroll_locked === 'boolean' ? domAndImages.scroll_locked : null,
      ax_tree: axTreeSummary,
      performance: domAndImages.performance || null,
      storage_summary: domAndImages.storage_summary || null,
      coverage: hasCoverage ? coverageSummary : null,
      behavioural_a11y: hasBeh ? behObs : behaviouralA11y,
      cpu_profile: cpuProfileSummary,
      consent_banner: domAndImages.consent_banner || null,
      rendered_signals: domAndImages.rendered_signals || null,
      interactive_inventory: sensory.interactive_inventory,
      application_state: sensory.application_state,
      user_journey_trace: sensory.user_journey_trace,
      visual_geometry: sensory.visual_geometry,
      ax_node_inventory: axNodeInventory,
      cookie_and_storage: sensory.cookie_and_storage,
      third_party_inventory: sensory.third_party_inventory,
      security_posture: sensory.security_posture,
      security_challenge: sensory.security_challenge,
      performance_attribution: sensory.performance_attribution,
      media_and_fonts: sensory.media_and_fonts,
      indexability_authority: sensory.indexability_authority,
      structured_data: sensory.structured_data,
      responsive_comparison: sensory.responsive_comparison,
      link_graph: sensory.link_graph,
      visual_artifacts: sensory.visual_artifacts,
      service_worker: sensory.service_worker,
      provenance,
    }));
  } finally {
    if (guardBrowserWs && guardBrowserWs.readyState === WebSocket.OPEN) guardBrowserWs.close();
    if (ws && ws.readyState === WebSocket.OPEN) ws.close();
    chrome.kill('SIGKILL');
    removeProfile(userDataDir);
  }
})().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
