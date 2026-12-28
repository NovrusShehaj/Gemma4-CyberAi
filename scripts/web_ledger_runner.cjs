// Runs the web-security scenarios in real Chromium and records what happened.
//
//   node scripts/web_ledger_runner.cjs specs.json > results.json
//
// One local HTTP server on :8001 serves every scenario's routes, chosen by Host header and
// path; Chromium maps *.example to 127.0.0.1, so origins like http://api.example:8001 are
// real, distinct origins. Each scenario gets a fresh browser context. Recorded per scenario:
// the value of each `eval` step, the server's request log (method, host, path, Origin,
// Referer, Cookie), the frame URLs after a `frames` step, and the context's cookies.
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const { chromium } = require('playwright');

const specs = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
let current = null;
let log = [];

const server = http.createServer((req, res) => {
  const host = (req.headers.host || '').split(':')[0];
  const path = req.url.split('?')[0];
  log.push({ method: req.method, host, path, url: req.url, origin: req.headers.origin || null,
             referer: req.headers.referer || null, cookie: req.headers.cookie || null });
  const route = current && current.routes[`${host}${path}`];
  if (!route) { res.statusCode = 404; res.setHeader('Content-Type', 'text/html'); res.end('<p>404</p>'); return; }
  const headers = (req.method === 'OPTIONS' && route.options) ? route.options : (route.headers || {});
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  if (route.reflect_origin && req.headers.origin) {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
  if (!res.hasHeader('Content-Type')) res.setHeader('Content-Type', route.type || 'text/html');
  res.statusCode = route.status || 200;
  res.end(req.method === 'OPTIONS' ? '' : (route.body || ''));
});

(async () => {
  await new Promise((r) => server.listen(8001, '127.0.0.1', r));
  const browser = await chromium.launch({
    args: ['--host-resolver-rules=MAP *.example 127.0.0.1', '--no-proxy-server'] });
  const out = {};
  for (const spec of specs) {
    current = spec; log = [];
    const context = await browser.newContext();
    const page = await context.newPage();
    const evals = []; let frames = null;
    for (const step of spec.steps) {
      if (step.goto) {
        await page.goto(step.goto, { waitUntil: 'load' });
        await page.waitForTimeout(step.wait || 300);
      } else if (step.eval) {
        evals.push(await page.evaluate(`(${step.eval})()`));
      } else if (step.frames) {
        await page.waitForTimeout(500);
        frames = page.frames().map((f) => f.url());
      }
    }
    const cookies = (await context.cookies()).map((c) => ({ name: c.name, value: c.value,
      domain: c.domain, path: c.path, httpOnly: c.httpOnly, secure: c.secure }));
    out[spec.id] = { evals, log, frames, cookies };
    await context.close();
  }
  out._chromium = browser.version();
  await browser.close();
  server.close();
  process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
