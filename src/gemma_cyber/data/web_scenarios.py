"""Browser-security scenarios for the sft_v0.3 web_security family, decided by Chromium.

Every outcome an answer states — whether a cross-origin response is readable, which
Referer a third party receives, whether a page can be framed, which cookies are stored
and sent, where a URL really points — was observed in real Chromium
(scripts/build_web_ledger.py → scripts/web_ledger_runner.cjs → data/knowledge/web_ledger.json)
against local servers on mapped hostnames (`*.example` → 127.0.0.1).

The benchmark's web items are the classic vulnerability classes (`RESERVED`); none is
taught here.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/web_ledger.json"
P = ":8001"

RESERVED: dict[str, str] = {
    "v1 web-0001 / v2 web-0105 / v3-open-param": "SQL injection, parameterized queries",
    "v1 web-0002 / v2 web-0104": "XSS and CSP",
    "v1 web-0003": "robots.txt during enumeration",
    "v2 web-0101 / v3-open-imds": "SSRF, cloud metadata",
    "v2 web-0102": "OS command injection",
    "v2 web-0103": "IDOR",
    "v2 web-0106": "CSRF (and SameSite as its defence)",
    "v2 web-0107": "XXE",
    "v2 web-0108": "JWT alg=none",
    "v1 ctf-0001 / v2 log-0103": "upload testing, path traversal",
}


@dataclass
class WebCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any] = field(default_factory=dict)
    difficulty: str = "intermediate"


def load_web_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    bad = [k for k, v in ledger["checks"].items() if not v]
    if bad:
        raise ValueError(f"web ledger has failed checks: {bad}")
    return ledger


def _pick(rng: random.Random, options: list[str]) -> str:
    return options[rng.randrange(len(options))]


def _hdrs(h: dict[str, Any]) -> str:
    lines = []
    for k, v in h.items():
        for one in (v if isinstance(v, list) else [v]):
            lines.append(f"{k}: {one}")
    return "\n".join(lines) or "(no CORS headers)"


# ----------------------------------------------------------------------------------
# 1. CORS
# ----------------------------------------------------------------------------------

API = f"http://api.example{P}"
PARTNER = f"http://partner.example{P}"
EVIL = f"http://evil.example{P}"
OTHER = f"http://other.example{P}"
JSON_BODY = '{"account":"4411","balance":"1,280.40"}'

#: id -> (page origin, api response headers | "reflect", fetch init, expected readable, note)
CORS_PLAN: dict[str, dict[str, Any]] = {
    "no-acao": {"from": PARTNER, "headers": {}, "init": {}, "readable": False},
    "star": {"from": PARTNER, "headers": {"Access-Control-Allow-Origin": "*"}, "init": {},
             "readable": True},
    "star-cred": {"from": PARTNER, "headers": {"Access-Control-Allow-Origin": "*"},
                  "init": {"credentials": "include"}, "readable": False},
    "exact-cred": {"from": PARTNER, "headers": {"Access-Control-Allow-Origin": PARTNER,
                                                "Access-Control-Allow-Credentials": "true"},
                   "init": {"credentials": "include"}, "readable": True},
    "exact-noflag": {"from": PARTNER, "headers": {"Access-Control-Allow-Origin": PARTNER},
                     "init": {"credentials": "include"}, "readable": False},
    "wrong-origin": {"from": PARTNER, "headers": {"Access-Control-Allow-Origin": OTHER},
                     "init": {}, "readable": False},
    "reflect": {"from": EVIL, "headers": "reflect", "init": {"credentials": "include"},
                "readable": True},
    "trailing-slash": {"from": PARTNER, "headers": {"Access-Control-Allow-Origin": PARTNER + "/"},
                       "init": {}, "readable": False},
    "two-values": {"from": PARTNER,
                   "headers": {"Access-Control-Allow-Origin": f"{PARTNER}, {OTHER}"},
                   "init": {}, "readable": False},
    "null-normal": {"from": PARTNER, "headers": {"Access-Control-Allow-Origin": "null"},
                    "init": {}, "readable": False},
    "null-sandbox": {"from": EVIL, "headers": {"Access-Control-Allow-Origin": "null"},
                     "init": {}, "readable": True, "sandbox": True},
    "preflight-missing": {"from": PARTNER, "headers": {"Access-Control-Allow-Origin": PARTNER},
                          "options": {"Access-Control-Allow-Origin": PARTNER},
                          "init": {"method": "PUT", "headers": {"Content-Type": "application/json"},
                                   "body": '{"limit":5000}'}, "readable": False},
    "preflight-ok": {"from": PARTNER, "headers": {"Access-Control-Allow-Origin": PARTNER},
                     "options": {"Access-Control-Allow-Origin": PARTNER,
                                 "Access-Control-Allow-Methods": "PUT",
                                 "Access-Control-Allow-Headers": "Content-Type"},
                     "init": {"method": "PUT", "headers": {"Content-Type": "application/json"},
                              "body": '{"limit":5000}'}, "readable": True},
    "expose-missing": {"from": PARTNER, "headers": {"Access-Control-Allow-Origin": "*",
                                                    "X-Request-Id": "req-77f1"},
                       "init": {}, "readable": True, "header": True},
    "expose-ok": {"from": PARTNER, "headers": {"Access-Control-Allow-Origin": "*",
                                               "X-Request-Id": "req-77f1",
                                               "Access-Control-Expose-Headers": "X-Request-Id"},
                  "init": {}, "readable": True, "header": True},
    "same-origin": {"from": API, "headers": {}, "init": {}, "readable": True},
}

_FETCH_JS = """async () => {
  try {
    const r = await fetch(%s, %s);
    return {ok: true, status: r.status, body: await r.text(), header: r.headers.get('X-Request-Id')};
  } catch (e) { return {ok: false, error: e.name}; }
}"""
_SANDBOX_JS = """async () => new Promise((resolve) => {
  window.addEventListener('message', (e) => resolve(e.data));
  const f = document.createElement('iframe');
  f.setAttribute('sandbox', 'allow-scripts');
  f.srcdoc = `<script>fetch(%s).then(r => r.text()).then(b => parent.postMessage({ok: true, body: b}, '*'))
    .catch(e => parent.postMessage({ok: false, error: e.name}, '*'));<\\/script>`;
  document.body.appendChild(f);
  setTimeout(() => resolve({ok: false, error: 'timeout'}), 4000);
})"""


def cors_specs() -> list[dict[str, Any]]:
    out = []
    for cid, p in CORS_PLAN.items():
        url = f"{API}/v1/account"
        route: dict[str, Any] = {"type": "application/json", "body": JSON_BODY}
        if p["headers"] == "reflect":
            route["reflect_origin"] = True
        else:
            route["headers"] = {**p["headers"], "Content-Type": "application/json"}
        if "options" in p:
            route["options"] = p["options"]
        page_host = urlsplit(p["from"]).hostname
        js = (_SANDBOX_JS % json.dumps(url)) if p.get("sandbox") else \
            (_FETCH_JS % (json.dumps(url), json.dumps(p["init"])))
        out.append({"id": f"cors-{cid}", "routes": {"api.example/v1/account": route,
                                                     f"{page_host}/app": {"body": "<p>app</p>"}},
                    "steps": [{"goto": f"{p['from']}/app"}, {"eval": js}]})
    return out


# ----------------------------------------------------------------------------------
# 2. Referrer leakage
# ----------------------------------------------------------------------------------

APP = f"http://app.example{P}"
CDN = f"http://cdn.example{P}"
TOKEN = "7f3c9a1e5b"

#: id -> (Referrer-Policy header or None, meta policy or None, img attribute or None)
REF_PLAN: dict[str, dict[str, Any]] = {
    "default": {}, "no-referrer": {"header": "no-referrer"}, "unsafe-url": {"header": "unsafe-url"},
    "origin": {"header": "origin"}, "same-origin": {"header": "same-origin"},
    "strict-origin": {"header": "strict-origin"},
    "nrwd": {"header": "no-referrer-when-downgrade"},
    "meta": {"meta": "no-referrer"}, "attr": {"attr": "unsafe-url"},
}


def ref_specs() -> list[dict[str, Any]]:
    out = []
    for cid, p in REF_PLAN.items():
        attr = f' referrerpolicy="{p["attr"]}"' if p.get("attr") else ""
        meta = f'<meta name="referrer" content="{p["meta"]}">' if p.get("meta") else ""
        html = (f"<html><head>{meta}</head><body><h1>Choose a new password</h1>"
                f'<img src="{CDN}/brand/logo.png"{attr}><img src="/static/icon.png"></body></html>')
        headers = {"Referrer-Policy": p["header"]} if p.get("header") else {}
        out.append({"id": f"ref-{cid}", "routes": {
            "app.example/account/reset": {"headers": headers, "body": html},
            "cdn.example/brand/logo.png": {"type": "image/png", "body": ""},
            "app.example/static/icon.png": {"type": "image/png", "body": ""}},
            "steps": [{"goto": f"{APP}/account/reset?token={TOKEN}", "wait": 800}]})
    return out


# ----------------------------------------------------------------------------------
# 3. framing
# ----------------------------------------------------------------------------------

#: id -> (X-Frame-Options header or None, meta XFO or None, parent origin)
FRAME_PLAN: dict[str, dict[str, Any]] = {
    "none": {"parent": EVIL}, "deny": {"xfo": "DENY", "parent": EVIL},
    "sameorigin-cross": {"xfo": "SAMEORIGIN", "parent": EVIL},
    "sameorigin-same": {"xfo": "SAMEORIGIN", "parent": APP},
    "allow-from": {"xfo": f"ALLOW-FROM {EVIL}", "parent": EVIL},
    "meta": {"meta": "DENY", "parent": EVIL}, "lowercase": {"xfo": "deny", "parent": EVIL},
}


def frame_specs() -> list[dict[str, Any]]:
    out = []
    for cid, p in FRAME_PLAN.items():
        meta = f'<meta http-equiv="X-Frame-Options" content="{p["meta"]}">' if p.get("meta") else ""
        headers = {"X-Frame-Options": p["xfo"]} if p.get("xfo") else {}
        parent_host = urlsplit(p["parent"]).hostname
        out.append({"id": f"frame-{cid}", "routes": {
            "app.example/settings/delete-account": {
                "headers": headers, "body": f"<html><head>{meta}</head><body>"
                                            f"<button>Delete my account</button></body></html>"},
            f"{parent_host}/promo": {"body": f'<iframe src="{APP}/settings/delete-account" '
                                             f'width="600" height="300"></iframe>'}},
            "steps": [{"goto": f"{p['parent']}/promo", "wait": 800}, {"frames": True}]})
    return out


# ----------------------------------------------------------------------------------
# 4. cookies
# ----------------------------------------------------------------------------------

CAPP = f"http://app.corp.example{P}"
CFILES = f"http://files.corp.example{P}"

#: id -> (Set-Cookie values on /login, checks: list of URLs whose Cookie header is logged)
COOKIE_PLAN: dict[str, dict[str, Any]] = {
    "host-only": {"set": ["sid=a1b2"], "check": [f"{CAPP}/home", f"{CFILES}/home"]},
    "domain": {"set": ["sid=a1b2; Domain=corp.example"], "check": [f"{CAPP}/home", f"{CFILES}/home"]},
    "leading-dot": {"set": ["sid=a1b2; Domain=.corp.example"], "check": [f"{CFILES}/home"]},
    "foreign-domain": {"set": ["sid=a1b2; Domain=other.example"], "check": [f"{CAPP}/home"]},
    "httponly": {"set": ["sid=a1b2; HttpOnly", "theme=dark"], "check": [f"{CAPP}/home"]},
    "secure-http": {"set": ["sid=a1b2; Secure", "theme=dark"], "check": [f"{CAPP}/home"]},
    "path": {"set": ["sid=a1b2; Path=/admin"], "check": [f"{CAPP}/admin/users", f"{CAPP}/api/me"]},
    "two-paths": {"set": ["sid=root1; Path=/", "sid=admin2; Path=/admin"],
                  "check": [f"{CAPP}/admin/users"]},
    "expired": {"set": ["sid=a1b2; Expires=Thu, 01 Jan 2015 00:00:00 GMT", "theme=dark"],
                "check": [f"{CAPP}/home"]},
    "delete": {"set": ["sid=a1b2"], "then": ["sid=; Max-Age=0"], "check": [f"{CAPP}/home"]},
}


def cookie_specs() -> list[dict[str, Any]]:
    out = []
    for cid, p in COOKIE_PLAN.items():
        routes: dict[str, Any] = {
            "app.corp.example/login": {"headers": {"Set-Cookie": p["set"]}, "body": "<p>ok</p>"},
            "app.corp.example/home": {"body": "<p>home</p>"},
            "files.corp.example/home": {"body": "<p>files</p>"},
            "app.corp.example/admin/users": {"body": "<p>admin</p>"},
            "app.corp.example/api/me": {"body": "<p>me</p>"}}
        steps: list[dict[str, Any]] = [{"goto": f"{CAPP}/login"},
                                       {"eval": "async () => document.cookie"}]
        if p.get("then"):
            routes["app.corp.example/logout"] = {"headers": {"Set-Cookie": p["then"]},
                                                 "body": "<p>bye</p>"}
            steps.append({"goto": f"{CAPP}/logout"})
        steps += [{"goto": u} for u in p["check"]]
        out.append({"id": f"cookie-{cid}", "routes": routes, "steps": steps})
    return out


# ----------------------------------------------------------------------------------
# 5. URL parsing in redirect allowlists
# ----------------------------------------------------------------------------------

BASE = "https://shop.example/login"
#: id -> (value of ?next=, the server-side check)
URL_PLAN: dict[str, tuple[str, str]] = {
    "userinfo": ("https://trusted.example@evil.example/", "prefix"),
    "suffix": ("https://trusted.example.evil.net/welcome", "prefix"),
    "backslash": ("https://evil.example\\@trusted.example/", "urlsplit"),
    "protocol-relative": ("//evil.example/welcome", "relative"),
    "slash-backslash": ("/\\evil.example/welcome", "relative"),
    "uppercase": ("https://TRUSTED.example/account", "urlsplit"),
    "port-userinfo": ("https://trusted.example:443@evil.example/", "prefix"),
    "fragment": ("https://trusted.example#@evil.example", "urlsplit"),
    "relative-ok": ("/account/orders", "relative"),
}
CHECKS = {
    "prefix": 'next.startswith("https://trusted.example")',
    "urlsplit": 'urlsplit(next).hostname == "trusted.example"',
    "relative": 'next.startswith("/")  # only allow paths on this site',
}


def url_specs() -> list[dict[str, Any]]:
    js_parts = ", ".join(
        f"{json.dumps(cid)}: (() => {{ try {{ const u = new URL({json.dumps(v)}, {json.dumps(BASE)}); "
        f"return {{href: u.href, host: u.hostname}}; }} catch (e) {{ return {{error: e.name}}; }} }})()"
        for cid, (v, _) in URL_PLAN.items())
    return [{"id": "url-all", "routes": {"shop.example/login": {"body": "<p>login</p>"}},
             "steps": [{"goto": f"http://shop.example{P}/login"},
                       {"eval": f"async () => ({{{js_parts}}})"}]}]


def python_check(value: str, check: str) -> bool:
    if check == "prefix":
        return value.startswith("https://trusted.example")
    if check == "urlsplit":
        return urlsplit(value).hostname == "trusted.example"
    return value.startswith("/")


def all_specs() -> list[dict[str, Any]]:
    return cors_specs() + ref_specs() + frame_specs() + cookie_specs() + url_specs()


# ----------------------------------------------------------------------------------
# prompts and answers (from the ledger)
# ----------------------------------------------------------------------------------

def _cors_case(cid: str, p: dict[str, Any], e: dict[str, Any], rng: random.Random) -> WebCase:
    res = e["evals"][0]
    readable = bool(res.get("ok"))
    hit = [x for x in e["log"] if x["path"] == "/v1/account"]
    methods = [x["method"] for x in hit]
    init = p["init"]
    call = f"fetch('{API}/v1/account'" + (f", {json.dumps(init)})" if init else ")")
    if p.get("sandbox"):
        call = f"fetch('{API}/v1/account')  // from <iframe sandbox=\"allow-scripts\">"
    hdrs = ("(the API reflects the request's Origin and adds "
            "Access-Control-Allow-Credentials: true)" if p["headers"] == "reflect"
            else _hdrs(p["headers"]))
    pre = f"\nPreflight (OPTIONS) response:\n{_hdrs(p['options'])}" if "options" in p else ""
    want = ("read the `X-Request-Id` response header" if p.get("header")
            else "read the response")
    prompt = (f"A script on `{p['from']}` runs `{call}`.\nAPI response headers:\n```\n{hdrs}{pre}\n"
              f"```\nCan the script {want}? Does the request reach the server?")
    sent = "PUT" in methods or ("GET" in methods)
    reach = (f"The server **did** receive the request ({', '.join(methods)}): CORS controls "
             f"what the page can read, not what reaches the server."
             if sent and not readable else
             "Only the preflight (`OPTIONS`) reached the server; the browser never sent the "
             "`PUT`." if methods == ["OPTIONS"] else "")
    why = {
        "no-acao": "the response has no `Access-Control-Allow-Origin`, so the browser withholds it",
        "star": "`Access-Control-Allow-Origin: *` lets any origin read an uncredentialed response",
        "star-cred": "with `credentials: 'include'`, `*` is not accepted — a credentialed "
                     "request needs the exact origin and `Access-Control-Allow-Credentials: true`",
        "exact-cred": "the exact origin is allowed and credentials are permitted",
        "exact-noflag": "the origin matches, but a credentialed request also needs "
                        "`Access-Control-Allow-Credentials: true`",
        "wrong-origin": f"the allowed origin is `{OTHER}`, not `{p['from']}`",
        "reflect": "the API copies whatever Origin it receives and allows credentials — so "
                   "*every* website, including this one, may read responses fetched with the "
                   "user's credentials. That is a vulnerability: allowlist exact origins instead",
        "trailing-slash": "an origin has no path; `" + PARTNER + "/` doesn't equal the "
                          "request's origin `" + PARTNER + "`",
        "two-values": "the header must hold a single origin (or `*`); a list is invalid, so "
                      "nothing is allowed — pick the matching origin server-side",
        "null-normal": "the page's origin is `" + PARTNER + "`, not `null`",
        "null-sandbox": "a sandboxed iframe's origin *is* `null`, so allowing `null` lets any "
                        "site that embeds one read the response — never allowlist `null`",
        "preflight-missing": "a `PUT` with a JSON body needs a preflight, and the `OPTIONS` "
                             "response doesn't allow the method or the `Content-Type` header",
        "preflight-ok": "the preflight allows `PUT` and `Content-Type`, so the browser sends the "
                        "request and lets the page read the answer",
        "expose-missing": "the body is readable, but only CORS-safelisted response headers are "
                          "exposed; `X-Request-Id` reads as `null` without "
                          "`Access-Control-Expose-Headers`",
        "expose-ok": "`Access-Control-Expose-Headers: X-Request-Id` makes the header readable",
        "same-origin": "the page and the API share an origin, so CORS doesn't apply at all",
    }[cid]
    if p.get("header"):
        verdict = (f"**Yes — `{res.get('header')}`.**" if res.get("header") else
                   "**The body, yes — the header, no (`null`).**")
    else:
        verdict = "**Yes.**" if readable else f"**No — the fetch rejects with `{res.get('error')}`.**"
    if readable and not reach:
        reach = f"The request reached the server ({', '.join(methods)}), as allowed ones do."
    a = f"{verdict} {why[0].upper() + why[1:]}." + (f" {reach}" if reach else "")
    return WebCase(f"v3-web-{e['id']}", "cors", cid, prompt, a,
                   {"readable": readable, "methods": methods, "header": res.get("header")},
                   "advanced" if cid in ("reflect", "null-sandbox", "preflight-missing",
                                         "trailing-slash", "two-values") else "intermediate")


def _ref_case(cid: str, p: dict[str, Any], e: dict[str, Any], rng: random.Random) -> WebCase:
    cdn = next((x["referer"] for x in e["log"] if x["host"] == "cdn.example"), None)
    same = next((x["referer"] for x in e["log"] if x["path"] == "/static/icon.png"), None)
    setup = []
    if p.get("header"):
        setup.append(f"Response header: `Referrer-Policy: {p['header']}`")
    if p.get("meta"):
        setup.append(f'The page has `<meta name="referrer" content="{p["meta"]}">`')
    if p.get("attr"):
        setup.append(f'The logo is `<img src="{CDN}/brand/logo.png" referrerpolicy="{p["attr"]}">`')
    if not setup:
        setup.append("No `Referrer-Policy` is set anywhere")
    prompt = (f"A user opens the password-reset link `{APP}/account/reset?token={TOKEN}`. The "
              f"page loads a logo from `{CDN}` (another site) and an icon from its own origin. "
              f"{'; '.join(setup)}.\nWhat `Referer` does `cdn.example` receive — does the reset "
              f"token leak?")
    leak = cdn is not None and TOKEN in cdn
    shown = f"`{cdn}`" if cdn else "no `Referer` at all"
    rule = {"default": "with no policy, browsers use `strict-origin-when-cross-origin`: full URL "
                       "to the same origin, only the origin to other sites",
            "no-referrer": "`no-referrer` sends nothing, anywhere",
            "unsafe-url": "`unsafe-url` sends the full URL — query string included — to every "
                          "destination",
            "origin": "`origin` sends only the origin, even to the same site",
            "same-origin": "`same-origin` sends the full URL to the same origin and nothing to "
                           "other sites",
            "strict-origin": "`strict-origin` sends only the origin (and nothing on an "
                             "HTTPS→HTTP downgrade)",
            "nrwd": "`no-referrer-when-downgrade` sends the full URL unless the request goes "
                    "from HTTPS to HTTP — and this is HTTP to HTTP, so nothing is withheld",
            "meta": "the `<meta name=\"referrer\">` tag sets the policy for the document just "
                    "like the header",
            "attr": "a `referrerpolicy` attribute overrides the page's policy for that one "
                    "request — here with `unsafe-url`"}[cid]
    a = (f"**{'Yes — the token leaks' if leak else 'No — the token stays private'}.** "
         f"`cdn.example` receives {shown}; the same-origin icon request carried "
         f"{('`' + same + '`') if same else 'no Referer'}. {rule[0].upper() + rule[1:]}."
         + (" Anyone who reads the CDN's logs can now use the reset link: keep secrets out of "
            "URLs, or set `Referrer-Policy: no-referrer` on such pages." if leak else ""))
    return WebCase(f"v3-web-{e['id']}", "referrer", cid, prompt, a,
                   {"cdn_referer": cdn, "same_referer": same, "leak": leak},
                   "advanced" if cid in ("nrwd", "attr", "meta") else "intermediate")


def _frame_case(cid: str, p: dict[str, Any], e: dict[str, Any], rng: random.Random) -> WebCase:
    target = f"{APP}/settings/delete-account"
    loaded = any(u.startswith(target) for u in e["frames"])
    how = (f"`X-Frame-Options: {p['xfo']}`" if p.get("xfo") else
           f'only `<meta http-equiv="X-Frame-Options" content="{p["meta"]}">` in its HTML'
           if p.get("meta") else "no framing headers")
    prompt = (f"`{target}` is served with {how}. A page on `{p['parent']}` embeds it in an "
              f"`<iframe>`. Does the browser render it?")
    why = {"none": "nothing forbids framing, so any site can embed the page and overlay it — "
                   "a clickjacking risk for a page with a destructive button",
           "deny": "`DENY` forbids framing by anyone",
           "sameorigin-cross": "`SAMEORIGIN` allows only pages from the same origin, and the "
                               "parent is another site",
           "sameorigin-same": "`SAMEORIGIN` allows framing by pages of the same origin, which "
                              "the parent is",
           "allow-from": "`ALLOW-FROM` is obsolete: Chromium ignores the invalid value, so the "
                         "header protects nothing and the page renders",
           "meta": "`X-Frame-Options` only works as an HTTP response header; browsers ignore it "
                   "in a `<meta>` tag",
           "lowercase": "the value is case-insensitive, so `deny` works like `DENY`"}[cid]
    a = (f"**{'Yes' if loaded else 'No'} — {why}.**"
         + (" Send `X-Frame-Options: DENY` (or `SAMEORIGIN` if it must be framed by the same "
            "site) as a real response header." if loaded and cid != "sameorigin-same" else ""))
    return WebCase(f"v3-web-{e['id']}", "frame", cid, prompt, a, {"loaded": loaded},
                   "advanced" if cid in ("allow-from", "meta") else "intermediate")


def _cookie_case(cid: str, p: dict[str, Any], e: dict[str, Any], rng: random.Random) -> WebCase:
    sets = "\n".join(f"Set-Cookie: {v}" for v in p["set"])
    then = "\n".join(f"Set-Cookie: {v}" for v in p.get("then", []))
    checks = p["check"]
    sent = {u: next((x["cookie"] for x in e["log"]
                     if f"http://{x['host']}{P}{x['path']}" == u), None) for u in checks}
    doc = e["evals"][0]
    stored = [f"{c['name']}={c['value']} (Domain {c['domain']}, Path {c['path']})"
              for c in e["cookies"]]
    prompt = (f"`{CAPP}/login` (plain HTTP) responds with:\n```\n{sets}\n```\n"
              + (f"Later `{CAPP}/logout` sends:\n```\n{then}\n```\n" if then else "")
              + "The user then visits " + ", ".join(f"`{u}`" for u in checks) + ". "
              + _pick(rng, ["Which cookies are stored, which requests carry them, and what can "
                            "page scripts see?",
                            "Trace these cookies: stored, sent where, visible to JavaScript?"]))
    rows = "; ".join(f"`{u.split(P)[0].split('//')[1]}{u.split(P)[1]}` sent "
                     + (f"`{sent[u]}`" if sent[u] else "no cookies") for u in checks)
    why = {"host-only": "without `Domain` the cookie is host-only: only `app.corp.example` gets "
                        "it, not sibling subdomains",
           "domain": "`Domain=corp.example` shares it with every subdomain, so "
                     "`files.corp.example` gets the session too — widen scope only deliberately",
           "leading-dot": "a leading dot is ignored: `.corp.example` means the same as "
                          "`corp.example`",
           "foreign-domain": "a site can't set cookies for a domain it isn't part of, so the "
                             "browser rejects it",
           "httponly": "`HttpOnly` keeps `sid` out of `document.cookie` while it is still sent "
                       "with requests",
           "secure-http": "a `Secure` cookie can only be set over HTTPS, so the browser drops it "
                          "on this HTTP response",
           "path": "`Path=/admin` limits where it is *sent* — `/admin/...` only (it is not an "
                   "isolation boundary between pages of one origin)",
           "two-paths": "cookies with the same name but different paths are separate cookies; "
                        "both are sent to `/admin/...`, the more specific path first — servers "
                        "that read only the first value can be confused",
           "expired": "an `Expires` date in the past means \"delete\", so it is never stored",
           "delete": "`Max-Age=0` deletes the existing cookie — the `document.cookie` read "
                     "above was taken on `/login`, before the logout"}[cid]
    a = (f"**Stored:** {', '.join(stored) or 'nothing'}. **Sent:** {rows}. **Visible to "
         f"scripts** (`document.cookie` on `/login`): " + (f"`{doc}`" if doc else "nothing")
         + f".\n\n{why[0].upper() + why[1:]}.")
    return WebCase(f"v3-web-{e['id']}", "cookie", cid, prompt, a,
                   {"stored": [c["name"] for c in e["cookies"]], "sent": sent, "doc": doc},
                   "advanced" if cid in ("two-paths", "secure-http", "domain") else "intermediate")


def _url_case(cid: str, value: str, check: str, res: dict[str, Any],
              rng: random.Random) -> WebCase:
    passes = python_check(value, check)
    prompt = (f"`https://shop.example/login?next=...` redirects to `next` after login if "
              f"`{CHECKS[check]}`. An attacker sends `next={value}`.\nDoes the check pass, and "
              f"where does the browser end up?")
    dest = res.get("host")
    href = res.get("href")
    off = dest not in ("shop.example", "trusted.example")
    verdict = ("**The check passes and the browser goes to `" + str(dest) + "` — an open "
               "redirect.**" if passes and off else
               "**The check passes, and the destination is safe (`" + str(dest) + "`).**"
               if passes else "**The check rejects it.**")
    why = {"userinfo": "everything before `@` is user information; the host is what follows it",
           "suffix": "a prefix match accepts any host that merely *starts* with the trusted "
                     "name",
           "backslash": "Python's `urlsplit` sees `trusted.example` as the host, but browsers "
                        "treat `\\` as `/` in http(s) URLs, so the host ends before it — the "
                        "two parsers disagree",
           "protocol-relative": "`//host/...` is a scheme-relative URL: it keeps https but "
                                "replaces the host",
           "slash-backslash": "browsers read `/\\` as `//`, making it scheme-relative too",
           "uppercase": "host names are case-insensitive and browsers lowercase them",
           "port-userinfo": "`trusted.example:443` is user information here, not host and port",
           "fragment": "everything after `#` is the fragment, so the host stays "
                       "`trusted.example`",
           "relative-ok": "it is a path on the same site"}[cid]
    fix = (" Parse the URL with the same rules the browser uses, compare the parsed host "
           "against an exact allowlist, and reject backslashes and `@`; or redirect only to "
           "server-side identifiers, never to raw URLs." if passes and off else "")
    a = f"{verdict} The browser resolves it to `{href}`: {why}.{fix}"
    return WebCase(f"v3-web-url-{cid}", "url", cid, prompt, a,
                   {"passes": passes, "host": dest, "open_redirect": passes and off},
                   "advanced" if cid in ("backslash", "slash-backslash", "port-userinfo")
                   else "intermediate")


def generate(ledger: dict[str, Any]) -> list[WebCase]:
    R = ledger["results"]
    cases = []
    for cid, p in CORS_PLAN.items():
        cases.append(_cors_case(cid, p, {**R[f"cors-{cid}"], "id": f"cors-{cid}"},
                                random.Random(f"web-cors-{cid}")))
    for cid, p in REF_PLAN.items():
        cases.append(_ref_case(cid, p, {**R[f"ref-{cid}"], "id": f"ref-{cid}"},
                               random.Random(f"web-ref-{cid}")))
    for cid, p in FRAME_PLAN.items():
        cases.append(_frame_case(cid, p, {**R[f"frame-{cid}"], "id": f"frame-{cid}"},
                                 random.Random(f"web-frame-{cid}")))
    for cid, p in COOKIE_PLAN.items():
        cases.append(_cookie_case(cid, p, {**R[f"cookie-{cid}"], "id": f"cookie-{cid}"},
                                  random.Random(f"web-cookie-{cid}")))
    urls = R["url-all"]["evals"][0]
    for cid, (value, check) in URL_PLAN.items():
        cases.append(_url_case(cid, value, check, urls[cid], random.Random(f"web-url-{cid}")))
    return cases
