"""The sft_v0.3 web-security family: browser behaviour predicted independently.

The tests implement the relevant rules themselves — the CORS checks, referrer-policy
selection, X-Frame-Options parsing, cookie storage and sending, and the expected URL
hosts — and require the prediction to agree with *both* the answer and what Chromium
actually did (the ledger).
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

import pytest

from gemma_cyber.data import web_scenarios as ws
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3


@pytest.fixture(scope="module")
def ledger() -> dict:
    return ws.load_web_ledger()


@pytest.fixture(scope="module")
def cases(ledger: dict) -> list[ws.WebCase]:
    return ws.generate(ledger)


def _case(cases: list[ws.WebCase], cid: str) -> ws.WebCase:
    return next(c for c in cases if c.id == cid)


# -- CORS ------------------------------------------------------------------------------

def _cors_readable(p: dict) -> bool:
    origin = "null" if p.get("sandbox") else p["from"]
    if origin == ws.API:
        return True  # same origin: CORS doesn't apply
    if p["headers"] == "reflect":
        return True
    init = p["init"]
    cred = init.get("credentials") == "include"
    if "method" in init:  # non-simple: preflight must allow method and header
        opt = p.get("options", {})
        methods = [m.strip() for m in opt.get("Access-Control-Allow-Methods", "").split(",")]
        heads = [h.strip().lower() for h in opt.get("Access-Control-Allow-Headers", "").split(",")]
        if init["method"] not in methods or "content-type" not in heads:
            return False
    acao = p["headers"].get("Access-Control-Allow-Origin")
    if acao is None:
        return False
    if acao == "*":
        return not cred
    if acao != origin:
        return False
    return not cred or p["headers"].get("Access-Control-Allow-Credentials") == "true"


def test_cors(cases: list[ws.WebCase], ledger: dict) -> None:
    for cid, p in ws.CORS_PLAN.items():
        c = _case(cases, f"v3-web-cors-{cid}")
        want = _cors_readable(p)
        got = bool(ledger["results"][f"cors-{cid}"]["evals"][0]["ok"])
        assert want == got, (cid, want, got)
        if p.get("header"):
            exposed = "Access-Control-Expose-Headers" in p["headers"]
            assert c.answer.startswith("**Yes — `req-77f1`.**" if exposed
                                       else "**The body, yes — the header, no"), cid
        else:
            assert c.answer.startswith("**Yes.**" if want else "**No —"), cid
        methods = [x["method"] for x in ledger["results"][f"cors-{cid}"]["log"]
                   if x["path"] == "/v1/account"]
        if not want and methods and methods != ["OPTIONS"]:
            assert "did** receive the request" in c.answer, cid  # request still sent
        if methods == ["OPTIONS"]:
            assert "never sent the `PUT`" in c.answer, cid


# -- referrer --------------------------------------------------------------------------

def _referrer(policy: str, url: str, same_origin: bool) -> str | None:
    origin = re.match(r"https?://[^/]+", url).group(0) + "/"  # type: ignore[union-attr]
    return {"no-referrer": None, "unsafe-url": url, "origin": origin,
            "same-origin": url if same_origin else None,
            "strict-origin": origin,
            "no-referrer-when-downgrade": url,  # http -> http is not a downgrade
            "strict-origin-when-cross-origin": url if same_origin else origin}[policy]


def test_referrer(cases: list[ws.WebCase], ledger: dict) -> None:
    page = f"{ws.APP}/account/reset?token={ws.TOKEN}"
    for cid, p in ws.REF_PLAN.items():
        doc_policy = p.get("header") or p.get("meta") or "strict-origin-when-cross-origin"
        cross_policy = p.get("attr") or doc_policy
        want_cdn = _referrer(cross_policy, page, False)
        want_same = _referrer(doc_policy, page, True)
        log = ledger["results"][f"ref-{cid}"]["log"]
        cdn = next((x["referer"] for x in log if x["host"] == "cdn.example"), None)
        same = next((x["referer"] for x in log if x["path"] == "/static/icon.png"), None)
        assert (cdn, same) == (want_cdn, want_same), (cid, cdn, same)
        leak = want_cdn is not None and ws.TOKEN in want_cdn
        c = _case(cases, f"v3-web-ref-{cid}")
        assert c.answer.startswith("**Yes — the token leaks" if leak else "**No — the token"), cid


# -- framing ---------------------------------------------------------------------------

def test_framing(cases: list[ws.WebCase], ledger: dict) -> None:
    target = f"{ws.APP}/settings/delete-account"
    for cid, p in ws.FRAME_PLAN.items():
        xfo = (p.get("xfo") or "").strip().upper()  # meta tags are ignored
        same = p["parent"] == ws.APP
        blocked = xfo == "DENY" or (xfo == "SAMEORIGIN" and not same)  # other values ignored
        frames = ledger["results"][f"frame-{cid}"]["frames"]
        assert any(u.startswith(target) for u in frames) == (not blocked), cid
        c = _case(cases, f"v3-web-frame-{cid}")
        assert c.answer.startswith("**No —" if blocked else "**Yes —"), cid


# -- cookies ---------------------------------------------------------------------------

def _store(set_values: list[str], host: str) -> dict[tuple[str, str], dict]:
    jar: dict[tuple[str, str], dict] = {}
    for v in set_values:
        parts = [x.strip() for x in v.split(";")]
        name, _, value = parts[0].partition("=")
        attrs = {a.split("=", 1)[0].lower(): (a.split("=", 1)[1] if "=" in a else "")
                 for a in parts[1:]}
        path = attrs.get("path", "/")
        if "secure" in attrs:
            continue  # Secure cookies can't be set from an http:// response
        dom = attrs.get("domain", "").lstrip(".")
        if dom and not (host == dom or host.endswith("." + dom)):
            continue  # foreign domain
        if "expires" in attrs and "2015" in attrs["expires"] or attrs.get("max-age") == "0":
            jar.pop((name, path), None)
            continue
        jar[(name, path)] = {"name": name, "value": value, "domain": dom or host,
                             "host_only": not dom, "path": path}
    return jar


def _sent(jar: dict, url: str) -> str | None:
    host, path = urlsplit(url).hostname or "", urlsplit(url).path
    matches = [c for c in jar.values()
               if (host == c["domain"] if c["host_only"] else
                   (host == c["domain"] or host.endswith("." + c["domain"])))
               and (path == c["path"] or path.startswith(c["path"].rstrip("/") + "/"))]
    matches.sort(key=lambda c: -len(c["path"]))
    return "; ".join(f"{c['name']}={c['value']}" for c in matches) or None


def test_cookies(cases: list[ws.WebCase], ledger: dict) -> None:
    for cid, p in ws.COOKIE_PLAN.items():
        jar = _store(p["set"] + p.get("then", []), "app.corp.example")
        res = ledger["results"][f"cookie-{cid}"]
        assert {c["name"] for c in jar.values()} == {c["name"] for c in res["cookies"]}, cid
        for u in p["check"]:
            got = next((x["cookie"] for x in res["log"]
                        if f"http://{x['host']}{ws.P}{x['path']}" == u), None)
            assert got == _sent(jar, u), (cid, u, got)
        c = _case(cases, f"v3-web-cookie-{cid}")
        if cid == "httponly":
            assert "sid" not in res["evals"][0] and "`theme=dark`" in c.answer


# -- URLs ------------------------------------------------------------------------------

EXPECTED_HOST = {"userinfo": "evil.example", "suffix": "trusted.example.evil.net",
                 "backslash": "evil.example", "protocol-relative": "evil.example",
                 "slash-backslash": "evil.example", "uppercase": "trusted.example",
                 "port-userinfo": "evil.example", "fragment": "trusted.example",
                 "relative-ok": "shop.example"}


def test_url_parsing(cases: list[ws.WebCase], ledger: dict) -> None:
    res = ledger["results"]["url-all"]["evals"][0]
    for cid, (value, check) in ws.URL_PLAN.items():
        assert res[cid]["host"] == EXPECTED_HOST[cid], cid
        passes = {"prefix": value.startswith("https://trusted.example"),
                  "urlsplit": urlsplit(value).hostname == "trusted.example",
                  "relative": value.startswith("/")}[check]
        bad = EXPECTED_HOST[cid] not in ("trusted.example", "shop.example")
        c = _case(cases, f"v3-web-url-{cid}")
        if passes and bad:
            assert "an open redirect" in c.answer, cid
        elif passes:
            assert "destination is safe" in c.answer, cid
        else:
            assert c.answer.startswith("**The check rejects it.**"), cid
    # the backslash case is a real parser differential
    assert urlsplit("https://evil.example\\@trusted.example/").hostname == "trusted.example"


# -- distance from the benchmarks ------------------------------------------------------

def test_reserved_concepts_absent(cases: list[ws.WebCase]) -> None:
    banned = [r"\bxss\b", r"cross-site scripting", r"\bcsrf\b", r"samesite", r"\bsql",
              r"injection", r"\bssrf\b", r"\bidor\b", r"\bxxe\b", r"\bjwt\b",
              r"content-security-policy", r"\bcsp\b", r"robots\.txt", r"upload",
              r"traversal", r"metadata", r"parameteri[sz]ed"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)


def test_exclusions_and_target() -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    excluded = [k for k in _V2_CONCEPT_OVERLAP if k.startswith("train-web-")]
    assert len(excluded) == 6 and not ids & set(excluded)
    assert {"train-web-ssti", "train-web-cors-misconfig", "train-web-open-redirect"} <= ids
    fam = build_report(result)["mixture"]["web_security"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)
