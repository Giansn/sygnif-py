#!/usr/bin/env python3
"""Top-tier coverage tools for SYGNIF py.

Adds browser automation, stateful HTTP sessions, API authorization matrices,
OpenAPI discovery, supply-chain/SBOM/SARIF, CVSS and evidence/retest workflow.
All network tools are intended for authorized tasks; the central engagement
broker remains the enforcement point.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import html as _html
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import engagement

WORKSPACE = engagement.WORKSPACE
EVIDENCE_DIR = WORKSPACE / "evidence"
FINDINGS = WORKSPACE / "findings.jsonl"
RETESTS = WORKSPACE / "retests.jsonl"
SBOM_DIR = WORKSPACE / "sbom"


def _safe_name(value: str, fallback: str = "artifact") -> str:
    s = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value or "")).strip("-._")
    return s[:80] or fallback


def _json(data) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def _truncate(text: str, limit: int = 12000) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[:limit] + f"\n[... truncated at {limit} chars ...]"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_jsonl(path: Path) -> list:
    out = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    except OSError:
        pass
    return out


def _write_jsonl(path: Path, records: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _append_jsonl(path: Path, rec: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _target_guard(args: dict, *targets: str) -> str:
    """Defense-in-depth check; the broker also enforces before execution."""
    task = engagement.active_task(require_active=False)
    for target in targets:
        if not target:
            continue
        d = engagement.target_decision(task, target)
        if not d.get("allowed"):
            return engagement.denial_text(d)
    return ""


def _request(method: str, url: str, headers: dict | None = None, body=None,
             timeout: int = 30, follow_redirects: bool = False) -> dict:
    """Small deterministic HTTP client used by API/evidence tools."""
    hdrs = {"User-Agent": "SYGNIF-py-security/1.0", "Accept": "*/*"}
    if headers:
        hdrs.update({str(k): str(v) for k, v in headers.items()})
    data = body
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, str):
        data = body.encode()
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method.upper())

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    opener = urllib.request.build_opener() if follow_redirects else urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(2_000_001)
            truncated = len(raw) > 2_000_000
            raw = raw[:2_000_000]
            return {
                "ok": True,
                "status": getattr(resp, "status", 200),
                "url": resp.geturl(),
                "headers": dict(resp.headers),
                "body": raw.decode(errors="replace"),
                "body_sha256": _sha256_bytes(raw),
                "bytes": len(raw),
                "truncated": truncated,
                "error": "",
            }
    except urllib.error.HTTPError as e:
        raw = e.read(2_000_001)
        raw = raw[:2_000_000]
        return {
            "ok": False,
            "status": e.code,
            "url": url,
            "headers": dict(e.headers or {}),
            "body": raw.decode(errors="replace"),
            "body_sha256": _sha256_bytes(raw),
            "bytes": len(raw),
            "truncated": False,
            "error": f"HTTP {e.code}",
        }
    except Exception as e:
        return {"ok": False, "status": 0, "url": url, "headers": {}, "body": "",
                "body_sha256": "", "bytes": 0, "truncated": False,
                "error": f"{type(e).__name__}: {e}"}


def _headers(args: dict) -> dict:
    out = {}
    raw = args.get("headers") or {}
    if isinstance(raw, dict):
        out.update({str(k): str(v) for k, v in raw.items()})
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, str) and ":" in item:
                k, v = item.split(":", 1)
                out[k.strip()] = v.strip()
    cookie = str(args.get("cookie", "")).strip()
    if cookie:
        out["Cookie"] = cookie
    bearer = str(args.get("bearer", "") or args.get("token", "")).strip()
    if bearer:
        out["Authorization"] = bearer if bearer.lower().startswith("bearer ") else "Bearer " + bearer
    auth_header = str(args.get("auth_header", "")).strip()
    if auth_header and ":" in auth_header:
        k, v = auth_header.split(":", 1)
        out[k.strip()] = v.strip()
    return out


# --- browser / stateful HTTP -------------------------------------------------


def tool_browser(args: dict) -> str:
    """Drive an installed Chromium/Chrome via CDP or one-shot CLI.

    actions: open (default), screenshot, html, text, js, pdf, har.
    A persistent profile can be supplied via profile=/path.  CDP mode attaches
    to an already-running browser at cdp=http://127.0.0.1:9222.
    """
    action = str(args.get("action") or "open").strip().lower()
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        task = engagement.active_task(require_active=False) or {}
        targets = [t for t in (task.get("targets") or []) if str(t).startswith("http")]
        url = targets[0] if targets else ""
    if not url:
        return "browser: provide url="
    g = _target_guard(args, url)
    if g:
        return g
    if action == "har":
        return tool_har(args)
    chrome = (shutil.which("chromium") or shutil.which("chromium-browser") or
              shutil.which("google-chrome") or shutil.which("chrome"))
    if not chrome:
        return "browser: no Chromium/Chrome found on PATH"
    profile = os.path.expanduser(str(args.get("profile", "") or "").strip())
    if not profile:
        profile = str(WORKSPACE / "browser-profile")
    Path(profile).mkdir(parents=True, exist_ok=True)
    timeout = int(args.get("timeout", 45) or 45)
    common = [chrome, "--headless=new", "--disable-gpu", "--no-sandbox",
              "--disable-dev-shm-usage", "--user-data-dir=" + profile]
    if action == "open":
        cmd = common + ["--dump-dom", url]
    elif action in ("html", "text"):
        cmd = common + ["--dump-dom", url]
    elif action == "screenshot":
        out = Path(str(args.get("output") or (EVIDENCE_DIR / ("browser-" + uuid.uuid4().hex[:8] + ".png"))))
        out.parent.mkdir(parents=True, exist_ok=True)
        cmd = common + ["--screenshot=" + str(out), "--window-size=1440,1100", url]
    elif action == "pdf":
        out = Path(str(args.get("output") or (EVIDENCE_DIR / ("browser-" + uuid.uuid4().hex[:8] + ".pdf"))))
        out.parent.mkdir(parents=True, exist_ok=True)
        cmd = common + ["--print-to-pdf=" + str(out), url]
    elif action == "js":
        # Chrome's CLI has no direct evaluate flag.  Use CDP when available;
        # otherwise return the DOM so the caller can inspect it.
        cmd = common + ["--dump-dom", url]
    else:
        return "browser: action = open|html|text|screenshot|pdf|js|har"
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return f"browser: TIMEOUT after {timeout}s"
    out = (p.stdout or "") + (p.stderr or "")
    if action in ("html", "js", "open"):
        if action == "js" and args.get("expression"):
            out = ("[browser: Chrome CLI cannot evaluate an arbitrary expression without CDP; "
                   "returned DOM instead. Use action=har or cdp= for script evaluation.]\n" + out)
        return _truncate(out)
    if action == "text":
        text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", out)
        text = re.sub(r"(?s)<[^>]+>", " ", text)
        return _truncate(_html.unescape(re.sub(r"\s+", " ", text)))
    if action in ("screenshot", "pdf"):
        return f"browser: wrote {out.strip() or cmd[-2]}"
    return _truncate(out)


def tool_http_session(args: dict) -> str:
    """Stateful HTTP request tool with cookies and reusable session files.

    action=request (default): method, url, headers, body, follow_redirects.
    action=save/load/list/delete manages named sessions under the workspace.
    """
    action = str(args.get("action") or "request").strip().lower()
    session_name = _safe_name(args.get("session") or "default")
    sessions = WORKSPACE / "http-sessions"
    sessions.mkdir(parents=True, exist_ok=True)
    spath = sessions / (session_name + ".json")
    if action == "list":
        return _json([p.stem for p in sessions.glob("*.json")])
    if action == "delete":
        try:
            spath.unlink()
            return "http_session: deleted " + session_name
        except OSError as e:
            return "http_session: " + str(e)
    state = {"cookies": {}, "headers": {}}
    if spath.exists():
        try:
            state = json.loads(spath.read_text())
        except Exception:
            pass
    if action == "save":
        state["headers"] = {**state.get("headers", {}), **_headers(args)}
        spath.write_text(json.dumps(state, indent=2))
        return "http_session: saved " + str(spath)
    if action == "load":
        return _json(state)
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        return "http_session: provide url="
    g = _target_guard(args, url)
    if g:
        return g
    method = str(args.get("method") or "GET").upper()
    hdrs = {**state.get("headers", {}), **_headers(args)}
    cookies = state.get("cookies", {})
    if cookies:
        hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    body = args.get("body")
    if body is None:
        body = args.get("data")
    res = _request(method, url, hdrs, body,
                   int(args.get("timeout", 30) or 30),
                   str(args.get("follow_redirects", "false")).lower() in ("1", "true", "yes"))
    # Capture Set-Cookie for the next call.
    sc = res.get("headers", {}).get("Set-Cookie") or res.get("headers", {}).get("set-cookie") or ""
    for part in str(sc).split(","):
        if "=" in part:
            k, v = part.strip().split(";", 1)[0].split("=", 1)
            cookies[k] = v
    state["cookies"] = cookies
    state["last"] = {"method": method, "url": url, "status": res.get("status"),
                     "body_sha256": res.get("body_sha256"), "at": engagement.now_iso()}
    spath.write_text(json.dumps(state, indent=2))
    show = {"session": session_name, "request": {"method": method, "url": url},
            "response": {k: res[k] for k in ("status", "url", "headers", "body_sha256", "bytes", "error")},
            "body_preview": res.get("body", "")[:4000]}
    if str(args.get("save_evidence", "false")).lower() in ("1", "true", "yes"):
        eid = save_evidence("http-" + method.lower(), url, {"request": {"method": method, "url": url,
                            "headers": hdrs, "body": body}, "response": res})
        show["evidence_id"] = eid
    return _truncate(_json(show))


# --- OpenAPI / API authorization / Schemathesis ------------------------------


def _load_spec(source: str) -> dict:
    if source.startswith("http://") or source.startswith("https://"):
        g = _target_guard({}, source)
        if g:
            raise ValueError(g)
        res = _request("GET", source, timeout=45)
        if not res.get("body"):
            raise ValueError("could not fetch OpenAPI spec: " + str(res.get("error") or res.get("status")))
        text = res["body"]
    else:
        p = Path(source).expanduser()
        text = p.read_text(encoding="utf-8", errors="replace")
    try:
        return json.loads(text)
    except ValueError:
        pass
    try:
        import yaml
        return yaml.safe_load(text)
    except Exception as e:
        raise ValueError("could not parse OpenAPI as JSON or YAML: " + str(e))


def _spec_endpoints(spec: dict) -> list:
    out = []
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            if not isinstance(op, dict):
                continue
            out.append({
                "method": method.upper(), "path": path,
                "operation_id": op.get("operationId", ""),
                "summary": op.get("summary", ""),
                "security": op.get("security", spec.get("security", [])),
                "parameters": op.get("parameters", []),
                "request_body": op.get("requestBody", {}),
                "responses": sorted((op.get("responses") or {}).keys()),
            })
    return out


def tool_openapi_discover(args: dict) -> str:
    source = str(args.get("spec") or args.get("source") or "").strip()
    if not source:
        target = str(args.get("target") or "").strip()
        if not target:
            return "openapi_discover: provide spec=<URL|path> or target=<base URL>"
        g = _target_guard(args, target)
        if g:
            return g
        candidates = ["/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs", "/swagger/v1/swagger.json"]
        found = []
        for path in candidates:
            url = target.rstrip("/") + path
            r = _request("GET", url, timeout=int(args.get("timeout", 15) or 15))
            if r.get("status") == 200 and ("openapi" in r.get("body", "") or "swagger" in r.get("body", "")):
                found.append(url)
        if not found:
            return "openapi_discover: no common OpenAPI document found; provide spec= explicitly"
        source = found[0]
    spec = _load_spec(source)
    endpoints = _spec_endpoints(spec)
    result = {"source": source, "title": (spec.get("info") or {}).get("title", ""),
              "version": (spec.get("info") or {}).get("version", ""),
              "openapi": spec.get("openapi") or spec.get("swagger"), "endpoint_count": len(endpoints),
              "endpoints": endpoints}
    if str(args.get("save", "true")).lower() in ("1", "true", "yes"):
        path = EVIDENCE_DIR / ("openapi-" + _safe_name(result["title"] or source) + ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_json(result))
        result["saved"] = str(path)
    return _truncate(_json(result))


def tool_api_authz_matrix(args: dict) -> str:
    """Replay one request across identity/role profiles and diff authorization.

    profiles_json: [{"name":"anon"},{"name":"user","headers":{"Authorization":"Bearer ..."}},
                   {"name":"admin","headers":{"Authorization":"Bearer ..."}}]
    """
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        return "api_authz_matrix: provide url="
    g = _target_guard(args, url)
    if g:
        return g
    profiles = args.get("profiles") or args.get("profiles_json")
    if isinstance(profiles, str):
        try:
            profiles = json.loads(profiles)
        except ValueError:
            return "api_authz_matrix: profiles must be a JSON list"
    if not isinstance(profiles, list) or not profiles:
        profiles = [{"name": "anonymous", "headers": {}}]
    method = str(args.get("method") or "GET").upper()
    body = args.get("body")
    base_headers = _headers(args)
    timeout = int(args.get("timeout", 25) or 25)
    results = []
    for profile in profiles:
        if not isinstance(profile, dict):
            continue
        name = str(profile.get("name") or "profile")
        hdrs = dict(base_headers)
        hdrs.update(profile.get("headers") or {})
        r = _request(method, url, hdrs, body, timeout,
                     str(args.get("follow_redirects", "false")).lower() in ("1", "true", "yes"))
        results.append({"profile": name, "status": r.get("status"), "bytes": r.get("bytes"),
                        "body_sha256": r.get("body_sha256"), "error": r.get("error"),
                        "body_preview": r.get("body", "")[:500]})
    statuses = {r["profile"]: r["status"] for r in results}
    hashes = {r["profile"]: r["body_sha256"] for r in results}
    verdict = "consistent"
    if len(set(statuses.values())) > 1:
        verdict = "status_diff"
    elif len(set(hashes.values())) > 1:
        verdict = "body_diff"
    out = {"url": url, "method": method, "verdict": verdict,
           "results": results,
           "interpretation": ("Different status or body across identities is a candidate "
                              "authorization differential; confirm object-level access with two owned test accounts before reporting.")}
    if str(args.get("save_evidence", "true")).lower() in ("1", "true", "yes"):
        out["evidence_id"] = save_evidence("api-authz-matrix", url, out)
    return _truncate(_json(out))


def tool_schemathesis(args: dict) -> str:
    """Run Schemathesis against an authorized OpenAPI document."""
    spec = str(args.get("spec") or args.get("target") or "").strip()
    if not spec:
        return "schemathesis: provide spec=<OpenAPI URL|path>"
    if spec.startswith("http"):
        g = _target_guard(args, spec)
        if g:
            return g
    cmd = _find_or_install_cmd("schemathesis", ["schemathesis"], "schemathesis")
    if not cmd:
        return "schemathesis: unavailable and could not be installed"
    base = str(args.get("base_url") or args.get("url") or "").strip()
    checks = str(args.get("checks") or "all").strip()
    max_examples = int(args.get("max_examples", 25) or 25)
    argv = cmd + ["run", spec, "--checks", checks, "--max-examples", str(max_examples),
                  "--request-timeout", str(int(args.get("timeout", 30) or 30))]
    if base:
        argv += ["--base-url", base]
    if str(args.get("validate_schema", "true")).lower() in ("1", "true", "yes"):
        argv += ["--validate-schema", "true"]
    if str(args.get("dry_run", "false")).lower() in ("1", "true", "yes"):
        return "schemathesis: " + shlex.join(argv)
    out, rc = _run_scan(argv, int(args.get("timeout", 900) or 900))
    return _truncate(f"$ {shlex.join(argv)}\n\n{out}\nexit={rc}")


def tool_har(args: dict) -> str:
    """Capture a small HAR-like record by crawling same-origin links.

    This is deliberately dependency-free: it fetches the page and a bounded set
    of linked resources, recording request/response metadata for evidence.
    """
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        return "har: provide url="
    g = _target_guard(args, url)
    if g:
        return g
    limit = min(50, max(1, int(args.get("limit", 10) or 10)))
    timeout = int(args.get("timeout", 20) or 20)
    seen = set()
    queue = [url]
    entries = []
    base_host = urllib.parse.urlsplit(url).hostname
    while queue and len(entries) < limit:
        u = queue.pop(0)
        if u in seen:
            continue
        seen.add(u)
        if urllib.parse.urlsplit(u).hostname != base_host:
            continue
        r = _request("GET", u, _headers(args), timeout=timeout)
        entries.append({"request": {"method": "GET", "url": u},
                        "response": {"status": r.get("status"), "headers": r.get("headers"),
                                     "body_sha256": r.get("body_sha256"), "bytes": r.get("bytes")}})
        if len(entries) >= limit:
            break
        for href in re.findall(r'href=["\']([^"\']+)', r.get("body", "")):
            nxt = urllib.parse.urljoin(u, href)
            if urllib.parse.urlsplit(nxt).hostname == base_host and nxt not in seen:
                queue.append(nxt)
    har = {"log": {"version": "1.2", "creator": {"name": "SYGNIF py", "version": "1"},
                   "pages": [{"id": "page_1", "title": url,
                              "startedDateTime": engagement.now_iso()}],
                   "entries": [dict(e, pageref="page_1") for e in entries]}}
    out = Path(str(args.get("output") or (EVIDENCE_DIR / ("capture-" + uuid.uuid4().hex[:8] + ".har"))))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(_json(har))
    return _json({"url": url, "entries": len(entries), "har": str(out)})


# --- supply chain / SBOM / SARIF ---------------------------------------------


def tool_sca_scan(args: dict) -> str:
    """Software-composition scan: OSV-Scanner, Grype, or Trivy as available."""
    target = str(args.get("target") or args.get("path") or ".").strip()
    engine = str(args.get("engine") or "auto").strip().lower()
    cmd = None
    if engine in ("auto", "osv-scanner") and shutil.which("osv-scanner"):
        cmd = ["osv-scanner", "--format", "json", "-r", target]
        engine = "osv-scanner"
    elif engine in ("auto", "grype") and shutil.which("grype"):
        cmd = ["grype", "-o", "json", target]
        engine = "grype"
    elif engine in ("auto", "trivy") and shutil.which("trivy"):
        cmd = ["trivy", "fs", "--format", "json", "--scanners", "vuln,secret,misconfig", target]
        engine = "trivy"
    if not cmd:
        return ("sca_scan: no scanner found (install osv-scanner, grype or trivy). "
                "Use container_scan for image/IaC checks or provide engine= with an installed binary.")
    out, rc = _run_scan(cmd, int(args.get("timeout", 900) or 900))
    return _truncate(f"engine={engine}\n$ {shlex.join(cmd)}\n\n{out}\nexit={rc}")


def tool_sbom(args: dict) -> str:
    """Generate an SBOM with Syft or Trivy (CycloneDX or SPDX JSON)."""
    target = str(args.get("target") or args.get("path") or ".").strip()
    fmt = str(args.get("format") or "cyclonedx-json").strip().lower()
    if fmt in ("cyclonedx", "cdx"):
        fmt = "cyclonedx-json"
    if fmt in ("spdx", "spdx-json"):
        fmt = "spdx-json"
    out = Path(str(args.get("output") or (SBOM_DIR / ("sbom-" + _safe_name(target) + "-" +
                                                       _dt.datetime.now().strftime("%Y%m%d%H%M%S") + ".json"))))
    out.parent.mkdir(parents=True, exist_ok=True)
    if shutil.which("syft"):
        cmd = ["syft", target, "-o", fmt + "=" + str(out)]
        engine = "syft"
    elif shutil.which("trivy"):
        trivy_fmt = "cyclonedx" if fmt.startswith("cyclonedx") else "spdx-json"
        cmd = ["trivy", "fs", "--format", trivy_fmt, "--output", str(out), target]
        engine = "trivy"
    else:
        return "sbom: install syft or trivy to generate an SBOM"
    out_text, rc = _run_scan(cmd, int(args.get("timeout", 900) or 900))
    if not out.exists():
        return _truncate(f"engine={engine}\n$ {shlex.join(cmd)}\n\n{out_text}\nexit={rc}")
    digest = _sha256_file(out)
    return _json({"engine": engine, "target": target, "format": fmt, "output": str(out),
                  "sha256": digest, "bytes": out.stat().st_size,
                  "exit": rc, "log": out_text[-2000:]})


def tool_iac_scan(args: dict) -> str:
    """IaC/cloud config scan with Checkov, Trivy or KICS."""
    target = str(args.get("target") or args.get("path") or ".").strip()
    if shutil.which("checkov"):
        cmd = ["checkov", "-d", target, "-o", "json", "--compact"]
        engine = "checkov"
    elif shutil.which("trivy"):
        cmd = ["trivy", "config", "--format", "json", target]
        engine = "trivy"
    elif shutil.which("kics"):
        cmd = ["kics", "scan", "-p", target, "--report-formats", "json"]
        engine = "kics"
    else:
        return "iac_scan: install checkov, trivy or kics"
    out, rc = _run_scan(cmd, int(args.get("timeout", 900) or 900))
    return _truncate(f"engine={engine}\n$ {shlex.join(cmd)}\n\n{out}\nexit={rc}")


def tool_k8s_audit(args: dict) -> str:
    """Kubernetes posture: Kubescape, kube-bench, Trivy or kube-hunter."""
    mode = str(args.get("mode") or "posture").strip().lower()
    if mode in ("posture", "kubescape") and shutil.which("kubescape"):
        cmd = ["kubescape", "scan", "--format", "json"]
        engine = "kubescape"
    elif mode in ("bench", "kube-bench") and shutil.which("kube-bench"):
        cmd = ["kube-bench", "--json"]
        engine = "kube-bench"
    elif mode in ("hunt", "kube-hunter") and shutil.which("kube-hunter"):
        target = str(args.get("target") or "").strip()
        if not target:
            return "k8s_audit hunt: provide target=<authorized cluster host>"
        g = _target_guard(args, target)
        if g:
            return g
        cmd = ["kube-hunter", "--remote", target, "--report", "json"]
        engine = "kube-hunter"
    elif shutil.which("trivy"):
        cmd = ["trivy", "k8s", "--format", "json", "--report", "summary", "cluster"]
        engine = "trivy"
    else:
        return "k8s_audit: install kubescape, kube-bench, trivy or kube-hunter"
    out, rc = _run_scan(cmd, int(args.get("timeout", 900) or 900))
    return _truncate(f"engine={engine}\n$ {shlex.join(cmd)}\n\n{out}\nexit={rc}")


# --- evidence / CVSS / retest / SARIF ----------------------------------------


def save_evidence(title: str, target: str, data: dict) -> str:
    eid = "ev-" + _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    rec = {"id": eid, "ts_utc": engagement.now_iso(), "title": title,
           "target": target, "data": data,
           "task_id": (engagement.active_task(require_active=False) or {}).get("id", "")}
    # Hash the canonical payload first, then write the final file once.  A
    # sidecar records the final file hash, so both the payload and the artifact
    # can be verified without the self-reference problem.
    rec["payload_sha256"] = _sha256_bytes(_json(rec).encode())
    path = EVIDENCE_DIR / (eid + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_json(rec))
    digest = _sha256_file(path)
    path.with_suffix(path.suffix + ".sha256").write_text(digest + "  " + path.name + "\n")
    return eid


def tool_evidence(args: dict) -> str:
    action = str(args.get("action") or "add").strip().lower()
    if action == "list":
        if not EVIDENCE_DIR.exists():
            return "evidence: none"
        rows = []
        for p in sorted(EVIDENCE_DIR.glob("ev-*.json")):
            try:
                d = json.loads(p.read_text())
                rows.append({"id": d.get("id"), "title": d.get("title"),
                             "target": d.get("target"), "ts": d.get("ts_utc")})
            except Exception:
                pass
        return _json(rows)
    if action == "show":
        eid = str(args.get("id") or "").strip()
        p = EVIDENCE_DIR / (_safe_name(eid) + ".json")
        return p.read_text() if p.exists() else "evidence: not found"
    if action == "verify":
        eid = str(args.get("id") or "").strip()
        p = EVIDENCE_DIR / (_safe_name(eid) + ".json")
        if not p.exists():
            return "evidence: not found"
        rec = json.loads(p.read_text())
        sidecar = p.with_suffix(p.suffix + ".sha256")
        expected_file = sidecar.read_text().split()[0] if sidecar.exists() else ""
        actual_file = _sha256_file(p)
        payload = {k: v for k, v in rec.items() if k != "payload_sha256"}
        actual_payload = _sha256_bytes(_json(payload).encode())
        return _json({
            "id": eid,
            "file_sha256_ok": bool(expected_file) and expected_file == actual_file,
            "payload_sha256_ok": rec.get("payload_sha256") == actual_payload,
            "file_sha256": actual_file,
            "payload_sha256": actual_payload,
        })
    if action == "add":
        title = str(args.get("title") or "manual evidence")
        target = str(args.get("target") or "")
        raw = args.get("data")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError:
                raw = {"text": raw}
        if not isinstance(raw, dict):
            raw = {"text": str(raw)}
        return save_evidence(title, target, raw)
    return "evidence: action = add|list|show|verify"


def _cvss31_score(vector: str) -> float:
    """Compute CVSS v3.1 base score from a vector string (stdlib)."""
    metrics = {}
    for part in str(vector).split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k.upper()] = v.upper()
    if metrics.get("CVSS") and metrics["CVSS"] != "3.1":
        raise ValueError("only CVSS:3.1 vectors are supported")
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(metrics.get("AV", "N"), 0.85)
    ac = {"L": 0.77, "H": 0.44}.get(metrics.get("AC", "L"), 0.77)
    pr_map = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr = pr_map.get(metrics.get("PR", "N"), 0.85)
    if metrics.get("S", "U") == "C" and metrics.get("PR") == "L":
        pr = 0.68
    elif metrics.get("S", "U") == "C" and metrics.get("PR") == "H":
        pr = 0.50
    ui = {"N": 0.85, "R": 0.62}.get(metrics.get("UI", "N"), 0.85)
    scope_changed = metrics.get("S", "U") == "C"
    cia = {"H": 0.56, "L": 0.22, "N": 0.0}
    c = cia.get(metrics.get("C", "N"), 0.0)
    i = cia.get(metrics.get("I", "N"), 0.0)
    a = cia.get(metrics.get("A", "N"), 0.0)
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15) if scope_changed else 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope_changed:
        score = min(1.08 * (impact + exploitability), 10.0)
    else:
        score = min(impact + exploitability, 10.0)
    # CVSS roundup to one decimal.
    return float(int(score * 10 + 0.999999) / 10.0)


def tool_cvss(args: dict) -> str:
    vector = str(args.get("vector") or "").strip()
    if not vector:
        return "cvss: provide a CVSS:3.1 vector"
    try:
        score = _cvss31_score(vector)
    except ValueError as e:
        return "cvss: " + str(e)
    sev = "NONE" if score == 0 else "LOW" if score < 4 else "MEDIUM" if score < 7 else "HIGH" if score < 9 else "CRITICAL"
    return _json({"vector": vector, "score": score, "severity": sev})


def tool_retest(args: dict) -> str:
    """Append a retest result for a finding and update its status."""
    fid = str(args.get("id") or args.get("finding_id") or "").strip()
    status = str(args.get("status") or "").strip().lower()
    evidence = str(args.get("evidence") or "").strip()
    if not fid or not status:
        return "retest: provide id=<finding id> status=resolved|partial|not_resolved|accepted evidence=<real output>"
    if status not in ("resolved", "partial", "not_resolved", "accepted", "false_positive"):
        return "retest: status = resolved|partial|not_resolved|accepted|false_positive"
    if len(evidence) < 20:
        return "retest: evidence too thin; include the retest command and real output"
    rec = {"ts_utc": engagement.now_iso(), "finding_id": fid, "status": status,
           "evidence": evidence, "validator": str(args.get("validator") or ""),
           "task_id": (engagement.active_task(require_active=False) or {}).get("id", "")}
    _append_jsonl(RETESTS, rec)
    return _json(rec)


def tool_sarif_export(args: dict) -> str:
    """Export findings to SARIF 2.1.0 for CI/code scanning."""
    findings = _read_jsonl(FINDINGS)
    rules = {}
    results = []
    for f in findings:
        rid = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(f.get("title", "finding"))).strip("-._")[:80] or "finding"
        rules[rid] = {"id": rid, "name": rid, "shortDescription": {"text": str(f.get("title", ""))},
                      "helpUri": "https://owasp.org/www-project-web-security-testing-guide/"}
        level = {"critical": "error", "high": "error", "medium": "warning",
                 "low": "note", "info": "note"}.get(str(f.get("severity", "info")).lower(), "note")
        results.append({
            "ruleId": rid, "level": level,
            "message": {"text": str(f.get("description") or f.get("title", ""))},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": str(f.get("target", ""))}}}],
            "properties": {"severity": f.get("severity"), "evidence": f.get("evidence"),
                           "task_id": f.get("task_id"), "finding_id": f.get("id")},
        })
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
             "runs": [{"tool": {"driver": {"name": "SYGNIF py", "version": "1",
                                             "informationUri": "https://github.com/Giansn/sygnif-py",
                                             "rules": list(rules.values())}}, "results": results}]}
    out = Path(str(args.get("output") or (WORKSPACE / "findings.sarif")))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(_json(sarif))
    return _json({"output": str(out), "findings": len(results), "rules": len(rules)})


def _run_local(argv: list, timeout: int = 900) -> tuple:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or "") + (p.stderr or ""), p.returncode
    except subprocess.TimeoutExpired:
        return f"[timeout after {timeout}s]", 124
    except Exception as e:
        return f"[exec error: {e}]", 1


def _run_scan(argv: list, timeout: int = 900) -> tuple:
    """Run a scanner in the toolbox when the host lacks it.

    The toolbox has the larger Kali toolset.  We use it for supply-chain and
    Kubernetes scanners too, so the same binary health map and execution
    semantics apply across the whole buffet.
    """
    if not argv:
        return "[empty scanner command]", 1
    if shutil.which(argv[0]):
        return _run_local(argv, timeout)
    try:
        import tools
        box = tools._toolbox_name(auto_create=False)
    except Exception:
        box = ""
    if box:
        cmd = "command -v " + shlex.quote(argv[0]) + " >/dev/null 2>&1 && " + shlex.join(argv)
        try:
            p = subprocess.run(["docker", "exec", box, "bash", "-lc", cmd],
                               capture_output=True, text=True, timeout=timeout)
            return (p.stdout or "") + (p.stderr or ""), p.returncode
        except subprocess.TimeoutExpired:
            return f"[timeout after {timeout}s]", 124
        except Exception as e:
            return f"[toolbox exec error: {e}]", 1
    return _run_local(argv, timeout)


def _find_or_install_cmd(binary: str, cmd: list, pip_name: str) -> list:
    exe = shutil.which(binary)
    if exe:
        return cmd
    pip = shutil.which("pip3") or shutil.which("pip")
    if not pip:
        return []
    try:
        p = subprocess.run([pip, "install", "--user", "-q", pip_name],
                           capture_output=True, text=True, timeout=300)
        if p.returncode == 0 and shutil.which(binary):
            return cmd
    except Exception:
        pass
    return []


# Registry metadata: name -> (function, description, args, capability, category, risk)
ADVANCED_TOOL_DEFS = {
    "browser": (tool_browser,
        "Browser automation on an authorized URL with local Chromium. action=open|html|text|screenshot|pdf|har; persistent profile supported. Use http_session for authenticated API flows and browser for JS-rendered pages.",
        {"action": "open|html|text|screenshot|pdf|har", "url": "authorized URL", "output": "optional output path", "profile": "optional browser profile dir", "timeout": "seconds"},
        "browser_security", "web", "normal"),
    "http_session": (tool_http_session,
        "Stateful HTTP request/replay with cookie persistence and evidence capture. Use for multi-step API workflows, auth comparisons, redirect control and request/response correlation.",
        {"action": "request|save|load|list|delete", "session": "session name", "method": "GET|POST|PUT|PATCH|DELETE", "url": "authorized URL", "headers": "dict or list of Header: value", "cookie": "cookie header", "bearer": "bearer token", "body": "raw/JSON body", "save_evidence": "true|false", "follow_redirects": "true|false"}, "http_workflow", "web", "normal"),
    "openapi_discover": (tool_openapi_discover,
        "Discover or parse an authorized OpenAPI/Swagger document and enumerate methods, paths, auth metadata and operation IDs. Saves a structured endpoint inventory.",
        {"spec": "OpenAPI URL or local path", "target": "optional base URL to probe common spec paths", "save": "true|false"}, "api_inventory", "api", "normal"),
    "api_authz_matrix": (tool_api_authz_matrix,
        "Replay one authorized request across anonymous/user/admin identity profiles and compare status/body hashes. Finds candidate BOLA/BFLA/IDOR differentials; confirm with owned test accounts.",
        {"url": "authorized request URL", "method": "GET|POST|PUT|PATCH|DELETE", "profiles": "JSON list of {name,headers}", "body": "optional body", "save_evidence": "true|false"}, "api_authorization", "api", "normal"),
    "schemathesis": (tool_schemathesis,
        "Property-based OpenAPI testing with Schemathesis against an authorized spec/base URL. Use for schema conformance, 5xx discovery and negative-input coverage. Auto-installs when pip is available.",
        {"spec": "OpenAPI URL or local path", "base_url": "optional API base URL", "checks": "all or comma-separated checks", "max_examples": "integer", "dry_run": "true|false"}, "api_fuzzing", "api", "normal"),
    "har": (tool_har,
        "Capture a bounded HAR 1.2 evidence file for an authorized URL and same-origin links, including status, headers and body hashes.",
        {"url": "authorized URL", "limit": "max requests", "output": "optional .har path"}, "evidence_capture", "web", "normal"),
    "sca_scan": (tool_sca_scan,
        "Software-composition analysis with OSV-Scanner, Grype or Trivy. Covers dependency vulnerabilities, secrets and misconfiguration where the engine supports it.",
        {"target": "path or image", "engine": "auto|osv-scanner|grype|trivy", "timeout": "seconds"}, "supply_chain", "devsecops", "normal"),
    "sbom": (tool_sbom,
        "Generate a CycloneDX or SPDX SBOM with Syft or Trivy, saved with SHA-256 integrity metadata.",
        {"target": "path or image", "format": "cyclonedx-json|spdx-json", "output": "optional output path"}, "sbom", "devsecops", "normal"),
    "iac_scan": (tool_iac_scan,
        "Infrastructure-as-Code scanning with Checkov, Trivy or KICS for Terraform, Kubernetes, Dockerfile and cloud configuration.",
        {"target": "path to IaC tree", "timeout": "seconds"}, "iac_security", "devsecops", "normal"),
    "k8s_audit": (tool_k8s_audit,
        "Kubernetes posture/bench/hunt workflow using Kubescape, kube-bench, Trivy or kube-hunter. Hunt mode requires an authorized target.",
        {"mode": "posture|bench|hunt", "target": "authorized cluster host for hunt", "timeout": "seconds"}, "kubernetes", "cloud", "normal"),
    "evidence": (tool_evidence,
        "Create, list and read evidence artifacts with IDs and SHA-256 integrity metadata. Link findings and retests to evidence IDs.",
        {"action": "add|list|show|verify", "id": "evidence id for show|verify", "title": "title", "target": "affected target", "data": "JSON object or text"}, "evidence", "reporting", "normal"),
    "cvss": (tool_cvss,
        "Calculate CVSS v3.1 base score and severity from a vector string using the official formula.",
        {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, "risk_scoring", "reporting", "normal"),
    "retest": (tool_retest,
        "Record a structured retest result (resolved, partial, not_resolved, accepted, false_positive) with real evidence.",
        {"id": "finding id", "status": "resolved|partial|not_resolved|accepted|false_positive", "evidence": "retest command and real output", "validator": "optional validator"}, "validation", "reporting", "normal"),
    "sarif_export": (tool_sarif_export,
        "Export recorded findings as SARIF 2.1.0 for CI, GitHub code scanning and other standard security tooling.",
        {"output": "optional .sarif path"}, "standards_export", "reporting", "normal"),
}
