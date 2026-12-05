#!/usr/bin/env python3
"""Deeper API-security, CI/CD supply-chain and SSRF workflows for SYGNIF py.

API: OAuth/OIDC/SAML discovery, stateful API fuzzing, race testing, request
smuggling checks, GraphQL depth/batching/introspection workflows.
SSRF: knowledge base, payload families, redirect/filter analysis, OOB workflow,
cloud metadata playbooks, and evidence guidance.
Supply chain: CI-native SARIF/SBOM/SCA/IaC/K8s templates, dependency policy,
provenance/attestation checks, and GitHub Actions workflow generation.
"""
from __future__ import annotations

import base64
import concurrent.futures
import datetime as _dt
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import engagement

WORKSPACE = engagement.WORKSPACE
EVIDENCE_DIR = WORKSPACE / "evidence"
CI_DIR = WORKSPACE / "ci"
SSRF_DIR = WORKSPACE / "ssrf-workflows"


def _json(data) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def _truncate(text: str, limit: int = 14000) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[:limit] + f"\n[... truncated at {limit} chars ...]"


def _safe_name(value: str, fallback: str = "artifact") -> str:
    s = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value or "")).strip("-._")
    return s[:80] or fallback


def _target_guard(args: dict, *targets: str) -> str:
    task = engagement.active_task(require_active=False)
    for target in targets:
        if not target:
            continue
        d = engagement.target_decision(task, target)
        if not d.get("allowed"):
            return engagement.denial_text(d)
    return ""


def _request(method: str, url: str, headers: dict | None = None, body=None,
             timeout: int = 25, follow_redirects: bool = False) -> dict:
    hdrs = {"User-Agent": "SYGNIF-py-deep/1.0", "Accept": "*/*"}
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
            return {"ok": True, "status": getattr(resp, "status", 200),
                    "url": resp.geturl(), "headers": dict(resp.headers),
                    "body": raw[:2_000_000].decode(errors="replace"),
                    "body_sha256": hashlib.sha256(raw[:2_000_000]).hexdigest(),
                    "bytes": len(raw), "error": ""}
    except urllib.error.HTTPError as e:
        raw = e.read(2_000_001)
        return {"ok": False, "status": e.code, "url": url,
                "headers": dict(e.headers or {}),
                "body": raw[:2_000_000].decode(errors="replace"),
                "body_sha256": hashlib.sha256(raw[:2_000_000]).hexdigest(),
                "bytes": len(raw), "error": f"HTTP {e.code}"}
    except Exception as e:
        return {"ok": False, "status": 0, "url": url, "headers": {}, "body": "",
                "body_sha256": "", "bytes": 0, "error": f"{type(e).__name__}: {e}"}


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
    return out


def _save_evidence(title: str, target: str, data: dict) -> str:
    eid = "ev-" + _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    rec = {"id": eid, "ts_utc": engagement.now_iso(), "title": title,
           "target": target, "data": data,
           "task_id": (engagement.active_task(require_active=False) or {}).get("id", "")}
    path = EVIDENCE_DIR / (eid + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_json(rec))
    return eid


# --- API security: OAuth/OIDC/SAML, stateful fuzz, race, smuggling -----------


def tool_oauth_oidc_audit(args: dict) -> str:
    """Discover and audit OAuth/OIDC/SAML metadata on an authorized target.

    Checks issuer/JWKS/authorization/token/userinfo endpoints, supported
    response types, PKCE methods, token endpoint auth methods, and common
    misconfiguration signals (implicit, no PKCE, wildcard redirect hints).
    """
    base = str(args.get("target") or args.get("url") or args.get("issuer") or "").strip()
    if not base:
        return "oauth_oidc_audit: provide target/url or issuer="
    g = _target_guard(args, base)
    if g:
        return g
    candidates = []
    if args.get("issuer"):
        candidates.append(str(args.get("issuer")).rstrip("/") + "/.well-known/openid-configuration")
    else:
        root = base.rstrip("/")
        candidates = [root + "/.well-known/openid-configuration",
                      root + "/.well-known/oauth-authorization-server",
                      root + "/realms/master/.well-known/openid-configuration",
                      root + "/adfs/.well-known/openid-configuration"]
    found = None
    attempts = []
    for url in candidates:
        r = _request("GET", url, timeout=int(args.get("timeout", 15) or 15))
        attempts.append({"url": url, "status": r.get("status"), "error": r.get("error")})
        if r.get("status") == 200:
            try:
                found = json.loads(r.get("body", ""))
                found["_discovery_url"] = url
                break
            except ValueError:
                pass
    saml = []
    if not found:
        for url in [base.rstrip("/") + "/saml/metadata", base.rstrip("/") + "/FederationMetadata/2007-06/FederationMetadata.xml",
                    base.rstrip("/") + "/.well-known/saml-metadata"]:
            r = _request("GET", url, timeout=int(args.get("timeout", 15) or 15))
            attempts.append({"url": url, "status": r.get("status"), "error": r.get("error")})
            if r.get("status") == 200 and ("EntityDescriptor" in r.get("body", "") or "md:" in r.get("body", "")):
                saml.append({"url": url, "bytes": len(r.get("body", "")),
                             "has_signing_cert": "X509Certificate" in r.get("body", ""),
                             "has_encryption_cert": "encryption" in r.get("body", "").lower()})
    result = {"target": base, "attempts": attempts, "oidc": found or {}, "saml": saml}
    if found:
        checks = {
            "pkce_supported": "S256" in (found.get("code_challenge_methods_supported") or []),
            "implicit_flow_enabled": any("token" in str(x) for x in (found.get("response_types_supported") or [])),
            "token_endpoint_auth_methods": found.get("token_endpoint_auth_methods_supported", []),
            "grant_types": found.get("grant_types_supported", []),
            "jwks_uri": found.get("jwks_uri", ""),
            "authorization_endpoint": found.get("authorization_endpoint", ""),
            "token_endpoint": found.get("token_endpoint", ""),
            "userinfo_endpoint": found.get("userinfo_endpoint", ""),
            "end_session_endpoint": found.get("end_session_endpoint", ""),
            "issuer": found.get("issuer", ""),
        }
        result["checks"] = checks
        if checks["jwks_uri"]:
            jwks = _request("GET", checks["jwks_uri"], timeout=int(args.get("timeout", 15) or 15))
            try:
                keys = json.loads(jwks.get("body", "")).get("keys", [])
                result["jwks"] = {"status": jwks.get("status"), "key_count": len(keys),
                                  "algs": sorted({k.get("alg") for k in keys if k.get("alg")}),
                                  "kids": [k.get("kid") for k in keys if k.get("kid")][:20]}
            except Exception:
                result["jwks"] = {"status": jwks.get("status"), "error": "could not parse JWKS"}
    if str(args.get("save_evidence", "true")).lower() in ("1", "true", "yes"):
        result["evidence_id"] = _save_evidence("oauth-oidc-audit", base, result)
    return _truncate(_json(result))


def tool_api_fuzz(args: dict) -> str:
    """Stateful API fuzzing with a small deterministic payload corpus.

    Unlike a schema-only scanner, this can substitute path parameters, send
    malformed JSON/types, duplicate keys, oversized values, and replay a
    baseline request. It records status/length/hash anomalies for review.
    """
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        return "api_fuzz: provide url="
    g = _target_guard(args, url)
    if g:
        return g
    method = str(args.get("method") or "GET").upper()
    base_headers = _headers(args)
    timeout = int(args.get("timeout", 15) or 15)
    max_cases = min(100, max(1, int(args.get("max_cases", 30) or 30)))
    base_body = args.get("body")
    path_params = args.get("path_params") or {}
    if isinstance(path_params, str):
        try:
            path_params = json.loads(path_params)
        except ValueError:
            path_params = {}
    payloads = [
        ("'", "quote"), ('"', "double-quote"), ("' OR '1'='1", "sqli-classic"),
        ("<script>alert(1)</script>", "xss-basic"), ("{{7*7}}", "ssti-basic"),
        ("../../etc/passwd", "traversal"), ("${jndi:ldap://127.0.0.1/a}", "jndi"),
        ("A" * 4096, "oversized"), ("0", "zero"), ("-1", "negative"),
        ("null", "null"), ("true", "boolean"), ("[]", "array"),
        ("{}", "object"), ("%00", "null-byte"), ("\u0000", "raw-null"),
        ("1 OR 1=1", "numeric-sqli"), ("admin", "admin"),
        ("../../../../etc/passwd%00", "traversal-null"),
    ]
    results = []
    # Baseline
    baseline_url = url
    for k, v in path_params.items():
        baseline_url = baseline_url.replace("{" + str(k) + "}", urllib.parse.quote(str(v)))
    base_res = _request(method, baseline_url, base_headers, base_body, timeout)
    baseline = {"status": base_res.get("status"), "bytes": base_res.get("bytes"),
                "hash": base_res.get("body_sha256")}
    for idx, (payload, label) in enumerate(payloads[:max_cases]):
        fuzzed_url = baseline_url
        for k in path_params:
            fuzzed_url = fuzzed_url.replace("{" + str(k) + "}", urllib.parse.quote(payload))
        body = base_body
        if body is not None:
            if isinstance(body, str):
                body = body.replace("FUZZ", payload)
            elif isinstance(body, dict):
                body = {k: (payload if isinstance(v, str) and "FUZZ" in v else v) for k, v in body.items()}
        if method in ("POST", "PUT", "PATCH") and body is None:
            body = {"input": payload}
        r = _request(method, fuzzed_url, base_headers, body, timeout)
        anomaly = (r.get("status") != baseline["status"] or
                   abs((r.get("bytes") or 0) - (baseline["bytes"] or 0)) > max(200, (baseline["bytes"] or 0) // 3) or
                   r.get("status", 0) >= 500)
        results.append({"case": idx + 1, "label": label, "payload": payload[:80],
                        "status": r.get("status"), "bytes": r.get("bytes"),
                        "hash": r.get("body_sha256"), "anomaly": anomaly,
                        "error": r.get("error"), "preview": r.get("body", "")[:240]})
    out = {"url": baseline_url, "method": method, "baseline": baseline,
           "cases": len(results), "anomalies": [r for r in results if r["anomaly"]],
           "results": results,
           "note": "Anomalies are candidates, not findings; confirm with a minimal reproducible request and impact."}
    if str(args.get("save_evidence", "true")).lower() in ("1", "true", "yes"):
        out["evidence_id"] = _save_evidence("api-fuzz", baseline_url, out)
    return _truncate(_json(out))


def tool_race_test(args: dict) -> str:
    """Send a bounded set of concurrent requests to test race conditions.

    Use for idempotent-looking operations that must be atomic: coupon use,
    transfers, invite acceptance, vote/credit limits and one-time tokens.
    """
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        return "race_test: provide url="
    g = _target_guard(args, url)
    if g:
        return g
    count = min(50, max(2, int(args.get("count", 10) or 10)))
    method = str(args.get("method") or "POST").upper()
    headers = _headers(args)
    body = args.get("body")
    timeout = int(args.get("timeout", 20) or 20)
    barrier = __import__("threading").Barrier(count)
    def one(i):
        try:
            barrier.wait(timeout=10)
        except Exception:
            pass
        r = _request(method, url, headers, body, timeout)
        return {"i": i, "status": r.get("status"), "bytes": r.get("bytes"),
                "hash": r.get("body_sha256"), "error": r.get("error"),
                "preview": r.get("body", "")[:200]}
    with concurrent.futures.ThreadPoolExecutor(max_workers=count) as ex:
        results = list(ex.map(one, range(count)))
    statuses = {}
    hashes = {}
    for r in results:
        statuses[r["status"]] = statuses.get(r["status"], 0) + 1
        hashes[r["hash"]] = hashes.get(r["hash"], 0) + 1
    out = {"url": url, "count": count, "statuses": statuses,
           "unique_bodies": len(hashes), "results": results,
           "interpretation": "Multiple success statuses or divergent bodies can indicate a race; confirm the business invariant with owned test state."}
    if str(args.get("save_evidence", "true")).lower() in ("1", "true", "yes"):
        out["evidence_id"] = _save_evidence("race-test", url, out)
    return _truncate(_json(out))


def tool_http_smuggling_check(args: dict) -> str:
    """Non-destructive HTTP request-smuggling differential checks.

    Sends CL.TE / TE.CL / TE.TE variants with benign markers to an authorized
    endpoint and compares timing/status. It does not poison other users' requests.
    """
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        return "http_smuggling_check: provide url="
    g = _target_guard(args, url)
    if g:
        return g
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https"):
        return "http_smuggling_check: URL must be http(s)"
    host = p.hostname
    port = p.port or (443 if p.scheme == "https" else 80)
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    marker = "SYGNIF-SMUGGLE-" + uuid.uuid4().hex[:8]
    probes = {}
    probes["cl_te"] = (f"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4\r\n"
                       f"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n{marker}")
    probes["te_cl"] = (f"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 6\r\n"
                       f"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n{marker}")
    probes["te_te"] = (f"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4\r\n"
                       f"Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\nConnection: close\r\n\r\n0\r\n\r\n{marker}")
    results = {}
    for name, raw in probes.items():
        start = time.time()
        try:
            if p.scheme == "https":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(socket.create_connection((host, port), timeout=10), server_hostname=host)
            else:
                sock = socket.create_connection((host, port), timeout=10)
            sock.settimeout(int(args.get("timeout", 10) or 10))
            sock.sendall(raw.encode())
            chunks = []
            while True:
                try:
                    data = sock.recv(65536)
                except socket.timeout:
                    break
                if not data:
                    break
                chunks.append(data)
                if sum(len(c) for c in chunks) > 65536:
                    break
            sock.close()
            text = b"".join(chunks).decode(errors="replace")
            status = text.split("\r\n", 1)[0] if text else ""
            results[name] = {"status_line": status, "bytes": len(text),
                             "elapsed_ms": int((time.time() - start) * 1000),
                             "marker_reflected": marker in text,
                             "preview": text[:500]}
        except Exception as e:
            results[name] = {"error": f"{type(e).__name__}: {e}",
                             "elapsed_ms": int((time.time() - start) * 1000)}
    out = {"url": url, "marker": marker, "probes": results,
           "note": "Timing/status differences are indicators only. Confirm with a controlled two-request test and never use another user's traffic as the victim."}
    if str(args.get("save_evidence", "true")).lower() in ("1", "true", "yes"):
        out["evidence_id"] = _save_evidence("http-smuggling-check", url, out)
    return _truncate(_json(out))


def tool_graphql_audit(args: dict) -> str:
    """GraphQL security audit: introspection, field suggestions, batching,
    depth and alias controls, GET support, and auth differential checks."""
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        return "graphql_audit: provide url="
    g = _target_guard(args, url)
    if g:
        return g
    headers = _headers(args)
    timeout = int(args.get("timeout", 20) or 20)
    queries = {
        "introspection": {"query": "query { __schema { queryType { name } mutationType { name } types { name kind } } }"},
        "typename": {"query": "query { __typename }"},
        "get_support": None,
        "batch": [{"query": "query { __typename }"}, {"query": "query { __typename }"}],
        "alias_batch": {"query": "query { a:__typename b:__typename c:__typename d:__typename e:__typename }"},
        "deep": {"query": "query { __schema { types { fields { type { ofType { ofType { ofType { name } } } } } } } }"},
    }
    results = {}
    for name, body in queries.items():
        if name == "get_support":
            r = _request("GET", url + ("&" if "?" in url else "?") + "query=" + urllib.parse.quote("query { __typename }"),
                         headers, timeout=timeout)
        else:
            r = _request("POST", url, {**headers, "Content-Type": "application/json"}, body, timeout)
        text = r.get("body", "")
        results[name] = {"status": r.get("status"), "bytes": r.get("bytes"),
                         "hash": r.get("body_sha256"), "error": r.get("error"),
                         "preview": text[:800],
                         "has_errors": "\"errors\"" in text,
                         "has_data": "\"data\"" in text}
    findings = []
    if results["introspection"]["status"] == 200 and "__schema" in results["introspection"]["preview"]:
        findings.append("introspection appears enabled")
    if results["batch"]["status"] == 200 and results["batch"]["preview"].lstrip().startswith("["):
        findings.append("array batching accepted")
    if results["get_support"]["status"] == 200 and "__typename" in str(results["get_support"]):
        findings.append("GET queries accepted")
    if results["alias_batch"]["status"] == 200 and not results["alias_batch"]["has_errors"]:
        findings.append("aliases accepted; test alias/depth cost controls")
    out = {"url": url, "checks": results, "observations": findings,
           "next": ["Compare anonymous vs authenticated introspection", "Test field-level auth on sensitive types",
                    "Measure cost/depth limits with owned queries", "Verify mutations require CSRF protection where cookies authenticate"]}
    if str(args.get("save_evidence", "true")).lower() in ("1", "true", "yes"):
        out["evidence_id"] = _save_evidence("graphql-audit", url, out)
    return _truncate(_json(out))


# --- SSRF knowledge and workflows --------------------------------------------


SSRF_KNOWLEDGE = {
    "core": [
        "SSRF is a server-side request forgery: the application fetches an attacker-selected URL. The security boundary is the server's network identity, not your browser's.",
        "Always distinguish direct/in-band SSRF (response reveals fetch) from blind/out-of-band SSRF (only a callback proves execution).",
        "Confirm the sink and the request primitive first: URL fetcher, webhook, image proxy, PDF renderer, importer, CI include, SSO metadata, cloud integration, or browser renderer.",
        "A 200 response alone is not proof. Compare a unique control URL, a nonexistent host, an internal target, and an out-of-band nonce; record timing, status, body length, headers and errors.",
        "Redirects matter: an allow-listed URL that 302s to an internal target can bypass naive allowlists. DNS rebinding is the same class of time-of-check/time-of-use problem.",
    ],
    "targets": [
        "Cloud metadata: AWS IMDSv1/v2 (169.254.169.254), GCP metadata.google.internal with Metadata-Flavor: Google, Azure IMDS with Metadata: true, Alibaba 100.100.100.200, Oracle 169.254.169.254/opc/v2/.",
        "Loopback/internal: 127.0.0.1, localhost, [::1], 0.0.0.0, private RFC1918 ranges, link-local, Docker host 172.17.0.1, Kubernetes service IPs and metadata endpoints.",
        "Internal services: Redis 6379, memcached 11211, Elasticsearch 9200, Docker API 2375, Consul 8500, etcd 2379, Kubernetes API 6443/10250, Prometheus 9090, Jenkins 8080.",
        "URL parser differentials: decimal/hex/octal IPv4, short IPv4, IPv4-mapped IPv6, trailing dot, userinfo@host, fragment, mixed scheme case, CRLF in old stacks, and DNS names resolving to private addresses.",
        "Scheme support depends on the HTTP client: http/https, file, gopher, dict, ftp, ldap, jar, netdoc. Do not assume a scheme works; prove it with a safe local fixture first.",
    ],
    "workflow": [
        "1. Identify the sink and method. Reproduce with a benign external URL under your control and a unique path/nonce.",
        "2. Establish a baseline: response code, body hash, length, latency, headers and error text for a valid URL, an invalid URL, and a timeout.",
        "3. Confirm blind SSRF with the ssrf_catcher HTTP or DNS listener. Correlate the nonce; a callback from the target network is strong evidence.",
        "4. Test redirect handling: your catcher returns 302 to a controlled internal-looking URL, then measure whether the sink follows. Do not use real third-party internal addresses for the first test.",
        "5. Test allowlist behavior with exact host, subdomain, userinfo, trailing dot, scheme case, encoded IP and DNS resolution. Keep payloads minimal and record the parser result.",
        "6. For cloud metadata, use provider-specific headers only if the sink forwards them. Do not exfiltrate real credentials; stop at proof of reachability and redact secrets.",
        "7. Report the primitive, reachable network zone, response/callback evidence, impact, and a remediation: strict URL allowlists, resolve-and-pin, egress controls, metadata protections and redirect revalidation.",
    ],
    "validation": [
        "Direct proof: unique content from a controlled internal-only fixture or a metadata-shaped response, with headers/status and a baseline diff.",
        "Blind proof: an HTTP/DNS callback carrying a unique nonce from the target's network egress, with timestamps and source address.",
        "Impact proof: reachability of a specific internal service or cloud metadata class without dumping secrets. Redact tokens, keys and personal data.",
        "High/critical findings need independent corroboration: repeat with a different sink/parameter or a second request path and preserve both evidence IDs.",
    ],
    "defenses": [
        "Parse URLs with one canonical library; allowlist scheme, host and port; reject userinfo, fragments and non-canonical IP forms.",
        "Resolve DNS, reject private/link-local/multicast/reserved addresses, then connect to the pinned IP while preserving Host/SNI; revalidate every redirect.",
        "Use an egress proxy with deny-by-default network policy; block metadata endpoints and internal ranges unless explicitly required.",
        "Apply IMDSv2 and workload identity, but do not treat them as a substitute for fixing SSRF.",
        "Add per-tenant outbound quotas, response size/time limits, and structured logs of outbound destinations.",
    ],
}


def tool_ssrf_playbook(args: dict) -> str:
    section = str(args.get("section") or "all").strip().lower()
    topic = str(args.get("topic") or "").strip().lower()
    if topic:
        text = json.dumps(SSRF_KNOWLEDGE, ensure_ascii=False).lower()
        if topic not in text:
            return "ssrf_playbook: unknown topic. sections: " + ", ".join(SSRF_KNOWLEDGE)
    if section == "all":
        return _truncate(_json(SSRF_KNOWLEDGE), 20000)
    if section not in SSRF_KNOWLEDGE:
        return "ssrf_playbook: section = all|" + "|".join(SSRF_KNOWLEDGE)
    return _truncate(_json({section: SSRF_KNOWLEDGE[section]}), 16000)


def tool_ssrf_payloads(args: dict) -> str:
    """Generate a controlled SSRF payload matrix for authorized testing."""
    target = str(args.get("target") or "127.0.0.1").strip()
    host = str(args.get("host") or target).strip()
    port = int(args.get("port", 80) or 80)
    path = str(args.get("path") or "/").strip()
    callback = str(args.get("callback") or "").strip()
    scheme = str(args.get("scheme") or "http").strip()
    base = f"{scheme}://{host}:{port}{path}"
    families = {
        "canonical": base,
        "loopback_variants": [
            f"{scheme}://127.0.0.1:{port}{path}",
            f"{scheme}://localhost:{port}{path}",
            f"{scheme}://[::1]:{port}{path}",
            f"{scheme}://0.0.0.0:{port}{path}",
            f"{scheme}://127.1:{port}{path}",
            f"{scheme}://2130706433:{port}{path}",
            f"{scheme}://0x7f000001:{port}{path}",
            f"{scheme}://0177.0.0.1:{port}{path}",
            f"{scheme}://[::ffff:127.0.0.1]:{port}{path}",
        ],
        "parser_differentials": [
            f"{scheme}://{host}.{uuid.uuid4().hex[:6]}.example{path}",
            f"{scheme}://user@{host}:{port}{path}",
            f"{scheme}://{host}:{port}@{callback or '127.0.0.1'}{path}",
            f"{scheme}://{host}:{port}{path}#@{callback or '127.0.0.1'}",
            f"{scheme}://{host}:{port}{path}%00",
            f"{scheme}://{host}:{port}{path}%0d%0aX-Test: 1",
        ],
        "cloud_metadata": [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/api/token",
            "http://metadata.google.internal/computeMetadata/v1/instance/",
            "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
            "http://169.254.169.254/opc/v2/instance/",
            "http://100.100.100.200/latest/meta-data/",
        ],
        "schemes": [
            f"file:///etc/passwd",
            f"gopher://127.0.0.1:6379/_INFO%0d%0a",
            f"dict://127.0.0.1:11211/stats",
            f"ftp://127.0.0.1/",
            f"ldap://127.0.0.1/",
        ],
        "internal_services": [
            "http://127.0.0.1:6379/", "http://127.0.0.1:11211/",
            "http://127.0.0.1:9200/", "http://127.0.0.1:2375/version",
            "http://127.0.0.1:8500/v1/agent/self", "http://127.0.0.1:2379/version",
            "https://127.0.0.1:6443/version", "http://127.0.0.1:9090/metrics",
        ],
        "headers": {
            "gcp": {"Metadata-Flavor": "Google"},
            "azure": {"Metadata": "true"},
            "oracle": {"Authorization": "Bearer Oracle"},
        },
        "redirect_workflow": {
            "step1": "Start ssrf_catcher(action=start, redirect=<controlled-internal-fixture>)",
            "step2": "Point the sink at the catcher URL and observe whether it follows the 302",
            "step3": "Compare no-redirect, same-host redirect, and cross-host redirect behavior",
            "step4": "Record each Location and response; do not target a real third-party internal service for the first proof",
        },
        "blind_workflow": {
            "step1": "Start ssrf_catcher(action=start_dns, nonce=<unique>)",
            "step2": "Inject a unique subdomain callback into the sink",
            "step3": "Check the DNS/HTTP logs for the nonce and source address",
            "step4": "Repeat once to corroborate before reporting",
        },
    }
    if callback:
        families["callback"] = callback
        families["callback_variants"] = [
            callback, callback.replace("http://", "http://user@"),
            callback + "/" + uuid.uuid4().hex[:8],
        ]
    return _truncate(_json({"target": target, "note": "Use only against authorized sinks. These are test inputs, not vulnerabilities by themselves.", "families": families}), 20000)


def tool_ssrf_workflow(args: dict) -> str:
    """Run a bounded SSRF discovery/validation workflow against a local lab sink.

    Modes:
      discover: identify likely URL-fetch parameters in a page/form
      validate: compare baseline, invalid, loopback, callback and redirect probes
      blind: generate OOB listener + callback instructions
      report: produce an evidence checklist
    """
    mode = str(args.get("mode") or "discover").strip().lower()
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        return "ssrf_workflow: provide url="
    g = _target_guard(args, url)
    if g:
        return g
    if mode == "discover":
        r = _request("GET", url, _headers(args), timeout=int(args.get("timeout", 20) or 20))
        body = r.get("body", "")
        params = sorted(set(re.findall(r'["\']([A-Za-z0-9_-]*(?:url|uri|link|fetch|webhook|callback|redirect|next|dest|target|image|feed|import|proxy)[A-Za-z0-9_-]*)["\']\s*:', body, re.I)))
        forms = re.findall(r'<form[^>]*action=["\']([^"\']+)', body, re.I)
        inputs = re.findall(r'<input[^>]*name=["\']([^"\']+)', body, re.I)
        out = {"url": url, "status": r.get("status"), "likely_parameters": params,
               "forms": forms[:20], "inputs": inputs[:50],
               "next": "Use ssrf_workflow mode=validate with a parameter, or http_session to reach authenticated flows."}
        return _truncate(_json(out))
    if mode == "blind":
        nonce = uuid.uuid4().hex[:10]
        return _json({"nonce": nonce,
                      "http": f"ssrf_catcher(action=start, nonce={nonce})",
                      "dns": f"ssrf_catcher(action=start_dns, nonce={nonce})",
                      "check": f"ssrf_catcher(action=check, nonce={nonce})",
                      "inject": "Use the generated callback URL with the nonce in the sink parameter, then check the listener logs."})
    if mode == "report":
        return _truncate(_json({"checklist": SSRF_KNOWLEDGE["validation"],
                                "defenses": SSRF_KNOWLEDGE["defenses"],
                                "evidence": ["request/response pair", "baseline diff", "nonce callback",
                                             "redirect chain", "timestamps", "redaction note"]}), 12000)
    if mode == "validate":
        param = str(args.get("param") or "url").strip()
        callback = str(args.get("callback") or "").strip()
        probes = []
        base = _request("GET", url, _headers(args), timeout=int(args.get("timeout", 15) or 15))
        probes.append({"name": "baseline", "status": base.get("status"), "bytes": base.get("bytes"),
                       "hash": base.get("body_sha256"), "error": base.get("error")})
        test_values = [
            ("invalid-host", "http://sygnif-invalid-" + uuid.uuid4().hex[:6] + ".invalid/"),
            ("loopback", "http://127.0.0.1/"),
            ("loopback-encoded", "http://2130706433/"),
            ("metadata", "http://169.254.169.254/latest/meta-data/"),
        ]
        if callback:
            test_values.insert(0, ("callback", callback))
        for name, value in test_values:
            sep = "&" if "?" in url else "?"
            probe_url = url + sep + urllib.parse.urlencode({param: value})
            r = _request("GET", probe_url, _headers(args), timeout=int(args.get("timeout", 15) or 15))
            probes.append({"name": name, "value": value, "status": r.get("status"),
                           "bytes": r.get("bytes"), "hash": r.get("body_sha256"),
                           "error": r.get("error"), "preview": r.get("body", "")[:300]})
        out = {"url": url, "parameter": param, "probes": probes,
               "note": "A status/length difference is a lead, not proof. Use a unique callback and baseline controls; confirm with OOB or an internal-only fixture."}
        if str(args.get("save_evidence", "true")).lower() in ("1", "true", "yes"):
            out["evidence_id"] = _save_evidence("ssrf-workflow-validate", url, out)
        return _truncate(_json(out))
    return "ssrf_workflow: mode = discover|validate|blind|report"


# --- CI/CD supply chain -------------------------------------------------------


CI_TEMPLATES = {
    "github-security": """name: security
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: '17 3 * * 1'
permissions:
  contents: read
  security-events: write
  id-token: write
  attestations: write
jobs:
  sast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: returntocorp/semgrep-action@v1
        with:
          config: p/default
          generateSarif: '1'
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: semgrep.sarif
  sca-sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: anchore/sbom-action@v0
        with:
          format: cyclonedx-json
          output-file: sbom.cdx.json
      - uses: anchore/scan-action@v4
        with:
          sbom: sbom.cdx.json
          fail-build: true
          severity-cutoff: high
      - uses: actions/upload-artifact@v4
        with:
          name: sbom
          path: sbom.cdx.json
  iac:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: bridgecrewio/checkov-action@v12
        with:
          directory: .
          framework: terraform,kubernetes,dockerfile,github_actions
          output_format: sarif
          output_file_path: checkov.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: checkov.sarif
  container:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aquasecurity/trivy-action@0.28.0
        with:
          scan-type: fs
          format: sarif
          output: trivy.sarif
          severity: CRITICAL,HIGH
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: trivy.sarif
  provenance:
    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      attestations: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/attest-build-provenance@v2
        with:
          subject-path: 'dist/**'
""",
    "gitlab-security": """stages: [sast, sca, iac, container, sbom]
variables:
  SECURE_LOG_LEVEL: info
include:
  - template: Security/SAST.gitlab-ci.yml
  - template: Security/Dependency-Scanning.gitlab-ci.yml
  - template: Security/Container-Scanning.gitlab-ci.yml
  - template: Security/Secret-Detection.gitlab-ci.yml
sbom:
  stage: sbom
  image: anchore/syft:latest
  script:
    - syft . -o cyclonedx-json=sbom.cdx.json
  artifacts:
    paths: [sbom.cdx.json]
    expire_in: 30 days
""",
    "containerfile-scan": """# Local CI-equivalent scan commands
syft . -o cyclonedx-json=sbom.cdx.json
grype sbom:sbom.cdx.json -o sarif > grype.sarif
trivy fs --format sarif --output trivy.sarif --severity HIGH,CRITICAL .
checkov -d . -o sarif --output-file-path checkov.sarif
semgrep --config p/default --sarif --output semgrep.sarif .
""",
}


def tool_ci_pipeline(args: dict) -> str:
    action = str(args.get("action") or "list").strip().lower()
    if action == "list":
        return _json({"templates": sorted(CI_TEMPLATES), "output_dir": str(CI_DIR)})
    if action == "show":
        name = str(args.get("name") or "github-security").strip()
        if name not in CI_TEMPLATES:
            return "ci_pipeline: unknown template"
        return CI_TEMPLATES[name]
    if action == "write":
        name = str(args.get("name") or "github-security").strip()
        if name not in CI_TEMPLATES:
            return "ci_pipeline: unknown template"
        if name == "github-security":
            out = CI_DIR / ".github" / "workflows" / "security.yml"
        elif name == "gitlab-security":
            out = CI_DIR / ".gitlab-ci.yml"
        else:
            out = CI_DIR / "scan.sh"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(CI_TEMPLATES[name])
        return _json({"template": name, "path": str(out), "bytes": out.stat().st_size})
    if action == "verify":
        path = Path(str(args.get("path") or ""))
        if not path.exists():
            return "ci_pipeline: file not found"
        text = path.read_text(errors="replace")
        required = ["permissions", "security-events", "sbom", "sarif"]
        return _json({"path": str(path), "checks": {x: x in text for x in required},
                      "bytes": len(text)})
    return "ci_pipeline: action = list|show|write|verify"


def tool_supply_chain_audit(args: dict) -> str:
    """Run a local supply-chain policy audit over a project tree.

    Checks dependency manifests, lockfiles, SBOM/VEX presence, secret-like files,
    GitHub Actions pinning, Dockerfile hygiene, and provenance metadata.
    """
    root = Path(str(args.get("path") or args.get("target") or ".")).expanduser()
    if not root.exists():
        return "supply_chain_audit: path not found"
    checks = []
    def add(name, ok, detail, severity="medium"):
        checks.append({"check": name, "ok": bool(ok), "severity": severity, "detail": detail})
    manifests = {
        "package.json": "package-lock.json", "requirements.txt": "requirements.lock",
        "pyproject.toml": "uv.lock", "go.mod": "go.sum", "Cargo.toml": "Cargo.lock",
        "pom.xml": "pom.xml", "build.gradle": "gradle.lockfile", "Gemfile": "Gemfile.lock",
    }
    for manifest, lock in manifests.items():
        if (root / manifest).exists():
            add("lockfile:" + manifest, (root / lock).exists() or manifest in ("pom.xml",),
                "lockfile present" if (root / lock).exists() else "missing " + lock, "high")
    sbom_files = list(root.glob("**/*.cdx.json")) + list(root.glob("**/sbom*.json")) + list(root.glob("**/*.spdx.json"))
    add("sbom_present", bool(sbom_files), str(sbom_files[:5]), "high")
    add("vex_present", bool(list(root.glob("**/*.vex.json"))), "VEX/OpenVEX document", "low")
    for pat in ("*.env", "*.pem", "id_rsa", "*.pfx", "*.p12", "credentials.json"):
        hits = [str(p.relative_to(root)) for p in root.glob("**/" + pat) if ".git" not in p.parts]
        add("no_secret_files:" + pat, not hits, hits[:10], "critical")
    workflows = list(root.glob(".github/workflows/*.yml")) + list(root.glob(".github/workflows/*.yaml"))
    unpinned = []
    for wf in workflows:
        for line in wf.read_text(errors="replace").splitlines():
            m = re.search(r"uses:\s*([^\s@]+)@([A-Za-z0-9_.-]+)", line)
            if m and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                unpinned.append(f"{wf.name}:{m.group(1)}@{m.group(2)}")
    add("actions_pinned_by_sha", not unpinned, unpinned[:20], "high")
    dockerfiles = list(root.glob("**/Dockerfile*"))
    bad_docker = []
    for df in dockerfiles:
        text = df.read_text(errors="replace")
        if re.search(r"^FROM\s+\S+:latest\s*$", text, re.M | re.I):
            bad_docker.append(str(df.relative_to(root)) + ":latest tag")
        if not re.search(r"^USER\s+", text, re.M | re.I):
            bad_docker.append(str(df.relative_to(root)) + ":no USER")
    add("dockerfile_hygiene", not bad_docker, bad_docker[:20], "medium")
    provenance = list(root.glob("**/*.intoto.jsonl")) + list(root.glob("**/*provenance*.json"))
    add("provenance_present", bool(provenance), [str(p.relative_to(root)) for p in provenance[:5]], "medium")
    summary = {"path": str(root), "checks": checks,
               "failed": [c for c in checks if not c["ok"]],
               "score": round(sum(1 for c in checks if c["ok"]) / max(1, len(checks)), 3)}
    return _truncate(_json(summary))


def tool_provenance_check(args: dict) -> str:
    """Check Sigstore/cosign/slsa provenance for an artifact or OCI image."""
    artifact = str(args.get("artifact") or args.get("target") or "").strip()
    if not artifact:
        return "provenance_check: provide artifact=<path|image>"
    checks = {}
    if shutil.which("cosign"):
        if os.path.exists(artifact):
            cmd = ["cosign", "verify-blob", "--certificate-identity-regexp", ".*",
                   "--certificate-oidc-issuer-regexp", ".*", artifact]
        else:
            cmd = ["cosign", "verify", "--certificate-identity-regexp", ".*",
                   "--certificate-oidc-issuer-regexp", ".*", artifact]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        checks["cosign"] = {"rc": p.returncode, "output": (p.stdout + p.stderr)[-4000:]}
    else:
        checks["cosign"] = {"available": False, "hint": "install cosign to verify Sigstore signatures/attestations"}
    if os.path.exists(artifact):
        p = Path(artifact)
        data = p.read_bytes() if p.is_file() else b""
        checks["local"] = {"path": str(p), "sha256": hashlib.sha256(data).hexdigest() if data else "",
                           "intoto_sidecars": [str(x) for x in p.parent.glob(p.name + "*.intoto.jsonl")]}
    if shutil.which("slsa-verifier"):
        p = subprocess.run(["slsa-verifier", "verify-artifact", artifact,
                            "--provenance-path", str(Path(artifact).with_suffix(".intoto.jsonl"))],
                           capture_output=True, text=True, timeout=120)
        checks["slsa_verifier"] = {"rc": p.returncode, "output": (p.stdout + p.stderr)[-3000:]}
    else:
        checks["slsa_verifier"] = {"available": False, "hint": "install slsa-verifier for SLSA provenance verification"}
    return _truncate(_json({"artifact": artifact, "checks": checks}))


# --- bootstrap ----------------------------------------------------------------


def _owner_home() -> Path:
    try:
        import engagement
        return engagement.HOME
    except Exception:
        return Path.home()


def _owner_user() -> str:
    try:
        import engagement
        return engagement._owner_name()
    except Exception:
        return ""


def _user_systemctl(*args: str) -> subprocess.CompletedProcess:
    """Run systemctl --user as the seat owner when we are root."""
    cmd = ["systemctl", "--user"] + list(args)
    env = dict(os.environ)
    if os.geteuid() == 0:
        owner = _owner_user()
        if owner:
            try:
                import pwd
                pw = pwd.getpwnam(owner)
                env["XDG_RUNTIME_DIR"] = "/run/user/" + str(pw.pw_uid)
                env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/run/user/" + str(pw.pw_uid) + "/bus"
                cmd = ["runuser", "-u", owner, "--", "systemctl", "--user"] + list(args)
            except KeyError:
                pass
    return subprocess.run(cmd, capture_output=True, text=True, timeout=20, env=env)


def tool_runtime_bootstrap(args: dict) -> str:
    """Inspect and repair local runtime prerequisites.

    action=status (default): report missing pieces without changing anything.
    action=install: install pip-based tools, Playwright and start Commander.
    action=service: install/start the Commander user service.
    """
    action = str(args.get("action") or "status").strip().lower()
    dry = str(args.get("dry_run", "false")).lower() in ("1", "true", "yes")
    report = {"action": action, "steps": [], "owner_home": str(_owner_home())}
    def step(name, ok, detail=""):
        report["steps"].append({"name": name, "ok": bool(ok), "detail": detail})
    # Commander service
    unit = _owner_home() / ".config" / "systemd" / "user" / "sygnif-py-commander.service"
    if action in ("status", "service"):
        exists = unit.exists()
        active = False
        try:
            active = _user_systemctl("is-active", "sygnif-py-commander.service").stdout.strip() == "active"
        except Exception:
            pass
        step("commander_service", exists and active,
             f"unit={exists} active={active} path={unit}")
    # Pip-based tools in host and containers
    for target in ("host", "sygnif-kali", "sygnif-purple"):
        for pkg, binary in (("semgrep", "semgrep"), ("volatility3", "vol")):
            present = False
            if target == "host":
                present = bool(shutil.which(binary))
                if action == "install" and not present and not dry:
                    venv = _owner_home() / ".sygnif" / ("venv-" + pkg)
                    subprocess.run(["python3", "-m", "venv", str(venv)], capture_output=True, timeout=120)
                    subprocess.run([str(venv / "bin" / "pip"), "install", "-q", pkg],
                                   capture_output=True, timeout=300)
                    if (venv / "bin" / binary).exists():
                        present = True
            else:
                cmd = f"command -v {binary} >/dev/null 2>&1 && echo yes || echo no"
                try:
                    present = subprocess.run(["docker", "exec", target, "bash", "-lc", cmd],
                                             capture_output=True, text=True, timeout=15).stdout.strip() == "yes"
                except Exception:
                    present = False
                if action == "install" and not present and not dry:
                    install_cmd = (
                        f"python3 -m venv /opt/sygnif-{pkg} >/dev/null 2>&1 && "
                        f"/opt/sygnif-{pkg}/bin/pip install -q {pkg} && "
                        f"ln -sf /opt/sygnif-{pkg}/bin/{binary} /usr/local/bin/{binary}")
                    subprocess.run(["docker", "exec", target, "bash", "-lc", install_cmd],
                                   capture_output=True, timeout=600)
                    try:
                        present = subprocess.run(["docker", "exec", target, "bash", "-lc", cmd],
                                                 capture_output=True, text=True, timeout=15).stdout.strip() == "yes"
                    except Exception:
                        pass
            step(f"{pkg}:{target}", present, "installed" if present else "missing")
    # Playwright
    pwdir = Path(os.environ.get("SYGNIF_PY_BROWSER_DIR", str(_owner_home() / ".sygnif" / "browser")))
    pw_present = (pwdir / "node_modules" / "playwright").is_dir()
    if action == "install" and not pw_present and not dry:
        pwdir.mkdir(parents=True, exist_ok=True)
        if not (pwdir / "package.json").exists():
            subprocess.run(["npm", "init", "-y"], cwd=str(pwdir), capture_output=True, timeout=60)
        p = subprocess.run(["npm", "install", "playwright", "--no-audit", "--no-fund"],
                           cwd=str(pwdir), capture_output=True, text=True, timeout=300)
        pw_present = p.returncode == 0
    step("playwright", pw_present, str(pwdir))
    if action == "service":
        if not dry:
            unit.parent.mkdir(parents=True, exist_ok=True)
            if not unit.exists():
                unit.write_text("""[Unit]
Description=SYGNIF py Commander (localhost fs/exec)
After=network.target

[Service]
Type=simple
EnvironmentFile=%h/.sygnif/sygnif-py-commander.env
Environment=SYGNIF_PY_COMMANDER_BIND=127.0.0.1
Environment=SYGNIF_PY_COMMANDER_PORT=9110
WorkingDirectory=%h/sygnif/sygnif-py
ExecStart=/usr/bin/python3 %h/sygnif/sygnif-py/commander.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
""")
            _user_systemctl("daemon-reload")
            _user_systemctl("enable", "--now", "sygnif-py-commander.service")
            step("commander_service_started", True, str(unit))
    if action not in ("status", "install", "service"):
        return "runtime_bootstrap: action = status|install|service"
    return _truncate(_json(report))


DEEP_TOOL_DEFS = {
    "oauth_oidc_audit": (tool_oauth_oidc_audit,
        "OAuth/OIDC/SAML discovery and configuration audit for an authorized target: issuer metadata, PKCE, response types, JWKS, token endpoints and federation metadata.",
        {"target": "authorized issuer/base URL", "issuer": "optional explicit issuer", "save_evidence": "true|false", "timeout": "seconds"}, "api_identity", "api", "normal"),
    "api_fuzz": (tool_api_fuzz,
        "Stateful API fuzzing with malformed types, injection, traversal and oversized payloads. Baseline-diffs status, size and hashes; anomalies are leads for confirmation.",
        {"url": "authorized URL", "method": "GET|POST|PUT|PATCH|DELETE", "body": "request body or template", "path_params": "JSON object of path parameter values", "max_cases": "integer", "save_evidence": "true|false"}, "api_fuzzing", "api", "normal"),
    "race_test": (tool_race_test,
        "Bounded concurrent request test for race conditions in authorized one-time/atomic operations: coupons, votes, credits, invites, transfers and token consumption.",
        {"url": "authorized URL", "method": "POST|PUT|PATCH", "body": "request body", "count": "2..50", "save_evidence": "true|false"}, "api_race", "api", "normal"),
    "http_smuggling_check": (tool_http_smuggling_check,
        "Non-destructive CL.TE/TE.CL/TE.TE differential check against an authorized endpoint using benign markers; records timing/status, not other-user traffic.",
        {"url": "authorized URL", "save_evidence": "true|false", "timeout": "seconds"}, "http_desync", "web", "normal"),
    "graphql_audit": (tool_graphql_audit,
        "GraphQL audit for introspection, GET support, batching, aliases, depth/cost controls and auth-differential follow-up. Saves evidence.",
        {"url": "authorized GraphQL endpoint", "headers": "optional headers", "save_evidence": "true|false"}, "graphql_security", "api", "normal"),
    "ssrf_playbook": (tool_ssrf_playbook,
        "Deep SSRF knowledge base: primitives, metadata providers, parser differentials, redirect/DNS-rebinding workflow, validation standards and defenses.",
        {"section": "all|core|targets|workflow|validation|defenses", "topic": "optional keyword filter"}, "ssrf_knowledge", "web", "normal"),
    "ssrf_payloads": (tool_ssrf_payloads,
        "Generate a controlled SSRF payload matrix for an authorized sink: loopback variants, parser differentials, cloud metadata, schemes, internal services and callback variants.",
        {"target": "target host label", "host": "host", "port": "port", "path": "path", "callback": "optional controlled callback URL", "scheme": "http|https"}, "ssrf_workflow", "web", "normal"),
    "ssrf_workflow": (tool_ssrf_workflow,
        "Bounded SSRF workflow: discover likely URL parameters, validate with baseline/invalid/loopback/metadata probes, generate OOB blind tests, or produce an evidence checklist.",
        {"url": "authorized sink URL", "mode": "discover|validate|blind|report", "param": "URL parameter", "callback": "optional callback URL", "save_evidence": "true|false"}, "ssrf_workflow", "web", "normal"),
    "ci_pipeline": (tool_ci_pipeline,
        "List, show, write or verify CI-native security pipelines for GitHub Actions, GitLab and local scans: SAST, SCA, SBOM, IaC, container and provenance.",
        {"action": "list|show|write|verify", "name": "github-security|gitlab-security|containerfile-scan", "path": "file for verify"}, "ci_cd", "devsecops", "normal"),
    "supply_chain_audit": (tool_supply_chain_audit,
        "Audit a project tree for lockfiles, SBOM/VEX, secret files, unpinned GitHub Actions, Dockerfile hygiene and provenance artifacts.",
        {"path": "project tree"}, "supply_chain", "devsecops", "normal"),
    "provenance_check": (tool_provenance_check,
        "Check Sigstore/cosign signatures and SLSA provenance for a local artifact or OCI image, with SHA-256 and sidecar discovery.",
        {"artifact": "path or OCI image"}, "provenance", "devsecops", "normal"),
    "runtime_bootstrap": (tool_runtime_bootstrap,
        "Inspect/repair runtime prerequisites: Commander service, Semgrep, Volatility, Playwright and container tools. action=status|install|service.",
        {"action": "status|install|service", "dry_run": "true|false"}, "runtime_ops", "core", "normal"),
}
