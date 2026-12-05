#!/usr/bin/env python3
"""Playwright-backed browser workflows for SYGNIF py.

The browser tool gets a real DOM/JS/session layer: navigation, click/type/select,
waits, script evaluation, screenshots, PDF, HAR capture, localStorage/cookies,
multi-step flows, and accessibility snapshots.  It uses the operator's
Chromium/Chrome executable and the local playwright package when available.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid

import engagement

WORKSPACE = engagement.WORKSPACE
EVIDENCE_DIR = WORKSPACE / "evidence"
BROWSER_DIR = Path(os.environ.get("SYGNIF_PY_BROWSER_DIR", str(engagement.HOME / ".sygnif" / "browser")))


def _json(data) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def _target_guard(args: dict, *targets: str) -> str:
    task = engagement.active_task(require_active=False)
    for target in targets:
        if not target:
            continue
        d = engagement.target_decision(task, target)
        if not d.get("allowed"):
            return engagement.denial_text(d)
    return ""


def _find_node() -> str:
    return shutil.which("node") or ""


def _find_playwright_dir() -> Path | None:
    candidates = [
        Path(os.environ.get("SYGNIF_PY_PLAYWRIGHT_DIR", "")),
        BROWSER_DIR,
        Path.home() / ".sygnif" / "browser",
        Path("/home/g2thek/.sygnif/browser"),
        Path(__file__).resolve().parent / "browser",
    ]
    for p in candidates:
        if p and (p / "node_modules" / "playwright").is_dir():
            return p
    return None


def _find_chrome() -> str:
    for name in ("chromium", "chromium-browser", "google-chrome", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    return ""


def _run_node(script: str, payload: dict, timeout: int = 90) -> dict:
    node = _find_node()
    pwdir = _find_playwright_dir()
    if not node:
        return {"ok": False, "error": "node is not installed"}
    if not pwdir:
        return {"ok": False, "error": "playwright is not installed; run: sygnif browser-setup"}
    pdir = pwdir / ".pw-run"
    pdir.mkdir(parents=True, exist_ok=True)
    sp = pdir / (uuid.uuid4().hex + ".cjs")
    sp.write_text(script)
    env = dict(os.environ)
    env["PW_PAYLOAD"] = json.dumps(payload)
    env["NODE_PATH"] = str(pwdir / "node_modules")
    try:
        p = subprocess.run([node, str(sp)], capture_output=True, text=True,
                           timeout=timeout, env=env, cwd=str(pwdir))
        out = (p.stdout or "").strip()
        if not out:
            return {"ok": False, "error": (p.stderr or "no output")[-2000:], "rc": p.returncode}
        try:
            data = json.loads(out.splitlines()[-1])
        except ValueError:
            return {"ok": False, "error": "non-JSON browser output", "raw": out[-4000:],
                    "stderr": (p.stderr or "")[-2000:], "rc": p.returncode}
        if p.returncode != 0 and data.get("ok") is not False:
            data["ok"] = False
            data["stderr"] = (p.stderr or "")[-2000:]
        return data
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"browser workflow timed out after {timeout}s"}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    finally:
        try:
            sp.unlink()
        except OSError:
            pass


PLAYWRIGHT_SCRIPT = r"""
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const payload = JSON.parse(process.env.PW_PAYLOAD || '{}');
const chrome = payload.chrome || undefined;
const headless = payload.headless !== false;
const timeout = (payload.timeout || 45) * 1000;
const outDir = payload.out_dir || '.';
const profile = payload.profile || '';
const actions = payload.actions || [];
const result = {ok: true, steps: [], console: [], errors: [], requests: [], responses: []};
function safe(s, n=4000) { s = String(s == null ? '' : s); return s.length > n ? s.slice(0,n) + '...[truncated]' : s; }
(async () => {
  let browser, context;
  const contextOptions = {
    headless, executablePath: chrome, timeout,
    viewport: {width: payload.width || 1440, height: payload.height || 1000},
    ignoreHTTPSErrors: !!payload.insecure,
  };
  if (payload.har_path) {
    contextOptions.recordHar = {path: payload.har_path, content: payload.har_content || 'embed'};
  }
  if (profile) {
    context = await chromium.launchPersistentContext(profile, contextOptions);
    browser = context.browser();
  } else {
    browser = await chromium.launch({headless, executablePath: chrome, timeout});
    context = await browser.newContext(contextOptions);
  }
  const page = context.pages()[0] || await context.newPage();
  page.on('console', msg => { if (result.console.length < 200) result.console.push({type: msg.type(), text: safe(msg.text(), 1000)}); });
  page.on('pageerror', err => { if (result.errors.length < 100) result.errors.push(safe(err.message, 1000)); });
  page.on('request', req => { if (result.requests.length < 500) result.requests.push({method: req.method(), url: req.url(), resource_type: req.resourceType()}); });
  page.on('response', resp => { if (result.responses.length < 500) result.responses.push({status: resp.status(), url: resp.url()}); });
  async function snap(label) {
    const item = {label, url: page.url(), title: await page.title().catch(() => '')};
    if (payload.snapshot !== false) {
      item.text = safe(await page.locator('body').innerText({timeout: 5000}).catch(() => ''), 8000);
    }
    if (payload.accessibility !== false) {
      try { item.accessibility = await page.accessibility.snapshot({interestingOnly: true}); } catch(e) { item.accessibility_error = safe(e.message); }
    }
    result.steps.push(item);
  }
  try {
    if (payload.url) {
      await page.goto(payload.url, {waitUntil: payload.wait_until || 'domcontentloaded', timeout});
      await snap('navigate');
    }
    for (const a of actions) {
      const op = String(a.op || a.action || '').toLowerCase();
      if (op === 'goto') { await page.goto(a.url, {waitUntil: a.wait_until || 'domcontentloaded', timeout: a.timeout || timeout}); }
      else if (op === 'click') { await page.locator(a.selector).click({timeout: a.timeout || timeout}); }
      else if (op === 'dblclick') { await page.locator(a.selector).dblclick({timeout: a.timeout || timeout}); }
      else if (op === 'fill' || op === 'type') { await page.locator(a.selector).fill(String(a.value == null ? '' : a.value), {timeout: a.timeout || timeout}); }
      else if (op === 'press') { await page.locator(a.selector || 'body').press(a.key, {timeout: a.timeout || timeout}); }
      else if (op === 'select') { await page.locator(a.selector).selectOption(a.value, {timeout: a.timeout || timeout}); }
      else if (op === 'check') { await page.locator(a.selector).check({timeout: a.timeout || timeout}); }
      else if (op === 'uncheck') { await page.locator(a.selector).uncheck({timeout: a.timeout || timeout}); }
      else if (op === 'hover') { await page.locator(a.selector).hover({timeout: a.timeout || timeout}); }
      else if (op === 'wait') { await page.waitForTimeout(a.ms || 1000); }
      else if (op === 'wait_for_selector') { await page.locator(a.selector).waitFor({state: a.state || 'visible', timeout: a.timeout || timeout}); }
      else if (op === 'wait_for_url') { await page.waitForURL(a.url, {timeout: a.timeout || timeout}); }
      else if (op === 'wait_for_load') { await page.waitForLoadState(a.state || 'networkidle', {timeout: a.timeout || timeout}); }
      else if (op === 'eval') {
        const value = await page.evaluate(a.expression || 'undefined');
        result.steps.push({label: 'eval', value: JSON.parse(JSON.stringify(value === undefined ? null : value))});
      }
      else if (op === 'screenshot') {
        const file = a.path || path.join(outDir, 'pw-' + Date.now() + '.png');
        await page.screenshot({path: file, fullPage: a.full_page !== false});
        result.steps.push({label: 'screenshot', file});
      } else if (op === 'pdf') {
        const file = a.path || path.join(outDir, 'pw-' + Date.now() + '.pdf');
        await page.pdf({path: file, printBackground: true});
        result.steps.push({label: 'pdf', file});
      } else if (op === 'upload') {
        await page.locator(a.selector).setInputFiles(a.files);
      } else if (op === 'keyboard') {
        await page.keyboard.press(a.key);
      } else if (op === 'scroll') {
        await page.evaluate((y) => window.scrollTo(0, y), a.y || 0);
      } else {
        throw new Error('unknown browser action: ' + op);
      }
      if (a.snapshot !== false && op !== 'eval' && op !== 'screenshot' && op !== 'pdf') await snap(op);
    }
    if (payload.final_screenshot) {
      const file = payload.final_screenshot;
      await page.screenshot({path: file, fullPage: payload.full_page !== false});
      result.screenshot = file;
    }
    if (payload.final_html) {
      const file = payload.final_html;
      fs.writeFileSync(file, await page.content());
      result.html = file;
    }
    if (payload.har_path) {
      result.har = payload.har_path;
    }
    result.final_url = page.url();
    result.title = await page.title().catch(() => '');
    result.cookies = await context.cookies();
    result.local_storage = await page.evaluate(() => {
      const out = {};
      try { for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); out[k] = localStorage.getItem(k); } } catch(e) {}
      return out;
    });
  } catch (e) {
    result.ok = false;
    result.error = safe(e.message, 3000);
    result.final_url = page.url();
  } finally {
    if (context) await context.close().catch(() => {});
    if (browser) await browser.close().catch(() => {});
  }
  console.log(JSON.stringify(result));
})();
"""


def tool_browser_flow(args: dict) -> str:
    """Run a multi-step Playwright browser workflow on an authorized URL.

    actions is a JSON list of operations: goto, click, fill, press, select,
    check, uncheck, hover, wait, wait_for_selector, wait_for_url,
    wait_for_load, eval, screenshot, pdf, upload, keyboard, scroll.
    """
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        task = engagement.active_task(require_active=False) or {}
        for t in task.get("targets") or []:
            if str(t).startswith("http"):
                url = t
                break
    if not url:
        return "browser_flow: provide url="
    g = _target_guard(args, url)
    if g:
        return g
    actions = args.get("actions") or []
    if isinstance(actions, str):
        try:
            actions = json.loads(actions)
        except ValueError:
            return "browser_flow: actions must be a JSON list"
    if not isinstance(actions, list):
        return "browser_flow: actions must be a list"
    out_dir = Path(str(args.get("output_dir") or (EVIDENCE_DIR / "browser")))
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "url": url,
        "actions": actions,
        "chrome": _find_chrome(),
        "headless": str(args.get("headless", "true")).lower() not in ("0", "false", "no"),
        "timeout": int(args.get("timeout", 45) or 45),
        "out_dir": str(out_dir),
        "profile": str(args.get("profile") or ""),
        "width": int(args.get("width", 1440) or 1440),
        "height": int(args.get("height", 1000) or 1000),
        "snapshot": str(args.get("snapshot", "true")).lower() not in ("0", "false", "no"),
        "accessibility": str(args.get("accessibility", "true")).lower() not in ("0", "false", "no"),
        "final_screenshot": str(args.get("screenshot") or ""),
        "final_html": str(args.get("html") or ""),
        "full_page": str(args.get("full_page", "true")).lower() not in ("0", "false", "no"),
        "insecure": str(args.get("insecure", "false")).lower() in ("1", "true", "yes"),
        "har_path": str(args.get("har_path") or ""),
        "har_content": str(args.get("har_content") or "embed"),
    }
    result = _run_node(PLAYWRIGHT_SCRIPT, payload, int(args.get("timeout", 90) or 90) + 15)
    result["playwright_dir"] = str(_find_playwright_dir() or "")
    result["chrome"] = payload["chrome"]
    if str(args.get("save_evidence", "true")).lower() in ("1", "true", "yes"):
        eid = "ev-" + _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        rec = {"id": eid, "ts_utc": engagement.now_iso(), "title": "browser_flow",
               "target": url, "data": result,
               "task_id": (engagement.active_task(require_active=False) or {}).get("id", "")}
        path = EVIDENCE_DIR / (eid + ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_json(rec))
        result["evidence_id"] = eid
    return _truncate(_json(result))


def tool_browser_setup(args: dict) -> str:
    """Install the local Playwright runtime and Chromium into ~/.sygnif/browser."""
    if not shutil.which("node") or not shutil.which("npm"):
        return "browser_setup: node and npm are required"
    BROWSER_DIR.mkdir(parents=True, exist_ok=True)
    pkg = BROWSER_DIR / "package.json"
    if not pkg.exists():
        subprocess.run(["npm", "init", "-y"], cwd=str(BROWSER_DIR), capture_output=True, timeout=60)
    p = subprocess.run(["npm", "install", "playwright", "--no-audit", "--no-fund"],
                       cwd=str(BROWSER_DIR), capture_output=True, text=True, timeout=300)
    if p.returncode:
        return "browser_setup: npm install failed:\n" + (p.stdout + p.stderr)[-3000:]
    if str(args.get("install_browser", "true")).lower() in ("1", "true", "yes"):
        q = subprocess.run(["npx", "playwright", "install", "chromium"],
                           cwd=str(BROWSER_DIR), capture_output=True, text=True, timeout=600)
        return _json({"npm": "ok", "browser_install_rc": q.returncode,
                      "log": (q.stdout + q.stderr)[-3000:], "dir": str(BROWSER_DIR)})
    return _json({"npm": "ok", "dir": str(BROWSER_DIR), "note": "run with install_browser=true to download Chromium"})


def _truncate(text: str, limit: int = 14000) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[:limit] + f"\n[... truncated at {limit} chars ...]"

