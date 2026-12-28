#!/usr/bin/env python3
"""
Denwix 1fichier key-bot.

Runs on GitHub Actions (never on anyone's PC). Each run:
  1. Asks paste.denwix.com which 1fichier accounts have a DEAD API key
     (a transient DNS / network blip is not "dead", so those are skipped).
  2. For every dead account that has a saved password, signs in to 1fichier
     with e-mail + password, makes a FRESH API key from the account console
     (the site's own "reset key" action), and swaps it into the paste panel.
  3. Reports every result to Telegram.

No secret is ever printed. The API key and the password stay out of the logs.

1fichier gives no API to mint a key, so this drives the website exactly the
way the browser does: POST /login.pl, then POST /console/params.pl api=1 with
the single-use "Token" scraped from the page. api=1 toggles the key off, a
second api=1 makes a new one and returns it inside <pre id="my_apk">.

Environment:
  FADMIN_URL      default https://paste.denwix.com/?api=fadmin
  FADMIN_SECRET   64-hex shared secret (= paste data/.f1admin.php)   [required]
  TG_BOT_TOKEN    Telegram bot token                                 [optional]
  TG_CHAT_ID      Telegram chat id to notify                         [optional]
  MAX_ACCOUNTS    most accounts to fix in one run (default 8)
"""
import hashlib
import hmac
import json
import os
import re
import sys
import time

import requests

FADMIN_URL = os.environ.get("FADMIN_URL", "https://paste.denwix.com/?api=fadmin").strip()
SECRET = os.environ.get("FADMIN_SECRET", "").strip()
TG_TOKEN = os.environ.get("TG_BOT_TOKEN", "").strip()
TG_CHAT = os.environ.get("TG_CHAT_ID", "").strip()
MAX_ACCOUNTS = int(os.environ.get("MAX_ACCOUNTS", "8") or "8")

LOGIN = "https://1fichier.com/login.pl?lg=en"
PARAMS = "https://1fichier.com/console/params.pl?lg=en"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

VALIDKEY = re.compile(r"^[A-Za-z0-9=_.-]{16,128}$")
TOKEN_RE = re.compile(r"""setRequestHeader\(\s*["']Token["']\s*,\s*["']([^"']+)["']""")
KEY_RE = re.compile(r'id="my_apk">\s*([A-Za-z0-9=_.\-]{16,128})\s*</pre>')

TIMEOUT = 40


def _session():
    """A requests session that looks like a consented browser (show_cm=no is
    the cookie 1fichier sets once the cookie banner is dismissed; without it
    the site swallows the sign-in and returns the home page)."""
    s = requests.Session()
    s.headers["User-Agent"] = UA
    s.cookies.set("show_cm", "no", domain=".1fichier.com")
    return s


def _form(email, password):
    return {"mail": email, "pass": password, "lt": "on", "valider": "Sign in"}


def _loginhdr():
    return {"Referer": LOGIN, "Origin": "https://1fichier.com"}


# --------------------------------------------------------------- paste site

def fadmin(body):
    """One signed call to the paste admin API. Returns the parsed JSON dict.
    Retries a few times on a transient edge block (Cloudflare Shield can 403/429
    an IP after bursts); each try is freshly timestamped + signed."""
    last = None
    for attempt in range(4):
        raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ts = str(int(time.time()))
        sig = hmac.new(SECRET.encode("utf-8"), ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
        r = requests.post(
            FADMIN_URL, data=raw, timeout=TIMEOUT,
            headers={"Content-Type": "application/json", "X-Ts": ts, "X-Sig": sig, "User-Agent": "denwix-keybot"},
        )
        if r.status_code in (403, 429, 502, 503) and attempt < 3:
            last = r.status_code
            time.sleep(15 * (attempt + 1))
            continue
        r.raise_for_status()
        return r.json()
    raise requests.HTTPError("fadmin blocked (last=%s)" % last)


# --------------------------------------------------------------- telegram

def tg(text):
    if not (TG_TOKEN and TG_CHAT):
        return
    try:
        requests.post(
            "https://api.telegram.org/bot%s/sendMessage" % TG_TOKEN,
            data={"chat_id": TG_CHAT, "text": text, "disable_web_page_preview": "true"},
            timeout=20,
        )
    except Exception:
        pass


# --------------------------------------------------------------- 1fichier

def _toggle(s):
    """GET a fresh single-use Token, then POST api=1. Returns the JSON dict or None."""
    try:
        html = s.get(PARAMS, timeout=TIMEOUT).text
    except Exception as e:
        return {"_err": "get_params:%s" % type(e).__name__}
    m = TOKEN_RE.search(html)
    if not m:
        # Not on the console page -> almost always a failed / expired sign-in.
        return {"_err": "no_token"}
    token = m.group(1)
    try:
        r = s.post(
            PARAMS, data={"api": "1"}, timeout=TIMEOUT,
            headers={
                "Token": token,
                "X-Requested-With": "XMLHttpRequest",
                "Accept": "application/json, text/javascript, */*; q=0.01",
                "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                "Referer": PARAMS,
            },
        )
        return r.json()
    except Exception as e:
        return {"_err": "post_api:%s" % type(e).__name__}


def check_login(email, password):
    """Safe test: sign in and reach the console, but NEVER touch the key.
    Returns (True, note) if the datacenter IP can log in, else (False, reason)."""
    s = _session()
    try:
        s.get(LOGIN, timeout=TIMEOUT)  # init cookies / consent first
        lr = s.post(LOGIN, data=_form(email, password), headers=_loginhdr(), timeout=TIMEOUT)
        ltxt = lr.text
        html = s.get(PARAMS, timeout=TIMEOUT).text
    except Exception as e:
        return False, "network:%s" % type(e).__name__
    if "Logout" in html or "logout.pl" in html.lower():
        if not TOKEN_RE.search(html):
            return False, "logged_in_no_console_token"
        return True, ("key on" if "Disable API access" in html else "key off")
    why = _classify_login(ltxt, html)
    if why:
        return False, why
    # Unknown: surface a short, secret-free marker of what came back.
    snippet = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", ltxt))[:160]
    return False, "login_failed (status=%s; %s)" % (lr.status_code, snippet)


def _classify_login(ltxt, html):
    """Name a sign-in failure from the pages 1fichier returned, or None if the
    cause is not clear. Shared by the safe probe and the real key regen so the
    panel shows the same 'Wrong password' / '2FA' / block reason either way."""
    low = (ltxt + " " + html).lower()
    for pat, why in (
        (r"attention required|cloudflare|cf-chl|just a moment", "cloudflare_block"),
        (r"your (e-?mail|login) .{0,20}(password).{0,20}(incorrect|wrong)|incorrect|invalid password|identifiants", "bad_password"),
        (r"2fa|two-factor|authentication code|double authentification", "needs_2fa"),
        (r"captcha", "captcha"),
        (r"limit access|restricted|by ip|by country|not allowed|blocked", "ip_or_country_block"),
    ):
        if re.search(pat, low):
            return why
    return None


def regen_key(email, password):
    """Sign in and return (new_key, None) or (None, reason). Never logs secrets."""
    s = _session()
    try:
        s.get(LOGIN, timeout=TIMEOUT)
        ltxt = s.post(LOGIN, data=_form(email, password), headers=_loginhdr(), timeout=TIMEOUT).text
    except Exception as e:
        return None, "login_error:%s" % type(e).__name__

    # Confirm the session is really signed in (the console carries a Logout link;
    # a wrong password or a 2FA prompt lands on a page without one).
    try:
        chk = s.get(PARAMS, timeout=TIMEOUT).text
    except Exception as e:
        return None, "check_error:%s" % type(e).__name__
    if "Logout" not in chk and "logout.pl" not in chk.lower():
        # Give the exact cause so the panel can show "Wrong password" etc.
        return None, (_classify_login(ltxt, chk) or "login_failed")

    # api=1 toggles: if the key is on it turns off, a second call makes a new
    # one and shows it. At most three tries (fresh Token each time).
    for _ in range(3):
        j = _toggle(s)
        if j.get("_err"):
            if j["_err"] == "no_token":
                return None, "lost_session"
            continue
        data = str(j.get("data", ""))
        m = KEY_RE.search(data)
        if m:
            key = m.group(1)
            return (key, None) if VALIDKEY.match(key) else (None, "bad_key_format")
        if "Security checks failed" in data:
            continue  # stale token; next loop fetches a fresh one
        # Otherwise the key was just turned OFF ("API Removed"); loop again to
        # fetch a new Token and generate the fresh key.
    return None, "no_key_returned"


def _flag_reason(reason):
    """Map a login failure to a short code the panel understands, but ONLY for
    problems the owner can act on (a wrong password, 2FA, a captcha). Transient
    or IP-side failures return None so we never cry 'wrong password' falsely."""
    r = (reason or "").strip().lower()
    for code in ("bad_password", "needs_2fa", "captcha"):
        if r.startswith(code):
            return code
    return None


def report_auth(rows):
    """Tell the panel how sign-in went per account: [{email, ok, reason}]."""
    rows = [x for x in rows if x.get("email")]
    if not rows:
        return
    try:
        fadmin({"a": "authstat", "rows": rows})
    except Exception as e:
        print("authstat failed:", type(e).__name__, e, file=sys.stderr)


# --------------------------------------------------------------- main

def main():
    if not SECRET:
        print("FADMIN_SECRET missing", file=sys.stderr)
        return 2
    try:
        data = fadmin({"a": "list"})
    except Exception as e:
        # Transient edge block: stay quiet, the next scheduled run retries.
        print("list failed (transient, will retry next run):", type(e).__name__, e, file=sys.stderr)
        return 0

    accounts = data.get("accounts") or []

    # CHECK=email1,email2 : safe login-only probe (no key change) to prove the
    # datacenter IP can sign in to 1fichier. Reports and returns.
    check = {x.strip().lower() for x in os.environ.get("CHECK", "").split(",") if x.strip()}
    if check:
        by = {(a.get("email") or "").strip().lower(): a for a in accounts}
        if check & {"all", "*"}:
            todo = [a for a in accounts if (a.get("email") or "").strip()]
        else:
            todo = [by.get(em, {"email": em, "_missing": True}) for em in check]
        out = []
        auth_rows = []
        for a in todo:
            if a.get("_missing"):
                out.append("  \u2022 %s \u2014 not in panel" % a["email"])
                continue
            if not (a.get("pw") or ""):
                out.append("  \u2022 %s \u2014 no password saved" % a["email"])
                continue
            ok, note = check_login(a["email"], a["pw"])
            print("CHECK %s -> %s %s (pwlen=%d)" % (a["email"], ok, note, len(a["pw"])))
            tail = "" if ok else " [saved password length: %d]" % len(a["pw"])
            out.append("  %s %s \u2014 %s%s" % ("\u2705" if ok else "\u26a0\ufe0f", a["email"], "login OK, " + note if ok else note, tail))
            if ok:
                auth_rows.append({"email": a["email"], "ok": True})
            else:
                fr = _flag_reason(note)
                if fr:
                    auth_rows.append({"email": a["email"], "ok": False, "reason": fr})
            time.sleep(2)
        report_auth(auth_rows)  # so the panel shows "Wrong password" etc.
        tg("Denwix key-bot login test\n" + "\n".join(out))
        return 0

    # Accounts the server says need a fresh key: dead keys, brand-new accounts
    # with only an e-mail + password (st 'nokey'), and CDN-off accounts (a new
    # key clears CDN-off on the owner's accounts; the server caps the retries).
    # Fall back to st for an older server that does not send 'needkey'.
    need = [a for a in accounts
            if (a.get("needkey") or a.get("st") in ("dead", "nokey"))
            and (a.get("email") or "").strip()]
    # FORCE=email1,email2 regenerates those accounts even if not due (a safe
    # "rotate / test this account now"); handy to prove the bot end to end.
    force = {x.strip().lower() for x in os.environ.get("FORCE", "").split(",") if x.strip()}
    forced = [a for a in accounts
              if (a.get("email") or "").strip().lower() in force and a not in need]
    targets = need + forced
    print("accounts=%d need=%d forced=%d" % (len(accounts), len(need), len(forced)))
    if not targets:
        return 0

    fixed = []
    failed = []
    skipped = []
    paused = []
    auth_rows = []
    for a in targets[:MAX_ACCOUNTS]:
        email = a["email"].strip()
        pw = a.get("pw") or ""
        if not pw:
            skipped.append(email)
            print("SKIP (no password):", email)
            continue
        # Respect a cooldown from earlier login failures so we never hammer
        # 1fichier into banning the account or IP. FORCE bypasses it on purpose.
        cool = int(a.get("cool") or 0)
        if cool > 0 and email.lower() not in force:
            paused.append((email, cool))
            print("PAUSED (cooldown %ds):" % cool, email)
            continue
        print("FIX:", email)
        key, reason = regen_key(email, pw)
        if not key:
            failed.append((email, reason))
            print("  FAIL:", reason)
            fr = _flag_reason(reason)
            if fr:
                auth_rows.append({"email": email, "ok": False, "reason": fr})
            time.sleep(4)
            continue
        try:
            res = fadmin({"a": "setkey", "email": email, "key": key})
            ok = (res.get("res") or {}).get("set") == 1
        except Exception as e:
            ok = False
            reason = "setkey_error:%s" % type(e).__name__
        if ok:
            fixed.append(email)
            auth_rows.append({"email": email, "ok": True})  # login worked: clear any flag
            print("  OK: key replaced")
        else:
            failed.append((email, reason if not key else "setkey_rejected"))
            print("  FAIL: setkey rejected")
        time.sleep(4)

    report_auth(auth_rows)

    # ---- report
    lines = []
    if fixed:
        lines.append("\u2705 Fixed %d 1fichier account(s):" % len(fixed))
        lines += ["  \u2022 %s" % e for e in fixed]
    if failed:
        lines.append("\u26a0\ufe0f Could not fix %d:" % len(failed))
        for e, r in failed:
            hint = {
                "login_failed": "wrong password or account closed",
                "needs_2fa": "turn 2FA off for this account",
                "no_key_returned": "console did not return a key",
                "lost_session": "sign-in did not stick",
            }.get(r, r)
            lines.append("  \u2022 %s (%s)" % (e, hint))
    if paused:
        lines.append("\u23f3 %d account(s) cooling down after a failed sign-in (retried later):" % len(paused))
        lines += ["  \u2022 %s (~%d min left)" % (e, max(1, c // 60)) for e, c in paused]
    if skipped:
        lines.append("\u2139\ufe0f %d dead account(s) have no saved password \u2014 add it in the panel:" % len(skipped))
        lines += ["  \u2022 %s" % e for e in skipped]
    if lines:
        tg("Denwix 1fichier key-bot\n" + "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
