"""sosmed-dashboard — Weekly Matrix & Performance Summary (native, read-only).

Sumber data: SQLite app Sosmed existing (`sosmedtracker/tracker.db`, tabel `stores`,
`daily_tracking`, `weekly_tracking`). Membaca saja, tidak menulis.
Dilayani di control.mataharijakarta.cloud/sosmed (portal proxy, APP_BASE=/sosmed).
Login: token SSO portal (`/sosmed/sso`) atau NIK+PIN (`/sosmed/login`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENV_FILE = ROOT / ".env"
SECRET_FILE = ROOT / ".secret"
COOKIE = "sd_session"
import mds_sso as mds  # FEAT-025: kuki sesi bersama lintas subdomain
SESSION_TTL = 8 * 3600
MAX_FAILS, FAIL_WINDOW, MAX_BODY = 5, 600, 4096
JKT = timezone(timedelta(hours=7))

WEEKS_SHOWN = 6


def load_env(path: Path = ENV_FILE) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        if key.strip() and key.strip() not in os.environ:
            os.environ[key.strip()] = val.strip().strip('"').strip("'")


def secret_key() -> bytes:
    if SECRET_FILE.exists():
        data = SECRET_FILE.read_bytes().strip()
        if len(data) >= 32:
            return data
    key = secrets.token_hex(32).encode()
    SECRET_FILE.write_bytes(key)
    return key


load_env()
BASE = (os.environ.get("APP_BASE") or "").rstrip("/")
PORTAL_CHANGE = os.environ.get(
    "PORTAL_CHANGE_URL", "https://control.mataharijakarta.cloud/change-password")
HOST = os.environ.get("SD_HOST", "127.0.0.1")
PORT = int(os.environ.get("SD_PORT", "8097"))
DB_FILE = os.environ.get("SD_DB") or str(Path(os.environ.get("SD_SOSMED_DIR", r"C:\Users\zakyq\Documents\Default Project\sosmedtracker")) / "tracker.db")
SECRET = secret_key()
SB_URL = (os.environ.get("LOC_SB_URL") or "").rstrip("/")
SB_KEY = os.environ.get("LOC_SB_KEY") or ""


def sso_secret() -> bytes:
    value = os.environ.get("SSO_SECRET") or ""
    if len(value) < 32:
        raise RuntimeError("SSO_SECRET belum diset")
    return value.encode()


# ---------------------------------------------------------------- session/auth
def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(txt: str) -> bytes:
    return base64.urlsafe_b64decode(txt + "=" * (-len(txt) % 4))


def sign_session(user: dict) -> str:
    payload = dict(user, exp=int(time.time()) + SESSION_TTL)
    body = _b64e(json.dumps(payload, separators=(",", ":")).encode())
    return f"{body}.{hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()}"


def verify_session(token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    body, _, mac = token.rpartition(".")
    if not hmac.compare_digest(mac, hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()):
        return None
    try:
        payload = json.loads(_b64d(body))
    except Exception:
        return None
    return payload if isinstance(payload, dict) and int(payload.get("exp", 0)) >= time.time() else None


def read_sso(token: str) -> dict | None:
    if not token or "." not in token:
        return None
    body, _, sig = token.rpartition(".")
    if not hmac.compare_digest(sig, hmac.new(sso_secret(), body.encode(), hashlib.sha256).hexdigest()):
        return None
    try:
        data = json.loads(_b64d(body))
    except Exception:
        return None
    if not isinstance(data, dict) or float(data.get("exp", 0)) < time.time():
        return None
    return data if str(data.get("nik") or "").strip() else None


_FAILS: dict[str, list[float]] = {}
_LOCK = threading.Lock()


def too_many(nik: str) -> bool:
    now = time.time()
    with _LOCK:
        hits = [t for t in _FAILS.get(nik, []) if now - t < FAIL_WINDOW]
        _FAILS[nik] = hits
        return len(hits) >= MAX_FAILS


def record_fail(nik: str) -> None:
    with _LOCK:
        _FAILS.setdefault(nik, []).append(time.time())


def sb_get(table: str, params: dict) -> list:
    url = f"{SB_URL}/rest/v1/{table}?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={
        "apikey": SB_KEY, "Authorization": f"Bearer {SB_KEY}", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8", "replace") or "[]")


def profile_for_nik(nik: str) -> dict | None:
    rows = sb_get("core_employee_master", {
        "select": "ID,Name,ROLE,Store_Code", "ID": f"ilike.{nik.strip().upper()}",
        "is_active": "eq.true", "limit": "1"})
    if not rows:
        return None
    r = rows[0]
    return {"nik": str(r.get("ID") or ""), "name": str(r.get("Name") or ""),
            "role": str(r.get("ROLE") or "").upper(), "store": str(r.get("Store_Code") or "")}


def verify_pin(nik: str, pin: str) -> tuple[dict | None, str]:
    nik = " ".join(nik.split()).upper()
    pin = pin.strip()
    if not nik or not pin:
        return None, "NIK dan PIN wajib diisi."
    if too_many(nik):
        return None, "Terlalu banyak percobaan. Tunggu beberapa menit."
    rows = sb_get("core_employee_master", {
        "select": "ID,Name,ROLE,Store_Code,Password,is_active",
        "ID": f"ilike.{nik}", "is_active": "eq.true", "limit": "1"})
    if not rows:
        record_fail(nik)
        return None, "NIK tidak terdaftar atau tidak aktif."
    stored = str(rows[0].get("Password") or "")
    digest = hashlib.sha256(pin.encode()).hexdigest()
    if not stored or not (hmac.compare_digest(stored, pin) or hmac.compare_digest(stored.lower(), digest)):
        record_fail(nik)
        return None, "PIN salah."
    with _LOCK:
        _FAILS.pop(nik, None)
    r = rows[0]
    return {"nik": str(r.get("ID") or ""), "name": str(r.get("Name") or ""),
            "role": str(r.get("ROLE") or "").upper(), "store": str(r.get("Store_Code") or "")}, ""


# ------------------------------------------------------------------------- data
def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def load_data() -> dict:
    with db() as c:
        # samakan definisi dengan app asli: follower/post terakhir per (store, platform, username)
        stores = [dict(r) for r in c.execute(
            """
            select s.store_code, s.store_name, s.platform, s.username, s.status,
                   d.followers as latest_followers, d.posts as latest_posts,
                   d.daily_followers_gain as latest_gain, d.log_date as latest_date
            from stores s
            left join (
                select store_code, platform, username, followers, posts, daily_followers_gain, log_date,
                       row_number() over(partition by store_code, lower(platform), lower(username)
                                         order by id desc) as rn
                from daily_tracking
            ) d on s.store_code = d.store_code and lower(s.platform) = lower(d.platform)
               and lower(s.username) = lower(d.username) and d.rn = 1
            where (s.status is null or lower(s.status) not in ('inactive','deleted'))
            """
        )]
        weekly = [dict(r) for r in c.execute(
            "select week_number, year, store_code, username, start_followers, end_followers, "
            "weekly_followers_gain, start_posts, end_posts, weekly_posts_gain from weekly_tracking")]
        daily = [dict(r) for r in c.execute(
            "select log_date, store_code, platform, username, followers, posts, "
            "daily_followers_gain, daily_posts_gain from daily_tracking order by log_date")]
    return {"stores": stores, "weekly": weekly, "daily": daily}


def num(v) -> float:
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def week_key(w: dict) -> tuple[int, int]:
    """week_number di DB berupa string 'W49' (bukan angka)."""
    raw = str(w.get("week_number") or "").strip().upper().lstrip("W")
    digits = "".join(ch for ch in raw if ch.isdigit())
    return (int(num(w.get("year"))), int(digits) if digits else 0)


def build_view(profile: dict, data: dict, qs: dict) -> dict:
    one = lambda k, d="": (qs.get(k) or [d])[0]
    platform = one("platform", "ALL").upper()          # ALL | INSTAGRAM | TIKTOK
    metric = one("metric", "GAIN").upper()              # FOLLOWER | POST | TOTAL | GAIN
    view = "FLAT" if one("view").upper() == "FLAT" else "TREE"
    rng = "D7" if one("rng").upper() == "D7" else "WEEK"
    store_filter = one("store", "ALL")

    stores = data["stores"]
    codes = sorted({str(s.get("store_code") or "").strip() for s in stores if str(s.get("store_code") or "").strip()})
    role = profile.get("role") or ""
    allowed = codes if (role in ("RM", "ADMIN", "ADM") or not profile.get("store")) else [profile["store"]]
    sel = store_filter if store_filter in allowed else "ALL"

    def keep(s) -> bool:
        code = str(s.get("store_code") or "")
        if code not in allowed or (sel != "ALL" and code != sel):
            return False
        if str(s.get("status") or "").lower() not in ("active", "aktif"):
            return False
        plat = str(s.get("platform") or "").upper()
        return platform == "ALL" or plat == platform

    latest = {(str(s.get("store_code")), str(s.get("platform") or "").lower(), str(s.get("username") or "").lower()):
              (num(s.get("latest_followers")), num(s.get("latest_posts"))) for s in stores if keep(s)}

    if rng == "D7":
        dates = sorted({str(d.get("log_date")) for d in data["daily"]})[-7:]
        columns = [d[-5:].replace("-", "/") for d in dates]
        cells = {}
        for d in data["daily"]:
            key = (str(d.get("store_code")), str(d.get("platform") or "").lower(), str(d.get("username") or "").lower())
            if key not in latest or str(d.get("log_date")) not in dates:
                continue
            idx = dates.index(str(d.get("log_date")))
            cells.setdefault(key, {})[idx] = (num(d.get("followers")), num(d.get("posts")),
                                             num(d.get("daily_followers_gain")))
        week_keys = None
    else:
        week_keys = sorted({week_key(w) for w in data["weekly"] if week_key(w)[1]})[-WEEKS_SHOWN:]
        now_wk = date.today().isocalendar()[1]
        columns = [("W%d CURRENT" % wk) if wk == now_wk else f"W{wk}" for _, wk in week_keys]
        cells = {}
        for w in data["weekly"]:
            key = (str(w.get("store_code")), str(w.get("platform") or "").lower(), str(w.get("username") or "").lower())
            if key not in latest:
                continue
            wk = week_key(w)
            if wk not in week_keys:
                continue
            cells.setdefault(key, {})[week_keys.index(wk)] = (num(w.get("end_followers")),
                                                             num(w.get("end_posts")),
                                                             num(w.get("weekly_followers_gain")))

    def value(cell) -> float | None:
        if cell is None:
            return None
        followers, posts, gain = cell
        if metric == "FOLLOWER":
            return followers
        if metric == "POST":
            return posts
        if metric == "TOTAL":
            return followers + posts
        return gain

    rows = []
    for s in stores:
        if not keep(s):
            continue
        code = str(s.get("store_code") or "")
        plat = str(s.get("platform") or "").upper()
        user = str(s.get("username") or "")
        key = (code, str(s.get("platform") or "").lower(), user.lower())
        row_cells = cells.get(key, {})
        rows.append({"code": code, "name": str(s.get("store_name") or ""), "platform": plat,
                     "username": user, "role": str(s.get("type") or s.get("account") or "").strip(),
                     "cells": [value(row_cells.get(i)) for i in range(len(columns))]})

    grouped = {}
    for r in rows:
        grouped.setdefault(r["code"], {"code": r["code"], "name": r["name"], "channels": []})["channels"].append(r)

    tot_followers = sum(v[0] for v in latest.values())
    tot_posts = sum(v[1] for v in latest.values())
    active_keys = {k for k in latest}
    daily_sorted = sorted(data["daily"], key=lambda d: str(d.get("log_date") or ""))
    last_day = str(daily_sorted[-1].get("log_date")) if daily_sorted else ""
    net_daily = sum(num(d.get("daily_followers_gain")) for d in daily_sorted
                    if str(d.get("log_date")) == last_day
                    and (str(d.get("store_code")), str(d.get("platform") or "").lower(),
                         str(d.get("username") or "").lower()) in active_keys)

    summary = {}
    for r in rows:
        b = summary.setdefault(r["code"], {"code": r["code"], "name": r["name"], "followers": 0.0,
                                           "posts": 0.0, "gain": 0.0, "channels": 0})
        b["followers"] += latest.get((r["code"], r["platform"].lower(), r["username"].lower()), (0, 0))[0]
        b["posts"] += latest.get((r["code"], r["platform"].lower(), r["username"].lower()), (0, 0))[1]
        b["gain"] += r["cells"][-1] if r["cells"] and metric == "GAIN" and r["cells"][-1] is not None else 0
        b["channels"] += 1
    summary_rows = sorted(summary.values(), key=lambda b: b["followers"], reverse=True)

    all_codes_in_scope = [c for c in codes if c in allowed and (sel == "ALL" or c == sel)]
    return {"columns": columns, "rows": rows, "grouped": list(grouped.values()), "summary": summary_rows,
            "kpi": {"stores": len(all_codes_in_scope), "followers": tot_followers, "posts": tot_posts,
                    "net_daily": net_daily, "last_day": last_day},
            "platform": platform, "metric": metric, "view": view, "rng": rng,
            "sel": sel, "allowed": allowed,
            "stores": {c: next((str(s.get("store_name") or "") for s in stores
                                if str(s.get("store_code") or "") == c), "") for c in codes}}


# ------------------------------------------------------------------------- html
CSS = """
:root{--bg:#f6f6f7;--card:#fff;--ink:#16171a;--muted:#6b7280;--line:#e4e4e7;--accent:#c7141a;--ok:#0f7a3d;--bad:#b91c1c}
:root[data-theme="light"]{--bg:#f6f6f7;--card:#fff;--ink:#16171a;--muted:#6b7280;--line:#e4e4e7;--accent:#c7141a;--ok:#0f7a3d;--bad:#b91c1c}
:root[data-theme="dark"]{--bg:#111214;--card:#191a1d;--ink:#ececef;--muted:#9aa0aa;--line:#2a2c31;--accent:#f2595f;--ok:#4ade80;--bad:#f87171}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#111214;--card:#191a1d;--ink:#ececef;--muted:#9aa0aa;--line:#2a2c31;--accent:#f2595f;--ok:#4ade80;--bad:#f87171}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif}
a{color:var(--accent);text-decoration:none}
.top{display:flex;align-items:center;gap:10px;padding:12px 16px;border-bottom:1px solid var(--line);background:var(--card)}
.top h1{margin:0;font-size:15px}.top .who{margin-left:auto;font-size:12px;color:var(--muted);display:flex;gap:10px}
.wrap{padding:14px 16px 40px;display:flex;flex-direction:column;gap:12px}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;font-size:12px;color:var(--muted)}
select{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:6px 8px;font:inherit}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:8px;overflow:hidden}
.seg a{padding:5px 10px;font-size:11.5px;color:var(--muted);background:var(--card)}
.seg a[aria-current="true"]{background:var(--accent);color:#fff}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.kpi .t{font-size:10.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);font-weight:700}
.kpi .v{font-size:22px;font-weight:700;margin-top:3px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.card h2{margin:0 0 10px;font-size:12px;text-transform:uppercase;letter-spacing:.03em;display:flex;justify-content:space-between;gap:10px}
.card h2 .n{color:var(--muted);font-weight:400;text-transform:none}
table{width:100%;border-collapse:collapse;font-size:12px}
th{text-align:left;color:var(--muted);font-weight:700;padding:7px 8px;border-bottom:1px solid var(--line);white-space:nowrap;position:sticky;top:0;background:var(--card);font-size:10.5px;text-transform:uppercase}
td{padding:6px 8px;border-bottom:1px solid var(--line)}
tr.store td{background:color-mix(in srgb, var(--card) 88%, var(--ink) 4%);font-weight:700}
.num{text-align:right;font-variant-numeric:tabular-nums}
.pos{color:var(--ok);font-weight:700}.neg{color:var(--bad);font-weight:700}
.scroll{max-height:520px;overflow:auto}
.muted{color:var(--muted)}
.sub{display:block;font-size:10.5px;color:var(--muted);font-weight:500}
.login{min-height:100vh;display:grid;place-items:center;padding:24px}
.login .box{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:22px;width:100%;max-width:340px}
.login h1{margin:0 0 4px;font-size:16px}.login p{margin:0 0 14px;color:var(--muted);font-size:12px}
.login input{width:100%;padding:9px 10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);font:inherit;margin-bottom:10px}
.login button{width:100%;padding:10px;border:0;border-radius:8px;background:var(--accent);color:#fff;font:inherit;font-weight:600;cursor:pointer}
.err{color:var(--accent);font-size:12.5px;margin-top:8px}
"""


def esc(v) -> str:
    return html.escape(str(v if v is not None else ""))


def fmt(n: float) -> str:
    return f"{int(round(n)):,}".replace(",", ".")


CHANGE_PW_PAGE = """<!DOCTYPE html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ganti Password</title><style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f6f7;font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:#16171a}}
.card{{background:#fff;border:1px solid #e4e4e7;border-radius:10px;padding:28px;width:min(420px,92vw);box-shadow:0 4px 14px rgba(0,0,0,.06)}}
h1{{font-size:16px;margin:0 0 4px}} .sub{{font-size:11px;color:#6b7280;margin:0}}
label{{display:block;font-size:11px;font-weight:600;margin:12px 0 4px}}
input{{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px}}
button{{width:100%;margin-top:18px;padding:11px;background:#c7141a;color:#fff;border:0;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer}}
.err{{color:#991b1b;font-size:12px;margin-top:10px}}</style></head><body>
<form class="card" method="post" action="__BASE__/change-password">
<h1>Ganti Password</h1><p class="sub">Password baru: 6-64 karakter. Berlaku di semua app Matahari.</p>
<label>Password saat ini</label><input name="current" type="password" autocomplete="current-password" required>
<label>Password baru</label><input name="new" type="password" minlength="6" maxlength="64" autocomplete="new-password" required>
<label>Konfirmasi password baru</label><input name="confirm" type="password" autocomplete="new-password" required>
<p class="err">__ERR__</p>
<button type="submit">Simpan Password Baru</button>
</form></body></html>"""


def sb_set_password(nik: str, new_pw: str) -> bool:
    """FEAT-AUTH-SHA256: tulis sha256hex(new) ke core_employee_master (independen, tanpa portal)."""
    if not SB_URL or not SB_KEY:
        return False
    url = f"{SB_URL}/rest/v1/core_employee_master?ID=eq." + urllib.parse.quote(str(nik).strip().upper())
    payload = json.dumps({"Password": hashlib.sha256(new_pw.encode("utf-8")).hexdigest()}).encode()
    req = urllib.request.Request(url, data=payload, method="PATCH", headers={
        "apikey": SB_KEY, "Authorization": f"Bearer {SB_KEY}",
        "Content-Type": "application/json", "Prefer": "return=minimal"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
        return True
    except Exception:
        return False


def check_current_password(nik: str, cur: str) -> bool:
    """Cocokkan password saat ini terhadap stored (plaintext warisan ATAU sha256hex)."""
    rows = sb_get("core_employee_master", {
        "select": "Password", "ID": f"eq.{str(nik).strip().upper()}", "limit": 1})
    stored = str((rows or [{}])[0].get("Password") or "")
    if not stored or not cur:
        return False
    d = hashlib.sha256(cur.encode("utf-8")).hexdigest()
    return hmac.compare_digest(stored, cur) or hmac.compare_digest(stored.lower(), d)


def page_login(error: str = "", theme: str = "") -> str:
    err = f'<p class="err">{esc(error)}</p>' if error else ""
    return f"""<!DOCTYPE html><html lang="id"{f' data-theme="{theme}"' if theme else ''}><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Social Media Dashboard — Masuk</title>
<style>{CSS}</style></head><body><div class="login"><form class="box" method="post" action="{BASE}/login">
<h1>Social Media Tracker</h1><p>Weekly Matrix &amp; Performance Summary. Masuk dengan NIK dan PIN.</p>
<input name="nik" placeholder="NIK" autocomplete="username" required>
<input name="pin" type="password" placeholder="Password" autocomplete="current-password" required>
<button type="submit">Masuk</button>{err}</form></div></body></html>"""


def render(v: dict, profile: dict, embed: bool, theme: str = "", page: str = "weekly") -> str:
    def link(**kw):
        params = {"platform": "" if v["platform"] == "ALL" else v["platform"], "metric": v["metric"],
                  "view": "FLAT" if v["view"] == "FLAT" else "", "rng": "D7" if v["rng"] == "D7" else "",
                  "store": "" if v["sel"] == "ALL" else v["sel"], "page": page,
                  "embed": "1" if embed else ""}
        params.update(kw)
        return BASE + "/?" + urllib.parse.urlencode({k: x for k, x in params.items() if x})

    plat_pairs = [("ALL", "All (Instagram & TikTok)"), ("INSTAGRAM", "Instagram Only"), ("TIKTOK", "TikTok Only")]
    plat_sel = "".join(f'<option value="{esc(k)}"{" selected" if v["platform"] == k else ""}>{esc(l)}</option>'
                       for k, l in plat_pairs)
    store_sel = "".join(f'<option value="{esc(c)}"{" selected" if v["sel"] == c else ""}>{esc(c)} · {esc(v["stores"].get(c, ""))}</option>'
                        for c in v["allowed"])
    heads = "".join(f'<th class="num">{esc(c)}</th>' for c in v["columns"])

    def cell_html(value):
        if value is None:
            return '<td class="num muted">·</td>'
        if v["metric"] == "GAIN":
            cls = "pos" if value > 0 else ("neg" if value < 0 else "muted")
            return f'<td class="num {cls}">{"+" if value > 0 else ""}{int(value)}</td>'
        return f'<td class="num">{fmt(value)}</td>'

    if page == "weekly":
        if v["view"] == "FLAT":
            body = "".join(
                f'<tr><td>{esc(r["code"])} · {esc(r["name"])}</td>'
                f'<td><span class="sub">{esc(r["role"])}</span></td>'
                f'<td><span class="sub">{esc(r["platform"])} · {esc(r["username"])}</span></td>'
                + "".join(cell_html(c) for c in r["cells"]) + "</tr>"
                for r in v["rows"])
            first = "<th>Store</th><th>Peran</th><th>Channel</th>"
        else:
            parts = []
            for grp in v["grouped"]:
                parts.append(f'<tr class="store"><td colspan="{3 + len(v["columns"])}">'
                             f'{esc(grp["code"])} · {esc(grp["name"])}</td></tr>')
                for r in grp["channels"]:
                    parts.append(
                        f'<tr><td><span class="sub">▸ {esc(r["role"])}</span></td>'
                        f'<td><span class="sub">{esc(r["platform"])}</span></td>'
                        f'<td>{esc(r["username"])}</td>'
                        + "".join(cell_html(c) for c in r["cells"]) + "</tr>")
            body = "".join(parts)
            first = "<th>Store &amp; Channel</th><th>Platform</th><th>Username</th>"
        table = (f"<table><thead><tr>{first}{heads}</tr></thead><tbody>"
                 f"{body or '<tr><td class=muted>Belum ada data.</td></tr>'}</tbody></table>")
        title = "Weekly Performance Matrix"
        note = ("Stores grouped with combined code &amp; name. Compare weekly growth (+/- gain) "
                "or totals across channels.")
    else:
        rows = "".join(
            f'<tr><td>{esc(s["code"])} · {esc(s["name"])}</td><td class="num">{s["channels"]}</td>'
            f'<td class="num">{fmt(s["followers"])}</td><td class="num">{fmt(s["posts"])}</td>'
            f'<td class="num {"pos" if s["gain"] > 0 else ("neg" if s["gain"] < 0 else "muted")}">'
            f'{("+" + str(int(s["gain"]))) if s["gain"] > 0 else int(s["gain"])}</td></tr>'
            for s in v["summary"])
        table = ("<table><thead><tr><th>Store</th><th class='num'>Channel</th><th class='num'>Followers</th>"
                 "<th class='num'>Posts</th><th class='num'>Gain periode terakhir</th></tr></thead>"
                 f"<tbody>{rows}</tbody></table>")
        title = "Performance Summary"
        note = "Ringkasan per store: channel aktif, follower, post, dan gain periode terakhir."

    metric_btn = "".join(
        f'<a class="chip" aria-current="{str(v["metric"] == key).lower()}" href="{link(metric=key)}">{label}</a>'
        for key, label in (("FOLLOWER", "Follower"), ("POST", "Post"), ("TOTAL", "Total"), ("GAIN", "+/- Gain")))
    metric_btn = (f'<a class="chip" aria-current="{str(v["metric"] == "FOLLOWER").lower()}" href="{link(metric="FOLLOWER")}">Follower</a>'
                  f'<a class="chip" aria-current="{str(v["metric"] == "POST").lower()}" href="{link(metric="POST")}">Post</a>'
                  f'<a class="chip" aria-current="{str(v["metric"] == "TOTAL").lower()}" href="{link(metric="TOTAL")}">Total</a>'
                  f'<a class="chip" aria-current="{str(v["metric"] == "GAIN").lower()}" href="{link(metric="GAIN")}">+/- Gain</a>')
    range_btn = (f'<a class="chip" aria-current="{str(v["rng"] == "WEEK").lower()}" href="{link(rng="WEEK")}">Per minggu</a>'
                 f'<a class="chip" aria-current="{str(v["rng"] == "D7").lower()}" href="{link(rng="D7")}">7 hari</a>')
    view_btn = (f'<a class="chip" aria-current="{str(v["view"] == "TREE").lower()}" href="{link(view="TREE")}">Tree View</a>'
                f'<a class="chip" aria-current="{str(v["view"] == "FLAT").lower()}" href="{link(view="FLAT")}">Flat List</a>')

    k = v["kpi"]
    top = "" if embed else (f'<div class="top"><h1>Social Media Tracker</h1><span class="who">'
                            f'{esc(profile.get("name"))} · {esc(profile.get("role"))}'
                            f'<a href="{BASE}/logout">Keluar</a></span></div>')
    refresh = '<meta http-equiv="refresh" content="120">' if embed else ""
    export_q = urllib.parse.urlencode({"page": page, "platform": v["platform"], "metric": v["metric"],
                                       "rng": v["rng"], "view": v["view"], "store": v["sel"]})
    return f"""<!DOCTYPE html><html lang="id"{f' data-theme="{theme}"' if theme else ''}><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{refresh}<title>Social Media Tracker</title>
<style>{CSS}</style></head><body>{top}
<div class="wrap">
<div class="kpis">
  <div class="kpi"><div class="t">Total Stores</div><div class="v">{k["stores"]}</div></div>
  <div class="kpi"><div class="t">Total Followers</div><div class="v" style="color:var(--ok)">{fmt(k["followers"])}</div></div>
  <div class="kpi"><div class="t">Total Posts</div><div class="v">{fmt(k["posts"])}</div></div>
  <div class="kpi"><div class="t">Net Follower (1 hari)</div><div class="v">{"+" if k["net_daily"] > 0 else ""}{int(k["net_daily"])}</div>
    <div class="muted" style="font-size:10.5px">{esc(k["last_day"])}</div></div>
</div>
<div class="bar">
  <span class="seg">
    <a href="{link(page='weekly')}" aria-current="{str(page == 'weekly').lower()}">Weekly Matrix</a>
    <a href="{link(page='summary')}" aria-current="{str(page == 'summary').lower()}">Performance Summary</a>
  </span>
  <form method="get" style="display:flex;gap:8px;align-items:center">
    <input type="hidden" name="page" value="{esc(page)}">
    {'<input type="hidden" name="embed" value="1">' if embed else ''}
    <input type="hidden" name="metric" value="{esc(v["metric"])}">
    <input type="hidden" name="rng" value="{esc(v["rng"])}">
    <input type="hidden" name="view" value="{esc(v["view"])}">
    <span>Platform:</span><select name="platform" onchange="this.form.submit()">{plat_sel}</select>
    <select name="store" onchange="this.form.submit()"><option value="">Semua store</option>{store_sel}</select>
  </form>
</div>
<div class="bar">
  <span>Metrik</span>{metric_btn}
  <span class="muted">·</span>
  <span>Rentang</span>{range_btn}
  <span class="muted">·</span>{view_btn}
  <a class="chip" href="javascript:window.print()" title="Capture and download screenshot">Screenshot</a>
  <a class="chip" href="{BASE}/export?{export_q}" title="Export to CSV spreadsheet">Export CSV</a>
  <span class="muted">Jenis nilai</span>
  <span class="muted">{'gain' if v['metric'] == 'GAIN' else ('follower' if v['metric'] == 'FOLLOWER' else ('post' if v['metric'] == 'POST' else 'total'))}</span>
</div>
<div class="card"><h2>{esc(title)}<span class="n">{len(v["grouped"])} store · {len(v["rows"])} channel</span></h2>
<p class="muted" style="font-size:11px;margin:-4px 0 8px">{note}</p>
<div class="scroll">{table}</div></div>
<p class="muted" style="font-size:11px">Sumber: <code>sosmedtracker/tracker.db</code> (tabel <code>stores</code>,
<code>weekly_tracking</code>, <code>daily_tracking</code>). Input &amp; scraping tetap di app asli.</p>
</div></body></html>"""


# ---------------------------------------------------------------------- handler
class Handler(BaseHTTPRequestHandler):
    server_version = "SosmedDash/1.0"
    protocol_version = "HTTP/1.1"

    def _cookies(self) -> dict:
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, val = part.split("=", 1)
                out[k.strip()] = val.strip()
        return out

    def _user(self) -> dict | None:
        return verify_session(self._cookies().get(COOKIE))

    def _theme(self) -> str:
        mode = (self._cookies().get("ph_theme") or "").lower()
        return mode if mode in ("dark", "light") else ""

    def _send(self, code: int, body: bytes, ctype: str,
              headers: dict | list | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        pairs = (list(headers.items()) if isinstance(headers, dict)
                 else list(headers or []))
        for k, val in pairs:
            self.send_header(k, val)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _html(self, code: int, text: str, headers: dict | None = None) -> None:
        self._send(code, text.encode("utf-8"), "text/html; charset=utf-8", headers)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json; charset=utf-8")

    def _redirect(self, loc: str, headers: dict | list | None = None) -> None:
        pairs = [("Location", loc)]
        if headers:
            pairs += (list(headers.items()) if isinstance(headers, dict) else list(headers))
        self._send(303, b"", "text/plain; charset=utf-8", pairs)

    def _sec(self) -> bool:
        return (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"

    def _host(self) -> str:
        return self.headers.get("Host") or ""

    def _mds_clear(self) -> list:
        """FEAT-025: sapu kuki bersama — logout / sso-gagal (anti-loop bootstrap)."""
        return mds.headers(clear=True, host=self._host(), secure=self._sec())

    def _mds_user(self) -> dict | None:
        """Kuki bersama -> profil segar dari master (is_active). None bila invalid."""
        data = mds.read(self._cookies().get(mds.MDS_COOKIE))
        if not data:
            return None
        try:
            profile = profile_for_nik(str(data["nik"]))
        except RuntimeError:
            return None
        if not profile:
            return None
        return {"nik": str(profile.get("nik") or data["nik"]),
                "name": str(profile.get("name") or ""), "role": str(profile.get("role") or ""),
                "store": str(profile.get("store") or "")}

    def _cookie(self, token: str | None, mds_user: dict | None = None,
                clear_mds: bool = False) -> list:
        bits = [f"{COOKIE}={token or ''}", "Path=/", "HttpOnly", "SameSite=Lax",
                f"Max-Age={SESSION_TTL if token else 0}"]
        if self._sec():
            bits.append("Secure")
        out = [("Set-Cookie", "; ".join(bits))]
        out += mds.headers(user=mds_user, clear=clear_mds, host=self._host(), secure=self._sec())
        return out

    def _path(self) -> tuple[str, dict]:
        parts = urllib.parse.urlsplit(self.path)
        path = parts.path
        if BASE and path.startswith(BASE):
            path = path[len(BASE):] or "/"
        return path, urllib.parse.parse_qs(parts.query)

    def do_GET(self) -> None:  # noqa: N802
        path, qs = self._path()
        one = lambda k, d="": (qs.get(k) or [d])[0]
        embed = one("embed") == "1"

        if path == "/health":
            return self._json(200, {"status": "ok", "db": os.path.exists(DB_FILE), "base": BASE})
        if path == "/sso":
            data = read_sso(one("token"))
            if not data:
                # token handoff portal (90 dtk) basi — JANGAN sapu kuki bersama 12 jam
                return self._redirect(f"{BASE}/login")
            try:
                profile = profile_for_nik(str(data["nik"]))
            except Exception:
                profile = None
            if not profile:
                return self._redirect(f"{BASE}/login")
            target = one("next", f"{BASE}/")
            if not target.startswith("/") or target.startswith("//"):
                target = f"{BASE}/"
            return self._redirect(target, self._cookie(sign_session(profile), mds_user=profile))
        if path == "/change-password":
            return self._html(200, CHANGE_PW_PAGE.replace("__BASE__", BASE))

        if path == "/login":
            if self._user():
                return self._redirect(f"{BASE}/")
            _u = self._mds_user()  # FEAT-025: login sekali, masuk semua app
            if _u:
                return self._redirect(f"{BASE}/", self._cookie(sign_session(_u), mds_user=_u))
            return self._html(200, page_login(theme=self._theme()))
        if path == "/logout":
            return self._redirect(f"{BASE}/login", self._cookie(None, clear_mds=True))

        user = self._user()
        if not user:
            return self._redirect(f"{BASE}/login")
        if path == "/export":
            try:
                view = build_view(user, load_data(), qs)
            except Exception as exc:
                return self._send(503, str(exc).encode(), "text/plain; charset=utf-8")
            import csv, io
            buf = io.StringIO()
            w = csv.writer(buf)
            if one("page") == "summary":
                w.writerow(["Store", "Channel", "Followers", "Posts", "Gain"])
                for s in view["summary"]:
                    w.writerow([s["code"], s["name"], int(s["followers"]), int(s["posts"]), int(s["gain"])])
            else:
                w.writerow(["Store", "Nama", "Platform", "Username"] + view["columns"])
                for r in view["rows"]:
                    line = [r["code"], r["name"], r["platform"], r["username"]]
                    line += ["" if c is None else int(c) for c in r["cells"]]
                    w.writerow(line)
            return self._send(200, buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="sosmed.csv"'})
        if path != "/":
            return self._send(404, b"not found", "text/plain; charset=utf-8")
        page = "summary" if one("page") == "summary" else "weekly"
        try:
            view = build_view(user, load_data(), qs)
        except Exception as exc:
            return self._html(503, page_login(f"Data tidak bisa dimuat: {exc}", self._theme()))
        return self._html(200, render(view, user, embed, self._theme(), page))

    def do_POST(self) -> None:  # noqa: N802
        path, _ = self._path()
        if path not in ("/login", "/change-password"):
            return self._send(404, b"not found", "text/plain; charset=utf-8")
        try:
            length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
        except ValueError:
            length = 0
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace") if length else "")

        if path == "/change-password":
            cur = (form.get("current") or [""])[0]
            nw = (form.get("new") or [""])[0].strip()
            cf = (form.get("confirm") or [""])[0].strip()
            nik = (form.get("nik") or [""])[0].strip()
            err = ""
            if len(nw) < 6 or len(nw) > 64:
                err = "Password harus 6-64 karakter."
            elif nw not in (cf,):
                err = "Konfirmasi password tidak sama."
            elif nw in ("1234",):
                err = "Password baru tidak boleh PIN default."
            elif not check_current_password(nik, cur):
                err = "Password saat ini salah."
            elif not sb_set_password(nik, nw):
                err = "Gagal menyimpan ke cloud."
            if err:
                return self._html(400, CHANGE_PW_PAGE.replace("__BASE__", BASE).replace("__ERR__", err))
            u = self._user()
            if u:
                return self._redirect(BASE + "/", self._cookie(
                    sign_session(dict(u, must_change=False)), mds_user=dict(u, must_change=False)))
            return self._redirect(BASE + "/login")
        try:
            user, err = verify_pin((form.get("nik") or [""])[0], (form.get("pin") or [""])[0])
        except Exception as exc:
            return self._html(503, page_login(f"Master data tidak terjangkau: {exc}", self._theme()))
        if not user:
            return self._html(429 if "Terlalu banyak" in err else 401, page_login(err, self._theme()))
        if (form.get("pin") or [""])[0] in ("1234",):
            # FEAT-AUTH-SHA256: wajib ganti PIN default (halaman mandiri)
            return self._redirect(BASE + "/change-password", self._mds_clear())
        return self._redirect(f"{BASE}/", self._cookie(sign_session(user), mds_user=user))

    def log_message(self, fmt: str, *args) -> None:
        path = urllib.parse.urlsplit(self.path).path if hasattr(self, "path") else "-"
        print(f'{self.address_string()} {self.command} {path} {args[1] if len(args) > 1 else ""}'.strip(), flush=True)


class Server(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True


def main() -> int:
    try:
        srv = Server((HOST, PORT), Handler)
    except OSError as exc:
        print(f"FATAL: {HOST}:{PORT} — {exc}", flush=True)
        return 1
    print(f"sosmed-dashboard on http://{HOST}:{PORT}{BASE or '/'} db={DB_FILE}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
