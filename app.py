import hashlib
import json
import os
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlparse

import requests
import streamlit as st
from dotenv import load_dotenv
from huggingface_hub import InferenceClient

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "breach_watcher.db"
DEMO_DATA_PATH = BASE_DIR / "data" / "demo_breaches.json"
HF_MODEL = "openai/gpt-oss-120b"
HACKMYIP_BREACH_URL = "https://hackmyip.com/api/breach"

load_dotenv(BASE_DIR / ".env")


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            checked_at TEXT NOT NULL,
            provider TEXT NOT NULL,
            status TEXT NOT NULL,
            message TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS matches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            check_id INTEGER NOT NULL,
            breach_name TEXT NOT NULL,
            exposed_data TEXT,
            risk_level TEXT NOT NULL,
            ai_explanation TEXT,
            FOREIGN KEY(check_id) REFERENCES checks(id)
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            breach_name TEXT NOT NULL,
            alert_key TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        """
    )
    conn.commit()
    conn.close()


def normalize_email(email: str) -> str:
    return email.strip().lower()


def valid_email(email: str) -> bool:
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email))


def get_user(email: str):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE email = ?", (normalize_email(email),)).fetchone()
    conn.close()
    return row


def register_user(email: str):
    email = normalize_email(email)
    existing = get_user(email)
    if existing:
        return existing, False
    ts = now_iso()
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO users(email, active, created_at, updated_at) VALUES (?, 1, ?, ?)",
        (email, ts, ts),
    )
    conn.commit()
    user_id = cur.lastrowid
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return row, True


def set_active(user_id: int, active: bool):
    conn = get_db()
    conn.execute(
        "UPDATE users SET active = ?, updated_at = ? WHERE id = ?",
        (1 if active else 0, now_iso(), user_id),
    )
    conn.commit()
    conn.close()


def load_demo_records():
    with open(DEMO_DATA_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def demo_check(email: str):
    email = normalize_email(email)
    for record in load_demo_records():
        if normalize_email(record["email"]) == email:
            return {
                "status": "MATCH",
                "provider": "Demo Dataset",
                "message": "A matching record was found in the local demonstration dataset.",
                "breaches": [{"name": record["breach_name"], "exposed_data": record["exposed_data"]}],
            }
    return {
        "status": "NO_MATCH",
        "provider": "Demo Dataset",
        "message": "No matching record was found in the local demonstration dataset.",
        "breaches": [],
    }


def hackmyip_email_check(email: str):
    """Live email-breach check using HackMyIP's documented no-key endpoint.

    HackMyIP currently documents /api/breach?email=... as a JSON endpoint that
    checks known breach databases and does not require an API key.
    """
    email = normalize_email(email)
    try:
        response = requests.get(
            HACKMYIP_BREACH_URL,
            params={"email": email},
            headers={"user-agent": "Improved-Data-Breach-Watcher/5.0"},
            timeout=20,
        )
    except requests.RequestException as exc:
        return {
            "status": "CHECK_FAILED",
            "provider": "HackMyIP",
            "message": f"Network error: {exc}",
            "breaches": [],
        }

    if response.status_code != 200:
        return {
            "status": "CHECK_FAILED",
            "provider": "HackMyIP",
            "message": f"HackMyIP returned HTTP {response.status_code}.",
            "breaches": [],
        }

    try:
        payload = response.json()
        data = payload.get("data", {}) if isinstance(payload, dict) else {}
    except ValueError:
        return {
            "status": "CHECK_FAILED",
            "provider": "HackMyIP",
            "message": "HackMyIP returned invalid JSON.",
            "breaches": [],
        }

    if not isinstance(data, dict):
        return {
            "status": "CHECK_FAILED",
            "provider": "HackMyIP",
            "message": "Unexpected HackMyIP response structure.",
            "breaches": [],
        }

    breach_count = int(data.get("breaches", 0) or 0)
    services = data.get("services") or []
    risk_info = data.get("risk") or {}
    password_info = data.get("passwords") or {}

    if breach_count <= 0:
        return {
            "status": "NO_MATCH",
            "provider": "HackMyIP",
            "message": "HackMyIP did not find the email in its known breach data.",
            "breaches": [],
        }

    exposed = []
    if isinstance(password_info, dict):
        total_passwords = int(password_info.get("total", 0) or 0)
        if total_passwords > 0:
            exposed.append("password exposure signal")

    # HackMyIP returns a summary rather than one detailed record per breach.
    # We keep that verified summary as one structured match for our Match Engine.
    breach_name = f"HackMyIP reported exposure ({breach_count} breach{'' if breach_count == 1 else 'es'})"
    return {
        "status": "MATCH",
        "provider": "HackMyIP",
        "message": "Live HackMyIP breach search completed.",
        "breaches": [{
            "name": breach_name,
            "exposed_data": exposed,
            "breach_count": breach_count,
            "services": services if isinstance(services, list) else [],
            "risk_score": risk_info.get("score") if isinstance(risk_info, dict) else None,
            "risk_level": risk_info.get("level") if isinstance(risk_info, dict) else None,
            "password_summary": password_info if isinstance(password_info, dict) else {},
        }],
    }

def risk_level(exposed_data, provider_score=None):
    """Rule-based risk classification. Provider numeric score is treated as an input signal, not as an AI decision."""
    fields = {str(x).lower().strip() for x in (exposed_data or [])}
    high_terms = {
        "password", "passwords", "password exposure signal", "credential", "credentials", "token", "tokens",
        "auth", "authentication", "bank", "card", "credit card", "financial",
        "ssn", "social security", "secret", "api key"
    }
    medium_terms = {
        "phone", "phone number", "address", "date of birth", "dob", "username",
        "name", "full name", "security question"
    }
    if provider_score is not None:
        try:
            score = float(provider_score)
            if score >= 80:
                return "High"
            if score >= 50:
                return "Medium"
        except (TypeError, ValueError):
            pass
    if fields & high_terms:
        return "High"
    if fields & medium_terms:
        return "Medium"
    if fields:
        return "Low"
    return "Medium"


def create_check(user_id, result):
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO checks(user_id, checked_at, provider, status, message) VALUES (?, ?, ?, ?, ?)",
        (user_id, now_iso(), result["provider"], result["status"], result["message"]),
    )
    check_id = cur.lastrowid
    conn.commit()
    conn.close()
    return check_id


def get_hf_client():
    return InferenceClient()


def generate_ai_explanation(event_type, facts, instructions):
    fact_text = json.dumps(facts, ensure_ascii=False, indent=2)
    prompt = f"""
You are the AI security assistant inside an Improved Data Breach Watcher.

Event type: {event_type}
Verified tool output:
{fact_text}

{instructions}

Strict rules:
- Use only the supplied tool output.
- Do not invent security facts.
- Do not claim an account is currently compromised unless the tool explicitly states that.
- Keep the advice practical and concise for a non-technical user.
- Do not repeat passwords or sensitive secret values.
"""
    try:
        response = get_hf_client().chat.completions.create(
            model=HF_MODEL,
            messages=[
                {"role": "system", "content": "You are a careful cybersecurity assistant."},
                {"role": "user", "content": prompt},
            ],
            max_tokens=500,
            temperature=0.2,
        )
        return response.choices[0].message.content.strip()
    except Exception as exc:
        return f"AI explanation is temporarily unavailable. Review the verified result above. Technical note: {exc}"


def save_matches_and_alerts(user_id, check_id, result):
    conn = get_db()
    saved = []
    for breach in result.get("breaches", []):
        name = breach["name"]
        exposed = breach.get("exposed_data") or []
        provider_score = breach.get("risk_score")
        risk = risk_level(exposed, provider_score=provider_score)
        ai_facts = {"breach_name": name, "exposed_data": exposed, "risk_level": risk}
        for key in ("breach_count", "services", "risk_score", "risk_level", "password_summary"):
            if key in breach:
                ai_facts[key] = breach[key]
        ai_text = generate_ai_explanation(
            "Email breach match",
            ai_facts,
            "Explain this reported exposure and give 3 to 5 defensive recommendations.",
        )
        conn.execute(
            "INSERT INTO matches(check_id, breach_name, exposed_data, risk_level, ai_explanation) VALUES (?, ?, ?, ?, ?)",
            (check_id, name, ", ".join(exposed), risk, ai_text),
        )
        alert_key = f"{user_id}|{name}"
        cur = conn.execute(
            "INSERT OR IGNORE INTO alerts(user_id, breach_name, alert_key, created_at) VALUES (?, ?, ?, ?)",
            (user_id, name, alert_key, now_iso()),
        )
        saved.append({"breach_name": name, "exposed_data": exposed, "risk": risk, "ai": ai_text, "new_alert": cur.rowcount == 1})
    conn.commit()
    conn.close()
    return saved


def check_pwned_password(password: str):
    if not password:
        return {"status": "ERROR", "message": "Enter a password to check."}
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        response = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"user-agent": "Improved-Data-Breach-Watcher/5.0"},
            timeout=15,
        )
    except requests.RequestException as exc:
        return {"status": "ERROR", "message": f"Network error: {exc}"}
    if response.status_code != 200:
        return {"status": "ERROR", "message": f"Pwned Passwords API returned HTTP {response.status_code}."}
    for line in response.text.splitlines():
        if ":" not in line:
            continue
        returned_suffix, count = line.split(":", 1)
        if returned_suffix.strip().upper() == suffix:
            return {"status": "EXPOSED", "count": int(count)}
    return {"status": "NOT_FOUND", "count": 0}


def scan_url_virustotal(url_value: str, api_key: str):
    if not api_key.strip():
        return {"status": "ERROR", "message": "Enter a VirusTotal API key."}
    parsed = urlparse(url_value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return {"status": "ERROR", "message": "Enter a complete URL beginning with http:// or https://."}
    try:
        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers={"x-apikey": api_key.strip()},
            data={"url": url_value.strip()},
            timeout=20,
        )
    except requests.RequestException as exc:
        return {"status": "ERROR", "message": f"Network error: {exc}"}
    if response.status_code != 200:
        return {"status": "ERROR", "message": f"VirusTotal returned HTTP {response.status_code}: {response.text[:300]}"}
    try:
        payload = response.json()
        analysis_id = payload["data"]["id"]
    except (ValueError, KeyError, TypeError):
        return {"status": "ERROR", "message": "VirusTotal did not return an analysis ID."}

    analysis_url = f"https://www.virustotal.com/api/v3/analyses/{quote(analysis_id, safe='')}"
    for _ in range(6):
        time.sleep(2)
        try:
            rr = requests.get(analysis_url, headers={"x-apikey": api_key.strip()}, timeout=20)
        except requests.RequestException as exc:
            return {"status": "ERROR", "message": f"Network error while reading analysis: {exc}"}
        if rr.status_code != 200:
            return {"status": "ERROR", "message": f"VirusTotal analysis returned HTTP {rr.status_code}."}
        try:
            attrs = rr.json()["data"]["attributes"]
        except (ValueError, KeyError, TypeError):
            return {"status": "ERROR", "message": "Unexpected VirusTotal analysis response."}
        if attrs.get("status") == "completed":
            stats = attrs.get("stats") or {}
            malicious = int(stats.get("malicious", 0) or 0)
            suspicious = int(stats.get("suspicious", 0) or 0)
            harmless = int(stats.get("harmless", 0) or 0)
            undetected = int(stats.get("undetected", 0) or 0)
            verdict = "MALICIOUS" if malicious > 0 else ("SUSPICIOUS" if suspicious > 0 else "NO_MALICIOUS_DETECTION")
            return {"status": verdict, "malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected}
    return {"status": "PENDING", "message": "VirusTotal analysis is still processing. Try again in a moment."}


def email_reputation_abstract(email: str, api_key: str):
    """Live email reputation analysis using Abstract API's Email Reputation endpoint."""
    if not api_key.strip():
        return {"status": "ERROR", "message": "Enter an Abstract API key."}

    email = normalize_email(email)
    url = "https://emailreputation.abstractapi.com/v1"
    try:
        response = requests.get(
            url,
            params={"api_key": api_key.strip(), "email": email},
            headers={"user-agent": "Improved-Data-Breach-Watcher/6.0"},
            timeout=20,
        )
    except requests.RequestException as exc:
        return {"status": "ERROR", "message": f"Network error: {exc}"}

    try:
        data = response.json()
    except ValueError:
        return {
            "status": "ERROR",
            "message": f"Abstract API returned HTTP {response.status_code} with a non-JSON response.",
        }

    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "Unexpected Abstract API response structure."}

    if response.status_code != 200:
        message = data.get("error", {}).get("message") if isinstance(data.get("error"), dict) else None
        message = message or data.get("message") or f"Abstract API returned HTTP {response.status_code}."
        return {"status": "ERROR", "message": str(message)}

    # Abstract returns nested reputation signals. Keep the complete response for transparency.
    deliverability = data.get("email_deliverability") or {}
    quality = data.get("email_quality") or {}
    risk = data.get("email_risk") or {}
    breaches = data.get("email_breaches") or {}
    sender = data.get("email_sender") or {}
    domain = data.get("email_domain") or {}

    return {
        "status": "OK",
        "email_address": data.get("email_address", email),
        "deliverability_status": deliverability.get("status"),
        "deliverability_detail": deliverability.get("status_detail"),
        "is_format_valid": deliverability.get("is_format_valid"),
        "is_smtp_valid": deliverability.get("is_smtp_valid"),
        "is_mx_valid": deliverability.get("is_mx_valid"),
        "is_disposable": quality.get("is_disposable"),
        "is_free_email": quality.get("is_free_email"),
        "is_username_suspicious": quality.get("is_username_suspicious"),
        "is_catchall": quality.get("is_catchall"),
        "quality_score": quality.get("score"),
        "address_risk_status": risk.get("address_risk_status"),
        "domain_risk_status": risk.get("domain_risk_status"),
        "total_breaches": breaches.get("total_breaches"),
        "date_first_breached": breaches.get("date_first_breached"),
        "date_last_breached": breaches.get("date_last_breached"),
        "breached_domains": breaches.get("breached_domains") or [],
        "sender_provider": sender.get("email_provider_name"),
        "organization_name": sender.get("organization_name"),
        "domain": domain.get("domain"),
        "domain_age": domain.get("domain_age"),
        "is_live_site": domain.get("is_live_site"),
    }


def get_dashboard(user_id):
    conn = get_db()
    stats = conn.execute(
        """
        SELECT COUNT(*) AS checks,
               SUM(CASE WHEN status='MATCH' THEN 1 ELSE 0 END) AS matched_checks,
               SUM(CASE WHEN status='NO_MATCH' THEN 1 ELSE 0 END) AS no_match_checks,
               SUM(CASE WHEN status='CHECK_FAILED' THEN 1 ELSE 0 END) AS failed_checks
        FROM checks WHERE user_id=?
        """, (user_id,)
    ).fetchone()
    match_stats = conn.execute(
        """
        SELECT SUM(CASE WHEN risk_level='High' THEN 1 ELSE 0 END) AS high,
               SUM(CASE WHEN risk_level='Medium' THEN 1 ELSE 0 END) AS medium,
               SUM(CASE WHEN risk_level='Low' THEN 1 ELSE 0 END) AS low
        FROM matches m JOIN checks c ON m.check_id=c.id
        WHERE c.user_id=?
        """, (user_id,)
    ).fetchone()
    recent = conn.execute(
        """
        SELECT c.checked_at, c.provider, c.status, m.breach_name, m.risk_level
        FROM checks c LEFT JOIN matches m ON m.check_id=c.id
        WHERE c.user_id=? ORDER BY c.id DESC LIMIT 30
        """, (user_id,)
    ).fetchall()
    alerts = conn.execute(
        "SELECT breach_name, created_at FROM alerts WHERE user_id=? ORDER BY id DESC LIMIT 20",
        (user_id,),
    ).fetchall()
    conn.close()
    return stats, match_stats, recent, alerts


def init_security_state():
    defaults = {
        "email_breach_signal": None,
        "email_breach_risk": None,
        "password_signal": None,
        "password_count": None,
        "url_signal": None,
        "url_stats": None,
        "email_reputation_signal": None,
        "email_reputation": None,
    }
    for key, value in defaults.items():
        st.session_state.setdefault(key, value)


def security_snapshot():
    signals = []
    # Email breach: strongest signal carries more weight.
    breach = st.session_state.get("email_breach_signal")
    breach_risk = st.session_state.get("email_breach_risk")
    breach_points = {"High": 35, "Medium": 20, "Low": 10}.get(breach_risk, 0) if breach == "MATCH" else 0
    signals.append(("Email breach", breach or "Not checked", breach_points))

    # Password exposure.
    pw = st.session_state.get("password_signal")
    pw_points = 40 if pw == "EXPOSED" else 0
    signals.append(("Password", "EXPOSED" if pw == "EXPOSED" else ("Not found" if pw == "NOT_FOUND" else "Not checked"), pw_points))

    # URL analysis.
    url = st.session_state.get("url_signal")
    url_points = {"MALICIOUS": 25, "SUSPICIOUS": 15, "NO_MALICIOUS_DETECTION": 0}.get(url, 0)
    signals.append(("URL", url or "Not checked", url_points))

    # Email reputation: map provider risk to a simple project-level contribution.
    rep = st.session_state.get("email_reputation") or {}
    risk_status = str(rep.get("address_risk_status") or "").lower()
    domain_risk = str(rep.get("domain_risk_status") or "").lower()
    rep_points = 0
    if risk_status in {"high", "very high", "critical"} or domain_risk in {"high", "very high", "critical"}:
        rep_points = 20
    elif risk_status in {"medium", "moderate"} or domain_risk in {"medium", "moderate"}:
        rep_points = 10
    signals.append(("Email reputation", risk_status or "Not checked", rep_points))

    score = min(100, sum(points for _, _, points in signals))
    if score >= 60:
        overall = "HIGH ATTENTION"
    elif score >= 25:
        overall = "REVIEW"
    else:
        overall = "LOW ATTENTION"
    return score, overall, signals


init_db()
st.set_page_config(page_title="Improved Data Breach Watcher", page_icon="🛡️", layout="wide")
st.title("🛡️ Improved Data Breach Watcher")
st.caption("AI-powered personal security monitoring prototype")

if "user_id" not in st.session_state:
    st.session_state.user_id = None
init_security_state()

with st.sidebar:
    st.header("Account")
    email_input = st.text_input("Email address", placeholder="student@example.com")
    a, b = st.columns(2)
    with a:
        register = st.button("Register / Load", use_container_width=True)
    with b:
        clear = st.button("Clear", use_container_width=True)

    st.divider()
    st.header("API Configuration")
    breach_source = st.selectbox("Email breach source", ["Demo Mode", "HackMyIP Live API"])
    vt_key = st.text_input("VirusTotal API key", type="password")
    abstract_key = st.text_input("Abstract API key", type="password")
    st.caption("API keys are used for the current app session and are not stored in SQLite.")

    if register:
        email = normalize_email(email_input)
        if not valid_email(email):
            st.error("Please enter a valid email address.")
        else:
            user, created = register_user(email)
            st.session_state.user_id = user["id"]
            if created:
                st.success("New email registered and monitoring enabled.")
            else:
                st.info("This email is already registered. Existing account loaded.")
    if clear:
        st.session_state.user_id = None
        for key in ["email_breach_signal", "email_breach_risk", "password_signal", "password_count", "url_signal", "url_stats", "email_reputation_signal", "email_reputation"]:
            st.session_state[key] = None
        st.rerun()

user = None
if st.session_state.user_id:
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (st.session_state.user_id,)).fetchone()
    conn.close()

if not user:
    st.info("Register or load an email from the sidebar to start.")
    st.markdown(
        """
### Security modules
- Email breach monitoring
- Password exposure detection
- Suspicious URL scanning
- Email reputation analysis
- Hugging Face AI guidance
- Activity history and duplicate alerts
- Weekly automatic monitoring
        """
    )
    st.stop()

stats, match_stats, recent, alerts = get_dashboard(user["id"])
st.subheader(f"Account: `{user['email']}`")
active = st.toggle("Monitoring active", value=bool(user["active"]))
if active != bool(user["active"]):
    set_active(user["id"], active)
    st.rerun()

m1, m2, m3, m4 = st.columns(4)
m1.metric("Total checks", stats["checks"] or 0)
m2.metric("Matches", stats["matched_checks"] or 0)
m3.metric("No matches", stats["no_match_checks"] or 0)
m4.metric("Check failures", stats["failed_checks"] or 0)

overview_tab, main_tab, tools_tab, history_tab, about_tab = st.tabs([
    "🛡️ Security Overview", "📧 Breach Monitoring", "🛠️ Security Tools", "📊 Activity & Alerts", "ℹ️ System Notes"
])

with overview_tab:
    st.subheader("Security Overview")
    st.caption("A transparent project-defined summary of the latest security signals. It is not a guarantee of safety.")
    score, overall, signals = security_snapshot()
    c1, c2 = st.columns([1, 2])
    with c1:
        st.metric("Security attention score", f"{score}/100")
    with c2:
        if overall == "HIGH ATTENTION":
            st.error(f"🚨 {overall}")
        elif overall == "REVIEW":
            st.warning(f"⚠️ {overall}")
        else:
            st.success(f"✅ {overall}")

    cols = st.columns(4)
    for col, (name, value, _) in zip(cols, signals):
        col.metric(name, value)

    st.markdown("### How the score is formed")
    st.write("The score combines the latest verified outputs from the email-breach, password, URL, and email-reputation modules. The weights are application rules, not provider scores and not an AI decision.")
    st.dataframe(
        [{"Signal": name, "Latest result": value, "Points": points} for name, value, points in signals],
        use_container_width=True, hide_index=True
    )

    st.markdown("### Recommended next action")
    if st.session_state.get("password_signal") == "EXPOSED":
        st.info("Start by changing the exposed password anywhere it was reused and enable MFA.")
    elif st.session_state.get("url_signal") in {"MALICIOUS", "SUSPICIOUS"}:
        st.info("Avoid opening the flagged URL and verify the source through a trusted channel.")
    elif st.session_state.get("email_breach_signal") == "MATCH":
        st.info("Review the affected accounts, change reused passwords, and enable MFA.")
    elif st.session_state.get("email_reputation_signal") == "OK":
        st.info("No immediate reputation action is indicated by the latest email-reputation result; continue normal security hygiene.")
    else:
        st.info("Run one or more Security Tools checks to populate the overview.")

with main_tab:
    st.subheader("Email Breach Monitoring")
    st.write(f"Source: **{breach_source}**")
    check_now = st.button("🔍 Check email now", disabled=not active, type="primary")
    if check_now:
        with st.spinner("Checking email..."):
            result = demo_check(user["email"]) if breach_source == "Demo Mode" else hackmyip_email_check(user["email"])
            st.session_state.email_breach_signal = result["status"]
            st.session_state.email_breach_risk = None
            if result["status"] == "MATCH" and result.get("breaches"):
                first_breach = result["breaches"][0]
                st.session_state.email_breach_risk = risk_level(first_breach.get("exposed_data") or [], provider_score=first_breach.get("risk_score"))
            check_id = create_check(user["id"], result)
            matches = save_matches_and_alerts(user["id"], check_id, result) if result["status"] == "MATCH" else []
        if result["status"] == "MATCH":
            st.error("🚨 MATCH: a reported breach record was found.")
            for item in matches:
                st.markdown(f"### {item['breach_name']} — {item['risk']} risk")
                st.write("Exposed data:", ", ".join(item["exposed_data"]) if item["exposed_data"] else "Not provided by provider")
                if "breach_count" in result.get("breaches", [{}])[0]:
                    b0 = result["breaches"][0]
                    st.write("Reported breach count:", b0.get("breach_count"))
                    services = b0.get("services") or []
                    if services:
                        st.write("Reported services:", ", ".join(map(str, services[:12])))
                    if b0.get("risk_score") is not None:
                        st.write("Provider risk score:", b0.get("risk_score"))
                st.markdown("**Hugging Face explanation**")
                st.write(item["ai"])
                st.success("New alert created." if item["new_alert"] else "Duplicate alert prevented for this breach.")
        elif result["status"] == "NO_MATCH":
            st.success("✅ NO MATCH: no breach record was found by the selected source.")
        else:
            st.warning("⚠️ CHECK FAILED: provider error is not treated as safe.")
            st.write(result["message"])

with tools_tab:
    st.subheader("Additional Security Tools")
    ptab, urltab, emailtab = st.tabs(["🔐 Password Exposure", "🔗 Suspicious URL", "📧 Email Reputation"])

    with ptab:
        st.write("Checks a password against the Have I Been Pwned Pwned Passwords corpus using k-anonymity.")
        password = st.text_input("Password to check", type="password")
        check_pw = st.button("Check Password Exposure")
        if check_pw:
            result = check_pwned_password(password)
            st.session_state.password_signal = result["status"]
            st.session_state.password_count = result.get("count")
            if result["status"] == "EXPOSED":
                st.error(f"⚠️ Password found in the corpus — {result['count']:,} occurrence(s).")
                ai = generate_ai_explanation(
                    "Password exposure",
                    {"found": True, "occurrence_count": result["count"]},
                    "Explain why reuse is dangerous and give practical steps. Never reveal or repeat the password.",
                )
                st.markdown("**Hugging Face guidance**")
                st.write(ai)
            elif result["status"] == "NOT_FOUND":
                st.success("✅ This password was not found in the Pwned Passwords corpus.")
                st.caption("Not found does not prove that a password is strong. Prefer a unique password and MFA.")
            else:
                st.warning(result["message"])

    with urltab:
        st.write("Uses VirusTotal Public API to submit a URL for analysis.")
        url_value = st.text_input("URL", placeholder="https://example.com/login")
        scan_url = st.button("Scan URL")
        if scan_url:
            with st.spinner("Submitting URL and waiting for analysis..."):
                result = scan_url_virustotal(url_value, vt_key)
            st.session_state.url_signal = result["status"]
            st.session_state.url_stats = {k: result.get(k) for k in ["malicious", "suspicious", "harmless", "undetected"]}
            status = result["status"]
            if status == "MALICIOUS":
                st.error(f"🚨 MALICIOUS indicators reported: {result['malicious']}")
            elif status == "SUSPICIOUS":
                st.warning(f"⚠️ SUSPICIOUS indicators reported: {result['suspicious']}")
            elif status == "NO_MALICIOUS_DETECTION":
                st.success("✅ No malicious detections were reported by the completed analysis.")
            elif status == "PENDING":
                st.info(result["message"])
            else:
                st.warning(result["message"])
            if status in {"MALICIOUS", "SUSPICIOUS", "NO_MALICIOUS_DETECTION"}:
                ai = generate_ai_explanation(
                    "URL security analysis",
                    {k: result.get(k) for k in ["malicious", "suspicious", "harmless", "undetected"]},
                    "Explain the result conservatively and give safe next steps without claiming certainty beyond the counts.",
                )
                st.markdown("**Hugging Face guidance**")
                st.write(ai)
        st.caption("Avoid submitting private/sensitive URLs to a public scanning service unless you accept its data-handling terms.")

    with emailtab:
        st.write("Uses Abstract API to analyze email validity, deliverability, disposable status, reputation and breach signals.")
        rep_email = st.text_input("Email to analyze", value=user["email"])
        run_rep = st.button("Analyze Email Reputation")
        if run_rep:
            with st.spinner("Analyzing email reputation..."):
                result = email_reputation_abstract(rep_email, abstract_key)
            if result["status"] == "OK":
                valid = result.get("is_format_valid")
                disposable = result.get("is_disposable")
                deliverability = result.get("deliverability_status")
                quality_score = result.get("quality_score")
                address_risk = result.get("address_risk_status")
                domain_risk = result.get("domain_risk_status")
                smtp_valid = result.get("is_smtp_valid")
                mx_valid = result.get("is_mx_valid")
                username_suspicious = result.get("is_username_suspicious")
                total_breaches = result.get("total_breaches")
                breached_domains = result.get("breached_domains") or []

                c1, c2, c3, c4 = st.columns(4)
                c1.metric("Valid format", str(valid))
                c2.metric("Disposable", str(disposable))
                c3.metric("Quality score", str(quality_score if quality_score is not None else "N/A"))
                c4.metric("Deliverability", str(deliverability or "N/A"))

                r1, r2, r3, r4 = st.columns(4)
                r1.metric("Address risk", str(address_risk or "N/A"))
                r2.metric("Domain risk", str(domain_risk or "N/A"))
                r3.metric("SMTP valid", str(smtp_valid))
                r4.metric("MX valid", str(mx_valid))

                st.write("Disposable:", disposable)
                st.write("Suspicious username:", username_suspicious)
                st.write("Total reported breaches:", total_breaches if total_breaches is not None else "N/A")
                if breached_domains:
                    st.write("Breached domains:", ", ".join(str(x.get("domain", x)) if isinstance(x, dict) else str(x) for x in breached_domains[:20]))
                st.write("Email provider:", result.get("sender_provider") or "N/A")
                st.write("Domain:", result.get("domain") or "N/A")
                st.write("Domain age (days):", result.get("domain_age") if result.get("domain_age") is not None else "N/A")

                ai = generate_ai_explanation(
                    "Email reputation analysis",
                    {
                        "valid_format": valid,
                        "disposable": disposable,
                        "quality_score": quality_score,
                        "deliverability": deliverability,
                        "address_risk": address_risk,
                        "domain_risk": domain_risk,
                        "smtp_valid": smtp_valid,
                        "mx_valid": mx_valid,
                        "suspicious_username": username_suspicious,
                        "total_breaches": total_breaches,
                        "breached_domains": breached_domains[:20],
                    },
                    "Explain these verified email-reputation signals and give practical security guidance. Do not expose private account data or invent missing values.",
                )
                st.markdown("**Hugging Face guidance**")
                st.write(ai)
                st.session_state.email_reputation_signal = "OK"
                st.session_state.email_reputation = result
            else:
                st.session_state.email_reputation_signal = "ERROR"
                st.session_state.email_reputation = None
                st.error("⚠️ Abstract API check failed")
                st.write(result["message"])

with history_tab:
    st.subheader("Activity History")
    if recent:
        rows = [{
            "Time": r["checked_at"], "Provider": r["provider"], "Status": r["status"],
            "Breach": r["breach_name"] or "—", "Risk": r["risk_level"] or "—"
        } for r in recent]
        st.dataframe(rows, use_container_width=True, hide_index=True)
    else:
        st.info("No email checks yet.")
    st.subheader("Alerts")
    if alerts:
        st.dataframe([{"Breach": a["breach_name"], "First alert": a["created_at"]} for a in alerts], use_container_width=True, hide_index=True)
    else:
        st.info("No alerts yet.")

with about_tab:
    st.markdown(
        """
### Architecture
Streamlit dashboard → SQLite memory → live security APIs → rule-based risk logic → Hugging Face AI → dashboard/alerts.

### New features
- Live email breach checking through HackMyIP
- Password exposure checking through HIBP Pwned Passwords
- Suspicious URL scanning through VirusTotal
- Email reputation analysis through Abstract API
- Hugging Face AI explanations and guidance
1. Password Exposure Detection — Have I Been Pwned Pwned Passwords.
2. Suspicious URL Scanner — VirusTotal Public API.
3. Email Reputation Analysis — Abstract API Email Reputation API.

### AI boundary
Security tools and rule-based logic produce the factual signals. Hugging Face explains those supplied signals and generates user-facing guidance. It does not perform the raw breach comparison.

### Live email-breach provider
The previous XposedOrNot integration is replaced by Have I Been Pwned. Real arbitrary-account breach searches require a valid HIBP subscription API key. HIBP also publishes an official free integration-test key for its dedicated test accounts.

### Privacy
Pwned Passwords uses a k-anonymity range query so the complete password is not sent. API keys entered in the sidebar are not stored in SQLite. Public URL scanners may receive the submitted URL.
        """
    )
