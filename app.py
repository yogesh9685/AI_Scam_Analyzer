import re
from collections import Counter

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from PIL import Image
import pytesseract

from scam_detector import analyze_message
from auth.login import login
from auth.signup import signup
from dashboard.history import history
from database import cursor, conn


# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="AI Scam Detection System",
    page_icon="🛡️",
    layout="wide"
)


# ---------------- GLOBAL CSS ----------------

st.markdown("""
<style>
.stApp {
    background: radial-gradient(circle at top left, #18244b 0%, #0a1025 45%, #060b1c 100%);
    color: #f8fafc;
}

.block-container {
    padding-top: 3.8rem;
    padding-bottom: 1.6rem;
    max-width: 1450px;
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #040b1f 0%, #08122c 100%);
    border-right: 1px solid rgba(125, 149, 255, 0.14);
}

section[data-testid="stSidebar"] .block-container {
    padding-top: 2rem;
    padding-left: 1rem;
    padding-right: 1rem;
}

.sidebar-brand {
    font-size: 1.85rem;
    font-weight: 800;
    color: #f8fafc;
    margin-bottom: 0.65rem;
    letter-spacing: -0.4px;
}

.sidebar-text {
    color: #94a3b8;
    font-size: 0.98rem;
    line-height: 1.8;
    margin-bottom: 1.2rem;
}

.sidebar-user {
    color: #cbd5e1;
    font-size: 0.93rem;
    margin-bottom: 1rem;
    padding: 0.85rem 0.95rem;
    background: rgba(59, 130, 246, 0.08);
    border: 1px solid rgba(96, 165, 250, 0.16);
    border-radius: 16px;
}

.hero-shell {
    background:
        radial-gradient(circle at top right, rgba(96, 165, 250, 0.10), transparent 25%),
        linear-gradient(135deg, rgba(20, 32, 74, 0.98) 0%, rgba(12, 19, 42, 0.98) 100%);
    border: 1px solid rgba(129, 140, 248, 0.16);
    border-radius: 26px;
    padding: 2.2rem 2.3rem;
    box-shadow: 0 20px 60px rgba(0, 0, 0, 0.30);
    margin-bottom: 1.2rem;
    overflow: hidden;
}

.hero-badge {
    display: inline-block;
    padding: 0.4rem 0.8rem;
    border-radius: 999px;
    background: rgba(59, 130, 246, 0.12);
    border: 1px solid rgba(96, 165, 250, 0.18);
    color: #bfdbfe;
    font-size: 0.84rem;
    font-weight: 700;
    margin-bottom: 0.9rem;
}

.hero-title {
    font-size: 3rem;
    font-weight: 900;
    color: #f8fafc;
    line-height: 1.05;
    margin-bottom: 0.55rem;
    letter-spacing: -0.8px;
}

.hero-sub {
    color: #94a3b8;
    font-size: 1.07rem;
    line-height: 1.9;
    max-width: 980px;
    margin-bottom: 0.9rem;
}

.hero-points {
    display: flex;
    gap: 0.7rem;
    flex-wrap: wrap;
    margin-top: 0.35rem;
}

.hero-chip {
    padding: 0.48rem 0.85rem;
    border-radius: 999px;
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(148, 163, 184, 0.12);
    color: #cbd5e1;
    font-size: 0.85rem;
    font-weight: 600;
}

.glass-card {
    background: linear-gradient(180deg, rgba(18, 24, 49, 0.96) 0%, rgba(13, 19, 39, 0.96) 100%);
    border: 1px solid rgba(107, 114, 128, 0.18);
    border-radius: 20px;
    padding: 1.1rem;
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.22);
}

.metric-tile {
    border-radius: 20px;
    padding: 1.1rem 1.1rem 0.95rem 1.1rem;
    color: white;
    min-height: 132px;
    box-shadow: 0 18px 36px rgba(0, 0, 0, 0.22);
}

.metric-blue {
    background: linear-gradient(135deg, #2854e8 0%, #4f8cff 100%);
}

.metric-cyan {
    background: linear-gradient(135deg, #214b8d 0%, #13808d 100%);
}

.metric-red {
    background: linear-gradient(135deg, #9a1f1f 0%, #ef4444 100%);
}

.metric-indigo {
    background: linear-gradient(135deg, #32258f 0%, #4f46e5 100%);
}

.metric-label {
    font-size: 0.95rem;
    color: rgba(255,255,255,0.84);
    margin-top: 0.15rem;
}

.metric-value {
    font-size: 2.1rem;
    font-weight: 800;
    line-height: 1.1;
    margin: 0.45rem 0;
}

.metric-sub {
    font-size: 0.84rem;
    color: rgba(255,255,255,0.76);
}

.section-head {
    color: #f8fafc;
    font-size: 1.45rem;
    font-weight: 800;
    margin-bottom: 0.45rem;
    letter-spacing: -0.3px;
}

.soft-text {
    color: #94a3b8;
    font-size: 0.98rem;
    line-height: 1.85;
}

.keyword-row {
    margin-bottom: 0.95rem;
}

.keyword-label {
    color: #e2e8f0;
    font-size: 0.94rem;
    font-weight: 600;
    margin-bottom: 0.4rem;
    display: flex;
    justify-content: space-between;
}

.keyword-track {
    width: 100%;
    height: 11px;
    border-radius: 999px;
    background: rgba(148, 163, 184, 0.15);
    overflow: hidden;
}

.keyword-fill {
    height: 100%;
    border-radius: 999px;
    background: linear-gradient(90deg, #3b82f6 0%, #67e8f9 100%);
}

.threat-item {
    background: rgba(255,255,255,0.03);
    border: 1px solid rgba(148, 163, 184, 0.12);
    border-radius: 16px;
    padding: 0.95rem 1rem;
    margin-bottom: 0.85rem;
}

.threat-text {
    color: #e2e8f0;
    font-size: 0.95rem;
    line-height: 1.6;
    margin-bottom: 0.5rem;
}

.threat-meta {
    color: #94a3b8;
    font-size: 0.82rem;
    display: flex;
    justify-content: space-between;
    gap: 0.5rem;
}

.badge-high {
    background: rgba(239, 68, 68, 0.16);
    color: #fca5a5;
    border: 1px solid rgba(239, 68, 68, 0.25);
    padding: 0.18rem 0.5rem;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 700;
}

.badge-medium {
    background: rgba(245, 158, 11, 0.14);
    color: #fdba74;
    border: 1px solid rgba(245, 158, 11, 0.24);
    padding: 0.18rem 0.5rem;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 700;
}

.badge-safe {
    background: rgba(34, 197, 94, 0.14);
    color: #86efac;
    border: 1px solid rgba(34, 197, 94, 0.24);
    padding: 0.18rem 0.5rem;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 700;
}

.quick-box {
    background: linear-gradient(180deg, rgba(18, 24, 49, 0.96) 0%, rgba(13, 19, 39, 0.96) 100%);
    border: 1px solid rgba(107, 114, 128, 0.18);
    border-radius: 22px;
    padding: 1.1rem;
    margin-top: 1rem;
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.20);
}

.result-section-title {
    color: #f8fafc;
    font-size: 1.9rem;
    font-weight: 800;
    margin-bottom: 1rem;
    letter-spacing: -0.4px;
}

.result-metric-card {
    background: linear-gradient(180deg, rgba(18, 24, 49, 0.96) 0%, rgba(13, 19, 39, 0.96) 100%);
    border: 1px solid rgba(107, 114, 128, 0.18);
    border-radius: 18px;
    padding: 1rem 1.1rem;
    min-height: 132px;
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.22);
}

.result-metric-label {
    color: #94a3b8;
    font-size: 0.9rem;
    margin-bottom: 0.35rem;
    font-weight: 600;
}

.result-metric-value {
    color: #f8fafc;
    font-size: 2.2rem;
    font-weight: 800;
    line-height: 1.15;
    word-break: break-word;
}

.result-grid-card {
    background: linear-gradient(180deg, rgba(18, 24, 49, 0.96) 0%, rgba(13, 19, 39, 0.96) 100%);
    border: 1px solid rgba(107, 114, 128, 0.18);
    border-radius: 20px;
    padding: 1.15rem;
    min-height: 100%;
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.22);
}

.result-subtitle {
    color: #f8fafc;
    font-size: 1.08rem;
    font-weight: 700;
    margin-top: 0.1rem;
    margin-bottom: 0.75rem;
}

.result-list {
    color: #cbd5e1;
    font-size: 0.97rem;
    line-height: 1.8;
    margin-bottom: 1rem;
}

.result-list-item {
    margin-bottom: 0.45rem;
}

.recommend-card-safe {
    background: rgba(34, 197, 94, 0.12);
    border: 1px solid rgba(34, 197, 94, 0.22);
    color: #86efac;
    border-radius: 16px;
    padding: 1rem;
    font-size: 0.95rem;
    line-height: 1.7;
    margin-top: 0.45rem;
}

.recommend-card-risk {
    background: rgba(239, 68, 68, 0.14);
    border: 1px solid rgba(239, 68, 68, 0.22);
    color: #fca5a5;
    border-radius: 16px;
    padding: 1rem;
    font-size: 0.95rem;
    line-height: 1.7;
    margin-top: 0.45rem;
}

.stTextInput input,
.stTextArea textarea {
    background: rgba(15, 23, 42, 0.85) !important;
    color: #f8fafc !important;
    border: 1px solid rgba(148, 163, 184, 0.2) !important;
    border-radius: 14px !important;
}

textarea::placeholder,
input::placeholder {
    color: #94a3b8 !important;
}

div[data-testid="stFileUploader"] section {
    background: rgba(15, 23, 42, 0.78);
    border-radius: 14px;
    border: 1px dashed rgba(148, 163, 184, 0.28);
}

div[data-testid="stButton"] > button {
    background: linear-gradient(90deg, #2563eb 0%, #3b82f6 100%);
    color: white;
    font-weight: 700;
    border: none;
    border-radius: 14px;
    min-height: 48px;
}

div[data-testid="stButton"] > button:hover {
    color: white;
    border: none;
    background: linear-gradient(90deg, #1d4ed8 0%, #2563eb 100%);
}

div[data-testid="stMetric"] {
    background: transparent !important;
    border: none !important;
    box-shadow: none !important;
}

div[data-testid="stPlotlyChart"] {
    background: linear-gradient(180deg, rgba(18, 24, 49, 0.96) 0%, rgba(13, 19, 39, 0.96) 100%);
    border: 1px solid rgba(107, 114, 128, 0.18);
    border-radius: 22px;
    padding: 0.5rem 0.7rem 0.2rem 0.7rem;
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.22);
}

.stRadio > label,
.stTextArea label,
.stTextInput label,
.stFileUploader label {
    color: #e2e8f0 !important;
    font-weight: 600 !important;
}

.stAlert {
    border-radius: 14px;
}

hr {
    border-color: rgba(148, 163, 184, 0.12);
}
</style>
""", unsafe_allow_html=True)


# ---------------- HELPERS ----------------

SCAM_WORDS = {
    "otp", "urgent", "verify", "verification", "bank", "account", "blocked",
    "suspended", "payment", "prize", "winner", "lottery", "kyc", "update",
    "click", "link", "reward", "gift", "offer", "refund", "cashback",
    "password", "pin", "security", "loan", "crypto", "investment"
}


def get_total_messages():
    cursor.execute("SELECT COUNT(*) FROM history")
    return cursor.fetchone()[0]


def get_total_users():
    cursor.execute("SELECT COUNT(*) FROM users")
    return cursor.fetchone()[0]


def get_safe_messages():
    cursor.execute("SELECT COUNT(*) FROM history WHERE lower(risk_level)='safe'")
    return cursor.fetchone()[0]


def get_scam_messages():
    cursor.execute("SELECT COUNT(*) FROM history WHERE lower(risk_level)!='safe'")
    return cursor.fetchone()[0]


def get_recent_trend():
    cursor.execute("""
        SELECT substr(timestamp, 1, 10) AS day, COUNT(*) AS total
        FROM history
        GROUP BY day
        ORDER BY day DESC
        LIMIT 7
    """)
    rows = cursor.fetchall()
    df = pd.DataFrame(rows, columns=["Day", "Messages"])
    if not df.empty:
        df = df.sort_values("Day")
    return df


def get_scam_rate(total_msgs, scam_msgs):
    if total_msgs == 0:
        return 0.0
    return round((scam_msgs / total_msgs) * 100, 1)


def save_scan_result(username, message, risk_score, risk_level):
    cursor.execute(
        "INSERT INTO history(username, message, risk_score, risk_level) VALUES(?,?,?,?)",
        (username, message, risk_score, risk_level)
    )
    conn.commit()


def get_recent_threats(username=None, limit=4):
    if username:
        cursor.execute("""
            SELECT message, risk_score, risk_level, timestamp
            FROM history
            WHERE username=? AND lower(risk_level)!='safe'
            ORDER BY timestamp DESC
            LIMIT ?
        """, (username, limit))
    else:
        cursor.execute("""
            SELECT message, risk_score, risk_level, timestamp
            FROM history
            WHERE lower(risk_level)!='safe'
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,))
    return cursor.fetchall()


def get_top_keywords(limit=5):
    cursor.execute("SELECT message FROM history WHERE lower(risk_level)!='safe'")
    rows = cursor.fetchall()

    words = []
    for row in rows:
        msg = row[0] or ""
        tokens = re.findall(r"[a-zA-Z]+", msg.lower())
        words.extend([t for t in tokens if t in SCAM_WORDS])

    counts = Counter(words).most_common(limit)
    if not counts:
        counts = [("otp", 0), ("urgent", 0), ("bank", 0), ("verify", 0), ("payment", 0)]
    return counts


def risk_badge(level):
    level_text = str(level).lower()
    if level_text == "safe":
        return '<span class="badge-safe">Safe</span>'
    if "medium" in level_text or "suspicious" in level_text or "low risk" in level_text:
        return '<span class="badge-medium">Medium Risk</span>'
    return '<span class="badge-high">High Risk</span>'


def render_metric_card(title, value, subtext, klass):
    st.markdown(f"""
    <div class="metric-tile {klass}">
        <div class="metric-label">{title}</div>
        <div class="metric-value">{value}</div>
        <div class="metric-sub">{subtext}</div>
    </div>
    """, unsafe_allow_html=True)


def render_analyzer(compact=False):
    if compact:
        st.markdown('<div class="quick-box">', unsafe_allow_html=True)
        st.markdown('<div class="section-head">Analyze Suspicious Message</div>', unsafe_allow_html=True)
    else:
        st.title("Analyze Suspicious Message")
        st.markdown('<div class="soft-text">Paste suspicious text or upload a screenshot to detect scam indicators.</div>', unsafe_allow_html=True)
        st.markdown("<br>", unsafe_allow_html=True)

    mode = st.radio(
        "Choose input method",
        ["Paste Text", "Upload Image"],
        horizontal=True,
        key="analyze_mode"
    )

    text = ""

    if mode == "Paste Text":
        text = st.text_area(
            "Suspicious Message",
            height=140 if compact else 220,
            placeholder="Paste the suspicious SMS, WhatsApp message, email text, or offer here...",
            key="message_input"
        )
    else:
        img = st.file_uploader(
            "Upload screenshot",
            type=["png", "jpg", "jpeg"],
            key="image_upload"
        )

        if img:
            image = Image.open(img)
            st.image(image, caption="Uploaded screenshot", use_container_width=True)

            extracted = pytesseract.image_to_string(image)
            st.subheader("Extracted Text")
            st.code(extracted if extracted.strip() else "No text extracted from image.")
            text = extracted

    if st.button("Analyze", use_container_width=True, key="analyze_button_main"):
        if text.strip() == "":
            st.warning("Please provide a message or upload an image.")
        else:
            result = analyze_message(text)

            st.markdown("<br>", unsafe_allow_html=True)
            st.markdown('<div class="result-section-title">Detection Result</div>', unsafe_allow_html=True)

            mc1, mc2, mc3 = st.columns(3)

            with mc1:
                st.markdown(f"""
                <div class="result-metric-card">
                    <div class="result-metric-label">Risk Score</div>
                    <div class="result-metric-value">{result["risk_score"]}</div>
                </div>
                """, unsafe_allow_html=True)

            with mc2:
                st.markdown(f"""
                <div class="result-metric-card">
                    <div class="result-metric-label">Risk Level</div>
                    <div class="result-metric-value">{result["risk_level"]}</div>
                </div>
                """, unsafe_allow_html=True)

            with mc3:
                st.markdown(f"""
                <div class="result-metric-card">
                    <div class="result-metric-label">Confidence</div>
                    <div class="result-metric-value">{result["confidence"]}</div>
                </div>
                """, unsafe_allow_html=True)

            st.markdown("<br>", unsafe_allow_html=True)

            left, right = st.columns(2)

            with left:
                st.markdown('<div class="result-grid-card">', unsafe_allow_html=True)
                st.markdown('<div class="result-subtitle">🚩 Red Flags</div>', unsafe_allow_html=True)

                if result["red_flags"]:
                    red_flags_html = "".join(
                        [f'<div class="result-list-item">• {item}</div>' for item in result["red_flags"]]
                    )
                else:
                    red_flags_html = '<div class="result-list-item">• No major red flags found.</div>'

                st.markdown(f'<div class="result-list">{red_flags_html}</div>', unsafe_allow_html=True)

                st.markdown('<div class="result-subtitle">🧠 Reasons</div>', unsafe_allow_html=True)

                if result["reasons"]:
                    reasons_html = "".join(
                        [f'<div class="result-list-item">• {item}</div>' for item in result["reasons"]]
                    )
                else:
                    reasons_html = '<div class="result-list-item">• No detailed reasons available.</div>'

                st.markdown(f'<div class="result-list">{reasons_html}</div>', unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)

            with right:
                st.markdown('<div class="result-grid-card">', unsafe_allow_html=True)
                st.markdown('<div class="result-subtitle">🟢 Trust Signals</div>', unsafe_allow_html=True)

                if result["trust_signals"]:
                    trust_html = "".join(
                        [f'<div class="result-list-item">• {item}</div>' for item in result["trust_signals"]]
                    )
                else:
                    trust_html = '<div class="result-list-item">• No strong trust signals found.</div>'

                st.markdown(f'<div class="result-list">{trust_html}</div>', unsafe_allow_html=True)

                st.markdown('<div class="result-subtitle">📌 Recommendation</div>', unsafe_allow_html=True)

                if str(result["risk_level"]).lower() in ["safe", "low risk"]:
                    st.markdown("""
                    <div class="recommend-card-safe">
                        This message appears relatively safe, but you should still verify unknown links, attachments, and unusual requests before taking action.
                    </div>
                    """, unsafe_allow_html=True)
                else:
                    st.markdown("""
                    <div class="recommend-card-risk">
                        This message appears suspicious. Do not share OTP, password, payment details, banking information, or click unknown links.
                    </div>
                    """, unsafe_allow_html=True)

                st.markdown('</div>', unsafe_allow_html=True)

            if "user" in st.session_state:
                save_scan_result(
                    st.session_state["user"],
                    text,
                    result["risk_score"],
                    result["risk_level"]
                )
                st.success("Scan saved to history.")

    if compact:
        st.markdown('</div>', unsafe_allow_html=True)


# ---------------- SIDEBAR NAVIGATION ----------------

with st.sidebar:
    st.markdown('<div class="sidebar-brand">🛡 AI Scam Detection</div>', unsafe_allow_html=True)

    if "user" in st.session_state:
        st.markdown(
            f'<div class="sidebar-user">Signed in as <b>{st.session_state["user"]}</b></div>',
            unsafe_allow_html=True
        )
        menu = st.radio("Navigation", ["Dashboard", "Analyze", "History", "Logout"])
    else:
        st.markdown(
            '<div class="sidebar-text">Detect phishing, fake offers, OTP fraud, suspicious links, and scam patterns with a cyber-style dashboard.</div>',
            unsafe_allow_html=True
        )
        menu = st.radio("Navigation", ["Home", "Login", "Signup"])


# ---------------- HOME ----------------

if menu == "Home":
    total_msgs = get_total_messages()
    total_users = get_total_users()
    scam_msgs = get_scam_messages()
    scam_rate = get_scam_rate(total_msgs, scam_msgs)

    st.markdown("""
    <div class="hero-shell">
        <div class="hero-badge">Cyber Threat Awareness Platform</div>
        <div class="hero-title">AI Scam Detection System</div>
        <div class="hero-sub">
            Monitor suspicious messages, analyze fraud patterns, and detect phishing or scam content
            before users click links, share OTPs, or trust fake offers.
        </div>
        <div class="hero-points">
            <span class="hero-chip">SMS & WhatsApp Analysis</span>
            <span class="hero-chip">OCR Screenshot Scanning</span>
            <span class="hero-chip">Threat History Tracking</span>
            <span class="hero-chip">Scam Keyword Insights</span>
        </div>
    </div>
    """, unsafe_allow_html=True)

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card("Total Scans", total_msgs, "Messages reviewed", "metric-blue")
    with c2:
        render_metric_card("Users", total_users, "Registered accounts", "metric-cyan")
    with c3:
        render_metric_card("Scam Alerts", scam_msgs, "Flagged as suspicious", "metric-red")
    with c4:
        render_metric_card("Detection Rate", f"{scam_rate}%", "Current threat ratio", "metric-indigo")

    st.markdown("<br>", unsafe_allow_html=True)

    left, right = st.columns([1.35, 1])

    with left:
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.markdown('<div class="section-head">What this platform does</div>', unsafe_allow_html=True)
        st.markdown("""
        <div class="soft-text">
            The platform analyzes suspicious texts and screenshots to identify risky behavior such as urgency,
            OTP requests, fake account warnings, payment pressure, phishing-style links, and scam language.
            It helps classify messages into safe or suspicious categories with reasons and confidence.
        </div>
        """, unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)

        a, b = st.columns(2)
        with a:
            st.markdown("""
            <div class="glass-card">
                <div class="section-head">How it works</div>
                <div class="soft-text">
                    1. Paste a message or upload a screenshot.<br>
                    2. The system extracts and checks the content.<br>
                    3. Risk indicators are analyzed.<br>
                    4. You get score, level, and reasons.
                </div>
            </div>
            """, unsafe_allow_html=True)

        with b:
            st.markdown("""
            <div class="glass-card">
                <div class="section-head">Scams covered</div>
                <div class="soft-text">
                    OTP scams, bank verification scams, fake KYC updates, lottery and prize scams,
                    job offer scams, customer care fraud, payment scams, courier scams, and phishing links.
                </div>
            </div>
            """, unsafe_allow_html=True)

    with right:
        st.markdown("""
        <div class="glass-card">
            <div class="section-head">Why use it</div>
            <div class="soft-text">
                It gives fast scam checks for common users, job seekers, online shoppers, families,
                and anyone who wants to verify suspicious texts before trusting them.
                You also get history tracking and repeated threat visibility.
            </div>
        </div>
        """, unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)

        top_keywords = get_top_keywords()
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.markdown('<div class="section-head">Top Scam Keywords</div>', unsafe_allow_html=True)
        max_count = max([count for _, count in top_keywords]) if top_keywords else 1

        for word, count in top_keywords:
            width = 0 if max_count == 0 else int((count / max_count) * 100)
            st.markdown(f"""
            <div class="keyword-row">
                <div class="keyword-label"><span>{word.title()}</span><span>{count}</span></div>
                <div class="keyword-track"><div class="keyword-fill" style="width:{width}%"></div></div>
            </div>
            """, unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)
    st.info("Set Streamlit theme to Dark and use Login or Signup from the left panel.")


# ---------------- LOGIN ----------------

elif menu == "Login":
    login()


# ---------------- SIGNUP ----------------

elif menu == "Signup":
    signup()


# ---------------- DASHBOARD ----------------

elif menu == "Dashboard":
    total_msgs = get_total_messages()
    safe_msgs = get_safe_messages()
    scam_msgs = get_scam_messages()
    scam_rate = get_scam_rate(total_msgs, scam_msgs)

    st.markdown(f"""
    <div class="hero-shell">
        <div class="hero-badge">Threat Monitoring Workspace</div>
        <div class="hero-title">Welcome, {st.session_state["user"]}</div>
        <div class="hero-sub">
            Analyze suspicious messages, review scam trends, and monitor recent threat activity from one place.
        </div>
        <div class="hero-points">
            <span class="hero-chip">Live Scan Summary</span>
            <span class="hero-chip">Recent Threats</span>
            <span class="hero-chip">Keyword Tracking</span>
            <span class="hero-chip">Quick Analyzer</span>
        </div>
    </div>
    """, unsafe_allow_html=True)

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        render_metric_card("Total Scans", total_msgs, "All reviewed messages", "metric-blue")
    with m2:
        render_metric_card("Safe Messages", safe_msgs, "Low-risk scans", "metric-cyan")
    with m3:
        render_metric_card("Scam Alerts", scam_msgs, "Flagged as suspicious", "metric-red")
    with m4:
        render_metric_card("Scam Rate", f"{scam_rate}%", "Threat percentage", "metric-indigo")

    st.markdown("<br>", unsafe_allow_html=True)

    left, right = st.columns([1.6, 1])

    with left:
        st.markdown('<div class="section-head">Scan Activity Trend</div>', unsafe_allow_html=True)
        trend_data = get_recent_trend()
        if not trend_data.empty:
            fig = px.line(
                trend_data,
                x="Day",
                y="Messages",
                markers=True,
                title=""
            )
            fig.update_traces(line=dict(color="#60a5fa", width=3), marker=dict(size=8, color="#93c5fd"))
            fig.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#cbd5e1"),
                margin=dict(l=10, r=10, t=20, b=10),
                xaxis=dict(showgrid=False, zeroline=False),
                yaxis=dict(gridcolor="rgba(148,163,184,0.15)", zeroline=False)
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No scan data available yet.")

    with right:
        st.markdown('<div class="section-head">Threat Analysis</div>', unsafe_allow_html=True)
        gauge = go.Figure(go.Indicator(
            mode="gauge+number",
            value=scam_rate,
            number={"suffix": "%", "font": {"color": "#f8fafc", "size": 38}},
            title={"text": "", "font": {"color": "#f8fafc", "size": 22}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#94a3b8"},
                "bar": {"color": "#fb7185"},
                "bgcolor": "rgba(0,0,0,0)",
                "borderwidth": 0,
                "steps": [
                    {"range": [0, 35], "color": "#164e63"},
                    {"range": [35, 70], "color": "#0f766e"},
                    {"range": [70, 100], "color": "#7f1d1d"}
                ]
            }
        ))
        gauge.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            margin=dict(l=10, r=10, t=20, b=10),
            height=320
        )
        st.plotly_chart(gauge, use_container_width=True)

    st.markdown("<br>", unsafe_allow_html=True)

    b1, b2 = st.columns([1.2, 1])

    with b1:
        top_keywords = get_top_keywords()
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.markdown('<div class="section-head">Top Scam Keywords</div>', unsafe_allow_html=True)
        max_count = max([count for _, count in top_keywords]) if top_keywords else 1

        for word, count in top_keywords:
            width = 0 if max_count == 0 else int((count / max_count) * 100)
            st.markdown(f"""
            <div class="keyword-row">
                <div class="keyword-label"><span>{word.title()}</span><span>{count}</span></div>
                <div class="keyword-track"><div class="keyword-fill" style="width:{width}%"></div></div>
            </div>
            """, unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

    with b2:
        recent_threats = get_recent_threats(st.session_state["user"], limit=4)
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.markdown('<div class="section-head">Recent Scam Messages</div>', unsafe_allow_html=True)

        if recent_threats:
            for message, score, level, ts in recent_threats:
                short_msg = (message[:90] + "...") if len(message) > 90 else message
                st.markdown(f"""
                <div class="threat-item">
                    <div class="threat-text">{short_msg}</div>
                    <div class="threat-meta">
                        <span>{risk_badge(level)}</span>
                        <span>Score: {score} • {str(ts)[:16]}</span>
                    </div>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.markdown('<div class="soft-text">No recent suspicious scans found for this user.</div>', unsafe_allow_html=True)

        st.markdown('</div>', unsafe_allow_html=True)

    render_analyzer(compact=True)


# ---------------- ANALYZE ----------------

elif menu == "Analyze":
    render_analyzer(compact=False)


# ---------------- HISTORY ----------------

elif menu == "History":
    st.title("Threat Scan History")
    history(st.session_state["user"])


# ---------------- LOGOUT ----------------

elif menu == "Logout":
    st.session_state.pop("user", None)
    st.success("You have been logged out.")
    st.rerun()