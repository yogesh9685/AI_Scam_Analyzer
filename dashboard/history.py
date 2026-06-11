import streamlit as st
import pandas as pd
from database import cursor


def history(username):
    st.markdown("""
    <style>
    .history-wrap {
        background: linear-gradient(180deg, rgba(18, 24, 49, 0.96) 0%, rgba(13, 19, 39, 0.96) 100%);
        border: 1px solid rgba(107, 114, 128, 0.18);
        border-radius: 22px;
        padding: 1.2rem;
        box-shadow: 0 18px 45px rgba(0, 0, 0, 0.24);
    }

    .history-title {
        font-size: 1.8rem;
        font-weight: 800;
        color: #f8fafc;
        margin-bottom: 0.35rem;
    }

    .history-subtitle {
        color: #94a3b8;
        font-size: 0.95rem;
        line-height: 1.6;
        margin-bottom: 1rem;
    }

    .history-card {
        background: rgba(255,255,255,0.03);
        border: 1px solid rgba(148, 163, 184, 0.12);
        border-radius: 16px;
        padding: 0.95rem 1rem;
        margin-bottom: 0.8rem;
    }

    .history-message {
        color: #e2e8f0;
        font-size: 0.95rem;
        line-height: 1.6;
        margin-bottom: 0.7rem;
    }

    .history-meta {
        display: flex;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 0.6rem;
        color: #94a3b8;
        font-size: 0.83rem;
    }

    .risk-safe {
        display: inline-block;
        background: rgba(34, 197, 94, 0.14);
        color: #86efac;
        border: 1px solid rgba(34, 197, 94, 0.24);
        padding: 0.18rem 0.55rem;
        border-radius: 999px;
        font-size: 0.76rem;
        font-weight: 700;
    }

    .risk-medium {
        display: inline-block;
        background: rgba(245, 158, 11, 0.14);
        color: #fdba74;
        border: 1px solid rgba(245, 158, 11, 0.24);
        padding: 0.18rem 0.55rem;
        border-radius: 999px;
        font-size: 0.76rem;
        font-weight: 700;
    }

    .risk-high {
        display: inline-block;
        background: rgba(239, 68, 68, 0.16);
        color: #fca5a5;
        border: 1px solid rgba(239, 68, 68, 0.25);
        padding: 0.18rem 0.55rem;
        border-radius: 999px;
        font-size: 0.76rem;
        font-weight: 700;
    }
    </style>
    """, unsafe_allow_html=True)

    cursor.execute(
        "SELECT message, risk_score, risk_level, timestamp FROM history WHERE username=? ORDER BY timestamp DESC",
        (username,)
    )
    data = cursor.fetchall()

    st.markdown('<div class="history-wrap">', unsafe_allow_html=True)
    st.markdown('<div class="history-title">Scan History</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="history-subtitle">Review your previously analyzed suspicious messages, scam scores, and risk classifications.</div>',
        unsafe_allow_html=True
    )

    if not data:
        st.info("No scan history found yet.")
        st.markdown('</div>', unsafe_allow_html=True)
        return

    for message, score, risk_level, timestamp in data:
        risk_text = str(risk_level).lower()

        if risk_text == "safe":
            badge = '<span class="risk-safe">Safe</span>'
        elif "medium" in risk_text or "suspicious" in risk_text:
            badge = '<span class="risk-medium">Medium Risk</span>'
        else:
            badge = '<span class="risk-high">High Risk</span>'

        short_message = message if len(message) <= 220 else message[:220] + "..."

        st.markdown(f"""
        <div class="history-card">
            <div class="history-message">{short_message}</div>
            <div class="history-meta">
                <span>{badge}</span>
                <span>Risk Score: <b>{score}</b></span>
                <span>{str(timestamp)[:16]}</span>
            </div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)