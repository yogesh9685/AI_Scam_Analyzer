import streamlit as st
import hashlib
from database import cursor


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def login():
    st.markdown("""
    <style>
    .login-shell {
        padding-top: 0.6rem;
    }

    .login-wrap {
        background: linear-gradient(180deg, rgba(18, 24, 49, 0.96) 0%, rgba(13, 19, 39, 0.96) 100%);
        border: 1px solid rgba(107, 114, 128, 0.18);
        border-radius: 24px;
        padding: 1.6rem;
        box-shadow: 0 18px 45px rgba(0, 0, 0, 0.24);
    }

    .login-badge {
        display: inline-block;
        padding: 6px 12px;
        border-radius: 999px;
        background: rgba(59, 130, 246, 0.14);
        color: #93c5fd;
        border: 1px solid rgba(96, 165, 250, 0.18);
        font-size: 13px;
        font-weight: 700;
        margin-bottom: 12px;
    }

    .login-title {
        font-size: 2.2rem;
        font-weight: 800;
        color: #f8fafc;
        line-height: 1.15;
        margin-bottom: 8px;
    }

    .login-subtitle {
        color: #94a3b8;
        font-size: 0.98rem;
        line-height: 1.7;
        margin-bottom: 18px;
    }

    .login-panel {
        background: linear-gradient(135deg, #1d4ed8 0%, #4338ca 100%);
        border-radius: 18px;
        padding: 1.05rem 1rem;
        color: white;
        box-shadow: 0 12px 28px rgba(37, 99, 235, 0.22);
        margin-bottom: 18px;
    }

    .login-panel-title {
        font-size: 1.05rem;
        font-weight: 700;
        margin-bottom: 6px;
    }

    .login-panel-text {
        font-size: 0.92rem;
        opacity: 0.96;
        line-height: 1.6;
    }

    .side-feature {
        background: linear-gradient(180deg, rgba(18, 24, 49, 0.96) 0%, rgba(13, 19, 39, 0.96) 100%);
        border: 1px solid rgba(107, 114, 128, 0.18);
        border-radius: 24px;
        padding: 1.6rem;
        box-shadow: 0 18px 45px rgba(0, 0, 0, 0.24);
        min-height: 100%;
    }

    .side-title {
        font-size: 1.8rem;
        font-weight: 800;
        color: #f8fafc;
        line-height: 1.2;
        margin-bottom: 10px;
    }

    .side-subtitle {
        color: #94a3b8;
        font-size: 0.96rem;
        line-height: 1.7;
        margin-bottom: 16px;
    }

    .side-chip {
        background: rgba(59, 130, 246, 0.10);
        color: #bfdbfe;
        border: 1px solid rgba(96, 165, 250, 0.16);
        border-radius: 14px;
        padding: 0.8rem 0.9rem;
        font-size: 0.92rem;
        margin-bottom: 0.75rem;
    }

    .login-note {
        background: rgba(255,255,255,0.03);
        border: 1px solid rgba(148, 163, 184, 0.14);
        border-radius: 14px;
        padding: 12px 14px;
        margin-top: 16px;
        color: #cbd5e1;
        font-size: 14px;
        line-height: 1.6;
    }

    div[data-testid="stButton"] > button {
        height: 50px;
        border-radius: 14px;
        font-size: 16px;
        font-weight: 700;
    }
    </style>
    """, unsafe_allow_html=True)

    left, right = st.columns([1, 1.25], gap="large")

    with left:
        st.markdown("""
        <div class="side-feature">
            <div class="side-title">Secure access for scam monitoring</div>
            <div class="side-subtitle">
                Sign in to monitor suspicious messages, review threat history,
                and analyze scam patterns with a cyber-style dashboard.
            </div>

            <div class="side-chip">🛡 Track suspicious message activity</div>
            <div class="side-chip">📊 Review scam trends and alerts</div>
            <div class="side-chip">🚨 Analyze OTP, phishing, and fraud messages</div>
            <div class="side-chip">📜 Access your saved scan history</div>
        </div>
        """, unsafe_allow_html=True)

    with right:
        st.markdown('<div class="login-shell">', unsafe_allow_html=True)
        st.markdown('<div class="login-wrap">', unsafe_allow_html=True)

        st.markdown('<div class="login-badge">Secure Access</div>', unsafe_allow_html=True)
        st.markdown('<div class="login-title">Login to your account</div>', unsafe_allow_html=True)
        st.markdown(
            '<div class="login-subtitle">Access your AI Scam Detection dashboard and continue monitoring suspicious messages safely.</div>',
            unsafe_allow_html=True
        )

        st.markdown("""
        <div class="login-panel">
            <div class="login-panel-title">AI Scam Detection System</div>
            <div class="login-panel-text">
                Detect phishing, fake offers, fraud messages, OTP scams, and suspicious links
                with a cleaner cyber-security workflow.
            </div>
        </div>
        """, unsafe_allow_html=True)

        username = st.text_input("Username", placeholder="Enter your username")
        password = st.text_input("Password", type="password", placeholder="Enter your password")

        if st.button("Login", use_container_width=True):
            username = username.strip()

            if username == "" or password == "":
                st.warning("Please enter both username and password.")
                st.markdown('</div>', unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)
                return

            hashed = hash_password(password)

            cursor.execute(
                "SELECT * FROM users WHERE username=? AND password=?",
                (username, hashed)
            )
            user = cursor.fetchone()

            if user:
                st.session_state["user"] = username
                st.success("Login successful.")
                st.rerun()
            else:
                st.error("Invalid username or password.")

        st.markdown("""
        <div class="login-note">
            New here? Open the <b>Signup</b> page from the left panel and create your secure account.
        </div>
        """, unsafe_allow_html=True)

        st.markdown('</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)