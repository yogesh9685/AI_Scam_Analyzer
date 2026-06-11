import streamlit as st
import re
import hashlib
from database import cursor, conn


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def validate_email(email):
    pattern = r"^[\w\.-]+@[\w\.-]+\.\w+$"
    return re.match(pattern, email)


def validate_password(password):
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must contain at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return "Password must contain at least one number."
    if not re.search(r"[@#$%^&+=!]", password):
        return "Password must contain at least one special character."
    return None


def signup():
    st.markdown("""
    <style>
    .signup-shell {
        padding-top: 0.5rem;
    }

    .signup-side {
        background: linear-gradient(180deg, rgba(18, 24, 49, 0.96) 0%, rgba(13, 19, 39, 0.96) 100%);
        border: 1px solid rgba(107, 114, 128, 0.18);
        border-radius: 24px;
        padding: 1.6rem;
        box-shadow: 0 18px 45px rgba(0, 0, 0, 0.24);
        min-height: 100%;
    }

    .signup-side-title {
        font-size: 1.95rem;
        font-weight: 800;
        color: #f8fafc;
        line-height: 1.2;
        margin-bottom: 10px;
    }

    .signup-side-text {
        color: #94a3b8;
        font-size: 0.96rem;
        line-height: 1.7;
        margin-bottom: 18px;
    }

    .signup-point {
        background: rgba(59, 130, 246, 0.10);
        color: #bfdbfe;
        border: 1px solid rgba(96, 165, 250, 0.16);
        border-radius: 14px;
        padding: 0.85rem 0.95rem;
        margin-bottom: 0.75rem;
        font-size: 0.93rem;
    }

    .signup-card {
        background: linear-gradient(180deg, rgba(18, 24, 49, 0.96) 0%, rgba(13, 19, 39, 0.96) 100%);
        border: 1px solid rgba(107, 114, 128, 0.18);
        border-radius: 24px;
        padding: 1.6rem;
        box-shadow: 0 18px 45px rgba(0, 0, 0, 0.24);
    }

    .signup-badge {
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

    .signup-title {
        font-size: 2.2rem;
        font-weight: 800;
        color: #f8fafc;
        margin-bottom: 8px;
        line-height: 1.15;
    }

    .signup-subtitle {
        color: #94a3b8;
        font-size: 0.98rem;
        line-height: 1.7;
        margin-bottom: 18px;
    }

    .rules-box {
        background: linear-gradient(135deg, rgba(29, 78, 216, 0.18) 0%, rgba(67, 56, 202, 0.16) 100%);
        border: 1px solid rgba(96, 165, 250, 0.18);
        border-radius: 18px;
        padding: 16px 16px 10px 16px;
        margin-bottom: 18px;
    }

    .rules-heading {
        font-size: 1rem;
        font-weight: 700;
        color: #dbeafe;
        margin-bottom: 10px;
    }

    .rule-item {
        color: #cbd5e1;
        font-size: 0.92rem;
        line-height: 1.6;
        margin-bottom: 8px;
    }

    div[data-testid="stButton"] > button {
        height: 50px;
        border-radius: 14px;
        font-size: 16px;
        font-weight: 700;
    }
    </style>
    """, unsafe_allow_html=True)

    left, right = st.columns([1, 1.2], gap="large")

    with left:
        st.markdown("""
        <div class="signup-side">
            <div class="signup-side-title">Create your secure account</div>
            <div class="signup-side-text">
                Join the AI Scam Detection System and start identifying suspicious messages,
                fake offers, phishing attempts, and fraud patterns with a cleaner cyber dashboard.
            </div>

            <div class="signup-point">✅ Analyze suspicious messages instantly</div>
            <div class="signup-point">✅ Track saved scam detection history</div>
            <div class="signup-point">✅ Review scam alerts and threat trends</div>
            <div class="signup-point">✅ Build a safer workflow before trusting unknown messages</div>
        </div>
        """, unsafe_allow_html=True)

    with right:
        st.markdown('<div class="signup-shell">', unsafe_allow_html=True)
        st.markdown('<div class="signup-card">', unsafe_allow_html=True)

        st.markdown('<div class="signup-badge">Get Started</div>', unsafe_allow_html=True)
        st.markdown('<div class="signup-title">Create Account</div>', unsafe_allow_html=True)
        st.markdown(
            '<div class="signup-subtitle">Set up your profile to start scanning suspicious texts, payment requests, phishing messages, and online scam content.</div>',
            unsafe_allow_html=True
        )

        st.markdown("""
        <div class="rules-box">
            <div class="rules-heading">Account rules</div>
            <div class="rule-item"><b>Username:</b> minimum 4 characters, only letters and numbers.</div>
            <div class="rule-item"><b>Password:</b> minimum 8 characters with uppercase, lowercase, number, and special character.</div>
        </div>
        """, unsafe_allow_html=True)

        username = st.text_input("Username", placeholder="Choose a username")
        email = st.text_input("Email", placeholder="Enter your email")
        password = st.text_input("Password", type="password", placeholder="Create a strong password")
        confirm = st.text_input("Confirm Password", type="password", placeholder="Re-enter your password")

        if st.button("Create Account", use_container_width=True):
            username = username.strip()
            email = email.strip()

            if username == "" or email == "" or password == "" or confirm == "":
                st.warning("Please fill in all fields.")
                st.markdown('</div>', unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)
                return

            if len(username) < 4:
                st.error("Username must be at least 4 characters.")
                st.markdown('</div>', unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)
                return

            if not username.isalnum():
                st.error("Username must contain only letters and numbers.")
                st.markdown('</div>', unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)
                return

            if not validate_email(email):
                st.error("Please enter a valid email address.")
                st.markdown('</div>', unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)
                return

            pass_error = validate_password(password)
            if pass_error:
                st.error(pass_error)
                st.markdown('</div>', unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)
                return

            if password != confirm:
                st.error("Passwords do not match.")
                st.markdown('</div>', unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)
                return

            cursor.execute("SELECT * FROM users WHERE username=?", (username,))
            if cursor.fetchone():
                st.error("Username already exists.")
                st.markdown('</div>', unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)
                return

            cursor.execute("SELECT * FROM users WHERE email=?", (email,))
            if cursor.fetchone():
                st.error("Email already exists.")
                st.markdown('</div>', unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)
                return

            hashed = hash_password(password)

            cursor.execute(
                "INSERT INTO users(username,email,password) VALUES(?,?,?)",
                (username, email, hashed)
            )
            conn.commit()

            st.success("Account created successfully. Please login.")

        st.markdown('</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)