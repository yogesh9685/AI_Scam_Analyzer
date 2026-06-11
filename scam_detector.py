import re
import sys
import os
import pickle

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# ---------------- LOAD ML MODEL ----------------
model = pickle.load(open("models/model.pkl", "rb"))
vectorizer = pickle.load(open("models/vectorizer.pkl", "rb"))

def analyze_message(text):

    text_lower = text.lower()

    risk_score = 0
    trust_score = 0
    flags = []
    trust = []
    reasons = []

    # ---------------- BASIC SCAM PATTERNS ----------------

    urgency_words = ["urgent","immediately","act now","last chance","hurry"]

    payment_words = [
        "registration fee","processing fee","security deposit",
        "advance payment","pay rs","deposit","joining fee"
    ]

    scam_platforms = ["telegram","signal"]

    crypto_words = ["usdt","crypto","bitcoin","ethereum"]

    data_entry_patterns = [
        "data entry","accuracy","qc report",
        "deduction per error","per page","typing work"
    ]

    # ---------------- URGENCY ----------------
    for word in urgency_words:
        if word in text_lower:
            risk_score += 8
            flags.append("Urgency Pressure")

    # ---------------- PAYMENT ----------------
    if any(word in text_lower for word in payment_words):
        if "job" in text_lower or "work" in text_lower:
            risk_score += 25
            flags.append("Advance Payment Scam")
        else:
            risk_score += 10

    # ---------------- PLATFORM ----------------
    for platform in scam_platforms:
        if platform in text_lower:
            risk_score += 10
            flags.append("Suspicious Platform")

    # ---------------- CRYPTO ----------------
    for c in crypto_words:
        if c in text_lower:
            risk_score += 20
            flags.append("Crypto Payment")

    # ---------------- USERNAME ----------------
    if re.search(r"@\w{4,}", text):
        risk_score += 10
        flags.append("Direct Username Contact")

    # ---------------- EMAIL ----------------
    emails = re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-z]{2,}", text)

    for email in emails:
        if "gmail.com" in email or "yahoo.com" in email:
            risk_score += 5
            flags.append("Generic Email")
        else:
            trust_score += 8
            trust.append("Professional Email")

    # ---------------- URL ----------------
    urls = re.findall(r"https?://\S+", text)

    for url in urls:
        if "bit.ly" in url or "tinyurl" in url:
            risk_score += 15
            flags.append("Short URL")

    # ---------------- DATA ENTRY BASIC ----------------
    count = sum(1 for p in data_entry_patterns if p in text_lower)

    if count >= 3:
        risk_score += 20
        flags.append("Data Entry Pattern")

    # ---------------- ADVANCED SCAM PATTERNS (NEW 🔥) ----------------

    if "deposit" in text_lower and ("job" in text_lower or "project" in text_lower):
        risk_score += 30
        flags.append("Deposit Job Scam")

    if "non-refundable" in text_lower:
        risk_score += 20
        flags.append("Non Refundable Fee")

    if "accuracy" in text_lower and "deduction" in text_lower:
        risk_score += 25
        flags.append("QC Deduction Trap")

    if "200 pages" in text_lower or "per page" in text_lower:
        risk_score += 15
        flags.append("Unrealistic Workload")

    if "15 days" in text_lower and "pages" in text_lower:
        risk_score += 15
        flags.append("Tight Deadline Trap")

    # ---------------- SALARY ----------------
    match = re.search(r"\₹?\s?\d{5,}", text)

    if match:
        salary = int(re.sub(r"\D","",match.group()))
        if salary > 100000:
            risk_score += 20
            flags.append("Unrealistic Salary")

    # ---------------- TRUST SIGNALS ----------------

    if "linkedin" in text_lower:
        trust_score += 8
        trust.append("LinkedIn")

    if "office" in text_lower or "location" in text_lower or "address" in text_lower:
        trust_score += 8
        trust.append("Office Info")

    if "pvt ltd" in text_lower or "private limited" in text_lower:
        trust_score += 10
        trust.append("Registered Company")

    if "do not share otp" in text_lower:
        trust_score += 20
        trust.append("OTP Safety")

    # ---------------- ML PREDICTION ----------------
    try:
        ml_pred = model.predict(vectorizer.transform([text_lower]))[0]

        if ml_pred == 1:
            risk_score += 25
            reasons.append("ML Model: Scam detected")
        else:
            trust_score += 10
            trust.append("ML Model: Safe")

    except:
        reasons.append("ML error")

    # ---------------- FINAL SCORE ----------------
    final_score = risk_score - trust_score
    final_score = max(0, min(100, final_score))

    # ---------------- RISK LEVEL ----------------
    if final_score >= 70:
        risk_level = "High Risk"
    elif final_score >= 35:
        risk_level = "Medium Risk"
    else:
        risk_level = "Low Risk"

    confidence = str(75 + min(final_score // 4, 20)) + "%"

    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "confidence": confidence,
        "red_flags": list(set(flags)),
        "trust_signals": list(set(trust)),
        "reasons": list(set(reasons))
    }