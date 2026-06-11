import streamlit as st
import pandas as pd
from database import cursor

def dashboard():

    st.title("🛡 Scam Detection Dashboard")

    cursor.execute("SELECT COUNT(*) FROM history")
    total = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM history WHERE risk_level='High Risk'")
    scams = cursor.fetchone()[0]

    safe = total - scams

    col1,col2,col3 = st.columns(3)

    col1.metric("Total Scans", total)
    col2.metric("Safe Messages", safe)
    col3.metric("Scam Messages", scams)