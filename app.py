"""Streamlit entry point - Phase 1 health check.

Run with:  streamlit run app.py
Later phases add the real analysis pages. Until then this page only verifies
that the environment is set up correctly.
"""

import streamlit as st

from src.health import run_health_check

st.set_page_config(page_title="Phishing Triage Platform", page_icon="🛡️", layout="wide")

st.title("Phishing Email Triage & Threat Intelligence Platform")
st.caption("Phase 1: environment health check. Email analysis is not implemented yet.")

report = run_health_check()

if report["status"] == "ok":
    st.success("Environment check passed: all required packages are installed.")
else:
    st.warning("Environment check found missing packages. See the table below.")

col1, col2, col3 = st.columns(3)
col1.metric("App version", report["app_version"])
col2.metric("Python", report["python_version"])
col3.metric("Platform", report["platform"])

st.subheader("Required packages")
st.table(
    [
        {
            "package": p["name"],
            "installed": "yes" if p["installed"] else "NO",
            "version": p["version"] or "-",
        }
        for p in report["packages"]
    ]
)

st.subheader("Optional services")
st.caption(
    "Shows only whether a credential is configured. Values are never displayed. "
    "The app works without any of them."
)
st.table(
    [
        {"setting": name, "state": "configured" if ok else "not configured"}
        for name, ok in report["optional_services_configured"].items()
    ]
)

with st.expander("Raw health report (JSON)"):
    st.json(report)

st.info(
    "Safety reminder: this tool treats every email as untrusted data. It never opens "
    "URLs or runs attachments from a message."
)
