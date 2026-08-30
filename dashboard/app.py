"""
Dashboard — Phase 5
Cyber Threat Intelligence Dashboard, thème sombre, alimenté par PostgreSQL.

Usage:
    streamlit run dashboard/app.py
"""

import os
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from sqlalchemy import create_engine
from dotenv import load_dotenv

load_dotenv()

DB_URL = os.getenv("DATABASE_URL", "postgresql://user:password@localhost:5432/cyber_db")
engine = create_engine(DB_URL)

# ---------- Configuration de la page ----------
st.set_page_config(
    page_title="Cyber Threat Intelligence Dashboard",
    page_icon="🛡️",
    layout="wide",
)

# ---------- Thème sombre custom (CSS) ----------
st.markdown("""
    <style>
    .stApp { background-color: #0e1117; }
    [data-testid="stMetricValue"] { color: #ff4b4b; font-size: 2rem; }
    [data-testid="stMetricLabel"] { color: #c9c9c9; }
    h1, h2, h3 { color: #ffffff; }
    </style>
""", unsafe_allow_html=True)

SEVERITY_COLORS = {
    "CRITICAL": "#ff4b4b",
    "HIGH": "#ff9f40",
    "MEDIUM": "#ffd93d",
    "LOW": "#6bcB77",
}

# ---------- Chargement des données ----------
@st.cache_data(ttl=3600)
def load_data():
    vulns = pd.read_sql("SELECT * FROM vulnerabilities", engine)
    products = pd.read_sql("SELECT * FROM affected_products", engine)
    vulns["published_date"] = pd.to_datetime(vulns["published_date"], utc=True)
    return vulns, products

vulns, products = load_data()

# ---------- En-tête ----------
st.title("🛡️ Cyber Threat Intelligence Dashboard")
st.caption("Suivi des vulnérabilités CVE synchronisées depuis la National Vulnerability Database (NVD)")

# ---------- Filtre de date ----------
col_filter, _ = st.columns([1, 3])
with col_filter:
    days_window = st.selectbox("Fenêtre d'analyse", [7, 30, 90, 365], index=1, format_func=lambda x: f"{x} derniers jours")

cutoff = pd.Timestamp.now(tz="UTC") - pd.Timedelta(days=days_window)
vulns_filtered = vulns[vulns["published_date"] >= cutoff]

# ---------- KPI Cards ----------
col1, col2, col3, col4 = st.columns(4)

with col1:
    st.metric("Total CVE (période)", f"{vulns_filtered['cve_id'].nunique():,}")

with col2:
    nb_critical = vulns_filtered[vulns_filtered["severity"] == "CRITICAL"]["cve_id"].nunique()
    st.metric("CVE Critiques", f"{nb_critical:,}")

with col3:
    avg_score = vulns_filtered["cvss_score"].mean()
    st.metric("Score CVSS moyen", f"{avg_score:.1f}" if pd.notna(avg_score) else "N/A")

with col4:
    nb_products = products[products["cve_id"].isin(vulns_filtered["cve_id"])]["product"].nunique()
    st.metric("Produits affectés", f"{nb_products:,}")

st.markdown("---")

# ---------- Ligne 1 : tendance + donut ----------
col_left, col_right = st.columns([2, 1])

with col_left:
    st.subheader("Évolution des CVE dans le temps")
    trend = vulns_filtered.groupby([vulns_filtered["published_date"].dt.date, "severity"]).size().reset_index(name="count")
    fig_trend = px.line(
        trend, x="published_date", y="count", color="severity",
        color_discrete_map=SEVERITY_COLORS,
        template="plotly_dark",
    )
    fig_trend.update_layout(plot_bgcolor="#0e1117", paper_bgcolor="#0e1117", legend_title_text="Sévérité")
    st.plotly_chart(fig_trend, use_container_width=True)

with col_right:
    st.subheader("Répartition par sévérité")
    severity_counts = vulns_filtered["severity"].value_counts().reset_index()
    severity_counts.columns = ["severity", "count"]
    fig_donut = go.Figure(data=[go.Pie(
        labels=severity_counts["severity"],
        values=severity_counts["count"],
        hole=0.55,
        marker=dict(colors=[SEVERITY_COLORS.get(s, "#888") for s in severity_counts["severity"]]),
    )])
    fig_donut.update_layout(
        template="plotly_dark", plot_bgcolor="#0e1117", paper_bgcolor="#0e1117",
        showlegend=True, margin=dict(t=10, b=10, l=10, r=10),
    )
    st.plotly_chart(fig_donut, use_container_width=True)

# ---------- Ligne 2 : top vendeurs + top produits ----------
col_left2, col_right2 = st.columns(2)

with col_left2:
    st.subheader("Top 10 vendeurs les plus touchés")
    merged = products[products["cve_id"].isin(vulns_filtered["cve_id"])]
    top_vendors = merged["vendor"].value_counts().head(10).sort_values()
    fig_vendors = px.bar(
        x=top_vendors.values, y=top_vendors.index, orientation="h",
        template="plotly_dark", labels={"x": "Nombre de CVE", "y": ""},
        color_discrete_sequence=["#ff4b4b"],
    )
    fig_vendors.update_layout(plot_bgcolor="#0e1117", paper_bgcolor="#0e1117")
    st.plotly_chart(fig_vendors, use_container_width=True)

with col_right2:
    st.subheader("Top 10 produits les plus vulnérables")
    top_products = merged["product"].value_counts().head(10).sort_values()
    fig_products = px.bar(
        x=top_products.values, y=top_products.index, orientation="h",
        template="plotly_dark", labels={"x": "Nombre de CVE", "y": ""},
        color_discrete_sequence=["#ff9f40"],
    )
    fig_products.update_layout(plot_bgcolor="#0e1117", paper_bgcolor="#0e1117")
    st.plotly_chart(fig_products, use_container_width=True)

# ---------- Table détaillée ----------
st.markdown("---")
st.subheader("Détail des CVE critiques récentes")
critical_recent = vulns_filtered[vulns_filtered["severity"] == "CRITICAL"].sort_values(
    "published_date", ascending=False
)[["cve_id", "cvss_score", "published_date", "description"]].head(20)
st.dataframe(critical_recent, use_container_width=True, hide_index=True)

st.caption(f"Dashboard alimenté par pipeline automatisé (Airflow) — Dernière actualisation des données visible dans sync_log")