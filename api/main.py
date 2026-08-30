"""
API — Phase 4
Expose les vulnérabilités CVE stockées en base via des endpoints REST.

Usage:
    uvicorn api.main:app --reload --port 8000

Documentation interactive automatique disponible sur :
    http://localhost:8000/docs
"""

import os
from datetime import date
from typing import Optional

from fastapi import FastAPI, Query, HTTPException
from sqlalchemy import create_engine, text
from dotenv import load_dotenv

load_dotenv()

DB_URL = os.getenv("DATABASE_URL", "postgresql://user:password@localhost:5432/cyber_db")
engine = create_engine(DB_URL)

app = FastAPI(
    title="Cyber Threat Intelligence API",
    description="API d'exposition des vulnérabilités CVE synchronisées depuis la NVD",
    version="1.0.0",
)


@app.get("/")
def root():
    return {
        "message": "Cyber Threat Intelligence API",
        "endpoints": ["/vulnerabilities/recent", "/vulnerabilities/critical",
                       "/vulnerabilities/{cve_id}", "/stats/summary"]
    }


@app.get("/vulnerabilities/recent")
def get_recent_vulnerabilities(
    limit: int = Query(default=20, le=200, description="Nombre max de résultats"),
    severity: Optional[str] = Query(default=None, description="Filtrer par sévérité (CRITICAL, HIGH, MEDIUM, LOW)")
):
    """Retourne les CVE les plus récemment publiées, triées par date décroissante."""
    query = "SELECT cve_id, description, cvss_score, severity, published_date FROM vulnerabilities"
    params = {}

    if severity:
        query += " WHERE severity = :severity"
        params["severity"] = severity.upper()

    query += " ORDER BY published_date DESC LIMIT :limit"
    params["limit"] = limit

    with engine.connect() as conn:
        result = conn.execute(text(query), params).mappings().all()

    return {"count": len(result), "results": [dict(r) for r in result]}


@app.get("/vulnerabilities/critical")
def get_critical_vulnerabilities(days: int = Query(default=30, description="Fenêtre en jours")):
    """Retourne les CVE critiques (CVSS >= 9.0) publiées dans les X derniers jours."""
    query = """
        SELECT cve_id, description, cvss_score, severity, published_date
        FROM vulnerabilities
        WHERE severity = 'CRITICAL'
          AND published_date >= NOW() - (:days || ' days')::INTERVAL
        ORDER BY cvss_score DESC, published_date DESC
    """
    with engine.connect() as conn:
        result = conn.execute(text(query), {"days": days}).mappings().all()

    return {"count": len(result), "results": [dict(r) for r in result]}


@app.get("/vulnerabilities/{cve_id}")
def get_vulnerability_detail(cve_id: str):
    """Retourne le détail d'une CVE précise, avec ses produits affectés."""
    with engine.connect() as conn:
        vuln = conn.execute(
            text("SELECT * FROM vulnerabilities WHERE cve_id = :cve_id"),
            {"cve_id": cve_id.upper()}
        ).mappings().first()

        if not vuln:
            raise HTTPException(status_code=404, detail=f"CVE {cve_id} non trouvée")

        products = conn.execute(
            text("SELECT vendor, product, version FROM affected_products WHERE cve_id = :cve_id"),
            {"cve_id": cve_id.upper()}
        ).mappings().all()

    return {**dict(vuln), "affected_products": [dict(p) for p in products]}


@app.get("/stats/summary")
def get_summary_stats():
    """Statistiques globales — utile pour alimenter un dashboard."""
    with engine.connect() as conn:
        total = conn.execute(text("SELECT COUNT(*) FROM vulnerabilities")).scalar()

        by_severity = conn.execute(text(
            "SELECT severity, COUNT(*) as count FROM vulnerabilities "
            "GROUP BY severity ORDER BY count DESC"
        )).mappings().all()

        top_vendors = conn.execute(text(
            "SELECT vendor, COUNT(DISTINCT cve_id) as count FROM affected_products "
            "GROUP BY vendor ORDER BY count DESC LIMIT 10"
        )).mappings().all()

        avg_score = conn.execute(text(
            "SELECT ROUND(AVG(cvss_score), 2) FROM vulnerabilities WHERE cvss_score IS NOT NULL"
        )).scalar()

    return {
        "total_vulnerabilities": total,
        "average_cvss_score": float(avg_score) if avg_score else None,
        "by_severity": [dict(r) for r in by_severity],
        "top_10_vendors": [dict(r) for r in top_vendors],
    }