"""
Ingestion — Phase 2
Récupère les CVE nouvelles/modifiées depuis la dernière synchronisation
et les insère/met à jour dans PostgreSQL.

Usage:
    python src/ingest.py
"""

import requests
import os
import time
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
from sqlalchemy import create_engine, text

load_dotenv()

API_KEY = os.getenv("NVD_API_KEY")
DB_URL = os.getenv("DATABASE_URL", "postgresql://user:password@localhost:5432/cyber_db")
BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Nombre de jours à récupérer lors du tout premier run (pas d'historique en base)
INITIAL_BACKFILL_DAYS = 30


def get_last_sync(engine):
    """Récupère la date de fin de la dernière synchronisation réussie."""
    with engine.connect() as conn:
        result = conn.execute(text(
            "SELECT last_mod_end FROM sync_log WHERE status = 'success' "
            "ORDER BY sync_timestamp DESC LIMIT 1"
        )).fetchone()

    if not result:
        return None

    last_sync = result[0]
    # PostgreSQL renvoie un datetime "naive" (sans fuseau horaire).
    # On le rend "aware" en UTC pour pouvoir le comparer à datetime.now(timezone.utc).
    if last_sync.tzinfo is None:
        last_sync = last_sync.replace(tzinfo=timezone.utc)

    return last_sync


def fetch_cves(start_date, end_date):
    """Récupère toutes les CVE modifiées entre deux dates (avec pagination)."""
    headers = {"apiKey": API_KEY} if API_KEY else {}
    all_vulnerabilities = []
    start_index = 0
    results_per_page = 200

    while True:
        params = {
            "lastModStartDate": start_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate": end_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "startIndex": start_index,
            "resultsPerPage": results_per_page,
        }
        response = requests.get(BASE_URL, headers=headers, params=params)
        response.raise_for_status()
        data = response.json()

        vulns = data.get("vulnerabilities", [])
        all_vulnerabilities.extend(vulns)

        total = data.get("totalResults", 0)
        start_index += results_per_page

        print(f"  Récupéré {len(all_vulnerabilities)}/{total} CVE...")

        if start_index >= total:
            break

        # Respect du rate limit (0.6s entre requêtes avec clé API = safe)
        time.sleep(0.6)

    return all_vulnerabilities


def parse_cve(item):
    """Transforme un objet CVE brut de l'API en dict prêt pour insertion."""
    cve = item["cve"]
    cve_id = cve["id"]

    description = next(
        (d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"),
        None
    )

    metrics = cve.get("metrics", {})
    score, version, severity = None, None, None

    if "cvssMetricV31" in metrics:
        m = metrics["cvssMetricV31"][0]["cvssData"]
        score, version, severity = m["baseScore"], "3.1", m.get("baseSeverity")
    elif "cvssMetricV30" in metrics:
        m = metrics["cvssMetricV30"][0]["cvssData"]
        score, version, severity = m["baseScore"], "3.0", m.get("baseSeverity")
    elif "cvssMetricV2" in metrics:
        m = metrics["cvssMetricV2"][0]["cvssData"]
        score, version = m["baseScore"], "2.0"
        # CVSS v2 n'a pas de baseSeverity natif, on le déduit du score
        severity = "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"

    # Produits affectés (structure imbriquée de l'API NVD)
    products = []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                if cpe_match.get("vulnerable"):
                    criteria = cpe_match.get("criteria", "")
                    parts = criteria.split(":")
                    if len(parts) > 4:
                        products.append({
                            "vendor": parts[3],
                            "product": parts[4],
                            "version": parts[5] if len(parts) > 5 else None,
                        })

    return {
        "cve_id": cve_id,
        "description": description,
        "cvss_score": score,
        "cvss_version": version,
        "severity": severity,
        "published_date": cve.get("published"),
        "last_modified_date": cve.get("lastModified"),
        "products": products,
    }


def upsert_cves(engine, parsed_cves):
    with engine.begin() as conn:
        for c in parsed_cves:
            conn.execute(text("""
                INSERT INTO vulnerabilities
                    (cve_id, description, cvss_score, cvss_version, severity,
                     published_date, last_modified_date, updated_at)
                VALUES
                    (:cve_id, :description, :cvss_score, :cvss_version, :severity,
                     :published_date, :last_modified_date, NOW())
                ON CONFLICT (cve_id) DO UPDATE SET
                    description = EXCLUDED.description,
                    cvss_score = EXCLUDED.cvss_score,
                    cvss_version = EXCLUDED.cvss_version,
                    severity = EXCLUDED.severity,
                    last_modified_date = EXCLUDED.last_modified_date,
                    updated_at = NOW()
            """), {k: v for k, v in c.items() if k != "products"})

            # Produits affectés : on supprime les anciens puis on réinsère (simple et fiable)
            conn.execute(text("DELETE FROM affected_products WHERE cve_id = :cve_id"),
                         {"cve_id": c["cve_id"]})
            for p in c["products"]:
                conn.execute(text("""
                    INSERT INTO affected_products (cve_id, vendor, product, version)
                    VALUES (:cve_id, :vendor, :product, :version)
                """), {"cve_id": c["cve_id"], **p})


def log_sync(engine, start_date, end_date, nb_records, status):
    with engine.begin() as conn:
        conn.execute(text("""
            INSERT INTO sync_log (last_mod_start, last_mod_end, nb_records, status)
            VALUES (:start, :end, :nb, :status)
        """), {"start": start_date, "end": end_date, "nb": nb_records, "status": status})


if __name__ == "__main__":
    engine = create_engine(DB_URL)

    last_sync = get_last_sync(engine)
    end_date = datetime.now(timezone.utc)

    if last_sync:
        start_date = last_sync
        print(f"Synchronisation incrémentale depuis : {start_date}")
    else:
        start_date = end_date - timedelta(days=INITIAL_BACKFILL_DAYS)
        print(f"Premier run — backfill des {INITIAL_BACKFILL_DAYS} derniers jours depuis : {start_date}")

    # L'API limite les fenêtres à 120 jours max — sécurité si jamais start_date est trop ancienne
    if (end_date - start_date).days > 120:
        start_date = end_date - timedelta(days=120)

    try:
        raw_vulns = fetch_cves(start_date, end_date)
        parsed = [parse_cve(v) for v in raw_vulns]
        upsert_cves(engine, parsed)
        log_sync(engine, start_date, end_date, len(parsed), "success")
        print(f"\n✅ Synchronisation terminée : {len(parsed)} CVE traitées.")
    except Exception as e:
        log_sync(engine, start_date, end_date, 0, "failed")
        print(f"\n❌ Erreur durant la synchronisation : {e}")
        raise