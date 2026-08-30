"""
DAG — Pipeline quotidien de synchronisation des CVE (NVD)
Exécute le script d'ingestion tous les jours pour maintenir la base à jour.
"""

from airflow import DAG
from airflow.operators.bash import BashOperator
from datetime import datetime, timedelta

default_args = {
    "owner": "khaoula",
    "retries": 2,
    "retry_delay": timedelta(minutes=5),
}

with DAG(
    dag_id="cve_daily_sync",
    default_args=default_args,
    description="Synchronisation quotidienne des vulnérabilités CVE depuis l'API NVD",
    schedule="@daily",              # tous les jours à minuit UTC
    start_date=datetime(2026, 8, 1),
    catchup=False,                  # ne pas rattraper les exécutions passées manquées
    tags=["cybersecurity", "cve", "nvd"],
) as dag:

    ingest_cves = BashOperator(
        task_id="ingest_cves",
        bash_command="python /opt/airflow/project/src/ingest.py",
    )

    ingest_cves