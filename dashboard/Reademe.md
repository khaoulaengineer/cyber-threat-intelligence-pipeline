<div align="center">

# 🛡️ Cyber Threat Intelligence Pipeline

**Pipeline automatisé de veille en vulnérabilités, de l'ingestion à la visualisation**

![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python&logoColor=white)
![Airflow](https://img.shields.io/badge/Airflow-Orchestration-red?logo=apacheairflow)
![FastAPI](https://img.shields.io/badge/FastAPI-API-teal?logo=fastapi)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Database-blue?logo=postgresql)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-orange?logo=streamlit)
![Status](https://img.shields.io/badge/Status-Terminé-brightgreen)

</div>

---

## 📑 Table des matières

- [Contexte](#-contexte)
- [Architecture](#-architecture)
- [Résultats clés](#-résultats-clés)
- [Démarche](#-démarche)
- [Stack technique](#-stack-technique)
- [Structure du projet](#-structure-du-projet)
- [Reproduire le projet](#️-reproduire-le-projet)
- [Pistes d'amélioration](#-pistes-damélioration)

---

## 🎯 Contexte

Les équipes sécurité doivent suivre en continu les nouvelles vulnérabilités (CVE) publiées pour évaluer leur exposition et prioriser les correctifs. Faire cette veille manuellement est chronophage et peu fiable à l'échelle.

Ce projet automatise entièrement cette veille : synchronisation quotidienne depuis la base officielle NVD (NIST), stockage structuré, exposition via API, et visualisation dans un dashboard exploitable par une équipe sécurité.

---

## 🏗 Architecture

```
   API NVD (NIST)
        │
        ▼
 ┌──────────────┐      quotidien       ┌──────────────┐
 │   Airflow    │ ───────────────────▶ │  PostgreSQL  │
 │ (orchestre)  │   ingestion CVE      │  (cyber_db)  │
 └──────────────┘                      └──────┬───────┘
                                               │
                        ┌──────────────────────┴──────────────────────┐
                        ▼                                              ▼
                 ┌─────────────┐                              ┌──────────────┐
                 │   FastAPI   │                              │  Streamlit   │
                 │ (endpoints) │                              │  Dashboard   │
                 └─────────────┘                              └──────────────┘
```

Airflow synchronise quotidiennement les CVE nouvelles/modifiées vers PostgreSQL. Cette base alimente à la fois une API REST (FastAPI) et un dashboard interactif (Streamlit), tous deux lisant les mêmes données à jour.

---

## 📈 Résultats clés

<div align="center">

| Indicateur | Valeur |
|:---|:---:|
| CVE synchronisées (backfill initial, 30 jours) | **21 808** |
| Fréquence de synchronisation | Quotidienne (automatisée) |
| Endpoints API exposés | 4 |
| Visuels dashboard | 4 KPI + 4 graphiques |

</div>

> 💡 Le pipeline est **incrémental** : après le premier backfill, seules les CVE nouvelles ou modifiées depuis la dernière synchronisation réussie sont récupérées — pas de re-téléchargement inutile de la base entière chaque jour.

---

## 🔍 Démarche

| Étape | Description | Composant |
|:---|:---|:---|
| **1. Ingestion** | Synchronisation incrémentale des CVE depuis l'API NVD 2.0 | `src/ingest.py` |
| **2. Stockage** | Modèle relationnel PostgreSQL (vulnérabilités + produits affectés) | `sql/schema.sql` |
| **3. Orchestration** | Automatisation quotidienne via Airflow (Docker) | `airflow/dags/cve_daily_sync.py` |
| **4. Exposition** | API REST avec 4 endpoints (récentes, critiques, détail, stats) | `api/main.py` |
| **5. Visualisation** | Dashboard interactif thème sombre (KPI, tendances, top vendeurs) | `dashboard/app.py` |

---

## 🛠 Stack technique

`Python` · `Apache Airflow` · `Docker` · `PostgreSQL` · `FastAPI` · `Streamlit` · `Plotly`

---

## 📁 Structure du projet

```
cyber-threat-pipeline/
│
├── airflow/
│   ├── dags/
│   │   └── cve_daily_sync.py     ← DAG d'orchestration quotidienne
│   └── docker-compose.yaml       ← Configuration Airflow (officielle Apache)
│
├── api/
│   └── main.py                   ← API FastAPI (4 endpoints)
│
├── dashboard/
│   └── app.py                    ← Dashboard Streamlit
│
├── src/
│   └── ingest.py                 ← Script d'ingestion incrémentale NVD → PostgreSQL
│
├── sql/
│   └── schema.sql                ← Schéma PostgreSQL (3 tables)
│
├── docs/
│   └── architecture.png          ← Schéma d'architecture du pipeline
│
└── requirements.txt
```

---

## ▶️ Reproduire le projet

```bash
# 1. Environnement Python
python -m venv venv
venv\Scripts\activate          # Windows
pip install -r requirements.txt

# 2. Base de données
# Exécuter sql/schema.sql dans une base PostgreSQL nommée cyber_db

# 3. Variables d'environnement (.env à la racine)
# NVD_API_KEY=votre_cle_nvd
# DATABASE_URL=postgresql://user:password@localhost:5432/cyber_db

# 4. Premier test d'ingestion manuelle
python src/ingest.py

# 5. Orchestration Airflow (Docker requis)
cd airflow
docker compose up -d
# Interface : http://localhost:8080 (airflow/airflow)

# 6. API (depuis la racine du projet)
uvicorn api.main:app --reload --port 8000
# Documentation interactive : http://localhost:8000/docs

# 7. Dashboard
streamlit run dashboard/app.py
# Interface : http://localhost:8501
```

---

## 🚀 Pistes d'amélioration

- [ ] Alerting automatique (email/Slack) sur détection de nouvelles CVE critiques
- [ ] Enrichissement avec données d'exploitation active (CISA KEV)
- [ ] Déploiement du dashboard sur Streamlit Cloud pour accès public
- [ ] Authentification sur l'API pour un usage en production

---

<div align="center">

Projet réalisé par **Khaoula lougmi** — étudiante en ingénieurie des données à l'ENSAH, Université Abdelmalek Essaâdi

</div>