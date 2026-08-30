import requests
import os
from dotenv import load_dotenv

load_dotenv()  # charge les variables depuis le fichier .env

API_KEY = os.getenv("NVD_API_KEY")
BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def test_connection():
    headers = {"apiKey": API_KEY} if API_KEY else {}

    if not API_KEY:
        print("⚠️  Pas de clé API détectée — la requête va quand même passer,")
        print("   mais avec un rate limit beaucoup plus restrictif (5 req/30s).\n")

    params = {
        "resultsPerPage": 5,   # on ne demande que 5 résultats pour tester
    }

    print("Appel à l'API NVD en cours...")
    response = requests.get(BASE_URL, headers=headers, params=params)

    if response.status_code != 200:
        print(f"❌ Erreur : status code {response.status_code}")
        print(response.text[:500])
        return

    data = response.json()
    total = data.get("totalResults", 0)
    print(f"✅ Connexion réussie. Total de CVE dans la base : {total:,}\n")

    print("Les 5 CVE retournées :")
    print("-" * 60)
    for item in data.get("vulnerabilities", []):
        cve = item["cve"]
        cve_id = cve["id"]
        published = cve.get("published", "N/A")

        # Description en anglais (langue par défaut de la NVD)
        description = next(
            (d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"),
            "Pas de description"
        )

        # Score CVSS (v3.1 en priorité, sinon v2)
        metrics = cve.get("metrics", {})
        score = "N/A"
        if "cvssMetricV31" in metrics:
            score = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
        elif "cvssMetricV2" in metrics:
            score = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]

        print(f"{cve_id} | Score CVSS: {score} | Publiée le: {published[:10]}")
        print(f"  → {description[:100]}...")
        print()


if __name__ == "__main__":
    test_connection()