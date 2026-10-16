"""
Génération d'un rapport de tests HTML
"""

import pytest
from pathlib import Path
import datetime

def generate_report():
    """
    Génère un rapport de tests au format HTML
    """
    report_path = Path("tests/report.html")
    
    # Exécuter les tests avec pytest-cov
    import subprocess
    subprocess.run([
        "pytest",
        "tests/",
        "-v",
        "--cov=models",
        "--cov=engine",
        "--cov=providers",
        "--cov-report=html",
        "--cov-report=term"
    ])
    
    print("Rapport généré dans htmlcov/index.html")
    
    # Créer un résumé simple
    summary = {
        "date": datetime.datetime.now().isoformat(),
        "project": "Moteur de Corrélation des Risques",
        "version": "1.0.0"
    }
    
    with open("tests/report_summary.json", "w") as f:
        import json
        json.dump(summary, f, indent=2)
    
    print("Résumé sauvegardé dans tests/report_summary.json")

if __name__ == "__main__":
    generate_report()
