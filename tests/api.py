
"""
Tests de l'API REST
"""

import pytest
from fastapi.testclient import TestClient
from app import app

client = TestClient(app)


def test_root():
    """Teste l'endpoint racine"""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["message"] == "Moteur de Corrélation des Risques"
    assert data["status"] == "operational"


def test_get_risks():
    """Teste l'endpoint /api/risks"""
    response = client.get("/api/risks")
    assert response.status_code == 200
    data = response.json()
    assert "total" in data
    assert "risks" in data
    assert isinstance(data["risks"], list)


def test_get_risks_with_filters():
    """Teste les filtres sur /api/risks"""
    response = client.get("/api/risks?risk_level=critique&limit=10")
    assert response.status_code == 200
    data = response.json()
    for risk in data["risks"]:
        assert risk["risk_level"] == "critique"


def test_get_risk_detail():
    """Teste l'endpoint /api/risks/{risk_id}"""
    # D'abord récupérer un ID
    response = client.get("/api/risks")
    risks = response.json()["risks"]
    
    if risks:
        risk_id = risks[0]["id"]
        response = client.get(f"/api/risks/{risk_id}")
        assert response.status_code == 200
        data = response.json()
        assert data["id"] == risk_id


def test_get_risk_detail_not_found():
    """Teste un ID de risque inexistant"""
    response = client.get("/api/risks/id-inexistant")
    assert response.status_code == 404
    data = response.json()
    assert "error" in data


def test_get_summary():
    """Teste l'endpoint /api/risks/summary"""
    response = client.get("/api/risks/summary")
    assert response.status_code == 200
    data = response.json()
    assert "total" in data
    assert "by_level" in data
    assert "avg_score" in data
    assert "critical_count" in data


def test_health_check():
    """Teste l'endpoint /api/health"""
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"


def test_refresh():
    """Teste l'endpoint /api/risks/refresh"""
    response = client.post("/api/risks/refresh")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"


def test_export_csv():
    """Teste l'export CSV"""
    response = client.get("/api/export/csv")
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/csv"
    assert "attachment" in response.headers["content-disposition"]


def test_get_risks_by_level():
    """Teste /api/risks/by-level/{level}"""
    response = client.get("/api/risks/by-level/critique")
    assert response.status_code == 200
    data = response.json()
    assert data["level"] == "critique"
    for risk in data["risks"]:
        assert risk["risk_level"] == "critique"


def test_get_risks_by_ip():
    """Teste /api/risks/by-ip/{ip}"""
    response = client.get("/api/risks")
    risks = response.json()["risks"]
    
    if risks:
        ip = risks[0]["target_ip"]
        response = client.get(f"/api/risks/by-ip/{ip}")
        assert response.status_code == 200
        data = response.json()
        assert data["target_ip"] == ip
        for risk in data["risks"]:
            assert risk["target_ip"] == ip


def test_get_risks_by_cve():
    """Teste /api/risks/by-cve/{cve}"""
    response = client.get("/api/risks")
    risks = response.json()["risks"]
    
    if risks and risks[0].get("unique_cves"):
        cve = risks[0]["unique_cves"][0]
        response = client.get(f"/api/risks/by-cve/{cve}")
        assert response.status_code == 200
        data = response.json()
        assert data["cve"] == cve


def test_update_status():
    """Teste la mise à jour du statut"""
    response = client.get("/api/risks")
    risks = response.json()["risks"]
    
    if risks:
        risk_id = risks[0]["id"]
        response = client.put(
            f"/api/risks/{risk_id}/status",
            json={"status": "en_cours", "comment": "Patch en validation"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "success"


def test_cors():
    """Teste les en-têtes CORS"""
    response = client.options(
        "/api/risks",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET"
        }
    )
    assert response.status_code == 200
    assert "access-control-allow-origin" in response.headers
    assert "access-control-allow-methods" in response.headers
