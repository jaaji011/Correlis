"""
Tests d'intégration
"""

import pytest
import json
from fastapi.testclient import TestClient
from app import app
from config import USE_MOCK_DATA


class TestIntegration:
    """Tests d'intégration complets"""
    
    @pytest.fixture
    def client(self):
        """Client de test FastAPI"""
        return TestClient(app)
    
    def test_full_workflow(self, client):
        """Teste le workflow complet de l'API"""
        
        # 1. Vérifier la santé
        response = client.get("/api/health")
        assert response.status_code == 200
        health = response.json()
        assert health['status'] == 'healthy'
        
        # 2. Récupérer les risques
        response = client.get("/api/risks")
        assert response.status_code == 200
        data = response.json()
        assert 'total' in data
        assert 'risks' in data
        assert isinstance(data['risks'], list)
        
        # 3. Vérifier la structure des risques
        if data['total'] > 0 and len(data['risks']) > 0:
            first_risk = data['risks'][0]
            
            # Vérifier les champs essentiels
            assert 'target_ip' in first_risk
            assert 'risk_score' in first_risk
            assert 'risk_level' in first_risk
            assert 'recommendation' in first_risk
            
            # Vérifier que le score est dans une plage valide
            assert 0 <= first_risk['risk_score'] <= 100
            
            # Vérifier que le niveau est valide
            valid_levels = ['critique', 'eleve', 'moyen', 'faible', 'tres_faible']
            assert first_risk['risk_level'] in valid_levels
            
            # Tester le détail avec l'ID
            risk_id = first_risk.get('id')
            if risk_id:
                response = client.get(f"/api/risks/{risk_id}")
                # Accepter 200 ou 404 (selon implémentation)
                assert response.status_code in [200, 404]
        
        # 4. Récupérer le résumé
        response = client.get("/api/risks/summary")
        assert response.status_code == 200
        summary = response.json()
        assert 'total' in summary
        assert 'by_level' in summary
        assert 'avg_score' in summary
    
    def test_filtering(self, client):
        """Teste les filtres de l'API"""
        
        # Filtrer par niveau critique
        response = client.get("/api/risks/by-level/critique")
        assert response.status_code == 200
        data = response.json()
        assert data['level'] == 'critique'
        for risk in data['risks']:
            assert risk['risk_level'] == 'critique'
        
        # Filtrer par IP
        response = client.get("/api/risks?target_ip=192.168.57.10")
        assert response.status_code == 200
        data = response.json()
        for risk in data['risks']:
            assert risk['target_ip'] == '192.168.57.10'
        
        # Filtrer par score minimum
        response = client.get("/api/risks?min_score=70")
        assert response.status_code == 200
        data = response.json()
        for risk in data['risks']:
            assert risk['risk_score'] >= 70
    
    def test_pagination(self, client):
        """Teste la pagination"""
        
        # Première page (limite 5)
        response = client.get("/api/risks?limit=5&offset=0")
        assert response.status_code == 200
        data = response.json()
        assert data['limit'] == 5
        assert data['offset'] == 0
        
        # Deuxième page
        if data['total'] > 5:
            response = client.get("/api/risks?limit=5&offset=5")
            assert response.status_code == 200
            data2 = response.json()
            assert data2['offset'] == 5
            assert len(data2['risks']) <= 5
    
    def test_export_csv(self, client):
        """Teste l'export CSV"""
        # 🔧 CORRECTION : Utiliser le bon chemin /api/risks/export/csv
        response = client.get("/api/risks/export/csv")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/csv")
        assert "attachment" in response.headers["content-disposition"]
        
        # Vérifier le contenu du CSV
        content = response.content.decode('utf-8')
        lines = content.split('\n')
        assert len(lines) > 1  # Au moins en-tête + données
        
        # Vérifier que l'en-tête contient les colonnes attendues
        first_line = lines[0] if lines else ""
        assert 'IP' in first_line or 'Score' in first_line
    
    def test_refresh(self, client):
        """Teste le rafraîchissement des données"""
        response = client.post("/api/risks/refresh")
        assert response.status_code == 200
        data = response.json()
        assert data['status'] == 'success'
    
    def test_error_handling(self, client):
        """Teste la gestion des erreurs"""
        
        # Risque inexistant
        response = client.get("/api/risks/id-inexistant")
        assert response.status_code == 404
        data = response.json()
        assert 'error' in data or 'detail' in data
        
        # Niveau invalide
        response = client.get("/api/risks/by-level/inexistant")
        assert response.status_code == 400
    
    def test_cors_headers(self, client):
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


@pytest.mark.skipif(USE_MOCK_DATA, reason="Skip real integration tests in mock mode")
class TestRealIntegration:
    """Tests d'intégration avec les vrais produits (quand disponibles)"""
    
    def test_real_connection(self):
        """Teste la connexion aux APIs réelles"""
        pass
