"""
Tests de performance
"""

import pytest
import time
import json
from datetime import datetime, timedelta
from threading import Thread
from fastapi.testclient import TestClient
from app import app


class TestPerformance:
    """Tests de performance"""
    
    def test_process_time(self, risk_engine):
        """Mesure le temps d'exécution du moteur"""
        start = time.time()
        risks = risk_engine.process()
        duration = time.time() - start
        
        print(f"\nTemps d'exécution du moteur: {duration:.3f} secondes")
        print(f"Nombre de risques générés: {len(risks)}")
        
        # Le temps d'exécution doit être raisonnable (< 5 secondes)
        assert duration < 5.0
    
    def test_api_response_time(self):
        """Mesure le temps de réponse de l'API"""
        client = TestClient(app)
        
        start = time.time()
        response = client.get("/api/risks")
        duration = time.time() - start
        
        print(f"\nTemps de réponse API: {duration:.3f} secondes")
        
        assert response.status_code == 200
        assert duration < 2.0
    
    def test_scalability(self, risk_engine):
        """Teste la scalabilité avec des données volumineuses"""
        # Générer des données de test volumineuses
        alerts = []
        for i in range(100):
            alerts.append({
                "id": f"NAD-SCALE-{i:03d}",
                "timestamp": datetime.now().isoformat(),
                "source_ip": f"192.168.57.{i % 20 + 20}",
                "target_ip": f"192.168.57.{i % 5 + 10}",
                "target_port": [445, 22, 80, 443, 3389][i % 5],
                "protocol": "TCP",
                "alert_type": "exploit_attempt",
                "signature": "ET EXPLOIT SMB EternalBlue",
                "severity": "high",
                "description": f"Test d'échelle {i}"
            })
        
        vulns = []
        for i in range(50):
            vulns.append({
                "id": f"VULN-SCALE-{i:03d}",
                "cve": f"CVE-2017-{1000 + i:04d}",
                "asset_ip": f"192.168.57.{i % 5 + 10}",
                "asset_name": f"serveur-{i % 5}",
                "port": [445, 22, 80, 443, 3389][i % 5],
                "protocol": "TCP",
                "service": ["SMB", "SSH", "HTTP", "HTTPS", "RDP"][i % 5],
                "cvss_score": 7.0 + (i % 30) / 10,
                "cvss_vector": "CVSS:3.0/...",
                "exploit_available": True,
                "exploit_public": True,
                "exploit_known": True,
                "impact": "RCE",
                "solution": "Appliquer le patch",
                "discovered_date": (datetime.now() - timedelta(days=i % 365)).isoformat(),
                "last_scanned": datetime.now().isoformat()
            })
        
        # Remplacer les données du moteur
        risk_engine.nad_provider.alerts = alerts
        risk_engine.vm_provider.vulnerabilities = vulns
        
        # Mesurer le temps
        start = time.time()
        risks = risk_engine.process()
        duration = time.time() - start
        
        print(f"\nTemps de traitement avec {len(alerts)} alertes et {len(vulns)} vulnérabilités: {duration:.3f}s")
        print(f"Risques générés: {len(risks)}")
        
        # Le temps doit rester raisonnable (< 10 secondes)
        assert duration < 10.0
    
    def test_concurrent_requests(self):
        """Teste le traitement de requêtes concurrentes"""
        client = TestClient(app)
        
        def make_request():
            client.get("/api/risks")
        
        # Lancer 10 requêtes simultanées
        threads = []
        start = time.time()
        
        for _ in range(10):
            t = Thread(target=make_request)
            t.start()
            threads.append(t)
        
        for t in threads:
            t.join()
        
        duration = time.time() - start
        print(f"\nTemps pour 10 requêtes simultanées: {duration:.3f}s")
        
        # Doit être raisonnable (< 5 secondes)
        assert duration < 5.0
    
    def test_memory_usage(self, risk_engine):
        """Teste l'utilisation mémoire (approximative)"""
        import sys
        
        risks = risk_engine.process()
        
        # Taille approximative en mémoire
        size = sys.getsizeof(risks)
        print(f"\nTaille approximative des données: {size / 1024:.1f} KB")
        
        # Doit être raisonnable (< 50 MB)
        assert size < 50 * 1024 * 1024
