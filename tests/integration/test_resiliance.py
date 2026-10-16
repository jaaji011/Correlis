"""
Tests de résilience
"""

import pytest
from datetime import datetime
from models.alert import Alert
from models.vulnerability import Vulnerability
from engine.risk_engine import RiskEngine


class TestResilience:
    """Tests de résilience du moteur"""
    
    def test_empty_alerts(self, mock_vm_provider, mock_asset_provider):
        """Teste le comportement avec des alertes vides"""
        class EmptyNADProvider:
            def get_alerts(self, **kwargs):
                return []
            def get_vulnerabilities(self, **kwargs):
                return []
            def get_assets(self, **kwargs):
                return []
        
        engine = RiskEngine(EmptyNADProvider(), mock_vm_provider, mock_asset_provider)
        risks = engine.process()
        assert risks == []
    
    def test_empty_vulnerabilities(self, mock_nad_provider, mock_asset_provider):
        """Teste le comportement avec des vulnérabilités vides"""
        class EmptyVMProvider:
            def get_alerts(self, **kwargs):
                return []
            def get_vulnerabilities(self, **kwargs):
                return []
            def get_assets(self, **kwargs):
                return []
        
        engine = RiskEngine(mock_nad_provider, EmptyVMProvider(), mock_asset_provider)
        risks = engine.process()
        assert risks == []
    
    def test_malformed_alert(self):
        """Teste la résilience face à une alerte mal formée"""
        data = {
            "id": "TEST-001",
            "source_ip": "1.1.1.1",
            "target_ip": "2.2.2.2"
            # Champs manquants: timestamp, protocol, etc.
        }
        
        # La conversion devrait échouer élégamment
        with pytest.raises(KeyError):
            Alert.from_dict(data)
    
    def test_malformed_vulnerability(self):
        """Teste la résilience face à une vulnérabilité mal formée"""
        data = {
            "id": "VULN-001",
            "cve": "CVE-2017-0144"
            # Champs manquants
        }
        
        with pytest.raises(KeyError):
            Vulnerability.from_dict(data)
    
    def test_invalid_asset_criticality(self, mock_nad_provider, mock_vm_provider):
        """Teste avec des données d'actifs invalides"""
        class InvalidAssetProvider:
            def get_assets(self, **kwargs):
                return [
                    {
                        "ip": "192.168.57.10",
                        "criticality": 150  # > 100, invalide
                    }
                ]
            def get_alerts(self, **kwargs):
                return []
            def get_vulnerabilities(self, **kwargs):
                return []
        
        # Cela devrait fonctionner malgré la criticité invalide
        try:
            engine = RiskEngine(mock_nad_provider, mock_vm_provider, InvalidAssetProvider())
            engine.process()
        except Exception as e:
            pytest.fail(f"L'engine a échoué avec une criticité invalide: {e}")
    
    def test_very_large_alerts(self, risk_engine):
        """Teste avec un très grand nombre d'alertes (résilience)"""
        alerts = []
        for i in range(1000):
            alerts.append({
                "id": f"NAD-LARGE-{i:04d}",
                "timestamp": datetime.now().isoformat(),
                "source_ip": f"192.168.57.{i % 20 + 20}",
                "target_ip": "192.168.57.10",
                "target_port": 445,
                "protocol": "TCP",
                "alert_type": "exploit_attempt",
                "signature": "ET EXPLOIT SMB EternalBlue",
                "severity": "high",
                "description": f"Test {i}"
            })
        
        risk_engine.nad_provider.alerts = alerts
        
        # Le moteur ne doit pas planter
        try:
            risks = risk_engine.process()
            assert len(risks) > 0
        except Exception as e:
            pytest.fail(f"L'engine a échoué avec de nombreuses alertes: {e}")
    
    def test_concurrent_modification(self, risk_engine):
        """Teste la résilience face aux modifications concurrentes (simulé)"""
        # Simuler l'exécution du moteur pendant que des données sont modifiées
        import threading
        
        results = []
        
        def run_engine():
            try:
                risks = risk_engine.process()
                results.append(len(risks))
            except Exception:
                results.append(-1)
        
        # Lancer plusieurs threads en parallèle
        threads = []
        for _ in range(5):
            t = threading.Thread(target=run_engine)
            t.start()
            threads.append(t)
        
        for t in threads:
            t.join()
        
        # Tous les threads doivent réussir
        assert all(r >= 0 for r in results)
        assert len(results) == 5
