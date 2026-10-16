"""
Tests unitaires du scorer
"""

import pytest
from datetime import datetime, timedelta
from models.alert import Alert
from models.vulnerability import Vulnerability
from engine.scorer import Scorer


class TestScorer:
    """Tests du Scorer"""
    
    def test_calculate_exploit_score_all_available(self):
        """Teste le score d'exploitabilité quand tout est disponible"""
        scorer = Scorer({})
        
        vuln = Vulnerability(
            id="VULN-001",
            cve="CVE-2017-0144",
            asset_ip="2.2.2.2",
            asset_name="test",
            port=445,
            protocol="TCP",
            service="SMB",
            cvss_score=8.1,
            cvss_vector="CVSS:3.0/...",
            exploit_available=True,
            exploit_public=True,
            exploit_known=True,
            impact="RCE",
            solution="Patch",
            discovered_date=datetime.now() - timedelta(days=5),
            last_scanned=datetime.now()
        )
        
        score = scorer._calculate_exploit_score(vuln)
        assert score == 100.0  # 40+30+20+10
    
    def test_calculate_exploit_score_partial(self):
        """Teste le score d'exploitabilité partiel"""
        scorer = Scorer({})
        
        vuln = Vulnerability(
            id="VULN-002",
            cve="CVE-2017-0144",
            asset_ip="2.2.2.2",
            asset_name="test",
            port=445,
            protocol="TCP",
            service="SMB",
            cvss_score=8.1,
            cvss_vector="CVSS:3.0/...",
            exploit_available=True,
            exploit_public=False,
            exploit_known=True,
            impact="RCE",
            solution="Patch",
            discovered_date=datetime.now() - timedelta(days=5),
            last_scanned=datetime.now()
        )
        
        score = scorer._calculate_exploit_score(vuln)
        assert score == 60.0  # 40+20
    
    def test_calculate_age_score_old(self):
        """Teste le score d'âge pour une vulnérabilité ancienne"""
        scorer = Scorer({})
        
        vuln = Vulnerability(
            id="VULN-003",
            cve="CVE-2017-0144",
            asset_ip="2.2.2.2",
            asset_name="test",
            port=445,
            protocol="TCP",
            service="SMB",
            cvss_score=8.1,
            cvss_vector="CVSS:3.0/...",
            exploit_available=True,
            exploit_public=True,
            exploit_known=True,
            impact="RCE",
            solution="Patch",
            discovered_date=datetime.now() - timedelta(days=300),
            last_scanned=datetime.now()
        )
        
        score = scorer._calculate_age_score(vuln)
        # 🔧 CORRECTION : Arrondir à 2 décimales pour éviter les problèmes de flottants
        assert round(score, 2) == 82.19  # (300/365)*100 arrondi à 2 décimales
    
    def test_calculate_age_score_new(self):
        """Teste le score d'âge pour une vulnérabilité récente"""
        scorer = Scorer({})
        
        vuln = Vulnerability(
            id="VULN-004",
            cve="CVE-2017-0144",
            asset_ip="2.2.2.2",
            asset_name="test",
            port=445,
            protocol="TCP",
            service="SMB",
            cvss_score=8.1,
            cvss_vector="CVSS:3.0/...",
            exploit_available=True,
            exploit_public=True,
            exploit_known=True,
            impact="RCE",
            solution="Patch",
            discovered_date=datetime.now() - timedelta(days=1),
            last_scanned=datetime.now()
        )
        
        score = scorer._calculate_age_score(vuln)
        # 🔧 CORRECTION : Arrondir à 2 décimales pour éviter les problèmes de flottants
        assert round(score, 2) == 0.27  # (1/365)*100 arrondi à 2 décimales
    
    def test_get_risk_level(self):
        """Teste la détermination du niveau de risque"""
        scorer = Scorer({})
        
        assert scorer._get_risk_level(95) == "critique"
        assert scorer._get_risk_level(85) == "critique"
        assert scorer._get_risk_level(75) == "eleve"
        assert scorer._get_risk_level(65) == "eleve"
        assert scorer._get_risk_level(55) == "moyen"
        assert scorer._get_risk_level(45) == "moyen"
        assert scorer._get_risk_level(35) == "faible"
        assert scorer._get_risk_level(25) == "faible"
        assert scorer._get_risk_level(15) == "tres_faible"
    
    def test_calculate_risk_score(self, alert_model, vulnerability_model):
        """Teste le calcul complet du score de risque"""
        asset_criticality = {"192.168.57.10": 80}
        scorer = Scorer(asset_criticality)
        
        result = scorer.calculate_risk_score(
            alert_model,
            vulnerability_model,
            alert_count_24h=5,
            match_score=0.85
        )
        
        assert 'risk_score' in result
        assert 'risk_level' in result
        assert 'components' in result
        assert 'recommendation' in result
        assert result['risk_score'] > 0
        assert result['risk_score'] <= 100
    
    def test_calculate_risk_score_high_alert_intensity(self, alert_model, vulnerability_model):
        """Teste le score avec une forte intensité d'alertes"""
        asset_criticality = {"192.168.57.10": 80}
        scorer = Scorer(asset_criticality)
        
        result = scorer.calculate_risk_score(
            alert_model,
            vulnerability_model,
            alert_count_24h=1000,
            match_score=0.85
        )
        
        # L'intensité des alertes ne doit pas dépasser 100
        assert result['components']['alert_intensity'] <= 100
    
    def test_asset_criticality_fallback(self, alert_model, vulnerability_model):
        """Teste le fallback de la criticité d'actif"""
        scorer = Scorer({})  # Pas de criticité définie
        
        result = scorer.calculate_risk_score(
            alert_model,
            vulnerability_model,
            alert_count_24h=5,
            match_score=0.85
        )
        
        # La criticité par défaut est 50
        assert result['components']['asset_criticality'] == 50
