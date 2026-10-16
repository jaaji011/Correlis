"""
Tests unitaires des modèles de données
"""

import pytest
from datetime import datetime, timedelta
from models.alert import Alert
from models.vulnerability import Vulnerability
from models.risk import Risk, RiskLevel, RiskComponent


class TestAlert:
    """Tests du modèle Alert"""
    
    def test_alert_from_dict(self, sample_alerts):
        """Teste la conversion d'un dictionnaire en Alert"""
        alert = Alert.from_dict(sample_alerts[0])
        
        assert alert.id == "NAD-TEST-001"
        assert alert.target_ip == "192.168.57.10"
        assert alert.target_port == 445
        assert alert.protocol == "TCP"
        assert alert.alert_type == "exploit_attempt"
        assert alert.signature == "ET EXPLOIT SMB EternalBlue"
        assert alert.severity == "high"
    
    def test_alert_to_dict(self, alert_model):
        """Teste la conversion d'un Alert en dictionnaire"""
        data = alert_model.to_dict()
        
        assert data['id'] == alert_model.id
        assert data['target_ip'] == alert_model.target_ip
        assert data['target_port'] == alert_model.target_port
        assert 'timestamp' in data
    
    def test_alert_from_dict_missing_fields(self):
        """Teste la conversion avec des champs manquants"""
        data = {
            "id": "TEST-001",
            "timestamp": datetime.now().isoformat(),
            "source_ip": "1.1.1.1",
            "target_ip": "2.2.2.2",
            "protocol": "TCP",
            "alert_type": "scan",
            "signature": "TEST SIGNATURE",
            "severity": "low"
        }
        alert = Alert.from_dict(data)
        assert alert.target_port is None
        assert alert.description == ""


class TestVulnerability:
    """Tests du modèle Vulnerability"""
    
    def test_vulnerability_from_dict(self, sample_vulnerabilities):
        """Teste la conversion d'un dictionnaire en Vulnerability"""
        vuln = Vulnerability.from_dict(sample_vulnerabilities[0])
        
        assert vuln.id == "VULN-TEST-001"
        assert vuln.cve == "CVE-2017-0144"
        assert vuln.asset_ip == "192.168.57.10"
        assert vuln.cvss_score == 8.1
        assert vuln.exploit_available is True
        assert vuln.exploit_public is True
    
    def test_vulnerability_to_dict(self, vulnerability_model):
        """Teste la conversion d'un Vulnerability en dictionnaire"""
        data = vulnerability_model.to_dict()
        
        assert data['cve'] == vulnerability_model.cve
        assert data['cvss_score'] == vulnerability_model.cvss_score
        assert 'discovered_date' in data


class TestRiskLevel:
    """Tests de l'énumération RiskLevel"""
    
    def test_risk_level_from_score(self):
        """Teste la conversion d'un score en niveau"""
        assert RiskLevel.from_score(95) == RiskLevel.CRITIQUE
        assert RiskLevel.from_score(85) == RiskLevel.CRITIQUE
        assert RiskLevel.from_score(75) == RiskLevel.ELEVE
        assert RiskLevel.from_score(65) == RiskLevel.ELEVE
        assert RiskLevel.from_score(55) == RiskLevel.MOYEN
        assert RiskLevel.from_score(45) == RiskLevel.MOYEN
        assert RiskLevel.from_score(35) == RiskLevel.FAIBLE
        assert RiskLevel.from_score(25) == RiskLevel.FAIBLE
        assert RiskLevel.from_score(15) == RiskLevel.TRES_FAIBLE
    
    def test_risk_level_colors(self):
        """Teste les couleurs associées aux niveaux"""
        colors = {
            RiskLevel.CRITIQUE: "#DC3545",
            RiskLevel.ELEVE: "#FD7E14",
            RiskLevel.MOYEN: "#FFC107",
            RiskLevel.FAIBLE: "#28A745",
            RiskLevel.TRES_FAIBLE: "#6C757D"
        }
        for level, expected_color in colors.items():
            assert RiskLevel.get_color(level) == expected_color
    
    def test_risk_level_icons(self):
        """Teste les icônes associées aux niveaux"""
        icons = {
            RiskLevel.CRITIQUE: "🔴",
            RiskLevel.ELEVE: "🟠",
            RiskLevel.MOYEN: "🟡",
            RiskLevel.FAIBLE: "🟢",
            RiskLevel.TRES_FAIBLE: "⚪"
        }
        for level, expected_icon in icons.items():
            assert RiskLevel.get_icon(level) == expected_icon


class TestRiskComponent:
    """Tests du modèle RiskComponent"""
    
    def test_risk_component_to_dict(self):
        """Teste la conversion en dictionnaire"""
        component = RiskComponent(
            cvss_score=80.0,
            exploit_score=90.0,
            alert_intensity=75.0,
            asset_criticality=85.0,
            age_score=60.0,
            match_weight=100.0
        )
        
        data = component.to_dict()
        
        assert data['cvss_score'] == 80.0
        assert data['exploit_score'] == 90.0
        assert data['alert_intensity'] == 75.0
        assert data['asset_criticality'] == 85.0
        assert data['age_score'] == 60.0
        assert data['match_weight'] == 100.0