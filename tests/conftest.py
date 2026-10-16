"""
Configuration globale des tests
"""

import sys
import os
from pathlib import Path

# Ajouter le dossier parent au chemin de recherche Python
# Cela permet d'importer les modules du projet (models, engine, providers, etc.)
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
from datetime import datetime, timedelta
from typing import List, Dict, Any
import json
from pathlib import Path

from models.alert import Alert
from models.vulnerability import Vulnerability
from providers.mock_nad_provider import MockNADProvider
from providers.mock_vm_provider import MockVMProvider
from providers.mock_asset_provider import MockAssetProvider
from engine.risk_engine import RiskEngine

# ============================================================================
# Fixtures pour les données de test
# ============================================================================

@pytest.fixture
def sample_alerts() -> List[Dict[str, Any]]:
    """
    Exemple d'alertes pour les tests
    """
    return [
        {
            "id": "NAD-TEST-001",
            "timestamp": datetime.now().isoformat(),
            "source_ip": "192.168.57.20",
            "target_ip": "192.168.57.10",
            "target_port": 445,
            "protocol": "TCP",
            "alert_type": "exploit_attempt",
            "signature": "ET EXPLOIT SMB EternalBlue",
            "severity": "high",
            "description": "Test alerte"
        },
        {
            "id": "NAD-TEST-002",
            "timestamp": (datetime.now() - timedelta(hours=1)).isoformat(),
            "source_ip": "192.168.57.30",
            "target_ip": "192.168.57.10",
            "target_port": 22,
            "protocol": "TCP",
            "alert_type": "bruteforce",
            "signature": "ET SSH Bruteforce",
            "severity": "medium",
            "description": "Test brute force"
        }
    ]


@pytest.fixture
def sample_vulnerabilities() -> List[Dict[str, Any]]:
    """
    Exemple de vulnérabilités pour les tests
    """
    return [
        {
            "id": "VULN-TEST-001",
            "cve": "CVE-2017-0144",
            "asset_ip": "192.168.57.10",
            "asset_name": "serveur-test",
            "port": 445,
            "protocol": "TCP",
            "service": "SMB",
            "cvss_score": 8.1,
            "cvss_vector": "CVSS:3.0/...",
            "exploit_available": True,
            "exploit_public": True,
            "exploit_known": True,
            "impact": "RCE",
            "solution": "Appliquer le patch MS17-010",
            "discovered_date": (datetime.now() - timedelta(days=5)).isoformat(),
            "last_scanned": datetime.now().isoformat()
        },
        {
            "id": "VULN-TEST-002",
            "cve": "CVE-2019-0708",
            "asset_ip": "192.168.57.11",
            "asset_name": "serveur-rdp-test",
            "port": 3389,
            "protocol": "TCP",
            "service": "RDP",
            "cvss_score": 9.8,
            "cvss_vector": "CVSS:3.0/...",
            "exploit_available": True,
            "exploit_public": True,
            "exploit_known": True,
            "impact": "RCE",
            "solution": "Appliquer le patch KB4500705",
            "discovered_date": (datetime.now() - timedelta(days=2)).isoformat(),
            "last_scanned": datetime.now().isoformat()
        }
    ]


@pytest.fixture
def sample_assets() -> List[Dict[str, Any]]:
    """
    Exemple d'actifs pour les tests
    """
    return [
        {
            "ip": "192.168.57.10",
            "name": "serveur-prod-test",
            "type": "serveur_production",
            "criticality": 80,
            "owner": "Team Test",
            "description": "Serveur de test",
            "department": "IT",
            "tags": ["test", "prod"]
        },
        {
            "ip": "192.168.57.11",
            "name": "serveur-rdp-test",
            "type": "serveur_production",
            "criticality": 85,
            "owner": "Team Test",
            "description": "Serveur RDP de test",
            "department": "IT",
            "tags": ["test", "rdp"]
        }
    ]


# ============================================================================
# Fixtures pour les providers mockés
# ============================================================================

@pytest.fixture
def mock_nad_provider(sample_alerts):
    """Provider NAD avec données de test"""
    class TestMockNADProvider(MockNADProvider):
        def _load_data(self):
            return sample_alerts
    return TestMockNADProvider('tests/fixtures/alerts.json')


@pytest.fixture
def mock_vm_provider(sample_vulnerabilities):
    """Provider VM avec données de test"""
    class TestMockVMProvider(MockVMProvider):
        def _load_data(self):
            return sample_vulnerabilities
    return TestMockVMProvider('tests/fixtures/vulnerabilities.json')


@pytest.fixture
def mock_asset_provider(sample_assets):
    """Provider Assets avec données de test"""
    class TestMockAssetProvider(MockAssetProvider):
        def _load_data(self):
            return sample_assets
    return TestMockAssetProvider('tests/fixtures/assets.json')


@pytest.fixture
def risk_engine(mock_nad_provider, mock_vm_provider, mock_asset_provider):
    """Moteur de risque avec données de test"""
    return RiskEngine(
        mock_nad_provider,
        mock_vm_provider,
        mock_asset_provider
    )


# ============================================================================
# Fixtures pour les modèles
# ============================================================================

@pytest.fixture
def alert_model(sample_alerts):
    """Modèle Alert à partir de données de test"""
    return Alert.from_dict(sample_alerts[0])


@pytest.fixture
def vulnerability_model(sample_vulnerabilities):
    """Modèle Vulnerability à partir de données de test"""
    return Vulnerability.from_dict(sample_vulnerabilities[0])


# ============================================================================
# Fixtures pour les chemins
# ============================================================================

@pytest.fixture
def fixtures_dir():
    """Chemin vers le dossier des fixtures"""
    return Path(__file__).parent / "fixtures"
