"""
Tests unitaires du Correlator
"""

import pytest
from datetime import datetime, timedelta

from models.alert import Alert
from models.vulnerability import Vulnerability
from engine.correlator import Correlator


# ============================================================================
# Helpers : fixtures locales
# ============================================================================

@pytest.fixture
def correlator():
    return Correlator()


@pytest.fixture
def raw_ptnad_alert():
    """Alerte brute au format PT NAD natif."""
    return {
        "flow_id": "abc-123",
        "ts_start": "2025-06-21T08:15:00",
        "proto": "tcp",
        "src": {"ip": "10.0.0.45", "port": 51234},
        "dst": {"ip": "192.168.57.13", "port": 443},
        "alert": {
            "s_id": 19000003,
            "s_msg": "ET EXPLOIT Log4Shell",
            "s_pr": 1,
        },
    }


@pytest.fixture
def raw_maxpatrol_vuln():
    """Vulnérabilité brute au format MaxPatrol VM natif."""
    return {
        "Host": "192.168.57.13",
        "Host.Fqdn": "srv-web-01.corp.local",
        "Host.@Vulners.Name": "Log4Shell",
        "Host.@Vulners.CVEs": ["CVE-2021-44228"],
        "Host.@Vulners.CVSSv3.Score": 10.0,
        "Host.@Vulners.Exploitable": True,
        "Host.@Vulners.DetectionDate": "2025-06-20T10:00:00",
        "Host.@Vulners.Solution": "Mettre à jour Log4j vers 2.17.1",
    }


# ============================================================================
# Tests de normalisation
# ============================================================================

class TestNormalization:

    def test_normalize_ptnad_alert(self, correlator, raw_ptnad_alert):
        """Le format PT NAD est correctement converti en Alert."""
        alert = correlator.normalize_alert(raw_ptnad_alert)

        assert alert.id == "abc-123"
        assert alert.target_ip == "192.168.57.13"
        assert alert.target_port == 443
        assert alert.source_ip == "10.0.0.45"
        assert alert.signature == "ET EXPLOIT Log4Shell"
        assert alert.severity == "high"      # s_pr=1 → high
        assert isinstance(alert.timestamp, datetime)

    def test_normalize_ptnad_severity_mapping(self, correlator):
        """s_pr 1/2/3/4 → high/medium/low/info."""
        base = {
            "flow_id": "x",
            "dst": {"ip": "1.1.1.1", "port": 80},
            "src": {"ip": "2.2.2.2"},
            "alert": {"s_msg": "test"},
        }
        for s_pr, expected in [(1, "high"), (2, "medium"), (3, "low"), (4, "info")]:
            raw = {**base, "alert": {"s_msg": "test", "s_pr": s_pr}}
            assert correlator.normalize_alert(raw).severity == expected

    def test_normalize_alert_flat_format(self, correlator):
        """Rétrocompat : dict au format plat."""
        raw = {
            "id": "flat-1",
            "target_ip": "1.1.1.1",
            "target_port": 22,
            "signature": "SSH scan",
            "severity": "low",
        }
        alert = correlator.normalize_alert(raw)
        assert alert.id == "flat-1"
        assert alert.target_ip == "1.1.1.1"
        assert alert.target_port == 22

    def test_normalize_alert_passthrough(self, correlator):
        """Si on passe déjà un Alert, il est renvoyé tel quel."""
        original = Alert(
            id="x", timestamp=datetime.now(),
            source_ip="a", target_ip="b", target_port=80,
            protocol="TCP", alert_type="x", signature="s",
            severity="high", description="",
        )
        assert correlator.normalize_alert(original) is original

    def test_normalize_maxpatrol_vuln(self, correlator, raw_maxpatrol_vuln):
        """Le format MaxPatrol VM est correctement converti en Vulnerability."""
        vuln = correlator.normalize_vulnerability(raw_maxpatrol_vuln)

        assert vuln.asset_ip == "192.168.57.13"
        assert vuln.cve == "CVE-2021-44228"
        assert vuln.cvss_score == 10.0
        assert vuln.exploit_available is True
        assert vuln.solution.startswith("Mettre à jour Log4j")

    def test_normalize_maxpatrol_cve_string(self, correlator):
        """Si CVEs est une string, on prend la première."""
        raw = {
            "Host": "1.1.1.1",
            "Host.@Vulners.CVEs": "CVE-2021-44228, CVE-2021-45046",
            "Host.@Vulners.Score": 9.5,
        }
        vuln = correlator.normalize_vulnerability(raw)
        assert vuln.cve == "CVE-2021-44228"
        assert vuln.cvss_score == 9.5

    def test_normalize_vuln_flat_format(self, correlator):
        """Rétrocompat : dict au format plat."""
        raw = {
            "id": "v1",
            "asset_ip": "1.1.1.1",
            "cve": "CVE-2017-0144",
            "cvss_score": 8.1,
            "exploit_available": True,
        }
        vuln = correlator.normalize_vulnerability(raw)
        assert vuln.asset_ip == "1.1.1.1"
        assert vuln.cve == "CVE-2017-0144"
        assert vuln.cvss_score == 8.1


# ============================================================================
# Tests de correspondance (matching)
# ============================================================================

class TestMatching:

    def test_signature_matches_cve_exact(self, correlator):
        assert correlator._signature_matches_cve(
            "ET EXPLOIT Log4Shell", "CVE-2021-44228"
        ) is True
        assert correlator._signature_matches_cve(
            "ET EXPLOIT SMB EternalBlue", "CVE-2017-0144"
        ) is True
        assert correlator._signature_matches_cve(
            "ET EXPLOIT SMB EternalBlue", "CVE-2021-44228"
        ) is False

    def test_signature_matches_cve_substring(self, correlator):
        """Le matching par sous-chaîne fonctionne (ET + variantes)."""
        # "Possible EternalBlue" contient "eternalblue"
        assert correlator._signature_matches_cve(
            "ET EXPLOIT Possible ETERNALBLUE", "CVE-2017-0144"
        ) is True

    def test_service_matches(self, correlator):
        assert correlator._service_matches(445, "SMB") is True
        assert correlator._service_matches(22, "SSH") is True
        assert correlator._service_matches(443, "HTTPS") is True
        assert correlator._service_matches(445, "HTTP") is False
        assert correlator._service_matches(None, "SMB") is False

    def test_calculate_match_score_no_ip(self, correlator, raw_ptnad_alert, raw_maxpatrol_vuln):
        """Si l'IP ne correspond pas, le score est 0."""
        alert = correlator.normalize_alert(raw_ptnad_alert)
        vuln = correlator.normalize_vulnerability(raw_maxpatrol_vuln)
        vuln.asset_ip = "10.0.0.99"  # IP différente
        assert correlator._calculate_match_score(alert, vuln) == 0.0

    def test_calculate_match_score_full(self, correlator, raw_ptnad_alert, raw_maxpatrol_vuln):
        """Match complet : IP + port + signature → score élevé."""
        alert = correlator.normalize_alert(raw_ptnad_alert)
        vuln = correlator.normalize_vulnerability(raw_maxpatrol_vuln)
        vuln.port = 443  # même port que l'alerte
        score = correlator._calculate_match_score(alert, vuln)
        assert score > 0.5
        assert score <= 1.0


# ============================================================================
# Tests de corrélation end-to-end
# ============================================================================

class TestCorrelate:

    def test_correlate_from_raw_basic(self, correlator, raw_ptnad_alert, raw_maxpatrol_vuln):
        """Deux dicts bruts → une corrélation."""
        correlations = correlator.correlate_from_raw(
            [raw_ptnad_alert],
            [raw_maxpatrol_vuln],
        )
        assert len(correlations) == 1
        corr = correlations[0]
        assert corr['alert'].target_ip == "192.168.57.13"
        assert corr['vulnerability'].cve == "CVE-2021-44228"
        assert corr['match_score'] > 0
        assert corr['match_type'] in ('signature', 'ip_port', 'ip_service', 'ip_only')

    def test_correlate_from_raw_no_match(self, correlator, raw_ptnad_alert, raw_maxpatrol_vuln):
        """IPs différentes → aucune corrélation."""
        raw_maxpatrol_vuln["Host"] = "10.0.0.99"
        correlations = correlator.correlate_from_raw(
            [raw_ptnad_alert],
            [raw_maxpatrol_vuln],
        )
        assert correlations == []

    def test_correlate_from_raw_empty_alerts(self, correlator, raw_maxpatrol_vuln):
        correlations = correlator.correlate_from_raw([], [raw_maxpatrol_vuln])
        assert correlations == []

    def test_correlate_from_raw_empty_vulns(self, correlator, raw_ptnad_alert):
        correlations = correlator.correlate_from_raw([raw_ptnad_alert], [])
        assert correlations == []

    def test_correlate_from_raw_multiple_alerts_same_target(self, correlator, raw_maxpatrol_vuln):
        """5 alertes sur la même cible → 5 corrélations."""
        alert = {
            "flow_id": "x",
            "ts_start": "2025-06-21T08:15:00",
            "src": {"ip": "10.0.0.1", "port": 40000},
            "dst": {"ip": "192.168.57.13", "port": 443},
            "alert": {"s_msg": "ET EXPLOIT Log4Shell", "s_pr": 1},
        }
        raw_alerts = [{**alert, "flow_id": f"x-{i}"} for i in range(5)]
        correlations = correlator.correlate_from_raw(raw_alerts, [raw_maxpatrol_vuln])
        assert len(correlations) == 5
        # Tri par score décroissant
        scores = [c['match_score'] for c in correlations]
        assert scores == sorted(scores, reverse=True)

    def test_stats_tracking(self, correlator, raw_ptnad_alert, raw_maxpatrol_vuln):
        correlator.correlate_from_raw([raw_ptnad_alert], [raw_maxpatrol_vuln])
        stats = correlator.get_stats()
        assert stats['total_alerts'] == 1
        assert stats['total_vulns'] == 1
        assert stats['correlations_found'] == 1
        assert stats['normalized_alerts'] == 1
        assert stats['normalized_vulns'] == 1
        assert stats['signatures_in_memory'] > 0


# ============================================================================
# Tests d'intégration avec les fichiers mock (optionnel)
# ============================================================================

class TestWithMockFiles:

    def test_seed_signatures_present(self, correlator):
        """La DB doit être seedée avec les signatures connues."""
        assert correlator.signature_db.get_cve_by_signature("et exploit log4shell") == "CVE-2021-44228"
        assert correlator.signature_db.get_cve_by_signature("et exploit possible eternalblue") == "CVE-2017-0144"

    def test_reload_idempotent(self, correlator):
        """Recharger les signatures ne casse rien."""
        stats_before = correlator.get_stats()
        correlator._load_signatures_from_db()
        stats_after = correlator.get_stats()
        assert stats_after['signatures_in_memory'] >= stats_before['signatures_in_memory']