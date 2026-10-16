"""
Tests unitaires du Risk Engine
"""

import pytest
from datetime import datetime, timedelta
from engine.risk_engine import RiskEngine
from models.alert import Alert  # 🔧 AJOUT : Import manquant


class TestRiskEngine:
    """Tests du Risk Engine"""
    
    def test_engine_initialization(self, mock_nad_provider, mock_vm_provider, mock_asset_provider):
        """Teste l'initialisation du moteur"""
        engine = RiskEngine(
            mock_nad_provider,
            mock_vm_provider,
            mock_asset_provider
        )
        
        assert engine.nad_provider == mock_nad_provider
        assert engine.vm_provider == mock_vm_provider
        assert engine.asset_provider == mock_asset_provider
        assert engine.correlator is not None
        assert engine.scorer is not None
        assert engine.aggregator is not None
    
    def test_engine_process(self, risk_engine):
        """Teste le cycle complet de traitement"""
        risks = risk_engine.process()
        
        assert isinstance(risks, list)
        if risks:
            for risk in risks:
                assert 'risk_score' in risk
                assert 'risk_level' in risk
                assert 'target_ip' in risk
                assert 'recommendation' in risk
                assert isinstance(risk['risk_score'], float)
                assert 0 <= risk['risk_score'] <= 100
    
    def test_engine_process_without_data(self, risk_engine):
        """Teste le traitement avec des données vides"""
        # Surcharger les providers avec des données vides
        risk_engine.nad_provider.alerts = []
        risk_engine.vm_provider.vulnerabilities = []
        
        risks = risk_engine.process()
        assert risks == []
    
    def test_count_alerts_by_target(self, risk_engine, sample_alerts):
        """Teste le comptage des alertes par cible"""
        # 🔧 CORRECTION : Importer Alert est maintenant fait en haut du fichier
        alerts = [Alert.from_dict(a) for a in sample_alerts]
        counts = risk_engine._count_alerts_by_target(alerts)
        
        # Vérifier les compteurs
        assert "192.168.57.10:445" in counts or "192.168.57.10:22" in counts
        # Vérifier que les compteurs sont > 0
        for key, value in counts.items():
            assert value > 0
    
    def test_engine_process_returns_prioritized(self, risk_engine):
        """Teste que les risques sont triés par score décroissant"""
        risks = risk_engine.process()
        
        if len(risks) > 1:
            scores = [r['risk_score'] for r in risks]
            assert scores == sorted(scores, reverse=True)
    
    def test_engine_process_asset_criticality_used(self, risk_engine):
        """Teste que la criticité des actifs est bien utilisée"""
        risks = risk_engine.process()
        
        # Trouver un risque sur l'IP 192.168.57.10 (criticité 80)
        for risk in risks:
            if risk['target_ip'] == '192.168.57.10':
                # La criticité de l'actif devrait être utilisée dans le score
                assert 'components' in risk
                if risk['components']:
                    assert 'asset_criticality' in risk['components']
                break
