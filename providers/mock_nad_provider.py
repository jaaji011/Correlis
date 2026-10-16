"""
Mock NAD Provider
Simule PT NAD en renvoyant des événements au format natif PT NAD
(structure syslog JSON : src / dst / alert).

⚠️ Ne PAS normaliser ici : la normalisation est faite par le Correlator
    pour que le RealNADProvider puisse être un simple swap de source.
"""

import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional

from .base_provider import DataProvider

logger = logging.getLogger(__name__)


class MockNADProvider(DataProvider):
    """Simule PT NAD sans API réelle (format natif PT NAD)."""

    def __init__(self, data_file: str = "data/mock_alerts.json"):
        self.data_file = Path(data_file)
        self.alerts: List[Dict[str, Any]] = self._load_data()

    # ------------------------------------------------------------------
    # Chargement
    # ------------------------------------------------------------------
    def _load_data(self) -> List[Dict[str, Any]]:
        try:
            with self.data_file.open("r", encoding="utf-8") as f:
                data = json.load(f)

            # Tolérer plusieurs formats : {"alerts": [...]} ou [...]
            if isinstance(data, dict):
                alerts = data.get("alerts", [])
            elif isinstance(data, list):
                alerts = data
            else:
                alerts = []

            logger.info(f"✅ MockNAD: {len(alerts)} alertes chargées depuis {self.data_file}")
            return alerts

        except FileNotFoundError:
            logger.warning(f"⚠️ MockNAD: fichier introuvable {self.data_file}")
            return []
        except json.JSONDecodeError as e:
            logger.error(f"❌ MockNAD: JSON invalide dans {self.data_file}: {e}")
            return []
        except Exception as e:
            logger.error(f"❌ MockNAD: erreur de chargement: {e}")
            return []

    def reload(self) -> None:
        """Recharge les données depuis le disque (utile en dev)."""
        self.alerts = self._load_data()

    # ------------------------------------------------------------------
    # Helpers internes
    # ------------------------------------------------------------------
    @staticmethod
    def _extract_target_ip(alert: Dict[str, Any]) -> Optional[str]:
        """
        Extrait l'IP cible depuis une alerte PT NAD.
        Ordre de priorité : dst.ip > target_ip > destination_ip
        """
        if not isinstance(alert, dict):
            return None

        dst = alert.get("dst")
        if isinstance(dst, dict) and dst.get("ip"):
            return dst["ip"]

        # Fallback sur d'anciens formats plats
        return alert.get("target_ip") or alert.get("destination_ip")

    @staticmethod
    def _extract_target_port(alert: Dict[str, Any]) -> Optional[int]:
        """Extrait le port cible depuis une alerte PT NAD."""
        if not isinstance(alert, dict):
            return None

        dst = alert.get("dst")
        if isinstance(dst, dict) and dst.get("port") is not None:
            return dst["port"]

        return alert.get("target_port") or alert.get("destination_port")

    # ------------------------------------------------------------------
    # Interface DataProvider
    # ------------------------------------------------------------------
    def get_alerts(
        self,
        target_ip: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        Retourne les alertes NAD.
        Filtre optionnel par IP cible (dst.ip).

        ⚠️ Le format retourné est BRUT (src/dst/alert),
           la normalisation se fait en aval.
        """
        alerts = list(self.alerts)

        if target_ip:
            alerts = [
                a for a in alerts
                if self._extract_target_ip(a) == target_ip
            ]

        return alerts[:limit]

    def get_alerts_by_port(
        self,
        target_ip: str,
        target_port: int,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Filtre par (IP cible, port cible)."""
        alerts = [
            a for a in self.alerts
            if self._extract_target_ip(a) == target_ip
            and self._extract_target_port(a) == target_port
        ]
        return alerts[:limit]

    def get_all_raw(self) -> List[Dict[str, Any]]:
        """Renvoie toutes les alertes brutes (pour le Correlator)."""
        return list(self.alerts)

    def get_vulnerabilities(self, **kwargs) -> List[Dict[str, Any]]:
        """Le NAD ne fournit pas de vulnérabilités."""
        return []

    def get_assets(self, **kwargs) -> List[Dict[str, Any]]:
        """Le NAD ne fournit pas d'actifs."""
        return []