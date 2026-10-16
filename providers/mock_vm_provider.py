"""
Mock VM Provider
Simule MaxPatrol VM en renvoyant des vulnérabilités au format natif
MaxPatrol VM (résultat PDQL / export JSON).

⚠️ Ne PAS normaliser ici : la normalisation est faite par le Correlator
    pour que le RealVMProvider puisse être un simple swap de source.
"""

import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional

from .base_provider import DataProvider

logger = logging.getLogger(__name__)


class MockVMProvider(DataProvider):
    """Simule MaxPatrol VM sans API réelle (format PDQL JSON)."""

    def __init__(self, data_file: str = "data/mock_vulnerabilities.json"):
        self.data_file = Path(data_file)
        self.vulnerabilities: List[Dict[str, Any]] = self._load_data()

    # ------------------------------------------------------------------
    # Chargement
    # ------------------------------------------------------------------
    def _load_data(self) -> List[Dict[str, Any]]:
        try:
            with self.data_file.open("r", encoding="utf-8") as f:
                data = json.load(f)

            # Tolérer plusieurs formats :
            #   - {"vulnerabilities": [...]}
            #   - [...]  (tableau à la racine)
            #   - {"assets_grid": {"data": [...]}}  (format API MP VM)
            if isinstance(data, dict):
                if "vulnerabilities" in data:
                    vulns = data["vulnerabilities"]
                elif "assets_grid" in data and isinstance(data["assets_grid"], dict):
                    vulns = data["assets_grid"].get("data", [])
                else:
                    vulns = []
            elif isinstance(data, list):
                vulns = data
            else:
                vulns = []

            logger.info(f"✅ MockVM: {len(vulns)} vulnérabilités chargées depuis {self.data_file}")
            return vulns

        except FileNotFoundError:
            logger.warning(f"⚠️ MockVM: fichier introuvable {self.data_file}")
            return []
        except json.JSONDecodeError as e:
            logger.error(f"❌ MockVM: JSON invalide dans {self.data_file}: {e}")
            return []
        except Exception as e:
            logger.error(f"❌ MockVM: erreur de chargement: {e}")
            return []

    def reload(self) -> None:
        """Recharge les données depuis le disque (utile en dev)."""
        self.vulnerabilities = self._load_data()

    # ------------------------------------------------------------------
    # Helpers internes (lecture des deux formats possibles)
    # ------------------------------------------------------------------
    @staticmethod
    def _extract_asset_ip(vuln: Dict[str, Any]) -> Optional[str]:
        """
        Extrait l'IP de l'asset depuis une vuln MaxPatrol VM.
        Supporte deux formats :
          - format API PDQL :  { "Host": "192.168.57.13", ... }
          - format export    :  { "asset_ip": "192.168.57.13", ... }
        """
        if not isinstance(vuln, dict):
            return None
        return (
            vuln.get("Host")
            or vuln.get("asset_ip")
            or vuln.get("host_ip")
        )

    @staticmethod
    def _extract_cve(vuln: Dict[str, Any]) -> Optional[str]:
        """
        Extrait la CVE principale. MaxPatrol peut renvoyer :
          - une liste :  "Host.@Vulners.CVEs": ["CVE-2021-44228", ...]
          - une string : "cve": "CVE-2021-44228"
        On prend toujours la première.
        """
        if not isinstance(vuln, dict):
            return None

        # Format API
        cves = vuln.get("Host.@Vulners.CVEs")
        if isinstance(cves, list) and cves:
            return cves[0]
        if isinstance(cves, str) and cves:
            return cves.split(",")[0].strip()

        # Format export
        cve = vuln.get("cve")
        if isinstance(cve, list) and cve:
            return cve[0]
        if isinstance(cve, str) and cve:
            return cve

        return None

    @staticmethod
    def _extract_cvss(vuln: Dict[str, Any]) -> float:
        """Extrait le score CVSS (v3 en priorité, sinon score global)."""
        if not isinstance(vuln, dict):
            return 0.0
        for key in (
            "Host.@Vulners.CVSSv3.Score",
            "Host.@Vulners.Score",
            "cvss_v3",
            "cvss_score",
            "score",
        ):
            val = vuln.get(key)
            if val is not None:
                try:
                    return float(val)
                except (ValueError, TypeError):
                    continue
        return 0.0

    @staticmethod
    def _extract_severity(vuln: Dict[str, Any]) -> str:
        """Extrait la sévérité textuelle (Critical/High/Medium/Low)."""
        if not isinstance(vuln, dict):
            return "Unknown"
        return (
            vuln.get("Host.@Vulners.SeverityRating")
            or vuln.get("severity")
            or "Unknown"
        )

    @staticmethod
    def _extract_exploitable(vuln: Dict[str, Any]) -> bool:
        """Indique si un exploit public existe."""
        if not isinstance(vuln, dict):
            return False
        val = vuln.get("Host.@Vulners.Exploitable")
        if val is None:
            val = vuln.get("exploitable") or vuln.get("exploit_available")
        if isinstance(val, str):
            return val.lower() in ("true", "yes", "1", "oui")
        return bool(val)

    # ------------------------------------------------------------------
    # Interface DataProvider
    # ------------------------------------------------------------------
    def get_vulnerabilities(
        self,
        asset_ip: Optional[str] = None,
        min_cvss: float = 0,
        **kwargs,
    ) -> List[Dict[str, Any]]:
        """
        Retourne les vulnérabilités VM.
        Filtres optionnels :
          - asset_ip : filtre sur l'IP de l'asset
          - min_cvss : score minimum

        ⚠️ Le format retourné est BRUT (Host / Host.@Vulners.*),
           la normalisation se fait en aval.
        """
        vulns = list(self.vulnerabilities)

        if asset_ip:
            vulns = [v for v in vulns if self._extract_asset_ip(v) == asset_ip]

        if min_cvss:
            vulns = [v for v in vulns if self._extract_cvss(v) >= min_cvss]

        return vulns

    def get_vulnerabilities_by_cve(self, cve: str) -> List[Dict[str, Any]]:
        """Filtre par CVE (utile pour la corrélation signature→CVE)."""
        if not cve:
            return []
        cve_upper = cve.upper()
        return [
            v for v in self.vulnerabilities
            if (self._extract_cve(v) or "").upper() == cve_upper
        ]

    def get_all_raw(self) -> List[Dict[str, Any]]:
        """Renvoie toutes les vulnérabilités brutes (pour le Correlator)."""
        return list(self.vulnerabilities)

    def get_alerts(self, **kwargs) -> List[Dict[str, Any]]:
        """La VM ne fournit pas d'alertes."""
        return []

    def get_assets(self, **kwargs) -> List[Dict[str, Any]]:
        """La VM ne fournit pas d'actifs (mais l'IP de l'asset est dans les vulns)."""
        return []