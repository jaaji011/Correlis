"""
Moteur de corrélation entre alertes NAD et vulnérabilités VM.

Point d'entrée :
  - correlate(alerts, vulns)                    : Alert/Vulnerability normalisés
  - correlate_from_raw(raw_alerts, raw_vulns)   : dicts bruts PT NAD / MaxPatrol VM
                                                  → normalise → corrèle
"""

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional, Union

from models.alert import Alert
from models.vulnerability import Vulnerability
from providers.iana_provider import IANAProvider
from providers.nvd_provider import NVDProvider
from storage.signature_db import SignatureDB

logger = logging.getLogger(__name__)


class Correlator:
    """Moteur de corrélation entre alertes NAD et vulnérabilités."""

    def __init__(self, time_window_days: int = 7):
        self.time_window_days = time_window_days
        self._stats = {
            'total_alerts': 0,
            'total_vulns': 0,
            'correlations_found': 0,
            'normalized_alerts': 0,
            'normalized_vulns': 0,
        }

        self.iana = IANAProvider()
        self.nvd = NVDProvider()
        self.signature_db = SignatureDB()

        self._load_signatures_from_db()

    # ========================================================================
    # Chargement des signatures
    # ========================================================================
    def _load_signatures_from_db(self):
        added = self.signature_db.seed_default_signatures()
        db_signatures = self.signature_db.get_all_signatures()

        self.signature_to_cve: Dict[str, str] = {}
        for entry in db_signatures:
            self.signature_to_cve[entry['signature'].lower()] = entry['cve']

        logger.info(
            f"✅ {len(self.signature_to_cve)} signatures chargées "
            f"({added} nouvelles seedées)"
        )

    # ========================================================================
    # Utilitaires
    # ========================================================================
    @staticmethod
    
    def _safe_datetime(value: Any, default: Optional[datetime] = None) -> datetime:
        """
        Parse un timestamp en datetime NAÏF (UTC), tolérant sur les formats.

        Tous les datetimes sont ramenés à UTC sans timezone (naïf) pour éviter
        l'erreur "can't subtract offset-naive and offset-aware datetimes".
        """
        if isinstance(value, datetime):
            # Aware → naive UTC
            if value.tzinfo is not None:
                return value.astimezone(timezone.utc).replace(tzinfo=None)
            return value

        if isinstance(value, str):
            try:
                dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
                if dt.tzinfo is not None:
                    return dt.astimezone(timezone.utc).replace(tzinfo=None)
                return dt
            except (ValueError, AttributeError):
                pass

        # Fallback : maintenant en UTC naïf (cohérent avec le reste)
        return default or datetime.utcnow()

    @staticmethod
    def _ptnad_severity(s_pr: Any) -> str:
        """PT NAD : 1=high, 2=medium, 3=low, 4=info."""
        mapping = {1: 'high', 2: 'medium', 3: 'low', 4: 'info'}
        try:
            return mapping.get(int(s_pr), 'info')
        except (ValueError, TypeError):
            return 'info'

    # ========================================================================
    # NORMALISATION ALERT
    # ========================================================================
    def normalize_alert(self, raw: Union[dict, Alert]) -> Alert:
        """
        Convertit une alerte brute PT NAD (ou format plat) en Alert.
        Tous les champs obligatoires du modèle sont remplis.
        """
        if isinstance(raw, Alert):
            return raw

        if not isinstance(raw, dict):
            raise ValueError(f"Alerte invalide (type {type(raw)})")

        # ---------- Format PT NAD natif ----------
        if 'dst' in raw or 'alert' in raw:
            dst = raw.get('dst') or {}
            src = raw.get('src') or {}
            alert_block = raw.get('alert') or {}
            sig = alert_block.get('s_msg', '') or ''

            return Alert(
                id=str(raw.get('flow_id') or alert_block.get('s_id') or uuid.uuid4()),
                timestamp=self._safe_datetime(raw.get('ts_start') or alert_block.get('ts')),
                source_ip=src.get('ip', ''),
                target_ip=dst.get('ip', ''),
                target_port=dst.get('port'),
                protocol=(raw.get('proto') or 'TCP').upper(),
                alert_type=raw.get('app_proto') or 'exploit_attempt',
                signature=sig,
                severity=self._ptnad_severity(alert_block.get('s_pr')),
                description=sig,
            )

        # ---------- Format plat ----------
        return Alert(
            id=str(raw.get('id') or raw.get('alert_id') or uuid.uuid4()),
            timestamp=self._safe_datetime(raw.get('timestamp')),
            source_ip=raw.get('source_ip', ''),
            target_ip=raw.get('target_ip', ''),
            target_port=raw.get('target_port'),
            protocol=(raw.get('protocol') or 'TCP').upper(),
            alert_type=raw.get('alert_type') or 'unknown',
            signature=raw.get('signature', ''),
            severity=raw.get('severity', 'info'),
            description=raw.get('description', '') or raw.get('signature', ''),
        )

    # ========================================================================
    # NORMALISATION VULNERABILITY
    # ========================================================================
    def normalize_vulnerability(self, raw: Union[dict, Vulnerability]) -> Vulnerability:
        """
        Convertit une vulnérabilité brute MaxPatrol VM (ou format plat)
        en Vulnerability. Tous les champs obligatoires sont remplis.
        """
        if isinstance(raw, Vulnerability):
            return raw

        if not isinstance(raw, dict):
            raise ValueError(f"Vulnérabilité invalide (type {type(raw)})")

        # ---------- Format MaxPatrol VM ----------
        if 'Host' in raw or 'Host.@Vulners.CVEs' in raw:
            cves_raw = raw.get('Host.@Vulners.CVEs') or raw.get('cve') or []
            if isinstance(cves_raw, list):
                cve = cves_raw[0] if cves_raw else ''
            elif isinstance(cves_raw, str):
                cve = cves_raw.split(',')[0].strip()
            else:
                cve = ''

            cvss = (
                raw.get('Host.@Vulners.CVSSv3.Score')
                or raw.get('Host.@Vulners.Score')
                or raw.get('cvss_v3')
                or raw.get('cvss_score')
                or 0.0
            )
            try:
                cvss = float(cvss)
            except (ValueError, TypeError):
                cvss = 0.0

            exploitable = raw.get('Host.@Vulners.Exploitable')
            if isinstance(exploitable, str):
                exploitable = exploitable.lower() in ('true', 'yes', '1', 'oui')
            exploitable = bool(exploitable)

            detection_date = raw.get('Host.@Vulners.DetectionDate')
            vuln_name = raw.get('Host.@Vulners.Name') or ''
            fqdn = raw.get('Host.Fqdn') or ''

            return Vulnerability(
                id=str(raw.get('id') or uuid.uuid4()),
                cve=cve,
                asset_ip=raw.get('Host') or raw.get('asset_ip', ''),
                asset_name=fqdn or raw.get('asset_name', ''),
                port=raw.get('Host.Port') or raw.get('port'),
                protocol=(raw.get('Host.Protocol') or raw.get('protocol') or 'TCP').upper(),
                service=raw.get('Host.Service') or raw.get('service', ''),
                cvss_score=cvss,
                cvss_vector=raw.get('Host.@Vulners.CVSSv3.Vector') or raw.get('cvss_vector', ''),
                exploit_available=exploitable,
                exploit_public=exploitable,
                exploit_known=exploitable,
                impact=raw.get('Host.@Vulners.Impact') or vuln_name or raw.get('impact', ''),
                solution=raw.get('Host.@Vulners.Solution') or raw.get('solution', ''),
                discovered_date=self._safe_datetime(detection_date),
                last_scanned=self._safe_datetime(
                    raw.get('Host.@Vulners.LastScan') or raw.get('last_scanned')
                ),
            )

        # ---------- Format plat ----------
        return Vulnerability(
            id=str(raw.get('id') or uuid.uuid4()),
            cve=raw.get('cve', ''),
            asset_ip=raw.get('asset_ip', ''),
            asset_name=raw.get('asset_name', ''),
            port=raw.get('port'),
            protocol=(raw.get('protocol') or 'TCP').upper(),
            service=raw.get('service', ''),
            cvss_score=float(raw.get('cvss_score', 0.0) or 0.0),
            cvss_vector=raw.get('cvss_vector', ''),
            exploit_available=bool(raw.get('exploit_available', False)),
            exploit_public=bool(raw.get('exploit_public', False)),
            exploit_known=bool(raw.get('exploit_known', False)),
            impact=raw.get('impact', ''),
            solution=raw.get('solution', ''),
            discovered_date=self._safe_datetime(raw.get('discovered_date')),
            last_scanned=self._safe_datetime(raw.get('last_scanned')),
        )

    # ========================================================================
    # POINT D'ENTRÉE depuis du raw
    # ========================================================================
    def correlate_from_raw(
        self,
        raw_alerts: List[dict],
        raw_vulns: List[dict],
    ) -> List[Dict[str, Any]]:
        alerts: List[Alert] = []
        for raw in raw_alerts:
            try:
                alerts.append(self.normalize_alert(raw))
            except Exception as e:
                logger.warning(f"⚠️ Alerte ignorée (normalisation échouée): {e}")

        vulns: List[Vulnerability] = []
        for raw in raw_vulns:
            try:
                vulns.append(self.normalize_vulnerability(raw))
            except Exception as e:
                logger.warning(f"⚠️ Vuln ignorée (normalisation échouée): {e}")

        self._stats['normalized_alerts'] = len(alerts)
        self._stats['normalized_vulns'] = len(vulns)

        return self.correlate(alerts, vulns)

    # ========================================================================
    # CORRÉLATION
    # ========================================================================
    def correlate(self, alerts, vulnerabilities):
        from auth.settings_service import get_setting
        min_match = float(get_setting('engine.min_match_score', 0.0))

        correlations: List[Dict[str, Any]] = []
        self._stats['total_alerts'] = len(alerts)
        self._stats['total_vulns'] = len(vulnerabilities)

        logger.info(f"🔄 Corrélation : {len(alerts)} alertes, "
                    f"{len(vulnerabilities)} vulnérabilités")

        for alert in alerts:
            best_match_score = 0.0
            best_match: Optional[Vulnerability] = None

            for vuln in vulnerabilities:
                match_score = self._calculate_match_score(alert, vuln)
                if match_score > best_match_score:
                    best_match_score = match_score
                    best_match = vuln

            if best_match is not None and best_match_score > 0:
                if best_match_score < min_match:
                    continue
                correlations.append({
                    'alert': alert,
                    'vulnerability': best_match,
                    'match_score': best_match_score,
                    'match_type': self._get_match_type(alert, best_match),
                })
                self._stats['correlations_found'] += 1

        correlations.sort(key=lambda x: x['match_score'], reverse=True)
        logger.info(f"✅ {len(correlations)} corrélations trouvées")
        return correlations

    # ========================================================================
    # Poids dynamiques
    # ========================================================================
    def _get_dynamic_weights(self, alert: Alert, vuln: Vulnerability) -> Dict[str, float]:
        weights = {'port': 0.30, 'service': 0.20, 'temporal': 0.20, 'signature': 0.30}

        if alert.target_port and vuln.port:
            if alert.target_port in [20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3389]:
                weights['port'] = 0.35
            elif alert.target_port < 1024 or alert.target_port > 49151:
                weights['port'] = 0.20

        if self._service_matches(alert.target_port, vuln.service):
            weights['service'] = 0.25
        else:
            weights['service'] = 0.10

        time_diff = abs(alert.timestamp - vuln.last_scanned)
        if time_diff <= timedelta(days=1):
            weights['temporal'] = 0.30
        elif time_diff <= timedelta(days=7):
            weights['temporal'] = 0.20
        else:
            weights['temporal'] = 0.10

        if self._signature_matches_cve(alert.signature, vuln.cve):
            weights['signature'] = 0.45 if self._is_certified_signature(alert.signature) else 0.35
        else:
            weights['signature'] = 0.15

        total = sum(weights.values())
        return {k: v / total for k, v in weights.items()}

    def _is_certified_signature(self, signature: str) -> bool:
        certified = [
            'ET EXPLOIT Log4Shell',
            'ET EXPLOIT SMB EternalBlue',
            'ET EXPLOIT RDP BlueKeep',
            'ET EXPLOIT Possible ETERNALBLUE',
            'ET EXPLOIT Possible BlueKeep RDP',
        ]
        sig_lower = signature.lower()
        return any(c.lower() in sig_lower for c in certified)

    def _calculate_match_score(self, alert: Alert, vuln: Vulnerability) -> float:
        if alert.target_ip != vuln.asset_ip:
            return 0.0

        weights = self._get_dynamic_weights(alert, vuln)
        score = 0.0

        if alert.target_port is not None and vuln.port is not None:
            if alert.target_port == vuln.port:
                score += weights['port']

        if alert.target_port is not None and vuln.port is not None:
            if self._service_matches(alert.target_port, vuln.service):
                score += weights['service']

        # 🔄 Fenêtre temporelle dynamique
        from auth.settings_service import get_setting
        window_days = int(get_setting('engine.time_window_days', self.time_window_days))

        time_diff = abs(alert.timestamp - vuln.last_scanned)
        if time_diff <= timedelta(days=window_days):
            score += weights['temporal']

        if self._signature_matches_cve(alert.signature, vuln.cve):
            score += weights['signature']

        return min(score, 1.0)

    def _port_matches_service(self, port: int, service: str) -> bool:
        if self.iana.service_matches(port, service):
            return True

        port_to_service_map = {
            22: ['SSH'], 23: ['Telnet'], 25: ['SMTP'],
            80: ['HTTP'], 110: ['POP3'], 143: ['IMAP'],
            443: ['HTTPS'], 445: ['SMB', 'CIFS'],
            3389: ['RDP'], 8080: ['HTTP', 'HTTPS'],
            8443: ['HTTPS'], 3306: ['MySQL'],
            5432: ['PostgreSQL'], 27017: ['MongoDB'],
        }
        services = port_to_service_map.get(port, [])
        return service.upper() in [s.upper() for s in services]

    def _service_matches(self, port: Optional[int], service: str) -> bool:
        if port is None or not service:
            return False
        if self.iana.service_matches(port, service):
            return True

        port_to_service = {
            22: 'SSH', 23: 'Telnet', 25: 'SMTP',
            80: 'HTTP', 110: 'POP3', 143: 'IMAP',
            443: 'HTTPS', 445: 'SMB', 3389: 'RDP', 8080: 'HTTP',
        }
        return port_to_service.get(port, '').lower() == service.lower()

    def _signature_matches_cve(self, signature: str, cve: str) -> bool:
        if not signature or not cve:
            return False

        sig_lower = signature.lower().strip()
        cve_upper = cve.upper().strip()

        direct = self.signature_to_cve.get(sig_lower)
        if direct and direct.upper() == cve_upper:
            return True

        for sig, mapped_cve in self.signature_to_cve.items():
            if mapped_cve.upper() == cve_upper:
                if sig in sig_lower or sig_lower in sig:
                    return True

        db_result = self.signature_db.get_cve_by_signature(signature)
        if db_result and db_result.upper() == cve_upper:
            return True

        nvd_data = self.nvd.get_cve_details(cve)
        if nvd_data:
            for ref in nvd_data.get('references', []):
                if sig_lower in ref.lower():
                    self.signature_db.add_signature(signature, cve, source='nvd')
                    self.signature_to_cve[sig_lower] = cve
                    return True
            description = nvd_data.get('description', '').lower()
            if sig_lower in description:
                self.signature_db.add_signature(signature, cve, source='nvd_description')
                self.signature_to_cve[sig_lower] = cve
                return True

        return False

    def _get_match_type(self, alert: Alert, vuln: Vulnerability) -> str:
        if self._signature_matches_cve(alert.signature, vuln.cve):
            return 'signature'
        if alert.target_port is not None and vuln.port is not None:
            if alert.target_port == vuln.port:
                return 'ip_port'
        if alert.target_port is not None and vuln.port is not None:
            if self._service_matches(alert.target_port, vuln.service):
                return 'ip_service'
        if alert.target_port is not None and self._port_matches_service(alert.target_port, vuln.service):
            return 'ip_service'
        return 'ip_only'

    # ========================================================================
    # API publique
    # ========================================================================
    def add_signature_mapping(self, signature: str, cve: str, source: str = 'manual'):
        self.signature_db.add_signature(signature, cve, source=source)
        self.signature_to_cve[signature.lower()] = cve
        logger.info(f"✅ Signature ajoutée: {signature} → {cve}")

    def get_stats(self) -> Dict[str, Any]:
        db_stats = self.signature_db.get_stats()
        return {
            **self._stats.copy(),
            'signatures_in_db': db_stats.get('signatures', 0),
            'cves_in_db': db_stats.get('cves', 0),
            'signatures_in_memory': len(self.signature_to_cve),
        }

    def reset_stats(self):
        self._stats = {
            'total_alerts': 0,
            'total_vulns': 0,
            'correlations_found': 0,
            'normalized_alerts': 0,
            'normalized_vulns': 0,
        }