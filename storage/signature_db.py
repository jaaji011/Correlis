"""
Base de données des signatures et CVE
"""

import sqlite3
import logging
import json
from pathlib import Path
from typing import Optional, List, Dict, Any

logger = logging.getLogger(__name__)


# ============================================================================
# Signatures par défaut (ET / Suricata / PT NAD)
# ============================================================================
DEFAULT_SIGNATURES: Dict[str, str] = {
    # --- Log4Shell ---
    "et exploit log4shell": "CVE-2021-44228",
    "et exploit apache log4j rce attempt": "CVE-2021-44228",
    "et exploit apache log4j": "CVE-2021-44228",

    # --- Spring4Shell ---
    "et exploit spring framework rce": "CVE-2022-22965",
    "et exploit spring4shell": "CVE-2022-22965",

    # --- Exchange ---
    "et exploit possible exchange proxylogon": "CVE-2021-26855",
    "et exploit exchange proxyshell": "CVE-2021-34473",

    # --- EternalBlue / MS17-010 ---
    "et exploit possible eternalblue": "CVE-2017-0144",
    "et exploit smb eternalblue": "CVE-2017-0144",
    "et exploit ms17-010": "CVE-2017-0144",
    "et scan smb ms17-010": "CVE-2017-0144",

    # --- BlueKeep ---
    "et exploit possible bluekeep rdp": "CVE-2019-0708",
    "et exploit rdp bluekeep": "CVE-2019-0708",

    # --- Citrix ADC ---
    "et exploit citrix adc directory traversal": "CVE-2019-19781",

    # --- F5 BIG-IP ---
    "et exploit f5 big-ip icontrol rest rce": "CVE-2022-1388",

    # --- Confluence ---
    "et exploit atlassian confluence ognl": "CVE-2022-26134",

    # --- Fortinet ---
    "et exploit fortinet ssl-vpn path traversal": "CVE-2018-13379",

    # --- Apache ---
    "et exploit apache struts2 rce": "CVE-2017-5638",
    "et exploit apache struts ognl": "CVE-2017-5638",
    "et exploit apache http server path traversal": "CVE-2021-41773",

    # --- Autres ---
    "et exploit php-cgi argument injection": "CVE-2024-4577",
    "et exploit weblogic rce": "CVE-2020-14882",
    "et exploit jenkins cli deserialization": "CVE-2024-23897",
    "et exploit openssl heartbleed": "CVE-2014-0160",
    "et exploit shellshock": "CVE-2014-6271",
    "et exploit dirtypipe": "CVE-2022-0847",
    "et exploit printnightmare": "CVE-2021-34527",
    "et exploit follina": "CVE-2022-30190",
}


class SignatureDB:
    """Base de données locale pour les signatures et CVE."""

    def __init__(self, db_path: str = "data/signatures.db"):
        self.db_path = Path(db_path)
        self._init_db()

    def _init_db(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        conn = sqlite3.connect(str(self.db_path))
        cursor = conn.cursor()

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS signatures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                signature TEXT UNIQUE NOT NULL,
                cve TEXT NOT NULL,
                confidence REAL DEFAULT 1.0,
                source TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cve_details (
                cve TEXT PRIMARY KEY,
                cvss_score REAL,
                cvss_vector TEXT,
                description TEXT,
                published_date TIMESTAMP,
                last_modified TIMESTAMP,
                exploit_available BOOLEAN DEFAULT 0,
                data TEXT
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS iana_ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                port INTEGER NOT NULL,
                service TEXT NOT NULL,
                protocol TEXT,
                description TEXT,
                UNIQUE(port, service)
            )
        ''')

        cursor.execute('CREATE INDEX IF NOT EXISTS idx_signature ON signatures(signature)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_cve ON signatures(cve)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_iana_port ON iana_ports(port)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_iana_service ON iana_ports(service)')

        conn.commit()
        conn.close()
        logger.info(f"✅ Base de données initialisée: {self.db_path}")

    # ========================================================================
    # SEED : signatures par défaut
    # ========================================================================
    def seed_default_signatures(self, force: bool = False) -> int:
        """
        Charge les signatures par défaut dans la DB.
        Si force=False, n'écrase pas les entrées existantes.
        Retourne le nombre de nouvelles signatures ajoutées.
        """
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()

            added = 0
            for sig, cve in DEFAULT_SIGNATURES.items():
                if force:
                    cursor.execute('''
                        INSERT OR REPLACE INTO signatures (signature, cve, confidence, source)
                        VALUES (?, ?, 1.0, 'default')
                    ''', (sig, cve))
                    added += 1
                else:
                    cursor.execute('''
                        INSERT OR IGNORE INTO signatures (signature, cve, confidence, source)
                        VALUES (?, ?, 1.0, 'default')
                    ''', (sig, cve))
                    if cursor.rowcount > 0:
                        added += 1

            conn.commit()
            conn.close()
            logger.info(f"✅ {added} signatures par défaut ajoutées/mises à jour")
            return added
        except Exception as e:
            logger.error(f"❌ Erreur seed signatures: {e}")
            return 0

    # ========================================================================
    # Signatures
    # ========================================================================
    def add_signature(self, signature: str, cve: str, confidence: float = 1.0,
                      source: Optional[str] = None) -> bool:
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            cursor.execute('''
                INSERT OR REPLACE INTO signatures (signature, cve, confidence, source)
                VALUES (?, ?, ?, ?)
            ''', (signature.lower().strip(), cve, confidence, source))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"Erreur d'ajout de signature: {e}")
            return False

    def get_cve_by_signature(self, signature: str) -> Optional[str]:
        """Lookup exact puis lookup par sous-chaîne (fuzzy)."""
        if not signature:
            return None
        sig = signature.lower().strip()

        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()

            # 1. Match exact
            cursor.execute('SELECT cve FROM signatures WHERE signature = ?', (sig,))
            result = cursor.fetchone()
            if result:
                conn.close()
                return result[0]

            # 2. Match par sous-chaîne
            cursor.execute('''
                SELECT cve FROM signatures
                WHERE ? LIKE '%' || signature || '%'
                   OR signature LIKE '%' || ? || '%'
                LIMIT 1
            ''', (sig, sig))
            result = cursor.fetchone()
            conn.close()
            return result[0] if result else None
        except Exception as e:
            logger.error(f"Erreur de recherche: {e}")
            return None

    def get_signatures_by_cve(self, cve: str) -> List[str]:
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            cursor.execute('SELECT signature FROM signatures WHERE cve = ?', (cve.upper(),))
            results = cursor.fetchall()
            conn.close()
            return [r[0] for r in results]
        except Exception as e:
            logger.error(f"Erreur de recherche: {e}")
            return []

    def get_all_signatures(self) -> List[Dict[str, Any]]:
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            cursor.execute('''
                SELECT signature, cve, confidence, source, created_at
                FROM signatures ORDER BY created_at DESC
            ''')
            results = cursor.fetchall()
            conn.close()
            return [
                {
                    'signature': r[0], 'cve': r[1],
                    'confidence': r[2], 'source': r[3], 'created_at': r[4],
                }
                for r in results
            ]
        except Exception as e:
            logger.error(f"Erreur de récupération: {e}")
            return []

    def delete_signature(self, signature: str) -> bool:
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            cursor.execute('DELETE FROM signatures WHERE signature = ?', (signature.lower().strip(),))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"Erreur de suppression: {e}")
            return False

    # ========================================================================
    # CVE
    # ========================================================================
    def add_cve_details(self, cve: str, details: Dict[str, Any]) -> bool:
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            cursor.execute('''
                INSERT OR REPLACE INTO cve_details
                (cve, cvss_score, cvss_vector, description, published_date, last_modified, exploit_available, data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                cve,
                details.get('cvss_score'),
                details.get('cvss_vector'),
                details.get('description', ''),
                details.get('published_date'),
                details.get('last_modified'),
                details.get('exploit_available', False),
                json.dumps(details),
            ))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"Erreur d'ajout de CVE {cve}: {e}")
            return False

    def get_cve_details(self, cve: str) -> Optional[Dict[str, Any]]:
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            cursor.execute('''
                SELECT cve, cvss_score, cvss_vector, description, published_date, last_modified, exploit_available, data
                FROM cve_details WHERE cve = ?
            ''', (cve,))
            result = cursor.fetchone()
            conn.close()
            if result:
                return {
                    'cve': result[0],
                    'cvss_score': result[1],
                    'cvss_vector': result[2],
                    'description': result[3],
                    'published_date': result[4],
                    'last_modified': result[5],
                    'exploit_available': bool(result[6]),
                    'data': json.loads(result[7]) if result[7] else {},
                }
            return None
        except Exception as e:
            logger.error(f"Erreur de récupération de CVE {cve}: {e}")
            return None

    # ========================================================================
    # IANA
    # ========================================================================
    def add_iana_port(self, port: int, service: str,
                      protocol: Optional[str] = None,
                      description: Optional[str] = None) -> bool:
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            cursor.execute('''
                INSERT OR REPLACE INTO iana_ports (port, service, protocol, description)
                VALUES (?, ?, ?, ?)
            ''', (port, service.lower(), protocol, description))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"Erreur d'ajout de port IANA {port}: {e}")
            return False

    def get_service_by_port(self, port: int) -> List[str]:
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            cursor.execute('SELECT service FROM iana_ports WHERE port = ?', (port,))
            results = cursor.fetchall()
            conn.close()
            return [r[0] for r in results]
        except Exception as e:
            logger.error(f"Erreur de recherche de port {port}: {e}")
            return []

    def get_ports_by_service(self, service: str) -> List[int]:
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            cursor.execute('SELECT port FROM iana_ports WHERE service = ?', (service.lower(),))
            results = cursor.fetchall()
            conn.close()
            return [r[0] for r in results]
        except Exception as e:
            logger.error(f"Erreur de recherche de service {service}: {e}")
            return []

    def service_matches(self, port: int, service: str) -> bool:
        if not service:
            return False
        services = self.get_service_by_port(port)
        return service.lower() in [s.lower() for s in services]

    # ========================================================================
    # Import
    # ========================================================================
    def import_iana_data(self, iana_provider) -> int:
        logger.info("🔄 Importation des données IANA...")
        count = 0
        for port, services in iana_provider.port_to_services.items():
            for service in services:
                if self.add_iana_port(port, service):
                    count += 1
        logger.info(f"✅ {count} ports/services IANA importés")
        return count

    def import_nvd_data(self, nvd_provider, cve_list: List[str]) -> int:
        logger.info(f"🔄 Importation de {len(cve_list)} CVE depuis NVD...")
        count = 0
        for cve in cve_list:
            details = nvd_provider.get_cve_details(cve)
            if details and self.add_cve_details(cve, details):
                count += 1
        logger.info(f"✅ {count} CVE importés depuis NVD")
        return count

    def import_nvd_from_signatures(self, nvd_provider) -> int:
        signatures = self.get_all_signatures()
        cves = list({s['cve'] for s in signatures})
        if cves:
            return self.import_nvd_data(nvd_provider, cves)
        logger.warning("⚠️ Aucun CVE trouvé dans les signatures")
        return 0

    # ========================================================================
    # Stats
    # ========================================================================
    def get_stats(self) -> Dict[str, int]:
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            cursor.execute('SELECT COUNT(*) FROM signatures')
            signatures_count = cursor.fetchone()[0]
            cursor.execute('SELECT COUNT(*) FROM cve_details')
            cve_count = cursor.fetchone()[0]
            cursor.execute('SELECT COUNT(*) FROM iana_ports')
            iana_count = cursor.fetchone()[0]
            conn.close()
            return {'signatures': signatures_count, 'cves': cve_count, 'iana_ports': iana_count}
        except Exception as e:
            logger.error(f"Erreur de statistiques: {e}")
            return {'signatures': 0, 'cves': 0, 'iana_ports': 0}

    def clear_all(self) -> bool:
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            cursor.execute('DELETE FROM signatures')
            cursor.execute('DELETE FROM cve_details')
            cursor.execute('DELETE FROM iana_ports')
            conn.commit()
            conn.close()
            logger.info("✅ Base de données vidée")
            return True
        except Exception as e:
            logger.error(f"Erreur de vidage: {e}")
            return False