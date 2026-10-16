"""
Provider pour l'API NVD (National Vulnerability Database)
"""

import requests
import logging
from typing import Optional, Dict, Any, List
from datetime import datetime, timedelta
import json
from pathlib import Path
import time

logger = logging.getLogger(__name__)


class NVDProvider:
    """
    Fournisseur de données CVE depuis l'API NVD
    """
    
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    def __init__(self, cache_file: str = "data/nvd_cache.json"):
        self.cache_file = Path(cache_file)
        self.cache = self._load_cache()
        self.cache_duration = timedelta(days=7)  # Cache de 7 jours
        self._rate_limit_remaining = 100  # NVD a un rate limit
        self._rate_limit_reset = 0
    
    def _load_cache(self) -> Dict:
        """Charge le cache depuis le fichier"""
        if self.cache_file.exists():
            try:
                with open(self.cache_file, 'r') as f:
                    return json.load(f)
            except:
                return {}
        return {}
    
    def _save_cache(self):
        """Sauvegarde le cache"""
        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self.cache_file, 'w') as f:
                json.dump(self.cache, f, indent=2)
        except Exception as e:
            logger.error(f"Erreur de sauvegarde du cache: {e}")
    
    def _check_rate_limit(self, headers: dict):
        """Vérifie et met à jour les limites de taux"""
        if 'X-RateLimit-Remaining' in headers:
            self._rate_limit_remaining = int(headers['X-RateLimit-Remaining'])
        if 'X-RateLimit-Reset' in headers:
            self._rate_limit_reset = int(headers['X-RateLimit-Reset'])
    
    def _wait_if_rate_limited(self):
        """Attend si le rate limit est atteint"""
        if self._rate_limit_remaining <= 1:
            wait_time = max(1, self._rate_limit_reset - int(time.time()) + 1)
            logger.warning(f"⚠️ Rate limit NVD atteint, attente de {wait_time}s")
            time.sleep(wait_time)
    
    def get_cve_details(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """
        Récupère les détails d'un CVE depuis NVD
        
        Args:
            cve_id: Identifiant CVE (ex: CVE-2021-44228)
            
        Returns:
            Détails du CVE ou None
        """
        # Vérifier le cache
        if cve_id in self.cache:
            cache_entry = self.cache[cve_id]
            cache_time = datetime.fromisoformat(cache_entry.get('_cached_at', ''))
            if datetime.now() - cache_time < self.cache_duration:
                logger.debug(f"✅ CVE {cve_id} chargé depuis le cache")
                return cache_entry.get('data')
            else:
                logger.debug(f"⏳ Cache expiré pour {cve_id}")
        
        # Attendre si rate limit
        self._wait_if_rate_limited()
        
        # Interroger l'API NVD
        try:
            response = requests.get(
                self.BASE_URL,
                params={"cveId": cve_id},
                timeout=10
            )
            
            # Mettre à jour le rate limit
            self._check_rate_limit(response.headers)
            
            if response.status_code == 200:
                data = response.json()
                if data.get('vulnerabilities'):
                    vuln = data['vulnerabilities'][0]['cve']
                    details = self._parse_cve(vuln)
                    
                    # Mettre en cache
                    self.cache[cve_id] = {
                        '_cached_at': datetime.now().isoformat(),
                        'data': details
                    }
                    self._save_cache()
                    
                    logger.info(f"✅ CVE {cve_id} récupéré depuis NVD")
                    return details
                else:
                    logger.warning(f"⚠️ CVE {cve_id} non trouvé dans NVD")
                    return None
            elif response.status_code == 429:
                logger.warning(f"⚠️ Rate limit NVD dépassé pour {cve_id}")
                # Attendre et réessayer
                time.sleep(60)
                return self.get_cve_details(cve_id)
            else:
                logger.error(f"❌ Erreur NVD pour {cve_id}: {response.status_code}")
                return None
                
        except requests.exceptions.Timeout:
            logger.error(f"❌ Timeout NVD pour {cve_id}")
            return None
        except Exception as e:
            logger.error(f"❌ Erreur NVD pour {cve_id}: {e}")
            return None
    
    def _parse_cve(self, vuln_data: Dict) -> Dict[str, Any]:
        """Parse les données NVD"""
        return {
            'id': vuln_data.get('id'),
            'published_date': vuln_data.get('published'),
            'last_modified': vuln_data.get('lastModified'),
            'cvss_v3_score': vuln_data.get('metrics', {}).get('cvssMetricV31', [{}])[0].get('cvssData', {}).get('baseScore'),
            'cvss_v3_vector': vuln_data.get('metrics', {}).get('cvssMetricV31', [{}])[0].get('cvssData', {}).get('vectorString'),
            'cvss_v2_score': vuln_data.get('metrics', {}).get('cvssMetricV2', [{}])[0].get('cvssData', {}).get('baseScore'),
            'description': vuln_data.get('descriptions', [{}])[0].get('value', ''),
            'references': [r.get('url') for r in vuln_data.get('references', [])],
            'vuln_status': vuln_data.get('vulnStatus', ''),
            'cwe': vuln_data.get('weaknesses', [{}])[0].get('description', [{}])[0].get('value', '')
        }
    
    def search_by_signature(self, signature: str) -> List[str]:
        """
        Recherche des CVE correspondant à une signature via l'API NVD
        
        Args:
            signature: La signature à rechercher
            
        Returns:
            Liste des CVE correspondants
        """
        # 🔧 AMÉLIORATION : Recherche avancée par signature
        results = []
        
        # 1. Normaliser la signature
        sig_lower = signature.lower()
        
        # 2. Extraire les mots-clés de la signature
        keywords = self._extract_keywords(sig_lower)
        
        # 3. Interroger l'API NVD avec les mots-clés
        for keyword in keywords:
            cves = self._search_cve_by_keyword(keyword)
            results.extend(cves)
        
        # 4. Dédupliquer et retourner
        return list(set(results))
    
    def _extract_keywords(self, signature: str) -> List[str]:
        """
        Extrait les mots-clés d'une signature
        """
        # Nettoyer la signature
        signature = signature.replace('et exploit', '').replace('et', '').strip()
        
        # Extraire les mots-clés significatifs
        keywords = []
        words = signature.split()
        
        # Concaténer les mots pour former des phrases-clés
        for i in range(len(words)):
            for j in range(i + 1, min(i + 4, len(words) + 1)):
                phrase = ' '.join(words[i:j])
                if len(phrase) > 3:
                    keywords.append(phrase)
        
        # Ajouter aussi la signature entière
        if len(signature) > 5:
            keywords.append(signature)
        
        # Ajouter des mots-clés spécifiques
        specific_keywords = {
            'smb': 'SMB',
            'eternalblue': 'EternalBlue',
            'log4shell': 'Log4Shell',
            'heartbleed': 'Heartbleed',
            'shellshock': 'Shellshock',
            'spring4shell': 'Spring4Shell',
            'dirtypipe': 'DirtyPipe',
            'proxyshell': 'ProxyShell',
            'printnightmare': 'PrintNightmare',
            'follina': 'Follina',
            'struts': 'Struts',
            'ognl': 'OGNL',
            'bluekeep': 'BlueKeep'
        }
        
        for key, value in specific_keywords.items():
            if key in signature:
                keywords.append(value)
        
        return list(set(keywords))
    
    def _search_cve_by_keyword(self, keyword: str) -> List[str]:
        """
        Recherche des CVE par mot-clé via l'API NVD
        """
        # Vérifier le cache pour cette recherche
        cache_key = f"search_{keyword}"
        if cache_key in self.cache:
            cache_entry = self.cache[cache_key]
            cache_time = datetime.fromisoformat(cache_entry.get('_cached_at', ''))
            if datetime.now() - cache_time < self.cache_duration:
                logger.debug(f"✅ Recherche '{keyword}' chargée depuis le cache")
                return cache_entry.get('data', [])
        
        # Attendre si rate limit
        self._wait_if_rate_limited()
        
        try:
            response = requests.get(
                self.BASE_URL,
                params={
                    "keywordSearch": keyword,
                    "resultsPerPage": 20
                },
                timeout=10
            )
            
            self._check_rate_limit(response.headers)
            
            if response.status_code == 200:
                data = response.json()
                results = []
                for vuln in data.get('vulnerabilities', []):
                    cve_data = vuln.get('cve', {})
                    cve_id = cve_data.get('id')
                    if cve_id:
                        results.append(cve_id)
                
                # Mettre en cache
                self.cache[cache_key] = {
                    '_cached_at': datetime.now().isoformat(),
                    'data': results
                }
                self._save_cache()
                
                logger.debug(f"✅ Recherche '{keyword}': {len(results)} CVE trouvés")
                return results
            elif response.status_code == 429:
                time.sleep(60)
                return self._search_cve_by_keyword(keyword)
            else:
                logger.error(f"❌ Erreur recherche '{keyword}': {response.status_code}")
                return []
                
        except Exception as e:
            logger.error(f"❌ Erreur recherche '{keyword}': {e}")
            return []
    
    def search_by_cve_list(self, cve_list: List[str]) -> Dict[str, Dict]:
        """
        Récupère les détails de plusieurs CVE en une seule fois
        """
        results = {}
        for cve in cve_list:
            details = self.get_cve_details(cve)
            if details:
                results[cve] = details
        return results
    
    def get_recent_cves(self, days: int = 7) -> List[str]:
        """
        Récupère les CVE récents (publiés dans les derniers jours)
        """
        from datetime import datetime, timedelta
        
        pub_date = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d')
        
        self._wait_if_rate_limited()
        
        try:
            response = requests.get(
                self.BASE_URL,
                params={
                    "pubStartDate": pub_date,
                    "resultsPerPage": 100
                },
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                results = []
                for vuln in data.get('vulnerabilities', []):
                    cve_data = vuln.get('cve', {})
                    cve_id = cve_data.get('id')
                    if cve_id:
                        results.append(cve_id)
                return results
            return []
        except Exception as e:
            logger.error(f"❌ Erreur récupération CVE récents: {e}")
            return []
    
    def get_stats(self) -> Dict[str, Any]:
        """
        Retourne les statistiques du provider
        """
        return {
            'cache_size': len(self.cache),
            'rate_limit_remaining': self._rate_limit_remaining,
            'cache_file': str(self.cache_file)
        }
