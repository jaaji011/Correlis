"""
Provider pour la base IANA des ports et services
"""

import csv
import logging
from typing import Optional, Set
from pathlib import Path

logger = logging.getLogger(__name__)


class IANAProvider:
    """
    Fournisseur de données IANA pour les ports et services
    """

    
    
    # Fichier fourni avec le projet : <racine du projet>/data/iana_ports.csv
    DEFAULT_CSV = Path(__file__).resolve().parent.parent / "data" / "iana_ports.csv"

    def __init__(self, csv_path: Optional[str] = None):
        self.csv_path = Path(csv_path) if csv_path else self.DEFAULT_CSV
        self.port_to_services = {}
        self.service_to_ports = {}
        self._load_data()
    
    def _load_data(self):
        """Charge les données IANA depuis le fichier CSV"""
        if not self.csv_path.exists():
            logger.warning(f"Fichier IANA non trouvé: {self.csv_path}")
            return
        
        try:
            with open(self.csv_path, 'r', encoding='utf-8') as f:
                reader = csv.reader(f)
                for row in reader:
                    if len(row) < 3:
                        continue
                    
                    service = row[0].strip().lower()
                    port = row[1].strip()
                    protocol = row[2].strip().lower()
                    
                    if not port or not service:
                        continue
                    
                    # Deux formats acceptés : "80/tcp" ou "80" (fichier IANA officiel,
                    # où le protocole est dans la colonne suivante). Les plages
                    # ("1000-1010") sont ignorées.
                    port_num = port.split('/')[0]
                    if port_num.isdigit():
                        port_int = int(port_num)

                        if port_int not in self.port_to_services:
                            self.port_to_services[port_int] = []
                        if service not in self.port_to_services[port_int]:
                            self.port_to_services[port_int].append(service)

                        if service not in self.service_to_ports:
                            self.service_to_ports[service] = []
                        if port_int not in self.service_to_ports[service]:
                            self.service_to_ports[service].append(port_int)
            
            logger.info(f"✅ {len(self.port_to_services)} ports chargés depuis IANA")
            
        except Exception as e:
            logger.error(f"Erreur lors du chargement IANA: {e}")
    
    def get_services(self, port: int) -> list:
        """Récupère les services associés à un port"""
        return self.port_to_services.get(port, [])
    
    def get_ports(self, service: str) -> list:
        """Récupère les ports associés à un service"""
        return self.service_to_ports.get(service.lower(), [])
    
    def service_matches(self, port: int, service: str) -> bool:
        """Vérifie si le port correspond au service"""
        services = self.get_services(port)
        return service.lower() in [s.lower() for s in services]
    
    def is_well_known_port(self, port: int) -> bool:
        """Vérifie si le port est un port bien connu (0-1023)"""
        return 0 <= port <= 1023
    
    def is_registered_port(self, port: int) -> bool:
        """Vérifie si le port est un port enregistré (1024-49151)"""
        return 1024 <= port <= 49151
