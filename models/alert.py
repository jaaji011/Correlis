from dataclasses import dataclass
from datetime import datetime
from typing import Optional

@dataclass
class Alert:
    """
    Modèle représentant une alerte NAD (Network Attack Discovery)
    
    Une alerte est générée par le NAD lorsqu'une activité suspecte
    est détectée sur le réseau.
    """
    id: str                      # Identifiant unique de l'alerte
    timestamp: datetime          # Date et heure de l'alerte
    source_ip: str               # IP de la machine qui attaque
    target_ip: str               # IP de la machine ciblée
    target_port: Optional[int]   # Port ciblé (None si non applicable)
    protocol: str                # Protocole utilisé (TCP, UDP, ICMP...)
    alert_type: str              # Type d'alerte (exploit_attempt, scan, bruteforce...)
    signature: str               # Signature de l'alerte (détectée par le NAD)
    severity: str                # Sévérité (high, medium, low)
    description: str             # Description détaillée de l'alerte
    
    @classmethod
    def from_dict(cls, data: dict):
        """
        Convertit un dictionnaire en objet Alert
        Utile pour transformer les données JSON reçues du NAD
        """
        return cls(
            id=data['id'],
            timestamp=datetime.fromisoformat(data['timestamp'].replace('Z', '+00:00')),
            source_ip=data['source_ip'],
            target_ip=data['target_ip'],
            target_port=data.get('target_port'),
            protocol=data['protocol'],
            alert_type=data['alert_type'],
            signature=data['signature'],
            severity=data['severity'],
            description=data.get('description', '')
        )
    
    def to_dict(self) -> dict:
        """
        Convertit un objet Alert en dictionnaire
        Utile pour sérialiser les données
        """
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'source_ip': self.source_ip,
            'target_ip': self.target_ip,
            'target_port': self.target_port,
            'protocol': self.protocol,
            'alert_type': self.alert_type,
            'signature': self.signature,
            'severity': self.severity,
            'description': self.description
        }
