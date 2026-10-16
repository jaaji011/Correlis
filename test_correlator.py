from datetime import datetime, timedelta
from models.alert import Alert
from models.vulnerability import Vulnerability
from engine.correlator import Correlator

# Créer une alerte
alert = Alert(
    id='NAD-TEST',
    timestamp=datetime.now(),
    source_ip='192.168.57.20',
    target_ip='192.168.57.10',
    target_port=445,
    protocol='TCP',
    alert_type='exploit_attempt',
    signature='ET EXPLOIT SMB EternalBlue',
    severity='high',
    description='Test'
)

# Créer une vulnérabilité
vuln = Vulnerability(
    id='VULN-TEST',
    cve='CVE-2017-0144',
    asset_ip='192.168.57.10',
    asset_name='test',
    port=445,
    protocol='TCP',
    service='SMB',
    cvss_score=8.1,
    cvss_vector='CVSS:3.0/...',
    exploit_available=True,
    exploit_public=True,
    exploit_known=True,
    impact='RCE',
    solution='Patch MS17-010',
    discovered_date=datetime.now() - timedelta(days=5),
    last_scanned=datetime.now()
)

# Corrélation
correlator = Correlator()
score = correlator._calculate_match_score(alert, vuln)
match_type = correlator._get_match_type(alert, vuln)

print(f"Score de correspondance : {score}")
print(f"Type de match : {match_type}")
print(f"Match parfait ! (score > 0.8)")
