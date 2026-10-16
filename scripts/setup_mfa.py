"""
Script pour activer MFA pour un utilisateur
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from auth.database import get_db_context
from auth.models import User
from auth.security import generate_mfa_secret, generate_mfa_qr_code, verify_totp_code


def setup_mfa():
    print("=" * 60)
    print(" ACTIVATION MFA")
    print("=" * 60)
    print()
    
    username = input("Nom d'utilisateur: ").strip()
    
    with get_db_context() as db:
        user = db.query(User).filter(User.username == username).first()
        
        if not user:
            print(f"❌ Utilisateur '{username}' non trouvé")
            sys.exit(1)
        
        if user.mfa_enabled:
            print(f"⚠️  MFA déjà activé pour {username}")
            sys.exit(0)
        
        # Générer un secret
        secret = generate_mfa_secret()
        user.mfa_secret = secret
        db.commit()
        
        # Générer le QR code
        qr_code = generate_mfa_qr_code(user.username, secret)
        
        # Sauvegarder le QR code dans un fichier HTML
        qr_file = f"mfa_qr_{username}.html"
        with open(qr_file, 'w', encoding='utf-8') as f:
            f.write(f'''
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>MFA Setup - {username}</title>
    <style>
        body {{ font-family: sans-serif; text-align: center; padding: 50px; }}
        img {{ border: 2px solid #ddd; border-radius: 10px; }}
        code {{ background: #f5f5f5; padding: 10px; display: inline-block; 
                font-size: 18px; letter-spacing: 2px; margin: 20px 0; }}
    </style>
</head>
<body>
    <h1>MFA - {username}</h1>
    <p>Scannez ce QR code avec Google Authenticator :</p>
    <img src="{qr_code}" alt="QR Code">
    <p>Ou entrez ce code manuellement :</p>
    <code>{secret}</code>
    <p><strong>Ensuite, exécutez le script de validation avec un code TOTP.</strong></p>
</body>
</html>
''')
        
        print()
        print("=" * 60)
        print(" ✅ SECRET MFA GÉNÉRÉ")
        print("=" * 60)
        print(f"  Utilisateur: {username}")
        print(f"  Secret:      {secret}")
        print()
        print(f"  📱 Ouvrez le fichier: {qr_file}")
        print("     Scannez le QR code avec Google Authenticator")
        print()
        print("  ⚠️  MFA n'est PAS encore activé.")
        print("     Exécutez 'python scripts/validate_mfa.py' pour finaliser")
        print()


if __name__ == "__main__":
    setup_mfa()
