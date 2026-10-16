"""
Script pour valider et activer MFA après avoir scanné le QR code
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from auth.database import get_db_context
from auth.models import User
from auth.security import verify_totp_code


def validate_mfa():
    print("=" * 60)
    print(" VALIDATION MFA")
    print("=" * 60)
    print()
    
    username = input("Nom d'utilisateur: ").strip()
    code = input("Code TOTP (6 chiffres de Google Authenticator): ").strip()
    
    with get_db_context() as db:
        user = db.query(User).filter(User.username == username).first()
        
        if not user:
            print(f"❌ Utilisateur '{username}' non trouvé")
            sys.exit(1)
        
        if not user.mfa_secret:
            print(f"❌ Aucun secret MFA. Exécutez d'abord scripts/setup_mfa.py")
            sys.exit(1)
        
        if not verify_totp_code(user.mfa_secret, code):
            print(f"❌ Code TOTP incorrect")
            sys.exit(1)
        
        # Activer MFA
        user.mfa_enabled = True
        db.commit()
        
        print()
        print("=" * 60)
        print(" ✅ MFA ACTIVÉ AVEC SUCCÈS")
        print("=" * 60)
        print(f"  Utilisateur: {username}")
        print()
        print("  À la prochaine connexion, vous devrez entrer un code TOTP.")
        print()


if __name__ == "__main__":
    validate_mfa()
