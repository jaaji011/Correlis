"""
Journal d'audit
"""

import json
import logging
from datetime import datetime
from typing import Optional, Dict, Any
from sqlalchemy.orm import Session
from auth.models import AuditLog

logger = logging.getLogger(__name__)


def log_event(
    db: Session,
    event_type: str,
    user_id: Optional[str] = None,
    username: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    resource: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    success: bool = True,
    error_message: Optional[str] = None
):
    """
    Enregistre un événement dans le journal d'audit
    """
    try:
        audit = AuditLog(
            user_id=user_id,
            username=username,
            event_type=event_type,
            ip_address=ip_address,
            user_agent=user_agent[:500] if user_agent else None,
            resource=resource,
            details=json.dumps(details) if details else None,
            success=success,
            error_message=error_message[:500] if error_message else None,
            timestamp=datetime.utcnow()
        )
        db.add(audit)
        db.commit()
        
        log_level = logging.INFO if success else logging.WARNING
        logger.log(log_level, f"📝 Audit: {event_type} - user={username} - success={success}")
        
    except Exception as e:
        logger.error(f"❌ Erreur d'audit: {e}")
        db.rollback()
