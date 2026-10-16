# models/feedback_db.py
from sqlalchemy import Column, String, Float, DateTime, Text
from sqlalchemy.sql import func
from auth.database import Base

class RiskFeedbackDB(Base):
    __tablename__ = "risk_feedbacks"

    id            = Column(String, primary_key=True, index=True)
    risk_id       = Column(String, index=True, nullable=False)
    analyst_id    = Column(String, nullable=False)
    analyst_name  = Column(String, nullable=False)
    feedback_type = Column(String, nullable=False)
    comment       = Column(Text, nullable=True)
    original_score = Column(Float, default=0.0)
    suggested_score = Column(Float, nullable=True)
    timestamp     = Column(DateTime(timezone=True), server_default=func.now())