from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List

from app.core.database import get_db
from app.core.security import get_current_user, require_viewer
from app.models.models import Notification, User
from app.schemas.schemas import NotificationResponse

router = APIRouter(prefix="/api/notifications", tags=["Notifications"])

@router.get("", response_model=List[NotificationResponse])
def get_notifications(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Fetches user-specific or group broadcast alerts."""
    return db.query(Notification).filter(
        (Notification.user_id == current_user.id) | (Notification.user_id == None)
    ).order_by(Notification.created_at.desc()).all()

@router.patch("/{notif_id}/read", response_model=NotificationResponse)
def mark_notification_as_read(notif_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    notif = db.query(Notification).filter(
        Notification.id == notif_id,
        (Notification.user_id == current_user.id) | (Notification.user_id == None)
    ).first()
    
    if not notif:
        raise HTTPException(status_code=404, detail="Notification alert not found.")
        
    notif.read = True
    db.commit()
    db.refresh(notif)
    return notif
