"""Authentication, health, and overview dashboard API routes."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from aegisflow.config import settings
from aegisflow.core.security import (
    create_access_token,
    get_current_user,
    record_audit_log,
    verify_password,
)
from aegisflow.database.database import get_db
from aegisflow.database.models import User
from aegisflow.database.repositories import get_dashboard_overview

router = APIRouter(prefix="/api", tags=["Dashboard & Auth"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=80)
    password: str = Field(..., min_length=1, max_length=256)


@router.get("/health")
def health(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Return API and database health telemetry."""
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    return {
        "status": "healthy" if db_ok else "degraded",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "db_ok": db_ok,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/auth/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Authenticate credentials and issue a JWT bearer token."""
    user = db.query(User).filter(User.username == payload.username.strip()).first()
    if user is None or not verify_password(payload.password, user.password_hash):
        record_audit_log(
            db,
            action="auth.login_failed",
            resource_type="user",
            resource_id=payload.username,
            request=request,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")

    user.last_login = datetime.now(timezone.utc)
    db.commit()
    token = create_access_token({"sub": user.username, "role": user.role.name if user.role else "viewer"})
    record_audit_log(db, action="auth.login_success", resource_type="user", resource_id=user.id, user=user, request=request)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": user.role.name if user.role else "viewer",
        },
    }


@router.get("/auth/me")
def me(current_user: User = Depends(get_current_user)) -> dict[str, Any]:
    """Return authenticated user profile."""
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role.name if current_user.role else "viewer",
    }


@router.get("/dashboard/overview")
def overview(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return real flow and security overview KPIs from database."""
    return get_dashboard_overview(db, include_demo=demo)
