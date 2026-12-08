"""Database schema creation and bootstrap roles/admin seeding."""

from __future__ import annotations

from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from aegisflow.config import settings
from aegisflow.core.logging import get_logger
from aegisflow.core.security import hash_password
from aegisflow.database.database import Base, engine as default_engine
from aegisflow.database.models import Role, User

logger = get_logger("aegisflow.migrations")

DEFAULT_ROLES = [
    ("admin", "Full administrative access across flows, collectors, policies, and reports."),
    ("analyst", "Can import flows, run analytics, manage policies, and generate reports."),
    ("viewer", "Read-only access to dashboards, flows, topology, and reports."),
]


def init_db(engine_override: Engine | None = None) -> None:
    """Create all 17 tables and seed default roles and bootstrap admin if missing."""
    target_engine = engine_override or default_engine
    Base.metadata.create_all(bind=target_engine)

    factory = sessionmaker(autocommit=False, autoflush=False, bind=target_engine, future=True)
    db: Session = factory()
    try:
        role_map: dict[str, Role] = {}
        for r_name, desc in DEFAULT_ROLES:
            role = db.query(Role).filter(Role.name == r_name).first()
            if role is None:
                role = Role(name=r_name, description=desc)
                db.add(role)
                db.flush()
            role_map[r_name] = role

        if db.query(User).first() is None:
            db.add(
                User(
                    username=settings.DEFAULT_ADMIN_USERNAME,
                    email="admin@aegisflow.local",
                    password_hash=hash_password(settings.DEFAULT_ADMIN_PASSWORD),
                    role_id=role_map["admin"].id,
                    is_active=True,
                )
            )
            logger.info("Bootstrapped default admin user '%s'.", settings.DEFAULT_ADMIN_USERNAME)
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
