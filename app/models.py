from sqlalchemy.orm import DeclarativeBase, mapped_column, Mapped
from sqlalchemy.ext.asyncio import AsyncAttrs
import uuid
from sqlalchemy import DateTime, String, Boolean, MetaData, JSON
from datetime import datetime, timezone


class Base(DeclarativeBase, AsyncAttrs):
    """Base class for all models"""

    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_`%(constraint_name)s`",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )
    type_annotation_map = {
        datetime: DateTime(timezone=True),
    }


class User(Base):
    __tablename__ = 'user'

    user_id: Mapped[uuid.UUID] = mapped_column(
        default=lambda: uuid.uuid4(), primary_key=True, unique=True)
    created_at: Mapped['datetime'] = mapped_column(DateTime(timezone=True),
                                                   default=lambda: datetime.now(timezone.utc), nullable=False)

    username: Mapped[str] = mapped_column(
        String(50), unique=True, nullable=False)
    email: Mapped[str] = mapped_column(String(), unique=True, nullable=False)
    password: Mapped[str] = mapped_column(String(), nullable=False)
    scopes: Mapped[list] = mapped_column(JSON, default=[], nullable=False)
    mfa_secret: Mapped[str] = mapped_column(String(), nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False)
    backup_codes: Mapped[list[str]] = mapped_column(
        JSON, default=[], nullable=False)
    user_photo: Mapped['str'] = mapped_column(String(150), nullable=True)
