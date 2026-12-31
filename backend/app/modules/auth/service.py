import uuid
from datetime import datetime, timezone
import jwt
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.models.auth import RefreshToken, Role, User, UserRole
from app.schemas.auth import AuthResponse, LoginRequest, RegisterRequest, TokenPairResponse, UserResponse

DEFAULT_ROLES = {
    "farmer": "Agricultural producer / farmer",
    "buyer": "Produce buyer / wholesaler / retailer",
    "transporter": "Logistics / vehicle provider",
    "admin": "Platform administrator",
    "analyst": "Read-only operations analyst",
}


def serialize_user(user: User) -> UserResponse:
    role_codes = sorted({ur.role.code for ur in user.user_roles if ur.role})
    return UserResponse(
        id=user.id,
        phone_e164=user.phone_e164,
        email=user.email,
        full_name=user.full_name,
        preferred_language=user.preferred_language,
        is_active=user.is_active,
        is_phone_verified=user.is_phone_verified,
        verification_status=user.verification_status,
        roles=role_codes,
        created_at=user.created_at,
    )


async def _get_or_create_role(db: AsyncSession, code: str) -> Role:
    stmt = select(Role).where(Role.code == code)
    role = (await db.execute(stmt)).scalar_one_or_none()
    if role is None:
        role = Role(code=code, description=DEFAULT_ROLES.get(code, code))
        db.add(role)
        await db.flush()
    return role


async def _issue_tokens(db: AsyncSession, user: User) -> TokenPairResponse:
    roles = sorted({ur.role.code for ur in user.user_roles if ur.role})
    access_token, expires_in = create_access_token(user.id, roles)
    refresh_token, jti, expires_at = create_refresh_token(user.id)

    db.add(
        RefreshToken(
            user_id=user.id,
            jti=jti,
            expires_at=expires_at,
        )
    )
    await db.commit()
    return TokenPairResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
    )


async def register_user(db: AsyncSession, payload: RegisterRequest) -> AuthResponse:
    phone = payload.phone_e164.strip()
    email = payload.email.lower().strip() if payload.email else None

    existing_phone = (await db.execute(select(User).where(User.phone_e164 == phone))).scalar_one_or_none()
    if existing_phone:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Phone number already registered")

    if email:
        existing_email = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
        if existing_email:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")

    user = User(
        phone_e164=phone,
        email=email,
        full_name=payload.full_name.strip(),
        preferred_language=payload.preferred_language,
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    await db.flush()

    role = await _get_or_create_role(db, payload.role)
    db.add(UserRole(user_id=user.id, role_id=role.id))
    await db.flush()
    await db.refresh(user)

    tokens = await _issue_tokens(db, user)
    return AuthResponse(user=serialize_user(user), tokens=tokens)


async def login_user(db: AsyncSession, payload: LoginRequest) -> AuthResponse:
    ident = payload.identifier.strip()
    stmt = select(User).where(User.email == ident.lower()) if "@" in ident else select(User).where(User.phone_e164 == ident)
    user = (await db.execute(stmt)).scalar_one_or_none()

    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is inactive")

    tokens = await _issue_tokens(db, user)
    return AuthResponse(user=serialize_user(user), tokens=tokens)


async def refresh_tokens(db: AsyncSession, refresh_token: str) -> TokenPairResponse:
    try:
        claims = decode_token(refresh_token)
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token")

    if claims.get("type") != "refresh" or "jti" not in claims or "sub" not in claims:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")

    token_row = (
        await db.execute(select(RefreshToken).where(RefreshToken.jti == claims["jti"]))
    ).scalar_one_or_none()

    now = datetime.now(timezone.utc)
    if not token_row or token_row.revoked_at is not None or token_row.expires_at <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token revoked or expired")

    user = (await db.execute(select(User).where(User.id == uuid.UUID(claims["sub"])))).scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")

    new_refresh_token, new_jti, new_expires_at = create_refresh_token(user.id)
    token_row.revoked_at = now
    token_row.replaced_by_jti = new_jti

    db.add(RefreshToken(user_id=user.id, jti=new_jti, expires_at=new_expires_at))

    roles = sorted({ur.role.code for ur in user.user_roles if ur.role})
    access_token, expires_in = create_access_token(user.id, roles)
    await db.commit()

    return TokenPairResponse(
        access_token=access_token,
        refresh_token=new_refresh_token,
        expires_in=expires_in,
    )
