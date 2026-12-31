import uuid
from datetime import datetime
from typing import Literal
from pydantic import BaseModel, ConfigDict, EmailStr, Field

SelfRegisterRole = Literal["farmer", "buyer", "transporter"]
LanguageCode = Literal["si", "ta", "en"]


class RegisterRequest(BaseModel):
    phone_e164: str = Field(..., min_length=9, max_length=20, examples=["+94771234567"])
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    role: SelfRegisterRole = "farmer"
    email: EmailStr | None = None
    preferred_language: LanguageCode = "si"


class LoginRequest(BaseModel):
    identifier: str = Field(..., description="Phone (E.164) or email")
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


class TokenPairResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    phone_e164: str
    email: str | None
    full_name: str
    preferred_language: str
    is_active: bool
    is_phone_verified: bool
    verification_status: str
    roles: list[str]
    created_at: datetime


class AuthResponse(BaseModel):
    user: UserResponse
    tokens: TokenPairResponse
