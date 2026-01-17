from pwdlib import PasswordHash
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models import User
from datetime import timedelta, timezone, datetime
import jwt
import os
from dotenv import load_dotenv
from fastapi import status, Depends,  HTTPException, Security
from typing import Annotated
import uuid
from app.db.db_connection import get_db_connection
from sqlalchemy.ext.asyncio import AsyncSession
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials, SecurityScopes
from pydantic import ValidationError
from jwt.exceptions import InvalidTokenError
# from schemas import TokenData
from app.schemas import TokenData
import redis
import os
from aws_secrets import get_secret
from dotenv import load_dotenv

load_dotenv()
environment = os.getenv('environment')


if environment == 'production':
    # Load secrets from AWS
    secrets = get_secret()

    REFRESH_SECRET = secrets["REFRESH_SECRET"]
    ALGORITHM = secrets["ALGORITHM"]
    ACCESS_SECRET = secrets["ACCESS_SECRET"]
    # loading the redis client
    REDIS_HOST = secrets['REDIS_HOST']
    REDIS_PORT = secrets['REDIS_PORT']
    redis_client = redis.Redis(
        host=REDIS_HOST, port=REDIS_PORT, db=1, decode_responses=True, ssl=True)

if environment == 'development':
    REFRESH_SECRET = os.getenv('REFRESH_SECRET')
    ALGORITHM = os.getenv('ALGORITHM')
    ACCESS_SECRET = os.getenv('ACCESS_SECRET')
    REDIS_HOST = os.getenv('REDIS_HOST')
    REDIS_PORT = os.getenv('REDIS_PORT')
    # redis client
    redis_client = redis.Redis(
        host=REDIS_HOST, port=REDIS_PORT, db=1, decode_responses=True)

password_hash = PasswordHash.recommended()

bearer_scheme = HTTPBearer()


async def authenticate_user(
    username: str, password: str, scopes: list[str], async_session: AsyncSession
) -> User | None:
    """
    Authenticate a user by validating their username, password.

    This function checks whether a user with the provided username exists in the
    database, verifies the password using the configured password context, and
    ensures the user's scopes match the required scopes.

    Args:
        `username (str)`: The username provided by the client.
        `password (str)`: The plain-text password provided by the client.
        `async_session (AsyncSession)`: The SQLAlchemy async session used to query the database.

    Returns:
        User | None: The authenticated `User` object if authentication is successful,
        or `None` if any validation fails.
    """
    user = (await async_session.execute(select(User).where(User.username == username))).scalar_one_or_none()
    if not user:
        return False
    if not password_hash.verify(password, user.password):
        return False
    if not scopes:
        return False
    for scope in scopes:
        if scope not in user.scopes:
            return False
    return user


def create_access_token(data: dict, expires_delta: timedelta) -> str:
    """
    Generates a JWT access token containing the provided user data.

    The token is encoded using a secret key and a specified algorithm,
    and includes an expiration time based on the given time delta.

    Args:
        expires_delta (timedelta): The duration after which the token should expire.
        data (dict): The payload data to include in the token (e.g., user identity).

    Returns:
        str: The encoded JWT access token.
    """
    to_encode = data.copy()
    expires = datetime.now(timezone.utc) + expires_delta
    to_encode.update({'exp': expires})
    access_token = jwt.encode(to_encode, ACCESS_SECRET, algorithm=ALGORITHM)
    return access_token


def create_refresh_token(data: dict, expires_delta: timedelta) -> str:
    """
    Returns an refresh token after encoding the username, the secret,
    and the algorithm.
    The expiration time for the refresh token is longer than the access
    toke
    """
    to_encode = data.copy()
    jti = str(uuid.uuid4())
    expires = datetime.now(timezone.utc) + expires_delta
    to_encode.update({'exp': expires, 'jti': jti})
    refresh_token = jwt.encode(to_encode, REFRESH_SECRET, algorithm=ALGORITHM)
    return refresh_token


async def get_current_user(
        security_scopes: SecurityScopes,
        credentials: Annotated[HTTPAuthorizationCredentials, Depends(bearer_scheme)],
        async_session: Annotated[AsyncSession, Depends(get_db_connection)],

) -> User:
    """
    Retrieve and validate the currently authenticated user using the provided JWT token.

    This function performs the following steps:
    - Extracts and decodes the JWT token.
    - Validates the token signature and expiration.
    - Extracts the user's username and scopes from the token payload.
    - Fetches the user from the database using the username.
    - Ensures the token has all required scopes as specified by the route dependencies.

    Args:
        security_scopes (SecurityScopes): Required scopes for accessing the route.
        token (str): JWT access token provided via the Authorization header.
        async_session (AsyncSession): Dependency-injected SQLAlchemy asynchronous session.

    Returns:
        User: The authenticated user from the database.

    Raises:
        HTTPException 401:
            - If the token is missing, invalid, or expired.
            - If the username is not present in the token.
            - If the user does not exist in the database.
            - If the token lacks the required scopes for the requested resource.
    """

    if security_scopes.scopes:
        authenticate_value = f'Bearer scope="{security_scopes.scope_str}"'
    else:
        authenticate_value = "Bearer"
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": authenticate_value},
    )
    try:
        token = credentials.credentials
        payload = jwt.decode(token, ACCESS_SECRET, algorithms=ALGORITHM)
        username = payload.get("sub")
        if not username:
            raise credentials_exception
        token_scopes = payload.get('scopes', [])
        token_data = TokenData(
            username=username, scopes=token_scopes)
    except (InvalidTokenError, ValidationError):
        raise credentials_exception
    user_in_db = (
        await async_session.execute(select(User).where(User.username == username))
    ).scalar_one_or_none()
    if not user_in_db:
        raise credentials_exception
    # we validate for both scopes that are in the token and in the user_db
    # if a client forges a token and passes scopes that are not in the db
    # only the tokens from db will be taken into consideration
    user_scopes_set = set(user_in_db.scopes).intersection(
        set(token_data.scopes))
    security_scopes_set = set(security_scopes.scopes)

    if not (user_scopes_set.intersection(security_scopes_set)):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough permissions",
            headers={"WWW-Authenticate": authenticate_value},
        )
    return user_in_db


async def get_current_active_user(user: Annotated[User, Security(get_current_user)]) -> User:
    """
    Ensures the currently authenticated user is active.

    This function is typically used as a FastAPI dependency to enforce that
    only active users can access certain routes.

    Args:
        current_user (User): The authenticated user, provided by `get_current_user`.

    Returns:
        User: The current active user.

    Raises:
        HTTPException 400: If the user is not active.
    """
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Inactive user")
    return user


def black_list_token(jti: str, ttl: int) -> None:
    """
    blacklists the token using the token's id and setting
    and setting a time to live.
    """
    redis_client.setex(f"blacklist:{jti}", ttl, 'true')


def is_token_blacklisted(jti: str) -> bool:
    """checks to see if the token is already blacklisted"""
    return redis_client.exists(f"blacklist:{jti}") == 1
