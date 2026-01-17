import os
from dotenv import load_dotenv
from fastapi import HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from app.models import User
from pwdlib import PasswordHash
from app.create_qr_code import generate_mfa_qr_code
import pyotp
import secrets
from cryptography.fernet import Fernet
from fastapi.security.oauth2 import OAuth2PasswordRequestForm
from app import user_logic
from app.schemas import TempTokenSchema, Loggout, TokensSchemaOutTotp, UserSignUpSchemaIn, NewAccessTokenSchema, TokensSchemaOutBackupCode
from datetime import timedelta, datetime, timezone
import jwt
from sqlalchemy import select, update, insert
from app.user_logic import is_token_blacklisted, black_list_token
from app.logger import logger
from dataclasses import dataclass
from celery_tasks import celery_send_email_task
from aws_secrets import get_secret

load_dotenv()
# password hashing
password_hash = PasswordHash.recommended()

# loding environment variable
environment = os.getenv('environment')
# choosing the right environment
if environment == 'production':
    secrets = get_secret()

    mfa_fernet = secrets["mfa_fernet"]
    backup_codes_fernet = secrets['backup_codes_fernet']
    TEMP_TOKEN_SECRET = secrets['TEMP_TOKEN_SECRET']
    REFRESH_SECRET = secrets['REFRESH_SECRET']
    ALGORITHM = secrets['ALGORITHM']


if environment == 'development':

    mfa_fernet = os.getenv("mfa_fernet")
    backup_codes_fernet = os.getenv('backup_codes_fernet')
    TEMP_TOKEN_SECRET = os.getenv('TEMP_TOKEN_SECRET')
    REFRESH_SECRET = os.getenv('REFRESH_SECRET')
    ALGORITHM = os.getenv('ALGORITHM')

# instanciate the Fernet class
mfa_fernet = Fernet(mfa_fernet)
backup_codes_fernet = Fernet(backup_codes_fernet)


@dataclass
class UserRepository:
    user_data_signup: UserSignUpSchemaIn | None = None
    async_session: AsyncSession | None = None
    user_signin_data: OAuth2PasswordRequestForm | None = None
    totp_code: str | None = None
    backup_code: str | None = None
    provided_temp_token: TempTokenSchema | None = None
    logout_refresh_token: str | None = None
    refresh_token_for_new_access_token: str | None = None

    async def sign_up(self) -> dict:
        """
        Register a new user and initialize Multi-Factor Authentication (MFA).

        This method performs the following steps:
        - Generates a unique MFA secret for the user and encrypts it before storage.
        - Creates a set of one-time backup codes, hashes them, and stores only the hashes.
        - Generates a QR code (Base64-encoded) for configuring an authenticator app.
        - Hashes the user's password and persists the user record in the database.
        - Activates the user account upon successful creation.

        Security considerations:
        - The MFA secret is encrypted before being stored in the database.
        - Backup codes are shown **only once** and are never stored in plaintext.
        - Passwords are securely hashed using the configured password hashing context.

        Returns:
            dict:
                A response containing:
                - `success`: Confirmation message.
                - `qr_code`: Base64-encoded QR code for MFA setup.
                - `backup_codes`: One-time backup codes (plaintext, shown once).
                - `notice`: Important instructions for securely storing backup codes.

        Raises:
            HTTPException 400:
                - If a database integrity error occurs (e.g., duplicate username or email).
        """
        # create the mfa_secret
        # in order to encrypt the secret we have to encode it first to bytes
        mfa_secret = pyotp.random_base32().encode()
        # we can't store bytes in DB we store strings so we use decode to convert bytes to strings
        encrypted_mfa = mfa_fernet.encrypt(mfa_secret).decode()
        # create  5 backup_codes
        backup_codes = [secrets.token_hex(8) for _ in range(5)]
        # encrypt these 5 backup_codes
        encoded_backup_codes = [
            backup_codes_fernet.encrypt(i.encode()).decode() for i in backup_codes
        ]
        # 3. Create QR code (base64)
        qr_base64 = generate_mfa_qr_code(
            email=self.user_data_signup.email, app_name="mfa-app", secret=mfa_secret
        )

        try:
            stmt = insert(User).values(
                username=self.user_data_signup.username,
                email=self.user_data_signup.email,
                password=password_hash.hash(self.user_data_signup.password),
                scopes=self.user_data_signup.scopes,
                # for securtity purposes we encript the mfa_secret
                mfa_secret=encrypted_mfa,
                # for securtity purposes we hash the backup_codes
                backup_codes=encoded_backup_codes,
                is_active=True,
            ).returning(User.username)

            user_name_from_db = (await self.async_session.execute(stmt)).scalar_one_or_none()
            await self.async_session.commit()

            celery_send_email_task.delay(
                to_email=self.user_data_signup.email,
                subject=f"welcome to our app {user_name_from_db}",
                message="On behalf of our team we wish you a very warm welcome",
            )

            return {
                "success": "Account successfully created.",
                "qr_code": qr_base64,
                "backup_codes": backup_codes,
                "notice": (
                    "These backup codes will not be shown again. Store them securely. "
                    "They can be used to access your account if you lose access to your MFA device."
                    f"Account created {user_name_from_db}. An email will be sent to your email address."
                ),
            }
        except IntegrityError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Intergrity error: {str(e.orig)}",
            )

    async def sign_in(self) -> str:
        """
        Authenticate a user using username and password and initiate the MFA flow.

        This method performs the first step of authentication by:
        - Validating the provided username, password, and requested scopes.
        - Rejecting invalid credentials with a 401 Unauthorized response.
        - Issuing a short-lived temporary JWT token indicating that MFA verification
        is still pending.

        The temporary token:
        - Identifies the user via the `sub` claim.
        - Includes an `mfa_pending` flag to enforce MFA completion.
        - Has a short expiration time to limit exposure.

        Returns:
            str:
                A signed temporary JWT token used to complete MFA verification.

        Raises:
            HTTPException 401:
                - If the username, password, or scopes are invalid.
        """

        unauthorized_exception = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
        user = await user_logic.authenticate_user(
            username=self.user_signin_data.username,
            password=self.user_signin_data.password,
            scopes=self.user_signin_data.scopes,
            async_session=self.async_session,
        )
        if not user:
            raise unauthorized_exception

        temp_token_data = {
            "sub": user.username,
            "mfa_pending": True,
            "exp": datetime.now(timezone.utc) + timedelta(minutes=3),
        }
        temp_token = jwt.encode(
            temp_token_data, TEMP_TOKEN_SECRET, algorithm=ALGORITHM)

        return temp_token

    async def verify_mfa(
        self,
    ) -> TokensSchemaOutTotp | TokensSchemaOutBackupCode:
        """
        Verify Multi-Factor Authentication (MFA) for a user.

        This method completes the MFA process using either a TOTP (Time-based One-Time Password)
        code from an authenticator app or a backup code generated during account creation. Only
        one method should be provided per request.

        Steps:
        1. Decode and validate the temporary MFA session token.
        2. Ensure MFA is pending and that only one MFA method is provided.
        3. Retrieve the user from the database using the username in the token.
        4. If using TOTP:
        - Decrypt the user's MFA secret.
        - Verify the provided TOTP code.
        - Issue new access and refresh tokens.
        5. If using backup code:
        - Decrypt stored backup codes from the database.
        - Verify the provided backup code.
        - Remove the used backup code from the list.
        - Encrypt and store the remaining backup codes.
        - Issue new access and refresh tokens, returning also the number of remaining backup codes.

        Args:
            None (uses instance attributes `totp_code`, `backup_code`, and `provided_temp_token`)

        Returns:
            TokensSchemaOutTotp | TokensSchemaOutBackupCode:
                - TokensSchemaOutTotp: returned if MFA is verified via TOTP.
                - TokensSchemaOutBackupCode: returned if MFA is verified via backup code; includes
                the remaining number of backup codes.

        Raises:
            HTTPException 400: If MFA is already completed or both methods are provided.
            HTTPException 401: If MFA token is invalid or expired, TOTP is invalid, backup code is invalid,
                            or no MFA method is provided.
        """
        try:
            payload = jwt.decode(
                self.provided_temp_token, TEMP_TOKEN_SECRET, algorithms=[
                    ALGORITHM]
            )
        except jwt.ExpiredSignatureError:
            raise HTTPException(status_code=401, detail="MFA session expired")
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, detail="Invalid MFA token")
        if not payload.get("mfa_pending"):
            raise HTTPException(
                status_code=400, detail="MFA already completed or invalid token"
            )
        # throw a 400 bad request if a threat actor provides both mfa methods
        if self.totp_code and self.backup_code:
            raise HTTPException(
                status_code=400, detail="Only one MFA method must be provided"
            )

        # extract the user from the payload
        user = payload["sub"]
        # if no user found throw error
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA token"
            )
        # check the extracted user against the DB
        user_from_db = (
            await self.async_session.execute(select(User).where(User.username == user))
        ).scalar_one_or_none()
        # if no user in DB throw error
        if not user_from_db:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA token"
            )
        if self.totp_code:
            # decrept mfa_secret from DB
            decrepted_mfa_secret = mfa_fernet.decrypt(
                user_from_db.mfa_secret).decode()
            # we need the users mfa_secret
            totp = pyotp.TOTP(decrepted_mfa_secret)
            # verify DB totp against client provided totp
            if not totp.verify(self.totp_code):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid TOTP token",
                )
            # create the dictionary for the tokens
            data = {"sub": user_from_db.username,
                    "scopes": user_from_db.scopes}
            # create access token
            access_token = user_logic.create_access_token(
                data, expires_delta=timedelta(minutes=30)
            )
            # create refresh token
            refresh_token = user_logic.create_refresh_token(
                data, expires_delta=timedelta(hours=8)
            )
            return TokensSchemaOutTotp(
                access_token=access_token, refresh_token=refresh_token
            )

        if self.backup_code:
            # decrept the backup codes from DB
            decrypted_backup_codes = [
                backup_codes_fernet.decrypt(backup_code).decode()
                for backup_code in user_from_db.backup_codes
            ]
            # check the provided backup code against the decrepted codes from DB
            #  if it does not match throw 401
            if self.backup_code not in decrypted_backup_codes:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Backupcode not valid",
                )
            # remove the used backup code
            decrypted_backup_codes.remove(self.backup_code)
            # encrypt the remaining ones
            new_backup_codes = [
                # decode() is used to convert bytes to strings
                backup_codes_fernet.encrypt(backup_code.encode()).decode()
                for backup_code in decrypted_backup_codes
            ]
            # creat variables to use for the payload
            sub = user_from_db.username
            scopes = user_from_db.scopes
            # update the new backup codes for the user
            try:
                stmt = (
                    update(User)
                    .where(User.username == user)
                    .values(backup_codes=new_backup_codes)
                    .returning(User.username)
                )

                returning_username = (
                    await self.async_session.execute(stmt)
                ).scalar_one_or_none()
                if not returning_username:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Could not update backupcodes",
                    )
                # commit the session
                await self.async_session.commit()
            except Exception as e:
                # if we can not update the codes we roll back the session
                await self.async_session.rollback()
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail=f"An error occured: {str(e)}",
                )
            # create the data for the tokens
            data = {"sub": sub, "scopes": scopes}
            # inform the user how many backup codes remained
            available_backup_codes = len(new_backup_codes)
            # create access token
            access_token = user_logic.create_access_token(
                data=data, expires_delta=timedelta(minutes=30)
            )
            # create refresh token
            refresh_token = user_logic.create_refresh_token(
                data=data, expires_delta=timedelta(hours=8)
            )
            # return both tokens
            return TokensSchemaOutBackupCode(
                access_token=access_token,
                refresh_token=refresh_token,
                remaining_backup_codes=(
                    f"{returning_username}, you have only "
                    f"{available_backup_codes} remaining "
                    f"{'codes' if available_backup_codes > 1 else 'code'}."
                ),
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="No totp code or backup code provided.",
            )

    async def logout(self) -> Loggout:
        """
        Log out a user by invalidating (blacklisting) their refresh token.

        This method performs the following steps:
        - Decodes and validates the provided refresh JWT.
        - Extracts the token identifier (jti) and expiration time (exp).
        - Ensures the token is not already blacklisted.
        - Calculates the remaining lifetime (TTL) of the token.
        - Stores the token's jti in Redis (or another blacklist store)
        for the remaining duration of its validity.
        - Prevents further use of the refresh token after logout.

        Returns:
            Loggout:
                A response schema indicating successful logout.

        Raises:
            HTTPException 400:
                - If the token is missing required claims (jti or exp).
                - If the token has already been blacklisted.
                - If the token is expired.
                - If the token is invalid or has an invalid signature.
        """
        try:
            payload = jwt.decode(
                self.logout_refresh_token, REFRESH_SECRET, algorithms=[
                    ALGORITHM]
            )
            jti = payload.get("jti")
            exp = payload.get("exp")
            if not jti or not exp:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid token"
                )
            if is_token_blacklisted(jti=jti):
                logger.info("token already blacklisted")
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Token already blacklisted.",
                )
            ttl = int(exp) - int(datetime.now(timezone.utc).timestamp())
            black_list_token(jti=jti, ttl=ttl)

            return Loggout(success="Loggedout successfully")

        except jwt.ExpiredSignatureError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Token expired"
            )
        except (jwt.InvalidTokenError, jwt.InvalidSignatureError):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid token"
            )

    async def get_new_access_token_from_refresh(
        self,
    ) -> NewAccessTokenSchema:
        """
        Generate a new access token using a valid refresh token.

        This method validates the provided refresh token, ensures it has not been
        blacklisted, verifies the associated user and scopes against the database,
        and issues a new access token if all checks pass.

        Validation steps:
        - Decode and verify the refresh token signature and expiration.
        - Extract the subject (username), token identifier (jti), and scopes.
        - Ensure the token has not been blacklisted.
        - Fetch the user from the database.
        - Verify that the scopes embedded in the token intersect with the user's
        current scopes in the database.

        On success:
        - A new access token is generated with a limited expiration time.

        Returns:
            NewAccessTokenSchema:
                An object containing the newly issued access token.

        Raises:
            HTTPException 400:
                - If the refresh token is invalid, expired, missing required claims,
                or already blacklisted.
            HTTPException 403:
                - If the user does not have sufficient permissions based on scopes.
            HTTPException 500:
                - If an unexpected internal error occurs during token processing.
        """
        invalid_token_exception = HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid token"
        )
        try:
            payload = jwt.decode(
                self.refresh_token_for_new_access_token,
                REFRESH_SECRET,
                algorithms=[ALGORITHM],
            )
            user = payload.get("sub")
            jti = payload.get("jti")
            token_scopes = payload.get("scopes")
            if not jti or not user or not token_scopes:
                raise invalid_token_exception
            # check to see if the token has not been blacklisted
            if is_token_blacklisted(jti):
                logger.info("token already blacklisted")
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Token already blacklisted.",
                )
            # check the user in DB
            user_from_db = (
                await self.async_session.execute(
                    select(User).where(User.username == user)
                )
            ).scalar_one_or_none()
            # throw an error if the user is not in DB
            if not user_from_db:
                raise invalid_token_exception
            user_scopes_set_from_db = set(user_from_db.scopes)
            token_scopes_set = set(token_scopes)
            # check the scopes from provided token with the user scopes from DB
            if not user_scopes_set_from_db.intersection(token_scopes_set):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Not enough permissions.",
                )
            data = {"sub": user_from_db.username,
                    "scopes": user_from_db.scopes}
            # creating a new access token
            access_token = user_logic.create_access_token(
                data, expires_delta=timedelta(minutes=30)
            )
            return NewAccessTokenSchema(new_access_token=access_token)

        except jwt.ExpiredSignatureError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Token has expired."
            )
        except (jwt.InvalidTokenError, jwt.InvalidSignatureError):
            raise invalid_token_exception
