import uuid
from dotenv import load_dotenv
from fastapi.security import OAuth2PasswordRequestForm
from fastapi import APIRouter, HTTPException, Header, status, Body, UploadFile, Depends
from celery_tasks import upload_image_to_s3_task, delete_image_s3_task
from aws_logic import AwsService
from typing import Annotated
from app.schemas import (
    UserSignUpSchemaIn,
    TokensSchemaOutTotp,
    TokensSchemaOutBackupCode,
    Loggout,
    NewAccessTokenSchema,
    UpdatePhotoSchemaOut,
    UserDataSchemaOut,
    UserRemoveImageSchemaOut,
)
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import update
from app.db.db_connection import get_db_connection
from app.models import User
from app.routes_logic import UserRepository
from fastapi import Security
from app.user_logic import get_current_active_user
import os
from aws_secrets import get_secret
from sqlalchemy import select
from app.logger import logger
router = APIRouter(prefix="/v1")


load_dotenv()
environment = os.getenv("environment")


if environment == "production":
    # Load secrets from AWS
    secrets = get_secret()

    BUCKET = secrets["BUCKET"]

if environment == "development":
    BUCKET = os.getenv("BUCKET")


aws_service = AwsService()


@router.post("/signup", status_code=status.HTTP_201_CREATED, response_model=dict)
async def create_user_account(
    user_data_signup: Annotated[UserSignUpSchemaIn, Body()],
    async_session: Annotated[AsyncSession, Depends(get_db_connection)],
) -> dict:
    """
    Create a new user account with Multi-Factor Authentication (MFA) enabled.

    This endpoint performs the following operations:
    - Registers a new user with a username, email, password, and scopes.
    - Generates a unique TOTP MFA secret for the user.
    - Encrypts and securely stores the MFA secret.
    - Generates a QR code (Base64-encoded) for MFA setup in authenticator apps.
    - Generates and hashes backup recovery codes.
    - Persists the user record securely in the database.

    Request Body:
        UserSignUpSchemaIn:
            - username (str): Unique username for the account.
            - email (str): User email address.
            - password (str): Plain-text password (hashed before storage).
            - scopes (list[str]): Assigned authorization scopes (e.g., user, admin).

    Returns:
        dict:
            - success (str): Confirmation message.
            - qr_code (str): Base64-encoded QR code for MFA enrollment.
            - backup_codes (list[str]): One-time recovery codes (shown only once).
            - notice (str): Security notice regarding backup code storage.

    Raises:
        HTTPException:
            - 400 Bad Request: If the user already exists or input validation fails.
            - 500 Internal Server Error: For unexpected server-side errors.

    Security Notes:
        - MFA secrets are encrypted at rest.
        - Backup codes are hashed and never stored in plain text.
        - Backup codes are displayed only once and must be stored securely by the user.
    """
    try:
        repo = UserRepository(
            user_data_signup=user_data_signup, async_session=async_session
        )
        result = await repo.sign_up()
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"An error occured: {str(e)}",
        )


@router.post("/signin", status_code=status.HTTP_200_OK, response_model=str)
async def signin(
    user_signin_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    async_session: Annotated[AsyncSession, Depends(get_db_connection)],
) -> str:
    """
    Initiate user authentication and start the MFA verification flow.

    This endpoint performs the first step of authentication using
    username and password credentials. If the credentials are valid,
    it issues a **temporary MFA token** that must be verified using a
    Time-based One-Time Password (TOTP).

    Authentication Flow:
        1. User submits username and password via OAuth2 password flow.
        2. Credentials are validated against stored user data.
        3. If valid, a short-lived temporary token is generated with
           `mfa_pending=True`.
        4. The client must use this temporary token to complete MFA
           verification at the `/verify-totp` endpoint.

    Request Body (OAuth2PasswordRequestForm):
        - username (str): The user's username.
        - password (str): The user's password.
        - scope (str): Requested authorization scopes (space-separated).

    Returns:
        str:
            A short-lived temporary JWT token used exclusively for
            completing MFA verification.

    Raises:
        HTTPException:
            - 401 Unauthorized: Invalid username, password, or scopes.
            - 500 Internal Server Error: Unexpected authentication errors.

    Security Notes:
        - This endpoint does **not** issue access or refresh tokens.
        - The returned token expires quickly and is valid only for MFA verification.
        - Rate limiting and brute-force protection are strongly recommended.
    """
    try:
        repo = UserRepository(
            user_signin_data=user_signin_data, async_session=async_session
        )
        result = await repo.sign_in()
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"An error occured: {str(e)}",
        )


@router.post(
    "/verify-mfa",
    status_code=status.HTTP_200_OK,
    response_model=TokensSchemaOutTotp | TokensSchemaOutBackupCode,
)
async def verify_mfa(
    provided_temp_token: Annotated[str, Body()],
    async_session: Annotated[AsyncSession, Depends(get_db_connection)],
    totp_code: Annotated[
        str, Body(max_length=6,
                  description="the code from the google authenticator")
    ] = None,
    backup_code: Annotated[
        str,
        Body(max_length=16, description="backup code when the user created account"),
    ] = None,
) -> TokensSchemaOutTotp | TokensSchemaOutBackupCode:
    """
    Verify Multi-Factor Authentication (MFA) for a user.

    This endpoint allows a user to complete the MFA process using either:
    1. A TOTP (Time-based One-Time Password) code from an authenticator app.
    2. A backup code generated during account creation.

    Only **one MFA method** should be provided per request.

    Args:
        provided_temp_token (str): The temporary MFA session token.
        async_session (AsyncSession): SQLAlchemy async database session dependency.
        totp_code (str, optional): 6-digit code from the user's authenticator app.
        backup_code (str, optional): 16-character backup code.

    Returns:
        TokensSchemaOutTotp | TokensSchemaOutBackupCode:
            - If TOTP code is used, returns access and refresh tokens.
            - If backup code is used, returns access and refresh tokens along with
            the number of remaining unused backup codes.

    Raises:
        HTTPException 401: If the MFA session token is invalid or expired.
        HTTPException 400: If both MFA methods are provided or the session is invalid.
        HTTPException 401: If the provided TOTP or backup code is invalid.
        HTTPException 500: If an unexpected server error occurs.
    """

    try:
        repo = UserRepository(
            totp_code=totp_code,
            backup_code=backup_code,
            async_session=async_session,
            provided_temp_token=provided_temp_token,
        )
        result = await repo.verify_mfa()
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"An error occured: {str(e)}",
        )


@router.post("/logout", response_model=Loggout, status_code=status.HTTP_200_OK)
async def logout_user(
    logout_refresh_token: Annotated[str, Header()],
) -> Loggout:
    """
    Log out the currently authenticated user by invalidating their refresh token.

    This endpoint receives a refresh token via request headers and performs
    a secure logout by blacklisting the token. Once logged out, the refresh
    token can no longer be used to obtain new access tokens.

    Authentication details:
    - The refresh token must be provided in the request header
      `logout-refresh-token`.
    - The token must be valid, not expired, and not already blacklisted.

    Process flow:
    - The refresh token is passed to the service layer.
    - The token is decoded and validated.
    - Its unique identifier (jti) is stored in the blacklist with a TTL
      matching the token's remaining lifetime.

    Returns:
        Loggout:
            A response indicating that the user has been logged out successfully.

    Raises:
        HTTPException 400:
            - If the refresh token is invalid, expired, or already blacklisted.
        HTTPException 500:
            - If an unexpected internal error occurs.
    """
    try:
        repo = UserRepository(logout_refresh_token=logout_refresh_token)
        result = await repo.logout()
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"An error occured: {str(e)}",
        )


@router.post(
    "/new-access-token",
    response_model=NewAccessTokenSchema,
    status_code=status.HTTP_200_OK,
)
async def logout_user(
    refresh_token: Annotated[str, Header()],
    async_session: Annotated[AsyncSession, Depends(get_db_connection)],
) -> NewAccessTokenSchema:
    """
    Issue a new access token using a valid refresh token.

    This endpoint allows an authenticated user to obtain a new access token
    without re-entering their credentials, as long as the provided refresh token
    is valid, not expired, and not blacklisted.

    Workflow:
    - The refresh token is extracted from the request headers.
    - The token is validated and checked against the blacklist.
    - A new access token is generated and returned.

    Headers:
        refresh_token (str):
            A valid JWT refresh token issued during authentication.

    Dependencies:
        async_session (AsyncSession):
            Database session used to validate user and token data.

    Returns:
        NewAccessTokenSchema:
            A newly generated access token and related metadata.

    Raises:
        HTTPException 400:
            - If the refresh token is invalid, expired, or blacklisted.
        HTTPException 401:
            - If the refresh token cannot be authenticated.
        HTTPException 500:
            - If an unexpected internal server error occurs.
    """

    try:
        repo = UserRepository(
            async_session=async_session,
            refresh_token_for_new_access_token=refresh_token,
        )
        result = await repo.get_new_access_token_from_refresh()
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"An error occured: {str(e)}",
        )


@router.post(
    "/update-user-photo",
    status_code=status.HTTP_201_CREATED,
    response_model=UpdatePhotoSchemaOut,
)
async def update_user_profile_photo(
    user_photo: UploadFile,
    user: Annotated[User, Security(get_current_active_user, scopes=["user", "admin"])],
    async_session: Annotated[AsyncSession, Depends(get_db_connection)],
) -> UpdatePhotoSchemaOut:
    """
    Upload and update the authenticated user's profile photo.

    This endpoint allows an authenticated user to upload a new profile image.
    The image is uploaded asynchronously to Amazon S3 using a Celery background
    task, while the database is updated immediately with the reference to the
    stored image.

    Workflow:
    1. Extract a unique S3 object key based on the user's ID.
    2. Read the uploaded image file into memory.
    3. Dispatch a Celery task to upload the image to the configured S3 bucket.
    4. Update the user's `user_photo` field in the database with the S3 reference.
    5. Commit the transaction and return a success response.

    Authentication:
        - Requires a valid access token.
        - User must have the "user" scope.

    Args:
        user_photo (UploadFile): Image file uploaded by the user.
        user (User): The authenticated user extracted from the JWT token.
        async_session (AsyncSession): Active asynchronous database session.

    Returns:
        UpdatePhotoSchemaOut:
            A success message confirming that the image upload process started
            and the database was updated successfully.

    Raises:
        HTTPException 400:
            If the database update fails.
        HTTPException 401:
            If the user is not authenticated or lacks required permissions.
        HTTPException 500:
            If an unexpected server error occurs during processing.
    """
    try:
        if user.user_photo:
            # set a celery task to remove the old image
            try:
                delete_image_s3_task.delay(
                    bucket=BUCKET, key=user.user_photo)
                logger.info('image was deleted')
            except Exception as e:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Could not remove old image.",
                )
        # add the new image in DB
        # get extension of the file
        ext = user_photo.filename.split(".")[-1]
        content_type = f"image/{ext}"
        #  add a unique key
        user_key = f"{user.user_id}-{uuid.uuid4()}.{ext}"
        # read the body of the file
        body = await user_photo.read()
        # use celery task to upload image
        try:
            upload_image_to_s3_task.delay(
                body=body,
                content_type=content_type,
                key=user_key,
                bucket=BUCKET,
            )
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=f"{str(e)}"
            )
        # update the user_photo in DB
        stmt = (
            update(User)
            .where(User.username == user.username)
            .values(user_photo=f"{user_key}")
            .returning(User.username)
        )
        result = (await async_session.execute(stmt)).scalar_one_or_none()
        # raise an exception if there was no update
        if not result:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Could not update photo.",
            )

        await async_session.commit()
        logger.info(f'Image for user {user.username} uploaded successfully.')
        # return success message
        return UpdatePhotoSchemaOut(success=f"Image uploaded successfully {result}")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"{str(e)}"
        )


@router.post(
    "/get-user-data", status_code=status.HTTP_200_OK, response_model=UserDataSchemaOut
)
async def get_user_data(
    user: Annotated[User, Security(get_current_active_user, scopes=["user", "admin"])],
) -> UserDataSchemaOut:
    """
    Retrieve authenticated user profile data.

    This endpoint returns basic user information for the currently authenticated user,
    including a temporary presigned URL for accessing the user's profile image stored
    in Amazon S3.

    Authentication & Authorization:
    - Requires a valid JWT access token.
    - User must have either the `user` or `admin` scope.

    Process:
    1. Extract the authenticated user from the security context.
    2. Generate a presigned S3 URL using the user's unique identifier as the object key.
    3. Return the user's username, email, and image URL.

    Security considerations:
    - The S3 object itself remains private.
    - The presigned URL is time-limited and grants temporary read access only.
    - No sensitive user data is exposed.

    Returns:
        UserDataSchemaOut:
            - username (str): The user's username.
            - email (str): The user's email address.
            - user_image (str): Time-limited presigned URL to the user's profile image.

    Raises:
        HTTPException:
            - 401 Unauthorized: If the access token is invalid or missing.
            - 403 Forbidden: If the user lacks the required scopes.
            - 500 Internal Server Error: If presigned URL generation fails.
    """
    try:
        # fetch the presigned url from aws
        image_url = aws_service.get_s3_presigned_url(
            bucket=BUCKET, key=str(user.user_photo)
        )

        return UserDataSchemaOut(
            username=user.username, email=user.email, user_image=image_url
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"{str(e)}"
        )

    # remove user image


@router.post("/remove-user-profile-image", response_model=UserRemoveImageSchemaOut)
async def remove_user_profile_img(
    user: Annotated[User, Security(get_current_active_user, scopes=["user", "admin"])],
    async_session: Annotated[AsyncSession, Depends(get_db_connection)],
) -> UserRemoveImageSchemaOut:
    """
    Remove the authenticated user's profile image.

    This endpoint removes the user's profile image by:
    1. Verifying that the user currently has a profile image stored.
    2. Clearing the `user_photo` reference in the database (sets it to NULL).
    3. Deleting the associated image object from the configured Amazon S3 bucket.

    Authentication & Authorization:
        - Requires a valid access token.
        - User must have either the "user" or "admin" scope.

    Database Behavior:
        - The user record is NOT deleted.
        - Only the `user_photo` column is updated to `None`.

    Side Effects:
        - The image file is permanently removed from S3.
        - The operation is not reversible.

    Args:
        user (User):
            The authenticated user extracted from the JWT token.
        async_session (AsyncSession):
            Active asynchronous database session.

    Returns:
        UserRemoveImageSchemaOut:
            A success message confirming that the profile image was removed.

    Raises:
        HTTPException 400:
            If the user does not have a profile image to remove.
        HTTPException 500:
            If the database update or S3 deletion fails.
    """

    try:
        # check to see if the user has photo string in DB
        if not user.user_photo:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No user profile image found.",
            )
        # remove image from S3
        aws_service.remove_s3_image(
            bucket=BUCKET, key=user.user_photo)

        # Remove the user's photo reference from the database (set user_photo column to None)
        remove_photo_stmt = (
            update(User)
            .where(User.username == user.username)
            .values(user_photo=None)
            .returning(User.username)  # return the username to confirm update
        )

        result = await async_session.execute(remove_photo_stmt)
        username_photo_cleared = result.scalar_one_or_none()

        logger.info(f"user_photo column cleared for user: {user.username}")

        if not username_photo_cleared:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Could not remove user photo reference from DB for user {user.username}",
            )
        # commit the session
        await async_session.commit()
        return UserRemoveImageSchemaOut(
            success=f"Your profile image was removed."
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"{str(e)}"
        )
