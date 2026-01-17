import pyotp
import qrcode
from io import BytesIO
import base64


def generate_mfa_qr_code(email: str, app_name: str, secret: str) -> str:
    """
    Generate a Base64-encoded QR code for TOTP-based Multi-Factor Authentication (MFA).

    This function creates a TOTP provisioning URI using the provided secret and
    encodes it into a QR code compatible with common authenticator apps
    (e.g., Google Authenticator, Authy, Microsoft Authenticator).

    The resulting QR code is returned as a Base64-encoded PNG image, making it
    suitable for transport over JSON APIs without file handling.

    Args:
        email (str):
            The user's email address, used as the account identifier in the
            authenticator application.
        app_name (str):
            The name of the application (issuer) displayed in the authenticator app.
        secret (str):
            The TOTP secret key used to generate one-time passwords.

    Returns:
        str:
            A Base64-encoded PNG image representing the QR code for MFA setup.

    Security Notes:
        - The secret must be generated securely and kept confidential.
        - The returned QR code should be displayed only during initial MFA setup.
        - Never log or persist the plaintext secret or QR code beyond setup.

    """
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=email, issuer_name=app_name)

    qr = qrcode.make(uri)

    buffer = BytesIO()
    qr.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode()
