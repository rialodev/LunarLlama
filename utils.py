import hashlib
import hmac
import logging
import secrets
import string
from datetime import datetime, timedelta

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def generate_password_reset_token(user_id: int) -> str:
    """Generate a password reset token for a user"""
    token = secrets.token_urlsafe(32)
    logger.info(f"Generated password reset token for user {user_id}")
    return token

def validate_password_reset_token(token: str, user_id: int, expires_in: int = 30) -> bool:
    """Validate a password reset token"""
    # In a real implementation, you'd store the token and its expiration time in a database
    # For demonstration purposes, we'll just generate a token and check its validity
    expected_token = generate_password_reset_token(user_id)
    if token != expected_token:
        logger.warning(f"Invalid password reset token for user {user_id}")
        return False
    
    # Check token expiration
    token_generated_at = datetime.now() - timedelta(minutes=expires_in)
    if datetime.now() > token_generated_at + timedelta(minutes=expires_in):
        logger.warning(f"Password reset token expired for user {user_id}")
        return False
    
    logger.info(f"Valid password reset token for user {user_id}")
    return True

def hash_password(password: str) -> str:
    """Hash a password using SHA-256"""
    salt = secrets.token_bytes(16)
    hashed_password = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return salt.hex() + hashed_password.hex()

def verify_password(stored_password: str, provided_password: str) -> bool:
    """Verify a password against a stored hash"""
    salt = bytes.fromhex(stored_password[:32])
    stored_hash = bytes.fromhex(stored_password[32:])
    provided_hash = hashlib.pbkdf2_hmac('sha256', provided_password.encode('utf-8'), salt, 100000)
    if provided_hash == stored_hash:
        logger.info("Password verification successful")
        return True
    logger.warning("Password verification failed")
    return False

def generate_temporary_password(length: int = 12) -> str:
    """Generate a temporary password"""
    characters = string.ascii_letters + string.digits + string.punctuation
    temporary_password = ''.join(secrets.choice(characters) for _ in range(length))
    logger.info(f"Generated temporary password: {temporary_password}")
    return temporary_password