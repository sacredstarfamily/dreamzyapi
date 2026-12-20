from flask_httpauth import HTTPBasicAuth, HTTPTokenAuth
from . import db
from .models import User
from datetime import datetime, timezone


basic_auth = HTTPBasicAuth()
token_auth = HTTPTokenAuth()


@basic_auth.verify_password
def verify(username, password):
    if not username or not password or '\\x00' in username or '\\x00' in password or len(username) > 254 or len(password) > 1024:
        return None
    user = db.session.execute(db.select(User).where(User.username==username).with_for_update()).scalar_one_or_none()
    if user is not None and user.check_password(password):
        return user
    return None

@basic_auth.error_handler
def handle_error(status_code):
    return {'error': 'Incorrect username and/or password. Please try again'}, status_code


@token_auth.verify_token
def verify(token):
    if not token or len(token) != 32 or any(c not in '0123456789abcdef' for c in token):
        return None
    user = db.session.execute(db.select(User).where(User.token==token)).scalar_one_or_none()
    if user is not None and user.token_expiration and user.token_expiration > datetime.now(timezone.utc):
        return user
    return None

@token_auth.error_handler
def handle_error(status_code):
    return {'error': 'Incorrect token. Please try again'}, status_code
