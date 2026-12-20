"""Password recovery for Dreamzy's existing Flask accounts."""
import hashlib
import hmac
import json
import os
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.request import Request, urlopen

from flask import request
from sqlalchemy import delete, func
from sqlalchemy.dialects.postgresql import insert
from werkzeug.security import generate_password_hash

from . import app, db
from .models import User

TTL = timedelta(minutes=30)
WINDOW = timedelta(minutes=15)
GENERIC = {'message': 'If an account matches that email, a reset link will be sent.'}
INVALID = {'error': 'This reset link is invalid or expired. Request a new link.'}
POOL = ThreadPoolExecutor(max_workers=2)
SLOTS = threading.BoundedSemaphore(16)


class PasswordReset(db.Model):
    user_id = db.Column(db.Integer, db.ForeignKey('user.id', ondelete='CASCADE'), primary_key=True)
    digest = db.Column(db.String(64), nullable=False, unique=True)
    account_state = db.Column(db.String(64), nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)


class PasswordResetLimit(db.Model):
    key = db.Column(db.String(64), primary_key=True)
    count = db.Column(db.Integer, nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def account_state(user):
    return digest(json.dumps([user.email, user.password]))


def configured():
    return bool(os.getenv('RESEND_API_KEY') and os.getenv('PASSWORD_RESET_FROM'))


def allow_request(email, now):
    """Atomic shared limits across processes, including unknown addresses."""
    db.session.execute(delete(PasswordResetLimit).where(PasswordResetLimit.expires_at <= now))
    for key, limit in ((digest('global'), 100), (digest('email:' + email), 3)):
        stmt = insert(PasswordResetLimit).values(key=key, count=1, expires_at=now + WINDOW)
        stmt = stmt.on_conflict_do_update(
            index_elements=[PasswordResetLimit.key],
            set_={'count': PasswordResetLimit.count + 1},
            where=PasswordResetLimit.count < limit,
        ).returning(PasswordResetLimit.count)
        if db.session.execute(stmt).scalar_one_or_none() is None:
            db.session.rollback()
            return False
    db.session.commit()
    return True


def send_email(email, token):
    # Fragment keeps the recovery credential out of web server access logs.
    link = 'https://dreamzy.onrender.com/reset-password#token=' + token
    payload = {
        'from': os.environ['PASSWORD_RESET_FROM'],
        'to': [email],
        'subject': 'Reset your Dreamzy password',
        'text': f'Reset your Dreamzy password: {link}\nThis link expires in 30 minutes. If you did not request it, ignore this email.',
        'html': f'<div style="background:#16152d;color:#eee;padding:32px;font-family:Arial,sans-serif;border-radius:16px"><h1>Dreamzy</h1><h2>Reset your password</h2><p>Choose a new password for your Dreamzy account.</p><p><a style="background:#a99aff;color:#16152d;padding:12px 20px;border-radius:8px;text-decoration:none" href="{link}">Reset password</a></p><p>This link expires in 30 minutes. If you did not request it, ignore this email.</p></div>',
    }
    req = Request('https://api.resend.com/emails', data=json.dumps(payload).encode(),
                  headers={'Authorization': 'Bearer ' + os.environ['RESEND_API_KEY'],
                           'Content-Type': 'application/json', 'User-Agent': 'Dreamzy/1.0'}, method='POST')
    with urlopen(req, timeout=10) as response:
        if not 200 <= response.status < 300:
            raise RuntimeError('Email provider rejected request')


def issue_reset(email):
    users = db.session.execute(db.select(User).where(func.lower(User.email) == email)
                               .limit(2).with_for_update()).scalars().all()
    # Avoid ambiguous legacy addresses that differ only in case.
    if len(users) != 1:
        db.session.rollback()
        return
    user = users[0]
    token = secrets.token_urlsafe(32)
    record = db.session.get(PasswordReset, user.id)
    if record is None:
        record = PasswordReset(user_id=user.id)
        db.session.add(record)
    record.digest = digest(token)
    record.account_state = account_state(user)
    record.expires_at = datetime.now(timezone.utc) + TTL
    recipient = user.email
    db.session.commit()
    send_email(recipient, token)


def deliver(email):
    try:
        with app.app_context():
            try:
                issue_reset(email)
            except Exception:
                db.session.rollback()
                # Never log email addresses, credentials, tokens, or provider bodies.
                app.logger.warning('Password recovery delivery failed')
    finally:
        SLOTS.release()


@app.post('/auth/forgot-password')
def forgot_password():
    data = request.get_json(silent=True)
    email = data.get('email') if isinstance(data, dict) else None
    if not isinstance(email, str) or len(email) > 254 or '\x00' in email or '@' not in email:
        return {'error': 'Enter a valid email address.'}, 400
    email = email.strip().lower()
    if not configured():
        return {'error': 'Password recovery is temporarily unavailable.'}, 503
    if allow_request(email, datetime.now(timezone.utc)) and SLOTS.acquire(blocking=False):
        try:
            POOL.submit(deliver, email)
        except Exception:
            SLOTS.release()
            return {'error': 'Password recovery is temporarily unavailable.'}, 503
    # The mail lookup is performed outside the request for uniform responses.
    return GENERIC, 202, {'Cache-Control': 'no-store'}


@app.post('/auth/reset-password')
def reset_password():
    data = request.get_json(silent=True)
    token = data.get('token') if isinstance(data, dict) else None
    password = data.get('password') if isinstance(data, dict) else None
    if not isinstance(password, str) or not 12 <= len(password) <= 1024 or '\x00' in password or not password.strip():
        return {'error': 'Choose a password between 12 and 1024 characters.'}, 400
    if not isinstance(token, str) or len(token) != 43 or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_' for c in token):
        return INVALID, 400
    token_digest = digest(token)
    user_id = db.session.execute(db.select(PasswordReset.user_id)
                                 .where(PasswordReset.digest == token_digest)).scalar_one_or_none()
    if user_id is None:
        return INVALID, 400
    # Lock the user first, then re-read the reset record. Concurrent redemptions
    # cannot both succeed, and a newly issued token invalidates the previous one.
    user = db.session.execute(db.select(User).where(User.id == user_id).with_for_update()).scalar_one_or_none()
    reset = db.session.execute(db.select(PasswordReset).where(PasswordReset.user_id == user_id)
                               .with_for_update()).scalar_one_or_none()
    if (user is None or reset is None or not hmac.compare_digest(reset.digest, token_digest)
            or reset.expires_at <= datetime.now(timezone.utc)
            or not hmac.compare_digest(reset.account_state, account_state(user))):
        db.session.rollback()
        return INVALID, 400
    user.password = generate_password_hash(password)
    user.token = None
    user.token_expiration = None
    db.session.delete(reset)
    db.session.commit()
    return {'message': 'Your password has been reset. Log in with your new password.'}, 200, {'Cache-Control': 'no-store'}
