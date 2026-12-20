import os
import secrets
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from app import app, db
from app.models import User
from app.password_reset import PasswordReset, PasswordResetLimit, digest, issue_reset


class PasswordRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.context = app.app_context()
        self.context.push()
        self.addCleanup(self.context.pop)
        self.client = app.test_client()
        self.email = f'{secrets.token_hex(8)}@example.test'
        self.username = self.email
        self.original = 'original-password-123'
        self.user = User(first_name='Recovery', last_name='Test', email=self.email,
                         username=self.username, password=self.original)
        self.user_id = self.user.id
        self.addCleanup(self.cleanup_user)

    def cleanup_user(self):
        db.session.rollback()
        db.session.execute(db.delete(PasswordReset).where(PasswordReset.user_id == self.user_id))
        db.session.execute(db.delete(User).where(User.id == self.user_id))
        db.session.execute(db.delete(PasswordResetLimit).where(
            PasswordResetLimit.key.in_([digest('email:' + self.email), digest('global')])))
        db.session.commit()

    def issue(self):
        with patch('app.password_reset.send_email') as send:
            issue_reset(self.email)
        send.assert_called_once()
        self.assertEqual(send.call_args.args[0], self.email)
        return send.call_args.args[1]

    def test_complete_recovery_revokes_session_and_rejects_replay(self):
        login = self.client.get('/token', auth=(self.username, self.original))
        self.assertEqual(login.status_code, 200)
        old_token = login.json['token']
        token = self.issue()
        record = db.session.get(PasswordReset, self.user_id)
        self.assertEqual(record.digest, digest(token))
        self.assertNotEqual(record.digest, token)
        password = 'replacement-password-123'
        result = self.client.post('/auth/reset-password', json={'token': token, 'password': password})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(self.client.get('/users/me', headers={'Authorization': 'Bearer '+old_token}).status_code, 401)
        self.assertEqual(self.client.get('/token', auth=(self.username, self.original)).status_code, 401)
        self.assertEqual(self.client.get('/token', auth=(self.username, password)).status_code, 200)
        self.assertEqual(self.client.post('/auth/reset-password', json={'token': token, 'password': self.original}).status_code, 400)

    def test_expired_and_superseded_tokens(self):
        previous = self.issue()
        current = self.issue()
        self.assertEqual(self.client.post('/auth/reset-password', json={'token': previous, 'password': self.original}).status_code, 400)
        record = db.session.get(PasswordReset, self.user_id)
        record.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.session.commit()
        self.assertEqual(self.client.post('/auth/reset-password', json={'token': current, 'password': self.original}).status_code, 400)

    def test_requests_generic_and_rate_limited(self):
        with patch.dict(os.environ, {'RESEND_API_KEY': 'test', 'PASSWORD_RESET_FROM': 'Dreamzy <test@example.test>'}), patch('app.password_reset.POOL.submit') as submit, patch('app.password_reset.SLOTS.acquire', return_value=True):
            first = self.client.post('/auth/forgot-password', json={'email': self.email})
            unknown = self.client.post('/auth/forgot-password', json={'email': 'unknown-' + self.email})
            self.assertEqual(first.status_code, 202)
            self.assertEqual(first.json, unknown.json)
            for _ in range(4):
                self.assertEqual(self.client.post('/auth/forgot-password', json={'email': self.email}).status_code, 202)
            self.assertEqual(submit.call_count, 4)
        db.session.execute(db.delete(PasswordResetLimit).where(PasswordResetLimit.key == digest('email:unknown-' + self.email)))
        db.session.commit()

    def test_password_change_invalidates_link(self):
        token = self.issue()
        self.user.update(password='changed-by-profile-123')
        result = self.client.post('/auth/reset-password', json={'token': token, 'password': self.original})
        self.assertEqual(result.status_code, 400)

    def test_unconfigured_mail_returns_unavailable(self):
        with patch.dict(os.environ, {'RESEND_API_KEY': '', 'PASSWORD_RESET_FROM': ''}):
            response = self.client.post('/auth/forgot-password', json={'email': self.email})
        self.assertEqual(response.status_code, 503)
