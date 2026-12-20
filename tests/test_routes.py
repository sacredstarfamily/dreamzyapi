import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from sqlalchemy.exc import SQLAlchemyError

from app import app, db, routes
from app.models import Exclusivity, User


class DreamzyRouteTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        self.user = SimpleNamespace(id=1, username='dreamer', liked_dreams=[])
        self.auth = patch.object(routes.token_auth, 'current_user', return_value=self.user)
        self.auth.start()
        self.addCleanup(self.auth.stop)

    def test_health_ready(self):
        with patch.object(db.session, 'execute') as execute:
            response = self.client.get('/health')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, {'status': 'ok'})
        self.assertEqual(str(execute.call_args.args[0]), 'SELECT 1')

    def test_health_unavailable(self):
        with patch.object(db.session, 'execute', side_effect=SQLAlchemyError), patch.object(db.session, 'rollback'):
            response = self.client.get('/health')
        self.assertEqual(response.status_code, 503)

    def test_missing_login_credentials_do_not_query_database(self):
        with patch.object(db.session, 'execute') as execute:
            response = self.client.get('/token')
        self.assertEqual(response.status_code, 401)
        execute.assert_not_called()

    def test_malformed_token_rejected_without_db_query(self):
        with patch.object(db.session, 'execute') as execute:
            response = self.client.get('/users/me', headers={'Authorization': 'Bearer not-a-valid-token'})
        self.assertEqual(response.status_code, 401)
        execute.assert_not_called()

    def test_invalid_dream_fields_rejected(self):
        self.assertFalse(routes.valid_dream_fields({'exclusivity': 'EVERYONE'}))
        self.assertFalse(routes.valid_dream_fields({'keywords': 'not-a-list'}))
        self.assertFalse(routes.valid_dream_fields({'dream': 'x' * 6001}))
        self.assertTrue(routes.valid_dream_fields({'dream': 'A dream', 'exclusivity': 'PRIVATE', 'keywords': []}))

    def test_get_owned_dream_route_registered(self):
        rules = list(app.url_map.iter_rules())
        self.assertTrue(any(r.rule == '/mydreamz/<int:dream_id>' and 'GET' in r.methods for r in rules))

    def test_update_dream_maps_sleep_fields_and_ignores_likes(self):
        dream = Mock(user_id=1)
        with app.test_request_context(json={'sleepStart': '22:00', 'sleepEnd': '06:00', 'likes': 1000}):
            with patch.object(db.session, 'execute') as execute:
                execute.return_value.scalar_one_or_none.return_value = dream
                routes.update_dream.__wrapped__(7)
        dream.update.assert_called_once_with(sleep_start='22:00', sleep_end='06:00')

    def test_private_dream_cannot_be_liked(self):
        with app.test_request_context():
            with patch.object(db.session, 'execute') as execute:
                execute.return_value.scalar_one_or_none.return_value = Mock(exclusivity=Exclusivity.PRIVATE)
                result, code = routes.send_like.__wrapped__(7)
        self.assertEqual(code, 404)

    def test_interpretation_can_be_edited_by_author(self):
        interpretation = Mock(interpreter_id=1)
        with app.test_request_context(json={'interpretation': 'Updated meaning'}):
            with patch.object(db.session, 'execute') as execute:
                execute.return_value.scalar_one_or_none.return_value = interpretation
                routes.update_interpretation.__wrapped__(7)
        self.assertEqual(interpretation.interpretation, 'Updated meaning')
        interpretation.save.assert_called_once()

    def test_password_update_hashes_password(self):
        with patch.object(User, 'save'):
            user = User(password='original-password')
            user.update(password='replacement-password')
        self.assertNotEqual(user.password, 'replacement-password')
        self.assertTrue(user.check_password('replacement-password'))


if __name__ == '__main__':
    unittest.main()
