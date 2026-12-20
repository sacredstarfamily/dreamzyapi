import importlib
import os
import unittest
from unittest.mock import patch

import config


class DatabaseConfigurationTests(unittest.TestCase):
    def test_legacy_postgres_scheme(self):
        with patch.dict(os.environ, {'DATABASE_URL': 'postgres://user:password@localhost/db'}):
            self.assertEqual(config.database_uri(), 'postgresql://user:password@localhost/db')

    def test_normal_postgres_scheme(self):
        with patch.dict(os.environ, {'DATABASE_URL': 'postgresql://localhost/db'}):
            self.assertEqual(config.database_uri(), 'postgresql://localhost/db')

    def test_render_requires_database_url(self):
        with patch.dict(os.environ, {'RENDER': 'true', 'DATABASE_URL': ''}):
            with self.assertRaisesRegex(RuntimeError, 'DATABASE_URL'):
                config.database_uri()

    def test_local_fallback(self):
        with patch.dict(os.environ, {'RENDER': '', 'DATABASE_URL': ''}):
            self.assertTrue(config.database_uri().startswith('sqlite:///'))


if __name__ == '__main__':
    unittest.main()
