"""Public caching/fallback regression tests; no production credentials required."""
import unittest
from unittest.mock import patch, MagicMock
import app as portal


class PublicStability(unittest.TestCase):
    def setUp(self):
        self.client = portal.app.test_client()

    def test_directory_etag_and_short_cache(self):
        with patch.object(portal, 'db_load_categories', return_value=[{'id': 'test', 'items': []}]):
            first = self.client.get('/api/categories')
            self.assertEqual(first.status_code, 200)
            self.assertIn('max-age=30', first.headers['Cache-Control'])
            second = self.client.get('/api/categories', headers={'If-None-Match': first.headers['ETag']})
            self.assertEqual(second.status_code, 304)

    def test_service_worker_must_revalidate(self):
        response = self.client.get('/static/sw.js')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-cache')
        self.assertEqual(response.headers['Service-Worker-Allowed'], '/')
        response.close()

    def test_directory_survives_database_query_failure(self):
        collection = MagicMock()
        collection.find.side_effect = RuntimeError('simulated database outage')
        with patch.object(portal, 'get_db', return_value=object()), patch.object(portal, 'CATS_COL', collection):
            self.assertGreater(len(portal.db_load_categories()), 0)

    def test_admin_remains_uncacheable(self):
        with patch.object(portal, 'get_db', return_value=None):
            response = self.client.get('/admin')
            self.assertIn('no-store', response.headers['Cache-Control'])


if __name__ == '__main__':
    unittest.main()
