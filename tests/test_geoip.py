import datetime as dt
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from audit import geoip


class GeoTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.geo = geoip.GeoDB(tmp.name)
        self.ts = int(dt.datetime(2025, 1, 3, tzinfo=dt.timezone.utc).timestamp())

    def test_local_lookup(self):
        city, asn = Mock(), Mock()
        city.get.return_value = {'country': {'iso_code': 'US', 'names': {'en': 'United States'}},
                                 'subdivisions': [{'names': {'zh-CN': '加州'}}], 'city': {'names': {'en': 'Test'}}}
        asn.get.return_value = {'autonomous_system_number': 64500, 'autonomous_system_organization': 'Example'}
        self.geo.readers.update(city=city, asn=asn)
        addresses = ['10.0.0.1', '::1', 'fe80::1', '::ffff:192.168.1.1', '224.0.0.1']
        locations = self.geo.lookup(addresses + ['1.1.1.1', 'invalid'])['locations']
        for address in addresses:
            self.assertEqual(locations[address], {'special': True})
        self.assertEqual(locations['invalid'], {})
        self.assertEqual(locations['1.1.1.1'], dict(code='US', country='United States', region='加州',
                                                  city='Test', asn=64500, org='Example'))
        asn.get.assert_called_once_with('1.1.1.1')
        city.get.assert_called_once_with('1.1.1.1')

    def test_daily_refresh_and_failure_preserves_previous(self):
        def fetch(kind, month, headers, dest):
            if headers.get('If-None-Match') == 'cached':
                return None
            dest.write(kind.encode())
            return dict(month=month, etag='cached')
        with (patch('audit.geoip.open_reader', side_effect=lambda *_: Mock()) as reader,
              patch('audit.geoip.download', side_effect=fetch) as download,
              patch('audit.geoip.time.time', return_value=self.ts) as clock):
            self.assertEqual(self.geo.refresh(), geoip.DAY)
            clock.return_value += geoip.DAY - 1
            self.assertEqual(self.geo.refresh(), 1)
            self.assertEqual(download.call_count, 2)
            cached = geoip.GeoDB(self.geo.folder)
            self.assertEqual(cached.refresh(), 1)
            self.assertEqual(download.call_count, 2)
            clock.return_value += 1
            self.assertEqual(cached.refresh(), geoip.DAY)
            self.assertEqual(download.call_count, 4)
            self.assertEqual(cached.info['city']['checked'], clock.return_value)
            old = cached.readers.copy()
            clock.return_value += geoip.DAY
            reader.side_effect = ValueError('corrupted')
            download.side_effect = lambda k, m, h, dest: dict(month=m)
            with self.assertLogs(level='WARNING'):
                self.assertEqual(cached.refresh(), 3600)
            self.assertEqual(cached.readers, old)
            for kind in geoip.KINDS:
                self.assertEqual((cached.folder / (kind+'.mmdb')).read_bytes(), kind.encode())
                self.assertFalse(old[kind].close.called)

    def test_first_install_previous_month(self):
        with (patch('audit.geoip.open_reader'),
              patch('audit.geoip.download', side_effect=[FileNotFoundError(), {'month':'2024-12'}]) as download):
            self.geo.update('city', self.ts)
            self.assertEqual([call.args[1] for call in download.call_args_list], ['2025-01','2024-12'])
            self.assertEqual(self.geo.lookup([])['databases']['city']['edition'], '2024-12')
