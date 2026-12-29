import datetime as dt
import io
import json
import tempfile
import unittest
from unittest.mock import Mock, patch

from audit import geoip


class GeoTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ts = int(dt.datetime(2025, 1, 3, tzinfo=dt.timezone.utc).timestamp())
        self.region = Mock()
        self.region.refresh.return_value = geoip.DAY
        self.region.lookup.return_value = {}
        self.region.status.return_value = {
            'ipv4': dict(ready=True, checked=self.ts, updated=self.ts),
            'ipv6': dict(ready=False, checked=None, updated=None),
        }
        region_factory = patch('audit.ip2region.RegionDB', return_value=self.region)
        self.addCleanup(region_factory.stop)
        region_factory.start()
        self.geo = geoip.GeoDB(tmp.name)
        self.feeds = {
            'api.cloudflare.com': {'success': True, 'result': {
                'ipv4_cidrs': ['104.16.0.0/13'], 'ipv6_cidrs': ['2606:4700::/32']}},
            'api.fastly.com': {'addresses': ['151.101.0.0/16'], 'ipv6_addresses': ['2a04:4e42::/32']},
            'ip-ranges.amazonaws.com': {
                'prefixes': [{'service': 'CLOUDFRONT', 'ip_prefix': '13.32.0.0/15'},
                             {'service': 'AMAZON', 'ip_prefix': '54.0.0.0/8'},
                             {'service': 'EC2', 'ip_prefix': '18.0.0.0/8'},
                             {'service': 'CLOUDFRONT_ORIGIN_FACING', 'ip_prefix': '52.0.0.0/8'}],
                'ipv6_prefixes': [{'service': 'CLOUDFRONT', 'ipv6_prefix': '2600:9000::/28'},
                                  {'service': 'AMAZON', 'ipv6_prefix': '2406:da00::/32'}]},
        }
        self.connections = []
        def connect(host, timeout):
            conn = Mock()
            self.connections.append((host, conn))
            payload = self.feeds[host]
            if isinstance(payload, Exception):
                conn.getresponse.side_effect = payload
            else:
                response = io.BytesIO(payload if isinstance(payload, bytes) else json.dumps(payload).encode())
                response.status = 200
                conn.getresponse.return_value = response
            return conn
        https = patch('audit.geoip.http.client.HTTPSConnection', side_effect=connect)
        self.addCleanup(https.stop)
        self.https = https.start()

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
            self.assertEqual(self.https.call_count, 3)
            cached = geoip.GeoDB(self.geo.folder)
            self.assertEqual(cached.refresh(), 1)
            self.assertEqual(download.call_count, 2)
            self.assertEqual(self.https.call_count, 3)
            self.assertEqual(cached.lookup([])['databases']['cdn']['checked'], self.ts)
            clock.return_value += 1
            self.assertEqual(cached.refresh(), geoip.DAY)
            self.assertEqual(download.call_count, 4)
            self.assertEqual(self.https.call_count, 6)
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

    def test_cdn_prefixes_local_only_and_aws_service_filter(self):
        with patch('audit.geoip.time.time', return_value=self.ts):
            self.assertEqual(self.geo.refresh_cdn(), geoip.DAY)
        expected = {
            '104.16.0.0': 'cloudflare', '104.23.255.255': 'cloudflare',
            '2606:4700::123': 'cloudflare', '::ffff:104.16.0.1': 'cloudflare',
            '151.101.1.1': 'fastly', '2a04:4e42::1': 'fastly',
            '13.32.0.1': 'cloudfront', '2600:9000::1': 'cloudfront',
        }
        misses = ['104.24.0.0', '54.1.1.1', '18.1.1.1', '52.1.1.1', '2406:da00::1', '8.8.8.8']
        result = self.geo.lookup(list(expected) + misses + ['10.0.0.1', 'invalid'])
        for ip, provider in expected.items():
            location = result['locations'][ip]
            self.assertEqual((location['cdn'], location['cdn_source'], location['cdn_confidence']),
                             (provider, 'official_prefix', 'confirmed'))
        for ip in misses:
            self.assertNotIn('cdn', result['locations'][ip])
        self.assertEqual(result['locations']['10.0.0.1'], {'special': True})
        self.assertEqual(result['locations']['invalid'], {})
        self.assertEqual(result['databases']['cdn'], {'checked': self.ts, 'providers': {
            provider: {'checked': self.ts, 'prefixes': 2} for provider in geoip.CDN_FEEDS}})
        self.assertEqual(self.https.call_count, 3)
        for provider, (host, path, _) in geoip.CDN_FEEDS.items():
            conn = dict(self.connections)[host]
            conn.request.assert_called_once_with('GET', path, headers={'Accept': 'application/json'})
            conn.close.assert_called_once()

    def test_cdn_asn_hint_only_and_prefix_precedence(self):
        with patch('audit.geoip.time.time', return_value=self.ts):
            self.geo.refresh_cdn()
        reader = self.geo.readers['asn'] = Mock()
        ip = '8.8.8.8'
        reader.get.return_value = {'autonomous_system_number': 20940}
        result = self.geo.lookup([ip, '104.16.0.1'])['locations']
        self.assertEqual(result[ip]['cdn'], 'akamai')
        self.assertEqual(result[ip]['cdn_source'], 'asn')
        self.assertEqual(result[ip]['cdn_confidence'], 'possible')
        self.assertEqual(result['104.16.0.1']['cdn'], 'cloudflare')
        for asn in (13335, 54113, 16509, 15169, 8075, 63949):
            reader.get.return_value = {'autonomous_system_number': asn,
                                       'autonomous_system_organization': 'Cloud CDN Akamai Fastly'}
            self.assertNotIn('cdn', self.geo.lookup([ip])['locations'][ip])

    def test_cdn_failures_keep_last_good_and_other_feeds_update(self):
        with patch('audit.geoip.time.time', return_value=self.ts) as clock:
            self.feeds['api.fastly.com'] = OSError('unavailable')
            with self.assertLogs(level='WARNING'):
                self.assertEqual(self.geo.refresh_cdn(), 3600)
            status = self.geo.lookup([])['databases']['cdn']
            self.assertIsNone(status['checked'])
            self.assertEqual(status['providers']['fastly'], {'checked': None, 'prefixes': 0})
            self.assertEqual(status['providers']['cloudflare']['checked'], self.ts)
            cloudflare = self.geo.folder / 'cdn-cloudflare.json'
            previous = cloudflare.read_bytes()
            self.feeds['api.cloudflare.com'] = {'success': True, 'result': {
                'ipv4_cidrs': ['0.0.0.0/0'], 'ipv6_cidrs': ['2606:4700::/32']}}
            self.feeds['api.fastly.com'] = {'addresses': ['151.101.0.0/16'], 'ipv6_addresses': ['2a04:4e42::/32']}
            clock.return_value += geoip.DAY
            with self.assertLogs(level='WARNING'):
                self.assertEqual(self.geo.refresh_cdn(), 3600)
            status = self.geo.lookup([])['databases']['cdn']
            self.assertEqual(status['checked'], self.ts)
            self.assertEqual(status['providers']['cloudflare']['checked'], self.ts)
            self.assertEqual(status['providers']['fastly']['checked'], clock.return_value)
            self.assertEqual(cloudflare.read_bytes(), previous)
            cached = geoip.GeoDB(self.geo.folder)
            with self.assertLogs(level='WARNING'):
                self.assertEqual(cached.refresh_cdn(), 3600)
            self.assertEqual(cached.lookup(['104.16.1.1'])['locations']['104.16.1.1']['cdn'], 'cloudflare')
            self.assertEqual(cached.lookup([])['databases']['cdn'], status)

    def test_cdn_rejects_malformed_and_oversized_feeds(self):
        invalid = ['104.16.0.1/13', '2606:4700::/32', '10.0.0.0/8', '224.0.0.0/8',
                   '104.16.0.1', 'garbage', '0.0.0.0/0', None, '104.16.0.0/255.248.0.0']
        for prefix in invalid:
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                geoip.CDNPrefixes([prefix], ['2606:4700::/32'])
        for prefixes in ([], '104.16.0.0/13', ['104.16.0.0/13'] * (geoip.MAX_CDN_PREFIXES + 1)):
            with self.assertRaises(ValueError):
                geoip.CDNPrefixes(prefixes, ['2606:4700::/32'])
        with self.assertRaises(ValueError):
            geoip.parse_cdn('cloudflare', {'success': False})
        limit = geoip.CDN_FEEDS['fastly'][2]
        self.feeds['api.fastly.com'] = b' ' * (limit + 1)
        with self.assertRaises(ValueError):
            self.geo.update_cdn('fastly', self.ts)
        self.assertFalse((self.geo.folder / 'cdn-fastly.json').exists())
        self.feeds['api.fastly.com'] = b'{'
        with self.assertRaises(ValueError):
            self.geo.update_cdn('fastly', self.ts)

    def test_cdn_overlap_is_not_confirmed(self):
        with patch('audit.geoip.time.time', return_value=self.ts):
            self.feeds['api.fastly.com']['addresses'] = ['104.16.0.0/13']
            self.geo.refresh_cdn()
        self.assertNotIn('cdn', self.geo.lookup(['104.16.1.1'])['locations']['104.16.1.1'])

    def test_ip2region_reference_retains_dbip_primary_and_asn(self):
        reader = self.geo.readers['city'] = Mock()
        asn = self.geo.readers['asn'] = Mock()
        asn.get.return_value = {'autonomous_system_number': 4134, 'autonomous_system_organization': 'Example ISP'}
        reference = dict(code='CN', country='China', region='Beijing', city='Beijing', isp='Reference ISP')
        self.region.lookup.return_value = reference
        for country in ('CN', 'US'):
            reader.get.return_value = {'country': {'iso_code': country, 'names': {'en': 'DB-IP country'}},
                                       'city': {'names': {'en': 'DB-IP city'}}}
            result = self.geo.lookup(['::ffff:8.8.8.8', '10.0.0.1', 'invalid'])
            location = result['locations']['::ffff:8.8.8.8']
            self.assertEqual(location['code'], country)
            self.assertEqual(location['country'], 'DB-IP country')
            self.assertEqual(location['city'], 'DB-IP city')
            self.assertEqual(location['asn'], 4134)
            self.assertEqual(location['org'], 'Example ISP')
            self.assertEqual(location['ip2region'], reference)
            self.assertEqual(result['databases']['ip2region'], self.region.status.return_value)
            self.assertEqual(result['locations']['10.0.0.1'], {'special': True})
            self.assertEqual(result['locations']['invalid'], {})
        self.assertEqual(self.region.lookup.call_count, 2)
        self.region.lookup.assert_called_with('8.8.8.8')
        self.assertEqual(self.https.call_count, 0)

    def test_secondary_region_failure_does_not_disable_dbip_or_cdn(self):
        self.region.refresh.side_effect = OSError('unavailable')
        self.region.lookup.side_effect = OSError('unavailable')
        self.region.status.side_effect = OSError('unavailable')
        reader = Mock()
        reader.get.return_value = {'country': {'iso_code': 'US'}}
        def fetch(kind, month, headers, dest):
            dest.write(kind.encode())
            return {'month': month}
        with (patch('audit.geoip.open_reader', return_value=reader),
              patch('audit.geoip.download', side_effect=fetch),
              patch('audit.geoip.time.time', return_value=self.ts), self.assertLogs(level='WARNING')):
            self.assertEqual(self.geo.refresh(), 3600)
        result = self.geo.lookup(['104.16.0.1'])
        location = result['locations']['104.16.0.1']
        self.assertEqual(location['code'], 'US')
        self.assertEqual(location['cdn'], 'cloudflare')
        self.assertNotIn('ip2region', location)
        self.assertEqual(result['databases']['city']['checked'], self.ts)
        self.assertEqual(result['databases']['cdn']['checked'], self.ts)
        self.assertFalse(result['databases']['ip2region']['ipv4']['ready'])
        self.region.refresh.assert_called_once()

    def test_cdn_http_failure_or_truncated_body(self):
        payload = json.dumps(self.feeds['api.fastly.com']).encode()
        limit = geoip.CDN_FEEDS['fastly'][2]
        for status, length in ((503, None), (302, None), (200, limit + 1), (200, len(payload) + 3)):
            with self.subTest(status=status, length=length):
                conn = Mock()
                response = io.BytesIO(payload)
                response.status, response.length = status, length
                conn.getresponse.return_value = response
                with (patch('audit.geoip.http.client.HTTPSConnection', return_value=conn),
                      self.assertRaises((OSError, ValueError))):
                    self.geo.update_cdn('fastly', self.ts)
                conn.close.assert_called_once()
                self.assertNotIn('fastly', self.geo.cdn)
                self.assertFalse((self.geo.folder / 'cdn-fastly.json').exists())

    def test_cdn_corrupt_cache_is_not_used(self):
        cache = self.geo.folder / 'cdn-fastly.json'
        cache.write_text(json.dumps(dict(checked=self.ts, ipv4=['0.0.0.0/0'], ipv6=['2a04:4e42::/32'])))
        self.feeds['api.fastly.com'] = OSError('offline')
        with patch('audit.geoip.time.time', return_value=self.ts), self.assertLogs(level='WARNING'):
            self.assertEqual(self.geo.refresh_cdn(), 3600)
        result = self.geo.lookup(['8.8.8.8', '151.101.0.1'])
        self.assertIsNone(result['databases']['cdn']['providers']['fastly']['checked'])
        self.assertNotIn('cdn', result['locations']['8.8.8.8'])
        self.assertNotIn('cdn', result['locations']['151.101.0.1'])

    def test_dbip_lookup_failure_does_not_hide_secondary_data(self):
        with patch('audit.geoip.time.time', return_value=self.ts):
            self.geo.refresh_cdn()
        self.geo.readers['city'] = Mock()
        self.geo.readers['city'].get.side_effect = OSError('corrupt reader')
        self.region.lookup.return_value = dict(code='US', country='US', region='', city='', isp='Example')
        location = self.geo.lookup(['104.16.0.1'])['locations']['104.16.0.1']
        self.assertEqual(location['cdn'], 'cloudflare')
        self.assertEqual(location['ip2region'], self.region.lookup.return_value)
