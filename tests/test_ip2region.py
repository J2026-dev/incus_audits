import importlib.util
import io
from pathlib import Path
import struct
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from audit import ip2region as geo

V4 = '113.118.113.77'
V6 = '240e:3b7:3272:d8d0:db09:c067:8d59:539e'
REGION = '中国|广东省|深圳市|电信|CN'
LOCATION = dict(code='CN', country='中国', region='广东省', city='深圳市', isp='电信')
HAS_BINDING = importlib.util.find_spec('ip2region') is not None


def fixture(version, region=REGION):
    """Minimal v3 XDB using the upstream header/vector/segment layout."""
    import ipaddress
    address = ipaddress.ip_address(V4 if version == 4 else V6)
    vector_start = 256
    data_start = vector_start + 256 * 256 * 8
    data = region.encode('utf-8')
    start = data_start + len(data)
    if version == 4:
        segment = struct.pack('<IIHI', int(address), int(address), len(data), data_start)
    else:
        segment = struct.pack('<16s16sHI', address.packed, address.packed, len(data), data_start)
    header = struct.pack('<HHIIIHH', 3, 1, 1700000000, start, start, version, 4)
    prefix = int.from_bytes(address.packed[:2], 'big')
    vector = bytearray(256 * 256 * 8)
    struct.pack_into('<II', vector, prefix * 8, start, start + len(segment))
    return header.ljust(vector_start, b'\0') + vector + data + segment


class DownloadTests(unittest.TestCase):
    def response(self, status=200, blocks=(b'abc', b'def', b''), **headers):
        response = Mock(status=status)
        response.read1.side_effect = blocks
        response.getheader.side_effect = lambda name, default=None: headers.get(name, default)
        conn = Mock()
        conn.getresponse.return_value = response
        return conn, response

    def test_fixed_urls_conditional_and_304(self):
        conn, response = self.response(status=304)
        with patch.object(geo.http.client, 'HTTPSConnection', return_value=conn) as connect:
            self.assertIsNone(geo.download(4, {'If-None-Match': 'old'}, io.BytesIO()))
        connect.assert_called_once_with('raw.githubusercontent.com', timeout=geo.TIMEOUT)
        args, kwargs = conn.request.call_args
        self.assertEqual(args, ('GET', '/lionsoul2014/ip2region/master/data/ip2region_v4.xdb'))
        self.assertEqual(kwargs['headers']['If-None-Match'], 'old')
        self.assertEqual(kwargs['headers']['Accept-Encoding'], 'identity')
        response.read1.assert_not_called()
        conn.close.assert_called_once()

    def test_stream_and_metadata(self):
        conn, _ = self.response(**{'Content-Length': '6', 'ETag': 'fresh', 'Last-Modified': 'date'})
        with patch.object(geo.http.client, 'HTTPSConnection', return_value=conn):
            dest = io.BytesIO()
            self.assertEqual(geo.download(6, {}, dest), dict(etag='fresh', modified='date'))
        self.assertEqual(dest.getvalue(), b'abcdef')
        self.assertTrue(conn.request.call_args.args[1].endswith('/ip2region_v6.xdb'))
        conn.close.assert_called_once()

    def test_reject_large_truncated_redirect_and_encoded(self):
        cases = [
            (200, {'Content-Length': '7'}),
            (200, {}),  # no Content-Length, still capped during streaming
            (200, {'Content-Length': '5'}),
            (200, {'Content-Encoding': 'gzip'}),
            (302, {}),
        ]
        for status, headers in cases:
            with self.subTest(status=status, headers=headers):
                conn, _ = self.response(status=status, **headers)
                with (patch.object(geo, 'MAX_BYTES', 5),
                      patch.object(geo.http.client, 'HTTPSConnection', return_value=conn),
                      self.assertRaises((ValueError, OSError))):
                    dest = io.BytesIO()
                    geo.download(4, {}, dest)
                self.assertLessEqual(len(dest.getvalue()), 5)
                conn.close.assert_called_once()
        # Transfer ends before an otherwise acceptable declared length.
        conn, _ = self.response(blocks=(b'abc', b''), **{'Content-Length': '5'})
        with (patch.object(geo.http.client, 'HTTPSConnection', return_value=conn),
              self.assertRaises(ValueError)):
            geo.download(4, {}, io.BytesIO())

    def test_deadline(self):
        conn, _ = self.response()
        with (patch.object(geo.http.client, 'HTTPSConnection', return_value=conn),
              patch.object(geo.time, 'monotonic', side_effect=[0, geo.DOWNLOAD_SECONDS]),
              self.assertRaises(TimeoutError)):
            geo.download(4, {}, io.BytesIO())
        conn.close.assert_called_once()


class LookupTests(unittest.TestCase):
    def test_disabled_and_missing_never_request(self):
        with patch.object(geo, 'download') as fetch:
            db = geo.RegionDB(None)
            self.assertEqual(db.refresh(), geo.DAY)
            self.assertEqual(db.lookup(V4), {})
            self.assertEqual(db.status(), {f'ipv{v}': dict(ready=False, checked=None, updated=None)
                                           for v in geo.VERSIONS})
            fetch.assert_not_called()

    def test_normalization_and_fallback(self):
        self.assertEqual(geo.describe(REGION), LOCATION)
        self.assertEqual(geo.describe('United States|0|0|0|US'),
                         dict(code='US', country='United States', region='', city='', isp=''))
        for raw in ('', '0|0|0|0|0', 'country|province|city|isp', 'a|b|c|d|123'):
            self.assertEqual(geo.describe(raw), {})
        db = geo.RegionDB('unused')
        reader = Mock()
        reader.search.return_value = REGION
        db._readers[4] = reader
        with patch.object(geo, 'download') as fetch:
            for address in ('invalid', '10.0.0.1', '100.64.0.1', '::1', '::ffff:10.0.0.1',
                            '224.0.0.1', 'ff00::1', 'fe80::1', V6):
                self.assertEqual(db.lookup(address), {})
            reader.search.assert_not_called()
            self.assertEqual(db.lookup('::ffff:' + V4), LOCATION)
            self.assertEqual(reader.search.call_args.args[0], bytes((113, 118, 113, 77)))
            reader.search.side_effect = ValueError('bad record')
            self.assertEqual(db.lookup(V4), {})
            fetch.assert_not_called()


@unittest.skipUnless(HAS_BINDING, 'install py-ip2region==3.0.6 to test real XDB fixtures')
class CacheTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.db = geo.RegionDB(self.folder)
        clock = patch.object(geo.time, 'time', return_value=1700000000)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def fetch(self, version, headers, dest):
        if headers.get('If-None-Match') == f'v{version}':
            return None
        dest.write(fixture(version))
        return dict(etag=f'v{version}')

    def test_both_families_daily_recheck_and_last_good_after_restart(self):
        with patch.object(geo, 'download', side_effect=self.fetch) as fetch:
            self.assertEqual(self.db.refresh(), geo.DAY)
            self.assertEqual(self.db.lookup(V4), LOCATION)
            self.assertEqual(self.db.lookup(V6), LOCATION)
            self.assertEqual(self.db.lookup('8.8.8.8'), {})
            self.assertEqual(fetch.call_count, 2)
            first = self.clock.return_value
            self.assertEqual(self.db.status(), {f'ipv{v}': dict(ready=True, checked=first, updated=first)
                                                for v in geo.VERSIONS})
            self.clock.return_value += geo.DAY - 1
            self.assertEqual(self.db.refresh(), 1)
            restored = geo.RegionDB(self.folder)
            self.assertEqual(restored.refresh(), 1)
            self.assertEqual(restored.lookup(V6), LOCATION)
            self.assertEqual(fetch.call_count, 2)
            self.clock.return_value += 1
            self.assertEqual(restored.refresh(), geo.DAY)
            self.assertEqual(fetch.call_count, 4)
            self.assertEqual(restored.status()['ipv4'], dict(ready=True, checked=first+geo.DAY, updated=first))

            self.clock.return_value += geo.DAY
            def broken(version, headers, dest):
                dest.write(fixture(version)[:-1])
                return dict(etag='broken')
            fetch.side_effect = broken
            with self.assertLogs(geo.LOG, level='WARNING'):
                self.assertEqual(restored.refresh(), geo.RETRY)
            self.assertEqual(restored.lookup(V4), LOCATION)
            self.assertEqual(restored.lookup(V6), LOCATION)
            self.assertEqual(restored.status()['ipv4']['checked'], first + geo.DAY)
            for version in geo.VERSIONS:
                self.assertEqual((self.folder / f'ip2region_v{version}.xdb').read_bytes(), fixture(version))
            fetch.side_effect = OSError('offline')
            restarted = geo.RegionDB(self.folder)
            with self.assertLogs(geo.LOG, level='WARNING'):
                self.assertEqual(restarted.refresh(), geo.RETRY)
            self.assertEqual(restarted.lookup(V6), LOCATION)
            self.assertEqual(restarted.lookup(V4), LOCATION)

    def test_partial_success_replace_and_metadata_mismatch(self):
        def partial(version, headers, dest):
            if version == 6:
                raise OSError('offline')
            return self.fetch(version, headers, dest)
        with (patch.object(geo, 'download', side_effect=partial),
              self.assertLogs(geo.LOG, level='WARNING')):
            self.assertEqual(self.db.refresh(), geo.RETRY)
        self.assertEqual(self.db.lookup(V4), LOCATION)
        self.assertEqual(self.db.lookup(V6), {})
        changed = '中国|广东省|广州市|联通|CN'
        # Simulate an interruption between replacing the file and its metadata.
        (self.folder / 'ip2region_v4.xdb').write_bytes(fixture(4, changed))
        new = geo.RegionDB(self.folder)
        def replace(version, headers, dest):
            self.assertEqual(headers, {})
            dest.write(fixture(version, changed))
            return dict(etag='new')
        with patch.object(geo, 'download', side_effect=replace) as fetch:
            self.assertEqual(new.refresh(), geo.DAY)
            self.assertEqual(fetch.call_count, 2)
        self.assertEqual(new.lookup(V4)['city'], '广州市')
        self.assertEqual(new.lookup(V6)['isp'], '联通')

    def test_wrong_family_bad_pointers_and_truncation(self):
        path = self.folder / 'candidate.xdb'
        raw = fixture(4)
        for data, version in [(raw, 6), (raw[:-1], 4), (b'html error', 4),
                              (raw[:-4] + b'\xff' * 4, 4), (fixture(4, 'not a region'), 4)]:
            path.write_bytes(data)
            with self.subTest(size=len(data), version=version), self.assertRaises(ValueError):
                geo.open_reader(path, version)

    def test_lookup_and_status_do_not_wait_for_download(self):
        with patch.object(geo, 'download', side_effect=self.fetch):
            self.db.refresh()
        self.clock.return_value += geo.DAY
        entered, release, finished = threading.Event(), threading.Event(), threading.Event()
        results = []
        def slow(version, headers, dest):
            entered.set()
            if not release.wait(5):
                raise TimeoutError('test timed out')
            dest.write(fixture(version, '中国|广东省|广州市|联通|CN'))
            return dict(etag='new')
        def look():
            results.append((self.db.lookup(V4), self.db.status()['ipv6']['ready']))
            finished.set()
        with patch.object(geo, 'download', side_effect=slow):
            updater = threading.Thread(target=self.db.refresh)
            lookup = threading.Thread(target=look)
            updater.start()
            try:
                self.assertTrue(entered.wait(3))
                lookup.start()
                self.assertTrue(finished.wait(3), 'lookup blocked by refresh')
                self.assertEqual(results, [(LOCATION, True)])
            finally:
                release.set()
                updater.join(6)
                if lookup.ident is not None:
                    lookup.join(6)
        self.assertEqual(self.db.lookup(V4)['isp'], '联通')
        self.assertEqual(self.db.lookup(V6)['city'], '广州市')


if __name__ == '__main__':
    unittest.main()
