"""Local DB-IP Lite lookups. Only fixed, public database files leave the update worker."""
import datetime as dt
import gzip
import http.client
import ipaddress
import json
import logging
import os
from pathlib import Path
import tempfile
import threading
import time

KINDS = ('city', 'asn')
DAY = 86400


def open_reader(path, kind):
    import maxminddb
    reader = maxminddb.open_database(str(path), mode=maxminddb.MODE_MMAP)
    if kind not in reader.metadata().database_type.lower():
        reader.close()
        raise ValueError('Wrong MMDB type')
    return reader


def download(kind, month, headers, dest):
    conn = http.client.HTTPSConnection('download.db-ip.com', timeout=90)
    try:
        conn.request('GET', f'/free/dbip-{kind}-lite-{month}.mmdb.gz', headers=headers)
        response = conn.getresponse()
        if response.status == 304:
            return None
        if response.status == 404:
            raise FileNotFoundError('Edition not published')
        if response.status != 200:
            raise OSError('Database download unavailable')
        with gzip.GzipFile(fileobj=response) as stream:
            while block := stream.read(1024 * 1024):
                dest.write(block)
                if dest.tell() > 512 * 1024 * 1024:
                    raise ValueError('Unexpected database size')
        return dict(month=month, etag=response.getheader('ETag'), modified=response.getheader('Last-Modified'))
    finally:
        conn.close()


def localized(record):
    names = record.get('names') or {}
    return names.get('zh-CN') or names.get('en') or ''


def describe(ip, readers):
    address = ipaddress.ip_address(ip)
    address = getattr(address, 'ipv4_mapped', None) or address
    if not address.is_global or address.is_multicast:
        return {'special': True}
    city = (readers['city'].get(str(address)) or {}) if 'city' in readers else {}
    asn = (readers['asn'].get(str(address)) or {}) if 'asn' in readers else {}
    region = (city.get('subdivisions') or [{}])[0]
    country = city.get('country') or {}
    return dict(code=country.get('iso_code'), country=localized(country), region=localized(region),
                city=localized(city.get('city') or {}), asn=asn.get('autonomous_system_number'),
                org=asn.get('autonomous_system_organization'))


class GeoDB:
    def __init__(self, directory=None):
        self.folder = Path(directory) if directory else None
        self.readers, self.info = {}, {}
        self.lock = threading.Lock()

    def start(self):
        if not self.folder:
            return
        threading.Thread(target=self.run, daemon=True, name='geoip-update').start()

    def load(self, kind):
        path = self.folder / f'{kind}.mmdb'
        if not path.is_file():
            return
        reader = open_reader(path, kind)
        try:
            info = json.loads(path.with_suffix('.json').read_text())
            if not isinstance(info, dict) or not isinstance(info.get('checked'), int):
                info = {}
        except (OSError, ValueError):
            info = {}
        with self.lock:
            self.readers[kind] = reader
            self.info[kind] = info

    def update(self, kind, now):
        target = self.folder / f'{kind}.mmdb'
        old = self.info.get(kind, {})
        today = dt.datetime.fromtimestamp(now, dt.timezone.utc).date()
        month = today.strftime('%Y-%m')
        headers = {}
        if old.get('month') == month:
            if old.get('etag'):
                headers['If-None-Match'] = old['etag']
            elif old.get('modified'):
                headers['If-Modified-Since'] = old['modified']
        with tempfile.TemporaryDirectory(dir=self.folder) as tmp:
            file = Path(tmp) / target.name
            with file.open('wb') as out:
                try:
                    meta = download(kind, month, headers, out)
                except FileNotFoundError:
                    if kind in self.readers:
                        raise
                    previous = (today.replace(day=1) - dt.timedelta(days=1)).strftime('%Y-%m')
                    meta = download(kind, previous, {}, out)
            info = dict(old if meta is None else meta, checked=now)
            stamp = file.with_suffix('.json')
            stamp.write_text(json.dumps(info))
            if meta is not None:
                reader = open_reader(file, kind)
                try:
                    os.replace(file, target)
                except OSError:
                    reader.close()
                    raise
                with self.lock:
                    previous = self.readers.get(kind)
                    self.readers[kind] = reader
                    if previous:
                        previous.close()
            os.replace(stamp, target.with_suffix('.json'))
            with self.lock:
                self.info[kind] = info

    def refresh(self):
        delay = DAY
        for kind in KINDS:
            try:
                self.folder.mkdir(exist_ok=True, parents=True)
                if kind not in self.readers:
                    try:
                        self.load(kind)
                    except Exception:
                        logging.warning('Invalid cached GeoIP %s file; refreshing', kind)
                now = int(time.time())
                checked = self.info.get(kind, {}).get('checked', 0)
                if not checked or now >= checked + DAY or now < checked:
                    self.update(kind, now)
                delay = min(delay, self.info[kind]['checked'] + DAY - int(time.time()))
            except Exception as exc:
                logging.warning('GeoIP %s refresh failed (%s); retrying in one hour', kind, type(exc).__name__)
                delay = min(delay, 3600)
        return max(1, delay)

    def run(self):
        while True:
            time.sleep(self.refresh())

    def lookup(self, addresses):
        with self.lock:
            info = {k: {'edition': self.info.get(k, {}).get('month'),
                        'checked': self.info.get(k, {}).get('checked')} for k in self.readers}
            locations = {}
            for ip in addresses:
                try:
                    locations[ip] = describe(ip, self.readers)
                except Exception:
                    locations[ip] = {}  # Geolocation failure must not hide the connection history.
        return {'locations': locations, 'databases': info}
