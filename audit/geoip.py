"""Local IP lookups. Only fixed, public feeds are requested by the update worker."""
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
CDN_FEEDS = {
    'cloudflare': ('api.cloudflare.com', '/client/v4/ips', 256 * 1024),
    'fastly': ('api.fastly.com', '/public-ip-list', 256 * 1024),
    'cloudfront': ('ip-ranges.amazonaws.com', '/ip-ranges.json', 8 * 1024 * 1024),
}
MAX_CDN_PREFIXES = 4096  # Per provider and address family.
MAX_CDN_CACHE = 512 * 1024
CDN_ASN_HINTS = {20940: 'akamai'}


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


def read_json(stream, limit, expected=None):
    if expected is not None and not 0 <= expected <= limit:
        raise ValueError('Unexpected CDN feed size')
    data = stream.read(limit + 1)
    if len(data) > limit or (expected is not None and len(data) != expected):
        raise ValueError('Unexpected CDN feed size')
    return json.loads(data)


def download_cdn(provider):
    host, path, limit = CDN_FEEDS[provider]
    conn = http.client.HTTPSConnection(host, timeout=20)
    try:
        conn.request('GET', path, headers={'Accept': 'application/json'})
        response = conn.getresponse()
        if response.status != 200:
            raise OSError('CDN feed unavailable')
        # Capture the advertised body length before HTTPResponse.read updates it.
        return read_json(response, limit, getattr(response, 'length', None))
    finally:
        conn.close()


class CDNPrefixes:
    def __init__(self, ipv4, ipv6):
        self.networks = {}
        self.index = {}
        for version, entries in ((4, ipv4), (6, ipv6)):
            if not isinstance(entries, list) or not 0 < len(entries) <= MAX_CDN_PREFIXES:
                raise ValueError('Missing or oversized CDN prefixes')
            networks, index = set(), {}
            for entry in entries:
                if (not isinstance(entry, str) or len(entry) > 64 or '%' in entry
                        or '/' not in entry or not entry.rsplit('/', 1)[1].isdigit()):
                    raise ValueError('Invalid CDN CIDR')
                net = ipaddress.ip_network(entry, strict=True)
                if (net.version != version or net.prefixlen < (8 if version == 4 else 16)
                        or not net.is_global or net.is_multicast):
                    raise ValueError('Invalid public CDN prefix')
                networks.add(net)
                shift = net.max_prefixlen - net.prefixlen
                index.setdefault(shift, set()).add(int(net.network_address) >> shift)
            self.networks[version] = sorted(networks)
            self.index[version] = index

    def contains(self, address):
        number = int(address)
        return any(number >> shift in starts for shift, starts in self.index[address.version].items())

    def count(self):
        return sum(len(networks) for networks in self.networks.values())

    def serialize(self):
        return {f'ipv{v}': [str(net) for net in networks] for v, networks in self.networks.items()}


def parse_cdn(provider, data):
    if not isinstance(data, dict):
        raise ValueError('Invalid CDN feed')
    if provider == 'cloudflare':
        if data.get('success') is not True:
            raise ValueError('Cloudflare feed unsuccessful')
        result = data['result']
        return CDNPrefixes(result['ipv4_cidrs'], result['ipv6_cidrs'])
    if provider == 'fastly':
        return CDNPrefixes(data['addresses'], data['ipv6_addresses'])
    if provider == 'cloudfront':
        def select(key, field):
            entries = data[key]
            if not isinstance(entries, list) or len(entries) > 100000:
                raise ValueError('Invalid AWS prefix list')
            selected = []
            for entry in entries:
                if not isinstance(entry, dict) or not isinstance(entry.get('service'), str):
                    raise ValueError('Invalid AWS service record')
                if entry['service'] == 'CLOUDFRONT':
                    selected.append(entry[field])
            return selected
        return CDNPrefixes(select('prefixes', 'ip_prefix'), select('ipv6_prefixes', 'ipv6_prefix'))
    raise ValueError('Unknown CDN feed')


def cdn_tag(address, asn, feeds):
    matches = [provider for provider, (_, prefixes) in feeds.items() if prefixes.contains(address)]
    if len(matches) == 1:
        return dict(cdn=matches[0], cdn_source='official_prefix', cdn_confidence='confirmed')
    # Ambiguous official matches are not resolved by an ASN guess.
    if not matches and type(asn) is int and asn in CDN_ASN_HINTS:
        return dict(cdn=CDN_ASN_HINTS[asn], cdn_source='asn', cdn_confidence='possible')
    return {}


def localized(record):
    names = record.get('names') or {}
    return names.get('zh-CN') or names.get('en') or ''


def normalized_address(ip):
    address = ipaddress.ip_address(ip)
    return getattr(address, 'ipv4_mapped', None) or address


def describe(ip, readers):
    address = normalized_address(ip)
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
        self.cdn = {}
        self.lock = threading.Lock()
        self.region = None
        try:
            from .ip2region import RegionDB
            self.region = RegionDB(self.folder)
        except Exception as exc:
            logging.warning('ip2region initialization failed (%s)', type(exc).__name__)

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

    def load_cdn(self, provider):
        path = self.folder / f'cdn-{provider}.json'
        if not path.is_file():
            return
        with path.open('rb') as stream:
            data = read_json(stream, MAX_CDN_CACHE)
        checked = data['checked']
        if type(checked) is not int or checked <= 0:
            raise ValueError('Invalid CDN cache timestamp')
        prefixes = CDNPrefixes(data['ipv4'], data['ipv6'])
        with self.lock:
            self.cdn[provider] = (checked, prefixes)

    def update_cdn(self, provider, now):
        prefixes = parse_cdn(provider, download_cdn(provider))
        target = self.folder / f'cdn-{provider}.json'
        data = dict(prefixes.serialize(), checked=now)
        with tempfile.TemporaryDirectory(dir=self.folder) as tmp:
            file = Path(tmp) / target.name
            file.write_text(json.dumps(data), encoding='utf-8')
            os.replace(file, target)
        with self.lock:
            self.cdn[provider] = (now, prefixes)

    def refresh_cdn(self):
        delay = DAY
        for provider in CDN_FEEDS:
            try:
                self.folder.mkdir(exist_ok=True, parents=True)
                if provider not in self.cdn:
                    try:
                        self.load_cdn(provider)
                    except Exception:
                        logging.warning('Invalid cached CDN %s feed; refreshing', provider)
                now = int(time.time())
                checked = self.cdn.get(provider, (0, None))[0]
                if not checked or now >= checked + DAY or now < checked:
                    self.update_cdn(provider, now)
                delay = min(delay, self.cdn[provider][0] + DAY - int(time.time()))
            except Exception as exc:
                logging.warning('CDN %s refresh failed (%s); retrying in one hour', provider, type(exc).__name__)
                delay = min(delay, 3600)
        return delay

    def cdn_status(self):
        providers = {}
        for provider in CDN_FEEDS:
            entry = self.cdn.get(provider)
            providers[provider] = {'checked': entry[0], 'prefixes': entry[1].count()} if entry else {
                'checked': None, 'prefixes': 0}
        checked = min(entry[0] for entry in self.cdn.values()) if len(self.cdn) == len(CDN_FEEDS) else None
        return {'checked': checked, 'providers': providers}

    def refresh(self):
        if not self.folder:
            return DAY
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
        delay = min(delay, self.refresh_cdn())
        if self.region is not None:
            try:
                delay = min(delay, self.region.refresh())
            except Exception as exc:
                logging.warning('ip2region refresh failed (%s); retrying in one hour', type(exc).__name__)
                delay = min(delay, 3600)
        return max(1, delay)

    def run(self):
        while True:
            time.sleep(self.refresh())

    def lookup(self, addresses):
        with self.lock:
            info = {k: {'edition': self.info.get(k, {}).get('month'),
                        'checked': self.info.get(k, {}).get('checked')} for k in self.readers}
            info['cdn'] = self.cdn_status()
            info['ip2region'] = {f'ipv{v}': dict(ready=False, checked=None, updated=None) for v in (4, 6)}
            if self.region is not None:
                try:
                    info['ip2region'] = self.region.status()
                except Exception:
                    pass  # A secondary database must not hide DB-IP results.
            locations = {}
            for ip in addresses:
                try:
                    address = normalized_address(ip)
                except Exception:
                    locations[ip] = {}
                    continue
                if not address.is_global or address.is_multicast:
                    locations[ip] = {'special': True}
                    continue
                try:
                    location = describe(address, self.readers)
                except Exception:
                    location = {}  # Geolocation failure must not hide the connection history.
                location.update(cdn_tag(address, location.get('asn'), self.cdn))
                if self.region is not None:
                    try:
                        reference = self.region.lookup(str(address))
                        if isinstance(reference, dict) and reference:
                            location['ip2region'] = reference
                    except Exception:
                        pass
                locations[ip] = location
        return {'locations': locations, 'databases': info}
