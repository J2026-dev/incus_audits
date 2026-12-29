"""Offline ip2region v3 reference data (separate IPv4 and IPv6 XDBs).

Only refresh() performs I/O to the fixed upstream database URLs. A caller owns
its scheduling; lookup() and status() use the last validated in-memory snapshot.
"""
from functools import lru_cache
import hashlib
import http.client
import ipaddress
import json
import logging
import os
from pathlib import Path
import struct
import tempfile
import threading
import time

DAY = 86400
RETRY = 3600
VERSIONS = (4, 6)
HOST = 'raw.githubusercontent.com'
SOURCE = '/lionsoul2014/ip2region/master/data/ip2region_v{}.xdb'
MAX_BYTES = 128 * 1024 * 1024  # per family; upstream files are much smaller
TIMEOUT = 20
DOWNLOAD_SECONDS = 180
BLOCK = 1024 * 1024
LOG = logging.getLogger(__name__)


def download(version, headers, dest):
    """Download a fixed reference file, never an address; None means HTTP 304."""
    if version not in VERSIONS:
        raise ValueError('Unknown XDB family')
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    conn = http.client.HTTPSConnection(HOST, timeout=TIMEOUT)
    try:
        conn.request('GET', SOURCE.format(version), headers={
            **headers, 'Accept-Encoding': 'identity', 'User-Agent': 'incus-audit-ip2region',
        })
        response = conn.getresponse()
        if response.status == 304:
            return None
        if response.status != 200:
            raise OSError('XDB download unavailable')
        if response.getheader('Content-Encoding', 'identity').lower() != 'identity':
            raise ValueError('Unexpected XDB encoding')
        length = response.getheader('Content-Length')
        length = int(length) if length is not None else None
        if length is not None and not 0 < length <= MAX_BYTES:
            raise ValueError('Unexpected XDB size')
        size = 0
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError('XDB download exceeded deadline')
            # read1 avoids waiting for an entire block on a slow connection.
            block = response.read1(min(BLOCK, MAX_BYTES - size + 1))
            if not block:
                break
            size += len(block)
            if size > MAX_BYTES:
                raise ValueError('Unexpected XDB size')
            dest.write(block)
        if time.monotonic() >= deadline:
            raise TimeoutError('XDB download exceeded deadline')
        if not size or (length is not None and size != length):
            raise ValueError('Incomplete XDB download')
        return dict(etag=response.getheader('ETag'), modified=response.getheader('Last-Modified'))
    finally:
        conn.close()


def open_reader(path, version):
    """Verify v3 framing and index bounds before using the upstream binding.

    The read-only content cache allows atomic file replacement even on Windows
    and avoids shared file cursor races. No reader sees a partially written file.
    """
    from ip2region import searcher, util

    family = {4: util.IPv4, 6: util.IPv6}[version]
    header_size = util.HeaderInfoLength
    data_start = header_size + util.VectorIndexLength
    index_size = family.index_size
    with path.open('rb') as stream:
        size = os.fstat(stream.fileno()).st_size
        if not data_start + index_size <= size <= MAX_BYTES:
            raise ValueError('Unexpected XDB size')
        header = util.load_header(stream)
        start, end = header.startIndexPtr, header.endIndexPtr
        if (header.version != util.XdbStructure30 or header.ipVersion != version
                or header.runtimePtrBytes != 4 or not data_start <= start <= end
                or end + index_size != size or (end - start) % index_size):
            raise ValueError('Invalid XDB header or family')
        util.verify(stream)
        stream.seek(0)
        content = stream.read(size + 1)
    if len(content) != size:
        raise ValueError('Incomplete XDB file')

    view = memoryview(content)
    populated = False
    for first, last in struct.iter_unpack('<II', view[header_size:data_start]):
        if first == last == 0:
            continue
        # Current maker uses an exclusive upper pointer; allow inclusive too.
        if (not start <= first <= end or not first <= last <= size
                or (first - start) % index_size or (last - start) % index_size):
            raise ValueError('Invalid XDB vector index')
        populated = True
    if not populated:
        raise ValueError('Empty XDB vector index')

    # A valid header alone doesn't detect damaged/truncated segment or data
    # pointers. Check every segment before replacing the last-good cache.
    fmt = '<IIHI' if version == 4 else '<16s16sHI'
    # Region records are deduplicated by the maker. Bound the validation cache
    # rather than storing a set proportional to the number of index segments.
    @lru_cache(maxsize=8192)
    def verify_record(pointer, length):
        if length:
            record = content[pointer:pointer + length].decode('utf-8')
            if record.count('|') != 4:
                raise ValueError('Unexpected XDB region fields')

    previous = None
    for low, high, length, pointer in struct.iter_unpack(fmt, view[start:]):
        if (low > high or (previous is not None and low <= previous)
                or not data_start <= pointer <= start or pointer + length > start):
            raise ValueError('Invalid XDB segment index')
        verify_record(pointer, length)
        previous = high

    return searcher.new_with_buffer(family, content), hashlib.sha256(content).hexdigest()


def describe(record):
    fields = [field.strip() for field in record.split('|')]
    if len(fields) != 5:
        return {}
    country, region, city, isp, code = ('' if s == '0' else s for s in fields)
    if len(code) != 2 or not code.isascii() or not code.isalpha():
        return {}
    return dict(code=code.upper(), country=country, region=region, city=city, isp=isp)


def _read_info(path, digest):
    try:
        with path.open('r', encoding='utf-8') as stream:
            info = json.loads(stream.read(16384))
        if not isinstance(info, dict) or info.get('sha256') != digest:
            return {}
        return {k: v for k, v in info.items() if (
            k in ('checked', 'updated') and type(v) is int and v > 0
            or k in ('etag', 'modified') and isinstance(v, str) and 0 < len(v) <= 1024
            and '\r' not in v and '\n' not in v
        )}
    except (OSError, ValueError):
        return {}


class RegionDB:
    """Thread-safe offline reference; folder=None disables it.

    refresh() loads any disk cache, checks each upstream file at most daily
    after success and returns the wait in seconds (one hour after errors).
    lookup() returns {code, country, region, city, isp} or {}. Blank/zero
    fields become empty strings; non-global, multicast and invalid IPs miss.
    status() returns per-family readiness and last successful check/download
    timestamps (Unix seconds, None if unknown).
    """
    def __init__(self, folder=None):
        self.folder = Path(folder) if folder else None
        self._readers = {}
        self._info = {}
        self._retry = {}
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()

    def _path(self, version):
        return self.folder / f'ip2region_v{version}.xdb'

    def _publish(self, version, reader, info):
        with self._lock:
            old = self._readers.get(version)
            self._readers[version] = reader
            self._info[version] = info
            if old is not None and old is not reader:
                old.close()

    def _load(self, version):
        path = self._path(version)
        if not path.is_file():
            return
        reader, digest = open_reader(path, version)
        info = _read_info(path.with_suffix('.json'), digest)
        info.update(sha256=digest, updated=info.get('updated') or int(path.stat().st_mtime))
        self._publish(version, reader, info)

    def _update(self, version):
        path = self._path(version)
        old = self._info.get(version, {})
        headers = {}
        if version in self._readers:
            if old.get('etag'):
                headers['If-None-Match'] = old['etag']
            elif old.get('modified'):
                headers['If-Modified-Since'] = old['modified']
        with tempfile.TemporaryDirectory(dir=self.folder) as directory:
            candidate = Path(directory) / path.name
            with candidate.open('wb') as stream:
                meta = download(version, headers, stream)
            now = int(time.time())
            if meta is None:
                if not headers:
                    raise ValueError('Unexpected 304 without a validated cache')
                info = dict(old, checked=now)
                reader = self._readers[version]
            else:
                reader, digest = open_reader(candidate, version)
                info = dict(meta, sha256=digest, checked=now, updated=now)
                try:
                    os.replace(candidate, path)
                except OSError:
                    reader.close()
                    raise
            # Publish only after the validated file has been atomically installed.
            self._publish(version, reader, info)
            # A digest binds the HTTP validators to the specific cached content
            # if the process stops between replacing the XDB and its metadata.
            try:
                stamp = candidate.with_suffix('.json')
                stamp.write_text(json.dumps(info), encoding='utf-8')
                os.replace(stamp, path.with_suffix('.json'))
            except OSError:
                LOG.warning('Could not persist ip2region IPv%s metadata', version)

    def refresh(self):
        if self.folder is None:
            return DAY
        with self._refresh_lock:
            try:
                self.folder.mkdir(parents=True, exist_ok=True)
            except OSError:
                LOG.warning('Could not create ip2region cache folder')
                return RETRY
            # Make both cached families available before any network request.
            for version in VERSIONS:
                if version not in self._readers:
                    try:
                        self._load(version)
                    except Exception as exc:
                        LOG.warning('Invalid cached ip2region IPv%s (%s)', version, type(exc).__name__)
            delay = DAY
            for version in VERSIONS:
                now = int(time.time())
                checked = self._info.get(version, {}).get('checked', 0)
                if checked and 0 <= now - checked < DAY:
                    delay = min(delay, checked + DAY - now)
                    continue
                retry = self._retry.get(version, 0) - time.monotonic()
                if retry > 0:
                    delay = min(delay, max(1, int(retry)))
                    continue
                try:
                    self._update(version)
                    self._retry.pop(version, None)
                    delay = min(delay, self._info[version]['checked'] + DAY - int(time.time()))
                except Exception as exc:
                    LOG.warning('ip2region IPv%s refresh failed (%s); retrying in one hour',
                                version, type(exc).__name__)
                    self._retry[version] = time.monotonic() + RETRY
                    delay = min(delay, RETRY)
            return max(1, delay)

    def lookup(self, address):
        try:
            ip = ipaddress.ip_address(address)
            ip = getattr(ip, 'ipv4_mapped', None) or ip
            if not ip.is_global or ip.is_multicast:
                return {}
            with self._lock:
                reader = self._readers.get(ip.version)
                if reader is not None:
                    return describe(reader.search(ip.packed))
        except Exception:
            pass  # Optional enrichment must not hide instance history.
        return {}

    def status(self):
        with self._lock:
            return {f'ipv{version}': dict(ready=version in self._readers,
                                         checked=self._info.get(version, {}).get('checked'),
                                         updated=self._info.get(version, {}).get('updated'))
                    for version in VERSIONS}
