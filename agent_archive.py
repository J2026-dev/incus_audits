"""Read-only archive transport for Linux host workers, not a controller API.

Use the trusted, enabled, persistent BackupConfig. No staging, Incus access,
redirects, retries or endpoint selection by the caller's artifact. Each call
execs a fresh interpreter; the parent enforces a deadline even during DNS.
"""
from contextlib import closing
from dataclasses import asdict
from email.utils import parsedate_to_datetime
import hashlib
import http.client
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

if __name__ == '__main__':
    # -I excludes the working directory, PYTHONPATH and the script directory.
    sys.path.append(str(Path(__file__).resolve().parent))

from agent_backup import BackupConfig, CHUNK, WebDAV, WebDAVConfig, _validate_config


_OBJECT = re.compile(r'ia-backup-[0-9a-f]{64}\.tar\.gz')
_MAX_OBJECTS = 256
_MAX_XML = 2 * 1024 * 1024
_D = '{DAV:}'
_FILE_PROPS = {_D + name for name in ('resourcetype', 'getcontentlength', 'getlastmodified')}
_PROPS = _FILE_PROPS | {_D + 'quota-used-bytes', _D + 'quota-available-bytes'}
_PROPFIND = b'''<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:"><D:prop>
<D:resourcetype/><D:getcontentlength/><D:getlastmodified/>
<D:quota-used-bytes/><D:quota-available-bytes/>
</D:prop></D:propfind>'''


class ArchiveError(Exception):
    """Catalog unavailable. Never includes server, configuration or child data."""


def _check_artifact(artifact, limit):
    if (type(artifact) is not dict or artifact.keys() != {'object_name', 'size_bytes', 'sha256'} or
            type(artifact['object_name']) is not str or not _OBJECT.fullmatch(artifact['object_name']) or
            type(artifact['size_bytes']) is not int or not 1 <= artifact['size_bytes'] <= limit or
            type(artifact['sha256']) is not str or not re.fullmatch('[0-9a-f]{64}', artifact['sha256'])):
        raise ValueError()


def _run(config, operation, artifact=None):
    start = time.monotonic()
    if sys.platform != 'linux' or type(config) is not BackupConfig or type(config.webdav) is not WebDAVConfig:
        raise ValueError()
    _validate_config(config)
    if not config.enabled:
        raise ValueError()
    seconds = config.query_seconds
    if operation == 'verify':
        _check_artifact(artifact, config.max_bytes)
        seconds = config.upload_seconds
    # Credentials only on a private pipe, never argv, environment or a file.
    request = json.dumps([operation, asdict(config.webdav), config.network_idle_seconds,
                          config.max_bytes, artifact]).encode('ascii')
    # run() drains stdout while waiting (256 rows can exceed pipe capacity),
    # kills and reaps on timeout. No Python code runs in a forked worker.
    child = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve())],
                           input=request, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=seconds - (time.monotonic() - start), check=True)
    if time.monotonic() - start >= seconds:
        raise TimeoutError()
    return json.loads(child.stdout)


def catalog(config: BackupConfig) -> dict:
    """Depth: 1 within query_seconds; unavailable properties are None, not zero."""
    try:
        return _run(config, 'catalog')
    except Exception:
        pass
    raise ArchiveError('archive_catalog_failed')


def verify(config: BackupConfig, artifact: dict) -> str:
    """Check exact bytes within upload_seconds, not contents or restorability."""
    try:
        return _run(config, 'verify', artifact)
    except Exception:
        return 'failed'


class _Tree(ET.TreeBuilder):
    # Bound tree overhead and namespace expansion as well as wire bytes.
    remaining = 65536

    def start_ns(self, prefix, uri):
        if len(uri) > 1024:
            raise ValueError()

    def start(self, tag, attrs):
        self.remaining -= 1 + len(attrs)
        if self.remaining < 0:
            raise ValueError()
        return super().start(tag, attrs)

    def doctype(self, name, pubid, system):
        raise ValueError()


def _text(element):
    if element is None or len(element):
        return ''
    return (element.text or '').strip()


def _number(text):
    if re.fullmatch('[0-9]{1,19}', text):
        value = int(text)
        if value < 2**63:
            return value
    return None


def _modified(text):
    if re.fullmatch(r'(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} [A-Z][a-z]{2} [0-9]{4} '
                    r'[0-9]{2}:[0-9]{2}:[0-9]{2} GMT', text):
        try:
            stamp = int(parsedate_to_datetime(text).timestamp())
            return stamp if stamp >= 0 else None
        except (ValueError, OverflowError, OSError):
            pass
    return None


def _member(dav, href):
    # Never join, decode or normalize a server URI. Only the canonical collection
    # itself ('') or an exact, unescaped child name can leave this function.
    if not href or not href.isascii() or not href.isprintable() or any(c in href for c in ' %?#\\'):
        return None
    path = href
    if not href.startswith('/'):
        try:
            uri = urlsplit(href)
        except ValueError:
            return None
        host = f'[{dav.host}]' if ':' in dav.host else dav.host
        authorities = {f'{host}:{dav.port}'}
        if dav.port == 443:
            authorities.add(host)
        if uri.scheme != 'https' or uri.netloc.lower() not in authorities:
            return None
        path = uri.path
    if path in (dav.path, dav.path + '/'):
        return ''
    prefix = dav.path + '/'
    if path.startswith(prefix) and _OBJECT.fullmatch(path[len(prefix):]):
        return path[len(prefix):]
    return None


def _properties(response):
    if response.find(_D + 'status') is not None or response.find(_D + 'location') is not None:
        return {}
    props = {}
    for group in response.findall(_D + 'propstat'):
        statuses = group.findall(_D + 'status')
        values = group.findall(_D + 'prop')
        if (len(statuses) != 1 or len(values) != 1 or
                not re.fullmatch(r'HTTP/1\.[01] 200(?: [^\r\n]*)?', _text(statuses[0]))):
            continue
        for prop in values[0]:
            if prop.tag not in _PROPS:
                continue
            if prop.tag in props:
                return {}  # Ambiguous successful values.
            props[prop.tag] = prop
    return props


def _parse(dav, body):
    root = ET.fromstring(body, parser=ET.XMLParser(target=_Tree()))
    if root.tag != _D + 'multistatus':
        raise ValueError()
    objects = {}
    used = available = None
    truncated = seen_self = success = False
    for response in root.findall(_D + 'response'):
        hrefs = response.findall(_D + 'href')
        if len(hrefs) != 1 or len(hrefs[0]) or not hrefs[0].text:
            continue
        name = _member(dav, hrefs[0].text)
        props = _properties(response)
        if name == '':
            if seen_self or not props:
                raise ValueError()
            seen_self = True
            used = _number(_text(props.get(_D + 'quota-used-bytes')))
            available = _number(_text(props.get(_D + 'quota-available-bytes')))
        if name is None or not props:
            continue
        success = True
        kind = props.get(_D + 'resourcetype')
        if (not name or name in objects or _FILE_PROPS.isdisjoint(props) or
                (kind is not None and (len(kind) or _text(kind)))):
            continue
        if len(objects) == _MAX_OBJECTS:
            truncated = True
            continue  # The collection's quota can appear after the last child.
        objects[name] = dict(object_name=name,
                             size_bytes=_number(_text(props.get(_D + 'getcontentlength'))),
                             modified=_modified(_text(props.get(_D + 'getlastmodified'))))
    if not success:
        raise ValueError()
    return dict(objects=list(objects.values()), quota_used=used, quota_available=available,
                truncated=truncated)


def _length(response):
    headers = response.headers
    encodings = headers.get_all('Content-Encoding', [])
    lengths = headers.get_all('Content-Length', [])
    transfers = headers.get_all('Transfer-Encoding', [])
    if (headers.defects or 'Content-Range' in headers or
            [s.lower() for s in encodings] not in ([], ['identity']) or
            len(lengths) > 1 or (transfers and (lengths or len(transfers) != 1 or not response.chunked))):
        raise ValueError()
    if not lengths:
        return None
    length = _number(lengths[0])
    if length is None:
        raise ValueError()
    return length


def _listing(dav, response):
    if response.status != 207:
        raise ValueError()
    length = _length(response)
    if length is not None and length > _MAX_XML:
        raise ValueError()
    body = response.read(_MAX_XML + 1)
    if len(body) > _MAX_XML or (length is not None and len(body) != length):
        raise ValueError()
    return _parse(dav, body)


def _digest(response, artifact):
    if response.status == 404:
        return 'missing'
    if response.status != 200:
        return 'failed'
    # Same strict framing as restore. Require one explicit length so we never
    # need an extra payload byte beyond the authorized size to establish EOF.
    remaining = _length(response)
    if remaining is None:
        return 'failed'
    if remaining != artifact['size_bytes']:
        return 'mismatch'
    digest = hashlib.sha256()
    while remaining:
        block = response.read(min(remaining, CHUNK))
        if not block:
            return 'failed'  # Incomplete transport, not proof of different data.
        remaining -= len(block)
        digest.update(block)
    return 'verified' if digest.hexdigest() == artifact['sha256'] else 'mismatch'


def _worker(operation, settings, idle, limit, artifact):
    dav = WebDAV(WebDAVConfig(**settings))
    headers = {'Authorization': dav._auth, 'Accept-Encoding': 'identity', 'Connection': 'close'}
    path = dav.path + '/'
    if operation == 'catalog':
        method, body = 'PROPFIND', _PROPFIND
        headers.update({'Depth': '1', 'Content-Type': 'application/xml; charset=utf-8'})
    elif operation == 'verify':
        _check_artifact(artifact, limit)
        method, body = 'GET', None
        path += artifact['object_name']
    else:
        raise ValueError()
    with closing(http.client.HTTPSConnection(dav.host, dav.port, timeout=idle, context=dav.context)) as conn:
        conn.connect()  # Verify the peer before sending credentials.
        conn.request(method, path, body=body, headers=headers)
        with conn.getresponse() as response:
            if operation == 'catalog':
                return _listing(dav, response)
            return _digest(response, artifact)


if __name__ == '__main__':
    try:
        result = _worker(*json.load(sys.stdin.buffer))
        json.dump(result, sys.stdout, separators=(',', ':'))
    except Exception:
        raise SystemExit(1) from None
