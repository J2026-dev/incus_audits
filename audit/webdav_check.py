"""Explicit WebDAV write/read probe. Never read local backups or follow redirects."""
import http.client
import re
import secrets
import socket
import threading
import time
from urllib.parse import urlsplit
from xml.etree import ElementTree

from . import integrations

SIZE = 4096
MAX_METADATA = 16384
TOTAL_SECONDS = 35
IDLE_SECONDS = 10
# Only forward a single, quoted strong validator, never a wildcard or list.
STRONG_TAG = re.compile(r'"[!#-~]{1,256}"', re.ASCII)


def _property_tag(body, base, path):
    """Accept a single successful property set for this file, never a server-selected path."""
    if not body or len(body) > MAX_METADATA or b'<!' in body or b'\0' in body:
        return None
    try:
        root = ElementTree.fromstring(body.decode('utf-8'))
    except (ValueError, ElementTree.ParseError):
        return None
    ns = '{DAV:}'
    if root.tag != ns + 'multistatus' or len(root.findall(ns + 'response')) != 1:
        return None
    row = root.find(ns + 'response')
    if (len(row.findall(ns + 'href')) != 1 or row.findtext(ns + 'href') not in (path, 'https://' + base.netloc + path)
            or row.find(ns + 'status') is not None or len(row.findall(ns + 'propstat')) != 1):
        return None
    stat = row.find(ns + 'propstat')
    if (len(stat.findall(ns + 'status')) != 1 or len(stat.findall(ns + 'prop')) != 1 or
            not re.fullmatch(r'HTTP/\d(?:\.\d)? 200(?: [^\r\n]*)?', stat.findtext(ns + 'status') or '')):
        return None
    props = stat.find(ns + 'prop')
    if (len(props.findall(ns + 'getetag')) != 1 or len(props.findall(ns + 'getcontentlength')) != 1 or
            props.findtext(ns + 'getcontentlength') != str(SIZE) or props.find('.//' + ns + 'collection') is not None):
        return None
    tag = props.find(ns + 'getetag')
    return tag.text if not len(tag) and STRONG_TAG.fullmatch(tag.text or '') else None


def _exchange(base, path, method, auth, deadline, *, data=None, match=None):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError()
    headers = {**auth, 'Accept-Encoding': 'identity', 'Cache-Control': 'no-store, no-cache'}
    if method == 'PROPFIND':
        headers.update({'Depth': '0', 'Content-Length': '0'})
    elif method == 'PUT':
        headers.update({'If-None-Match': '*', 'Content-Type': 'application/octet-stream'})
    elif method == 'DELETE' or (method == 'GET' and match is not None):
        if not match or not STRONG_TAG.fullmatch(match):
            raise ValueError('Missing strong validator')
        headers['If-Match'] = match
    elif method != 'GET':
        raise ValueError('Unexpected WebDAV method')
    conn = http.client.HTTPSConnection(base.hostname, base.port, timeout=min(IDLE_SECONDS, remaining))
    timer = None
    try:
        conn.connect()  # Standard TLS chain and hostname validation, no proxy/redirect.
        sock = conn.sock

        def interrupt():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        timer = threading.Timer(remaining, interrupt)
        timer.daemon = True
        timer.start()
        conn.request(method, path, body=data, headers=headers)
        with conn.getresponse() as response:
            payload = tag = None
            if method == 'PROPFIND' and response.status == 207 and not path.endswith('/'):
                tag = _property_tag(response.read(MAX_METADATA + 1), base, path)
            elif method == 'GET' and response.status == 200:
                # Never read an unbounded document, transformed payload or partial response.
                lengths = response.headers.get_all('Content-Length') or []
                if (lengths in ([], [str(SIZE)]) and not response.headers.get_all('Content-Range') and
                        not (lengths and response.headers.get_all('Transfer-Encoding')) and
                        (response.headers.get_all('Content-Encoding') or ['identity']) == ['identity']):
                    payload = response.read(SIZE + 1)
                    tags = response.headers.get_all('ETag') or []
                    if len(tags) == 1 and STRONG_TAG.fullmatch(tags[0].removeprefix('W/')):
                        tag = tags[0]
            if time.monotonic() > deadline:
                raise TimeoutError()
            return response.status, payload, tag
    finally:
        if timer is not None:
            timer.cancel()
        conn.close()


def verify(url, auth):
    """Run once in an existing collection. Only delete our exact, re-read entity.

    Never allow a caller-supplied filename, server-supplied redirect, exception
    message or DAV response text into the result. A failed PUT is not retried.
    """
    base = urlsplit(integrations.https(url))
    directory = base.path.rstrip('/') + '/'
    name = 'iaudit-check-' + secrets.token_hex(16) + '.bin'
    target = directory + name
    sample = secrets.token_bytes(SIZE)
    deadline = time.monotonic() + TOTAL_SECONDS
    cleanup = 'not_needed'
    verified = False

    def result(message):
        return dict(verified=verified, cleanup=cleanup, object=name if cleanup == 'pending' else None,
                    message=message)

    def rejected(stage, status):
        hint = {401: '请核对账户和应用密码', 403: '请核对目录权限', 404: '请核对目录和对象是否存在',
                405: '服务端或代理未开放此方法', 409: '请确认父目录已存在', 412: '条件不满足，未强制覆盖或删除',
                429: '请求过于频繁，请稍后再试', 507: '请检查存储配额和剩余空间'}.get(status)
        if 300 <= status < 400:
            hint = '拒绝跟随重定向，请使用直连 HTTPS 目录'
        return result(f'{stage}未确认（HTTP {status}），{hint or "请检查 WebDAV 兼容性"}。')

    stage = '目录访问'
    try:
        status, _, _ = _exchange(base, directory, 'PROPFIND', auth, deadline)
        if status != 207:
            return rejected(stage, status)
        stage = '新建测试文件'
        cleanup = 'pending'  # A lost response is not proof that no object exists.
        status, _, _ = _exchange(base, target, 'PUT', auth, deadline, data=sample)
        if status != 201:
            if status in (401, 403, 404, 405, 409, 412):
                cleanup = 'not_needed'
            return rejected(stage, status)
        stage = '回读'
        status, data, tag = _exchange(base, target, 'GET', auth, deadline)
        if status != 200:
            return rejected(stage, status)
        if data is None or not secrets.compare_digest(data, sample):
            return result('回读内容或长度不一致，未删除远端对象。')
        verified = True
        if tag and tag.startswith('W/'):
            # Some proxies weaken GET validators. Never promote a weak tag to strong.
            # Bind the DAV property to the same random bytes with a conditional read.
            stage = '核实测试文件版本'
            weak = tag
            status, _, tag = _exchange(base, target, 'PROPFIND', auth, deadline)
            if status != 207:
                return rejected(stage, status)
            if tag:
                status, data, current = _exchange(base, target, 'GET', auth, deadline, match=tag)
                if status != 200:
                    return rejected(stage, status)
                if current not in (tag, weak) or data is None or not secrets.compare_digest(data, sample):
                    return result('首次回读一致，但复核时内容或版本已变化，未删除远端对象。')
        if not tag:
            return result('写入与回读一致；缺少可用于安全清理的强 ETag，未自动删除。')
        stage = '清理测试文件'
        status, _, _ = _exchange(base, target, 'DELETE', auth, deadline, match=tag)
        if status not in (200, 204):
            return rejected(stage, status)
        cleanup = 'removed'
        return result('4 KiB 测试文件写入和回读一致，已清理。未上传数据库或保存设置。')
    except (OSError, ValueError, http.client.HTTPException):
        return result(f'{stage}未确认，请检查 TLS、网络和服务响应。')
