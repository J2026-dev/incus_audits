"""Controller ingress settings shared by the installer and maintenance commands."""
from pathlib import Path
import errno
import json
import os
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


CF_HTTPS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}
PEM_LIMIT = 131072
PARAMETER_ERROR = '请求参数不正确'
HTTP_TO_HTTPS_SIGNATURE = b'Client sent an HTTP request to an HTTPS server'
IPV6_UNAVAILABLE = {
    errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.ENOPROTOOPT, errno.EADDRNOTAVAIL,
}


def read_env(folder):
    path = folder / 'compose.env'
    return dict(line.split('=', 1) for line in path.read_text(encoding='utf8').splitlines()) if path.exists() else {}


def port(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,5}', value) or not 1024 <= int(value) <= 65535:
        raise ValueError('回源端口须为 1024–65535 之间的整数')
    return str(int(value))


def mode(values):
    value = values.get('IA_WEB_MODE', 'direct')
    if value not in ('direct', 'cloudflare'):
        raise ValueError('网站入口模式无效，请执行 sudo iaudit config')
    return value


def compose_file(folder):
    return 'compose.cloudflare.yaml' if mode(read_env(folder)) == 'cloudflare' else 'compose.https.yaml'


def compose_args(folder):
    return ['docker', 'compose', '--env-file', str(folder / 'compose.env'), '-f', 'compose.yaml', '-f', compose_file(folder)]


def public_url(values):
    host = values['AUDIT_DOMAIN']
    if not re.fullmatch(r'[a-z0-9.-]+', host):
        raise ValueError('域名配置无效')
    if mode(values) == 'direct':
        return 'https://' + host
    origin = int(port(values['IA_ORIGIN_PORT']))
    external = int(values.get('IA_PUBLIC_PORT', '443'))
    if external not in CF_HTTPS_PORTS or external not in (443, origin):
        raise ValueError('对外 HTTPS 端口应为 443 或与回源相同的 Cloudflare 支持端口')
    return 'https://' + host + (':' + str(external) if external != 443 else '')


def published_ports(values):
    return {80, 443} if mode(values) == 'direct' else {int(port(values['IA_ORIGIN_PORT']))}


def running_frontend_ports():
    # Inspect only selected metadata, never the container environment/secrets.
    template = ('{{index .Config.Labels "com.docker.compose.project"}}\n'
                '{{index .Config.Labels "com.docker.compose.service"}}\n'
                '{{.State.Running}}\n{{json .NetworkSettings.Ports}}')
    try:
        result = subprocess.run(['docker', 'inspect', '--format', template, 'incusaudits-frontend'],
                                capture_output=True, check=True, timeout=8)
        project, service, running, bindings = result.stdout.decode('utf8').strip().split('\n', 3)
        if (project, service, running) != ('incusaudits', 'frontend', 'true'):
            return set()
        return {int(binding['HostPort']) for endpoint, entries in json.loads(bindings).items()
                if endpoint in ('80/tcp', '443/tcp') for binding in (entries or [])
                if binding['HostIp'] in ('0.0.0.0', '::')}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return set()


def check_ports(values, previous=None):
    shared = published_ports(values) & published_ports(previous) if previous else set()
    owned = shared & running_frontend_ports() if shared else set()
    needed = published_ports(values) - owned
    held = []
    try:
        for value in sorted(needed):
            for family, address in ((socket.AF_INET, '0.0.0.0'), (socket.AF_INET6, '::')):
                if family == socket.AF_INET6 and not socket.has_ipv6:
                    continue
                try:
                    sock = socket.socket(family, socket.SOCK_STREAM)
                    held.append(sock)
                    if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    if family == socket.AF_INET6:
                        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    sock.bind((address, value))
                except OSError as exc:
                    if family == socket.AF_INET6 and exc.errno in IPV6_UNAVAILABLE:
                        continue
                    raise ValueError(f'TCP {value} 无法绑定，端口可能已占用，配置未保存') from None
    finally:
        for sock in held:
            sock.close()


def certificate_files(cert_path, key_path, hostname):
    """Validate key matching, validity and DNS SANs without trusting an Origin CA publicly."""
    try:
        cert_path, key_path = Path(cert_path).expanduser(), Path(key_path).expanduser()
        if not cert_path.is_absolute() or not key_path.is_absolute():
            raise ValueError('请输入本机证书和私钥的绝对路径')
        for path in (cert_path, key_path):
            meta = path.stat()
            if not stat.S_ISREG(meta.st_mode) or not 0 < meta.st_size <= PEM_LIMIT:
                raise ValueError('证书及私钥须为不超过 128 KiB 的 PEM 文件')
        cert, key = cert_path.read_text(encoding='ascii'), key_path.read_text(encoding='ascii')
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        def no_password():
            raise ValueError('请提供未加密的 PEM 私钥，安装器会以 root 私有权限保存')
        context.load_cert_chain(str(cert_path), str(key_path), password=no_password)
        decoded = ssl._ssl._test_decode_cert(str(cert_path))
        current = time.time()
        if not ssl.cert_time_to_seconds(decoded['notBefore']) <= current < ssl.cert_time_to_seconds(decoded['notAfter']):
            raise ValueError('证书尚未生效或已经过期')
        def covers(name):
            name = name.lower().rstrip('.')
            if name.startswith('*.'):
                return hostname.count('.') == name.count('.') and hostname.endswith(name[1:])
            return name == hostname
        if not any(covers(name) for kind, name in decoded.get('subjectAltName', ()) if kind == 'DNS'):
            raise ValueError('证书 SAN 未包含当前审计域名')
        if cert_path.read_text(encoding='ascii') != cert or key_path.read_text(encoding='ascii') != key:
            raise ValueError('证书文件在检查期间变化，请重试')
        return cert, key
    except (OSError, UnicodeError, ssl.SSLError, KeyError):
        # OpenSSL diagnostics can contain paths; never print certificate material.
        raise ValueError('证书或私钥无法读取、格式无效或不匹配，请检查 PEM 文件') from None


def certificate_text(cert, key, hostname):
    """Validate pasted PEM in an ephemeral private directory, not the active TLS bundle."""
    normalized = []
    for value in (cert, key):
        if not isinstance(value, str) or not 0 < len(value) <= PEM_LIMIT:
            raise ValueError('证书及私钥内容不能为空，且各自不得超过 128 KiB')
        if not value.isascii() or any(ord(c) < 32 and c not in '\t\r\n' for c in value) or '\x7f' in value:
            raise ValueError('请粘贴完整的 ASCII PEM 内容，不能包含其他控制字符')
        value = value.replace('\r\n', '\n').replace('\r', '\n').strip() + '\n'
        if not value.strip() or len(value) > PEM_LIMIT:
            raise ValueError('证书及私钥内容不能为空，且各自不得超过 128 KiB')
        normalized.append(value)
    try:
        with tempfile.TemporaryDirectory(prefix='incus-audits-tls-') as tmp:
            directory = Path(tmp)
            directory.chmod(0o700)
            paths = [directory / name for name in ('origin.crt', 'origin.key')]
            for path, value in zip(paths, normalized):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, 'w', encoding='ascii', newline='\n') as stream:
                    stream.write(value)
            return certificate_files(str(paths[0]), str(paths[1]), hostname)
    except OSError:
        raise ValueError('无法安全校验证书内容，请检查本机临时目录权限和空间') from None


def certificate_bundle(values):
    bundle = values.get('IA_TLS_BUNDLE', '')
    if not re.fullmatch(r'bundle-[a-f0-9]{32}', bundle):
        raise ValueError('回源证书配置无效，请执行 sudo iaudit config')
    return bundle


def summary(values):
    url = public_url(values)
    print('网站及 Agent 配对地址：' + url)
    if mode(values) == 'direct':
        print('放行 TCP 80/443；Caddy 自动签发及续期 HTTPS 证书。')
        return
    origin = port(values['IA_ORIGIN_PORT'])
    print(f'源站只发布 TCP {origin}（HTTPS），不发布 80/443。')
    print(f'Cloudflare：本域名 DNS 指向实际主控并开启橙云代理；防火墙/安全组放行 Cloudflare 到源站 TCP {origin}。')
    print('控制台入口：规则 → 概述 → 创建规则 → 配置规则（不是「源服务器规则」）；名称可填「审计站 HTTPS 回源」，填写以下条件及 SSL 设置后点击部署。')
    match = f'(http.host eq "{values["AUDIT_DOMAIN"]}")'
    print(f'配置规则 (Configuration Rule)：匹配当前主机名 {match}，SSL 设为 Full (strict) / Strict（API ssl="strict"）。')
    print('仅覆盖审计域名的回源加密模式；若其他子域名依赖 Flexible，可保留全局 Flexible，不改其他子域名，无需把原有严格模式降级。')
    rule = f'源站规则 (Origin Rule)：匹配 {match}，Destination port（目标端口）设为 {origin}（IA_ORIGIN_PORT）；保留原 Host 和 SNI。'
    if values.get('IA_PUBLIC_PORT', '443') == '443':
        print(rule)
    else:
        print(f'使用带端口的公开地址；未改写端口时 Cloudflare 将回源到同一端口 {origin}。')
        print('如配置' + rule + ' 不要改为其他端口。')
    print('为本域名开启 Always Use HTTPS；它只将访客 HTTP 重定向到 HTTPS，不等同于加密回源，不能代替上述 SSL 配置规则。')
    print('缓存规则：本域名绕过缓存（至少 /api/v1/*）；Agent 接口避免交互式浏览器验证。')
    print('Origin CA 证书由管理员更新；现有 Agent 若公开地址变化，需在被控重新配置配对。')
    print('本机校验匹配关系、域名及有效期；证书签发信任与 Full (strict) 回源结果需在 Cloudflare 确认。')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe(folder):
    values = read_env(folder)
    url = public_url(values)
    if mode(values) == 'cloudflare':
        bundle = certificate_bundle(values)
        cert_path, key_path = (folder / 'tls' / bundle / name for name in ('origin.crt', 'origin.key'))
        certificate_files(cert_path, key_path, values['AUDIT_DOMAIN'])
        # Pin the configured origin certificate even though browsers do not
        # trust Cloudflare Origin CA. Never disable peer/name verification.
        context = ssl.create_default_context(cafile=str(cert_path))
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        with socket.create_connection(('127.0.0.1', int(port(values['IA_ORIGIN_PORT']))), timeout=8) as raw:
            with context.wrap_socket(raw, server_hostname=values['AUDIT_DOMAIN']) as tls:
                tls.sendall(('GET / HTTP/1.1\r\nHost: ' + url.removeprefix('https://') + '\r\nConnection: close\r\n\r\n').encode('ascii'))
                with tls.makefile('rb') as stream:
                    status = stream.readline(1024)
                if not status.startswith(b'HTTP/1.1 200 '):
                    raise ValueError('本机 HTTPS 回源检查失败')
        print('本机高位端口 HTTPS 与已配置证书：通过')
    opener = urllib.request.build_opener(NoRedirect)
    # Identify this CLI, not the default Python client. This opener is local to
    # the three public checks; never send a browser identity or site metadata.
    opener.addheaders = [('User-Agent', 'Incus-Audits-Probe/1.0')]
    failure = '公网入口尚未通过，请检查 DNS、CDN 回源端口、Full (strict)、缓存及验证规则'
    try:
        try:
            with opener.open(url + '/', timeout=12) as response:
                if response.status != 200 or b'Incus Audits' not in response.read(262144):
                    raise ValueError('公网返回的网页与预期不符')
        except urllib.error.HTTPError as exc:
            # Only match bounded homepage signatures, not API failures.
            # These are diagnostic hints, not proof of which hop failed.
            with exc:
                if (exc.code == 403 and (exc.headers or {}).get('CF-Ray') and
                        exc.read(64) in (b'error code: 1010', b'error code: 1010\n', b'error code: 1010\r\n')):
                    failure = ('公网入口尚未通过：首页 HTTP 403 命中 Cloudflare 1010 客户端标识拦截提示；'
                               '请核查该域名的浏览器完整性检查和安全事件。该结果不能判断源站是否正常。')
                elif exc.code == 400 and HTTP_TO_HTTPS_SIGNATURE in exc.read(4096):
                    failure = ('公网入口尚未通过：首页 HTTP 400 命中 HTTP/HTTPS 协议不匹配签名；'
                               '请检查链路中是否有代理以明文 HTTP 连接 HTTPS 端口，响应不能确定具体出错环节。')
                    if mode(values) == 'cloudflare':
                        failure += ('请核查本域名是否仍以 Flexible 回源：创建配置规则 (Configuration Rule)，'
                                    f'仅匹配 (http.host eq "{values["AUDIT_DOMAIN"]}")，'
                                    'SSL 设 Full (strict) / Strict（API ssl="strict"），'
                                    '保留全局 Flexible，不改其他子域名；源站规则 (Origin Rule) 目标端口应为 '
                                    f'{port(values["IA_ORIGIN_PORT"])}，保留原 Host 和 SNI。'
                                    'Always Use HTTPS 不能代替加密回源。')
            raise
        request = urllib.request.Request(url + '/api/v1/dashboard', headers={'X-Audit': '1', 'Sec-Fetch-Site': 'same-origin'})
        try:
            opener.open(request, timeout=12).close()
        except urllib.error.HTTPError as exc:
            with exc:
                if exc.code != 401:
                    raise ValueError('公网 API 未返回预期认证状态') from None
        else:
            raise ValueError('公网 API 未返回预期认证状态')
        # Reaching JSON validation proves the trusted TLS proxy was accepted.
        # An anonymous 401 alone would also hide a broken proxy credential.
        request = urllib.request.Request(url + '/api/v1/login', data=b'[]',
                                         headers={'Content-Type': 'application/json', 'X-Audit': '1',
                                                  'Origin': url, 'Sec-Fetch-Site': 'same-origin'})
        try:
            opener.open(request, timeout=12).close()
        except urllib.error.HTTPError as exc:
            with exc:
                reply = json.loads(exc.read(4096)) if exc.code == 400 else None
            if not isinstance(reply, dict) or reply.get('error') != PARAMETER_ERROR:
                raise ValueError('公网 API 代理链检查失败') from None
        else:
            raise ValueError('公网 API 代理链检查失败')
    except (OSError, ValueError):
        raise ValueError(failure) from None
    print('公网 HTTPS、页面、API 代理链与未登录认证：通过')


def main():
    action, folder = sys.argv[1], Path(sys.argv[2])
    try:
        if action == 'compose-file':
            print(compose_file(folder))
        elif action == 'summary':
            summary(read_env(folder))
        elif action == 'probe':
            probe(folder)
        else:
            raise ValueError('未知网络配置操作')
    except ValueError as exc:
        if action == 'probe':
            raise SystemExit(str(exc)) from None
        raise
    except (OSError, KeyError):
        if action == 'probe':
            raise SystemExit('入口诊断未通过；请检查证书有效期、源站监听和 Cloudflare 配置。') from None
        raise


if __name__ == '__main__':
    main()
