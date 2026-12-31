"""First-run controller settings. Local files only, no request or shell interpolation."""
from contextlib import contextmanager
from getpass import GetPassWarning, getpass
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import warnings
from audit import administrators, auth, integrations
from audit.integrations import https, user_id
from deploy import network


def domain(value):
    value = value.strip().lower().rstrip('.')
    labels = value.split('.')
    if (len(value) > 253 or len(labels) < 2 or labels[-1].isdigit() or
            not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels)):
        raise ValueError('请输入完整域名，不含协议、端口和路径')
    return value


def ask(label, validate=str, hidden=False, current=None, *, default=None):
    hint = ' [回车保留]' if current else f' [默认 {default}]' if default is not None else ''
    while True:
        prompt = label + hint + ': '
        value = getpass(prompt) if hidden else input(prompt).strip()
        if not value and current:
            return current
        if not value and default is not None:
            return validate(default)
        if value:
            try:
                return validate(value)
            except ValueError as e:
                print(e)


def save(path, content, owner=0):
    with tempfile.NamedTemporaryFile('w', encoding='utf8', dir=path.parent, delete=False) as tmp:
        tmp.write(content)
        os.fchmod(tmp.fileno(), 0o400 if owner else 0o600)
        os.fchown(tmp.fileno(), owner, owner)
    os.replace(tmp.name, path)


def generate_password():
    # Keep the password out of redirected installation output and logs.
    try:
        with open('/dev/tty', 'w', encoding='utf8') as tty:
            password = secrets.token_urlsafe(12)  # 96 random bits, 16 characters
            print(f'随机管理员密码（仅显示一次）：{password}', file=tty, flush=True)
            getpass('请保存到密码管理器，保存后按回车继续：', stream=tty)
            return password
    except (OSError, EOFError):
        raise SystemExit('无法在交互终端确认随机密码，未修改配置。请在终端重试。') from None


def prompt_password():
    # getpass can fall back to echoing input without a tty. Never allow that.
    with warnings.catch_warnings():
        warnings.simplefilter('error', GetPassWarning)
        try:
            while True:
                password = getpass('管理员密码（16–1024 字符）[回车随机生成 16 位密码]: ')
                if not password:
                    return generate_password()
                if (16 <= len(password) <= 1024 and not any(c in password for c in '\r\n\0') and
                        password == getpass('再次输入管理员密码: ')):
                    return password
                print('两次输入不一致或长度不符，请重新设置')
        except (GetPassWarning, EOFError, OSError):
            raise SystemExit('无法在无回显的交互终端读取密码，请在终端重试。') from None


def reset_password(folder, username=administrators.DEFAULT_USERNAME):
    try:
        username = administrators.username(username)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    # Execute in the existing API container. The password is never put in
    # argv, the environment, a Compose file, or the legacy bootstrap config.
    command = network.compose_args(folder) + [
        'exec', '--user', '0', '-T', 'api', 'python', '/app/controller.py', '--reset-admin-password', username]
    password = prompt_password()
    try:
        subprocess.run(command, input=(password + '\n').encode('utf8'), check=True)
    except (OSError, subprocess.CalledProcessError):
        raise SystemExit('重置失败，请检查主控 API 容器是否正在运行及用户名是否正确。') from None


def migrate_plaintext(settings):
    if 'ADMIN_PASSWORD' not in settings:
        return False
    password = settings.pop('ADMIN_PASSWORD')
    if len(password) < 16:
        raise SystemExit('请先设置至少 16 位的管理员密码。')
    # The plaintext configuration predates named accounts.
    settings['ADMIN_USERNAME'] = administrators.DEFAULT_USERNAME
    settings['ADMIN_PASSWORD_HASH'] = auth.encode(password)
    return True


def split_settings(folder, settings):
    target = folder / 'integrations' / 'settings.json'
    if target.parent.is_dir():
        separate = {k: settings.pop(k) for k in integrations.KEYS if k in settings}
        save(target, json.dumps(separate), 10001)


def proxy_token(values):
    token = values.setdefault('IA_PROXY_TOKEN', secrets.token_hex(32))
    if not re.fullmatch(r'[0-9a-f]{64}', token):
        raise SystemExit('反向代理内部凭据格式无效，请检查主控 compose.env。')


def ensure_proxy_token(folder):
    path = folder / 'compose.env'
    if not path.is_file():
        return  # Broken/incomplete installation will fail the required Compose variable check.
    values = dict(line.split('=', 1) for line in path.read_text(encoding='utf8').splitlines())
    had_token = 'IA_PROXY_TOKEN' in values
    proxy_token(values)
    if not had_token:
        save(path, ''.join(f'{k}={v}\n' for k, v in values.items()), 0)


def update_password(folder, migrate=False):
    if not migrate:
        return reset_password(folder)
    path = folder / 'config.json'
    settings = json.loads(path.read_text(encoding='utf8'))
    migrated = migrate_plaintext(settings)
    ensure_proxy_token(folder)
    if integrations.KEYS.intersection(settings) and (folder / 'integrations').is_dir():
        settings.update(integrations.load(folder / 'integrations' / 'settings.json', settings))
        split_settings(folder, settings)
        migrated = True
    if migrated:
        save(path, json.dumps(settings), 10001)


def _pem_block(stream):
    """Read a bounded multiline paste; a dot on its own line ends one PEM field."""
    lines, size = [], 0
    while True:
        line = stream.readline(network.PEM_LIMIT + 1)
        if not line:
            raise EOFError
        if line.strip() == '.':
            return ''.join(lines)
        size += len(line)
        if size > network.PEM_LIMIT:
            # Abort the session instead of interpreting the remaining paste as menu input.
            raise SystemExit('粘贴内容超过 128 KiB，已取消，未修改配置。请重新运行向导。')
        lines.append(line)


@contextmanager
def _paste_signals():
    """Treat catchable termination/suspend signals as cancellation, restoring the TTY first."""
    handlers = {}
    def cancel(signum, frame):
        raise KeyboardInterrupt
    try:
        for name in ('SIGINT', 'SIGTERM', 'SIGHUP', 'SIGQUIT', 'SIGTSTP'):
            sig = getattr(signal, name, None)
            if sig is not None:
                handlers[sig] = signal.signal(sig, cancel)
        yield
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


def paste_certificates():
    """Read both PEM fields from one no-echo TTY session; never fall back to stdin."""
    try:
        import termios  # Linux installer; no insecure non-TTY/Windows fallback.
        with (open('/dev/tty', 'r', encoding='utf8') as source,
              open('/dev/tty', 'w', encoding='utf8') as terminal, _paste_signals()):
            if not source.isatty() or not terminal.isatty():
                raise OSError
            fd = source.fileno()
            try:
                original = termios.tcgetattr(fd)
                hidden = original[:]
                hidden[3] = (hidden[3] | termios.ICANON | termios.ISIG) & ~(termios.ECHO | termios.ECHONL)
                try:
                    termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
                    blocks = []
                    for label in ('证书（可包含完整证书链）', '未加密私钥'):
                        print(f'请粘贴完整 PEM {label}（含 BEGIN / END 行，输入不回显）。', file=terminal)
                        print('粘贴后另起一行输入英文句点 . 并回车；Ctrl+C 取消整个配置。',
                              file=terminal, flush=True)
                        blocks.append(_pem_block(source))
                        print('已接收。', file=terminal, flush=True)
                    return tuple(blocks)
                finally:
                    # Restore on success and cancellation. Flush input already queued;
                    # this cannot erase input sent by the terminal after restoration.
                    termios.tcsetattr(fd, termios.TCSAFLUSH, original)
            except termios.error:
                raise OSError from None
    except (ImportError, OSError, UnicodeError, EOFError, KeyboardInterrupt, ValueError):
        raise SystemExit('粘贴已取消或无法使用无回显终端，未修改配置。请在终端重试，或选择从文件导入。') from None


def ingress(folder, values):
    previous_public_port = values.get('IA_PUBLIC_PORT', '443')
    print('网站入口：1 直接访问（80/443，自动 HTTPS） / 2 Cloudflare CDN（自定义高位 HTTPS 回源）')
    def choice(value):
        if value not in ('1', '2'):
            raise ValueError('请选择 1 或 2')
        return value
    selected = ask('选择入口', choice, default='2' if network.mode(values) == 'cloudflare' else '1')
    values['IA_WEB_MODE'] = 'direct' if selected == '1' else 'cloudflare'
    values['IA_PUBLIC_PORT'] = '443'
    if selected == '1':
        return None
    values['IA_ORIGIN_PORT'] = ask('源站 HTTPS 端口（只发布此端口）', network.port,
                                    default=values.get('IA_ORIGIN_PORT', '8443'))
    print('对外地址：1 标准 HTTPS 地址（自行设置 Origin Rule 回源端口） / 2 地址带端口（需为 Cloudflare 支持的 HTTPS 端口）')
    route = ask('选择对外访问方式', choice, default='1' if previous_public_port == '443' else '2')
    if route == '2':
        def supported(value):
            value = network.port(value)
            if int(value) not in network.CF_HTTPS_PORTS:
                raise ValueError('带端口访问仅支持 2053 / 2083 / 2087 / 2096 / 8443')
            return value
        values['IA_ORIGIN_PORT'] = ask('Cloudflare 对外及回源 HTTPS 端口', supported,
                                        default=values['IA_ORIGIN_PORT'] if int(values['IA_ORIGIN_PORT']) in network.CF_HTTPS_PORTS else '8443')
        values['IA_PUBLIC_PORT'] = values['IA_ORIGIN_PORT']
    print('在 Cloudflare → SSL/TLS → Origin Server 创建覆盖审计域名的 Origin CA 证书。')
    print('若其他子站需要 Flexible，可保留全站设置；仅为本审计域名创建「配置规则」，将 SSL 设为 Full (strict)。')
    print('「配置规则」决定 HTTPS 加密回源；「源服务器规则」决定回源目标端口，二者不能相互替代。完成安装后显示具体配置指引。')
    print('可直接粘贴 PEM 证书和未加密私钥，或从本机文件导入；也可使用其他受信任 CA 证书。证书由管理员更新。')
    print(f'校验通过并完成向导后自动保存到 {folder / "tls"}，无需手工创建证书文件。')
    current = None
    if values.get('IA_TLS_BUNDLE'):
        bundle = network.certificate_bundle(values)
        current = folder / 'tls' / bundle
    while True:
        print('证书来源：1 直接粘贴（不回显） / 2 从文件导入' + (' / 3 保留已有证书' if current else ''))
        def source_choice(value):
            if value not in (('1', '2', '3') if current else ('1', '2')):
                raise ValueError('请选择有效的证书来源编号')
            return value
        source = ask('选择证书来源', source_choice, default='3' if current else '1')
        try:
            if source == '1':
                return network.certificate_text(*paste_certificates(), values['AUDIT_DOMAIN'])
            if source == '3':
                return network.certificate_files(str(current / 'origin.crt'), str(current / 'origin.key'), values['AUDIT_DOMAIN'])
            cert_path = ask('本机 PEM 证书路径', current=str(current / 'origin.crt') if current else None)
            key_path = ask('本机 PEM 私钥路径', current=str(current / 'origin.key') if current else None)
            return network.certificate_files(cert_path, key_path, values['AUDIT_DOMAIN'])
        except ValueError as exc:
            print(exc)


def configure(folder):
    env = folder / 'compose.env'
    file = folder / 'config.json'
    existing = file.exists()
    settings = json.loads(file.read_text(encoding='utf8')) if existing else {}
    settings.update(integrations.load(folder / 'integrations' / 'settings.json', settings))
    values = network.read_env(folder)
    previous = dict(values) if (folder / 'mode').exists() else None
    print('主控设置 · 先选择域名和网站入口，再按提示准备 DNS、端口和证书。')
    values['AUDIT_DOMAIN'] = ask('审计域名（例如 audit.example.com）', domain, current=values.get('AUDIT_DOMAIN'))
    certificates = ingress(folder, values)
    network.check_ports(values, previous)
    values.setdefault('PG_ROOT_PASSWORD',secrets.token_hex(32))
    values.setdefault('PG_APP_PASSWORD',secrets.token_hex(32))
    proxy_token(values)
    if existing:
        migrate_plaintext(settings)
        settings.setdefault('ADMIN_USERNAME', administrators.DEFAULT_USERNAME)
    else:
        settings['ADMIN_USERNAME'] = ask('首个管理员用户名', administrators.username,
                                         default=administrators.DEFAULT_USERNAME)
    if not auth.valid(settings.get('ADMIN_PASSWORD_HASH')):
        settings['ADMIN_PASSWORD_HASH'] = auth.encode(prompt_password())
    groups = [
        ('WebDAV', [('DAV_URL', '已存在的 WebDAV 目录', https), ('DAV_USER','用户名',str), ('DAV_PASSWORD','密码',str)]),
        ('AI', [('AI_BASE_URL','模型 Base URL（含 /v1）',https), ('AI_MODEL','模型名称',str), ('AI_API_KEY','API Key',str)]),
        ('Telegram', [('TG_USER_ID','私聊用户数字 ID',user_id), ('TG_TOKEN','Bot Token',str)])]
    for label, fields in groups:
        choice = input(f'配置 {label}？[y 设置 / d 禁用 / 回车跳过或保留] ').strip().lower()
        if choice == 'd':
            for key, _, _ in fields:
                settings.pop(key,None)
            if label == 'AI':
                for key in integrations.AI_OPTIONS:
                    settings.pop(key, None)
        if choice == 'y':
            for key, prompt, check in fields:
                settings[key] = ask(prompt,check,key.endswith(('PASSWORD','TOKEN','KEY')),settings.get(key))
            if label == 'AI':
                settings['AI_ENABLED'] = True
    if certificates:
        tls = folder / 'tls'
        if tls.is_symlink():
            raise SystemExit('回源证书目录不能是符号链接')
        tls.mkdir(mode=0o700, exist_ok=True)
        tls.chmod(0o700)
        old = tls / network.certificate_bundle(values) if values.get('IA_TLS_BUNDLE') else None
        unchanged = (old and all((old / name).is_file() and (old / name).read_text(encoding='utf8') == body
                                for name, body in zip(('origin.crt', 'origin.key'), certificates)))
        if not unchanged:
            bundle = 'bundle-' + secrets.token_hex(16)
            directory = tls / bundle
            directory.mkdir(mode=0o700)
            save(directory / 'origin.crt', certificates[0])
            save(directory / 'origin.key', certificates[1])
            values['IA_TLS_BUNDLE'] = bundle
    save(env,''.join(f'{k}={v}\n' for k,v in values.items()))
    split_settings(folder, settings)
    save(file,json.dumps(settings),10001)
    if certificates:
        print(f'回源证书已保存到 {folder / "tls" / network.certificate_bundle(values)}（目录 0700，文件 0600）。')
    network.summary(values)


if __name__ == '__main__':
    folder = Path(sys.argv[1])
    if len(sys.argv) == 2:
        configure(folder)
    elif len(sys.argv) == 3 and sys.argv[2] == 'migrate':
        update_password(folder, migrate=True)
    elif len(sys.argv) in (3, 4) and sys.argv[2] == 'passwd':
        reset_password(folder, *sys.argv[3:])
    else:
        raise SystemExit('Unknown operation')
