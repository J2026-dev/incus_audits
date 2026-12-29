"""First-run controller settings. Local files only, no request or shell interpolation."""
from getpass import getpass
from audit import auth
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
from audit import integrations
from audit.integrations import https, user_id


def domain(value):
    value = value.strip().lower().rstrip('.')
    labels = value.split('.')
    if (len(value) > 253 or len(labels) < 2 or labels[-1].isdigit() or
            not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels)):
        raise ValueError('请输入完整域名，不含协议、端口和路径')
    return value


def ask(label, validate=str, hidden=False, current=None):
    while True:
        prompt = label + (' [回车保留]' if current else '') + ': '
        value = getpass(prompt) if hidden else input(prompt).strip()
        if not value and current:
            return current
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


def set_password(settings, keep=False):
    old = settings.get('ADMIN_PASSWORD_HASH')
    if keep and not old and settings.get('ADMIN_PASSWORD'):
        old = auth.encode(settings['ADMIN_PASSWORD'])
    retain = keep and auth.valid(old)
    hint = '回车保留原密码' if retain else '回车随机生成 16 位密码'
    while True:
        password = getpass(f'管理员密码（16–256 位）[{hint}]: ')
        if not password:
            settings['ADMIN_PASSWORD_HASH'] = old if retain else auth.encode(generate_password())
            break
        if 16 <= len(password) <= 256 and password == getpass('再次输入管理员密码: '):
            settings['ADMIN_PASSWORD_HASH'] = auth.encode(password)
            break
        print('两次输入不一致或长度不符，请重新设置')
    settings.pop('ADMIN_PASSWORD', None)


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
    path = folder / 'config.json'
    settings = json.loads(path.read_text(encoding='utf8'))
    if migrate:
        ensure_proxy_token(folder)
        if integrations.KEYS.intersection(settings) and (folder / 'integrations').is_dir():
            settings.update(integrations.load(folder / 'integrations' / 'settings.json', settings))
            split_settings(folder, settings)
            save(path, json.dumps(settings), 10001)
        if 'ADMIN_PASSWORD' not in settings:
            return
        password = settings.pop('ADMIN_PASSWORD')
        if len(password) < 16:
            raise SystemExit('请先设置至少 16 位的管理员密码。')
        settings['ADMIN_PASSWORD_HASH'] = auth.encode(password)
    else:
        set_password(settings)
    save(path, json.dumps(settings), 10001)


def configure(folder):
    env = folder / 'compose.env'
    file = folder / 'config.json'
    settings = json.loads(file.read_text(encoding='utf8')) if file.exists() else {}
    settings.update(integrations.load(folder / 'integrations' / 'settings.json', settings))
    values = dict(line.split('=',1) for line in env.read_text().splitlines()) if env.exists() else {}
    print('主控设置 · 请先将域名的 A/AAAA 解析指向此机器，放行 TCP 80 和 443。')
    values['AUDIT_DOMAIN'] = ask('审计域名（例如 audit.example.com）', domain, current=values.get('AUDIT_DOMAIN'))
    values.setdefault('PG_ROOT_PASSWORD',secrets.token_hex(32))
    values.setdefault('PG_APP_PASSWORD',secrets.token_hex(32))
    proxy_token(values)
    set_password(settings, keep=True)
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
    save(env,''.join(f'{k}={v}\n' for k,v in values.items()))
    split_settings(folder, settings)
    save(file,json.dumps(settings),10001)


if __name__ == '__main__':
    folder = Path(sys.argv[1])
    if len(sys.argv) == 2:
        configure(folder)
    elif sys.argv[2] in ('passwd', 'migrate'):
        update_password(folder, sys.argv[2] == 'migrate')
    else:
        raise SystemExit('Unknown operation')
