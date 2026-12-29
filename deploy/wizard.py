"""First-run controller settings. Local files only, no request or shell interpolation."""
from getpass import getpass
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
from urllib.parse import urlsplit


def domain(value):
    value = value.strip().lower().rstrip('.')
    labels = value.split('.')
    if (len(value) > 253 or len(labels) < 2 or labels[-1].isdigit() or
            not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels)):
        raise ValueError('请输入完整域名，不含协议、端口和路径')
    return value


def https(value):
    url = urlsplit(value)
    if url.scheme != 'https' or not url.hostname or url.username or url.query or url.fragment:
        raise ValueError('请使用 HTTPS 地址，不含账户、查询参数及锚点')
    return value.rstrip('/')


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


def configure(folder):
    env = folder / 'compose.env'
    file = folder / 'config.json'
    settings = json.loads(file.read_text(encoding='utf8')) if file.exists() else {}
    values = dict(line.split('=',1) for line in env.read_text().splitlines()) if env.exists() else {}
    print('主控设置 · 请先将域名的 A/AAAA 解析指向此机器，放行 TCP 80 和 443。')
    values['AUDIT_DOMAIN'] = ask('审计域名（例如 audit.example.com）', domain, current=values.get('AUDIT_DOMAIN'))
    values.setdefault('PG_ROOT_PASSWORD',secrets.token_hex(32))
    values.setdefault('PG_APP_PASSWORD',secrets.token_hex(32))
    while True:
        old = settings.get('ADMIN_PASSWORD')
        password = ask('管理员密码（至少 16 位）', hidden=True, current=old)
        if len(password) >= 16 and (password == old or password == getpass('再次输入管理员密码: ')):
            settings['ADMIN_PASSWORD'] = password
            break
        print('两次输入不一致或长度不足，请重新设置')
    groups = [
        ('WebDAV', [('DAV_URL', '已存在的 WebDAV 目录', https), ('DAV_USER','用户名',str), ('DAV_PASSWORD','密码',str)]),
        ('AI', [('AI_BASE_URL','模型 Base URL（含 /v1）',https), ('AI_MODEL','模型名称',str), ('AI_API_KEY','API Key',str)]),
        ('Telegram', [('TG_USER_ID','私聊用户数字 ID',user_id), ('TG_TOKEN','Bot Token',str)])]
    for label, fields in groups:
        choice = input(f'配置 {label}？[y 设置 / d 禁用 / 回车跳过或保留] ').strip().lower()
        if choice == 'd':
            for key, _, _ in fields:
                settings.pop(key,None)
        if choice == 'y':
            for key, prompt, check in fields:
                settings[key] = ask(prompt,check,key.endswith(('PASSWORD','TOKEN','KEY')),settings.get(key))
    save(env,''.join(f'{k}={v}\n' for k,v in values.items()))
    save(file,json.dumps(settings),10001)


def user_id(value):
    if not re.fullmatch('[1-9][0-9]{0,15}',value) or int(value) > 2**53:
        raise ValueError('请输入有效的用户 ID')
    return value


if __name__ == '__main__':
    configure(Path(sys.argv[1]))
