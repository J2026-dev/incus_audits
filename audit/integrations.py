"""File-backed integration credentials shared by the wizard and API, outside DB dumps."""
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from urllib.parse import urlsplit

# The last key of each group is write-only.
FIELDS = {'ai': ('AI_BASE_URL', 'AI_MODEL', 'AI_API_KEY'),
          'tg': ('TG_USER_ID', 'TG_TOKEN'),
          'dav': ('DAV_URL', 'DAV_USER', 'DAV_PASSWORD')}
AI_OPTIONS = ('AI_ENABLED', 'AI_SYSTEM_PROMPT', 'AI_TIMEOUT_SECONDS', 'AI_STREAM')
TG_OPTIONS = ('TG_TONE',)
PROMPT_LIMIT = 2000
KEYS = frozenset(key for group in FIELDS.values() for key in group) | frozenset(AI_OPTIONS + TG_OPTIONS)
NAMES = {'ai': 'AI', 'tg': 'Telegram', 'dav': 'WebDAV'}
MAX_SETTINGS_BYTES = 128 * 1024


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate integration settings fields')
    return result


def load(path, fallback):
    source = fallback
    if path:
        path = Path(path)
        try:
            info = path.lstat()
        except FileNotFoundError:
            pass  # The first install or older layout may use the legacy fallback.
        else:
            # Reject dangling links as well as links to existing files. O_NOFOLLOW
            # closes the check/open race on POSIX; the identity check also avoids
            # reading a different file after an unexpected concurrent rename.
            if not stat.S_ISREG(info.st_mode):
                raise ValueError('Integration settings must be a regular file')
            flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
            with os.fdopen(os.open(path, flags), 'rb') as file:
                opened = os.fstat(file.fileno())
                if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
                    raise ValueError('Integration settings file changed while opening')
                raw = file.read(MAX_SETTINGS_BYTES + 1)
            if len(raw) > MAX_SETTINGS_BYTES:
                raise ValueError('Integration settings file is too large')
            source = json.loads(raw.decode('utf8'), object_pairs_hook=_unique_fields)
            if not isinstance(source, dict):
                raise ValueError('Invalid integration settings object')
    return {k: source[k] for k in KEYS if k in source}


def save(path, values):
    if not path:
        raise ValueError('未设置独立配置目录，请升级主控')
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('Integration settings must be a regular file')
    content = json.dumps({k: values[k] for k in KEYS if k in values})
    if len(content.encode('utf8')) > MAX_SETTINGS_BYTES:
        raise ValueError('Integration settings file is too large')
    f = tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False, encoding='utf8')
    try:
        with f:
            if hasattr(os, 'fchmod'):
                os.fchmod(f.fileno(), 0o600)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def ai_enabled(values):
    if 'AI_ENABLED' in values:
        flag = values['AI_ENABLED']
        return flag is True or isinstance(flag, str) and flag.lower() in ('true', '1', 'yes', 'on')
    return all(values.get(key) for key in FIELDS['ai'])


def _valid_ai_timeout(value):
    return type(value) is int and 15 <= value <= 300


def ai_timeout(values):
    """Chat network I/O timeout in seconds; tolerate missing or invalid saved settings."""
    value = values.get('AI_TIMEOUT_SECONDS')
    return value if _valid_ai_timeout(value) else 90


def ai_ready(values):
    return ai_enabled(values) and all(values.get(key) for key in FIELDS['ai'])


def group_keys(group):
    return FIELDS[group] + (AI_OPTIONS if group == 'ai' else TG_OPTIONS if group == 'tg' else ())


def public(values):
    def visible(key):
        value = values.get(key, '')
        if not isinstance(value, str):
            return ''
        if key in ('AI_BASE_URL', 'DAV_URL') and value:
            try:
                https(value)
            except ValueError:
                # A manually supplied or legacy URL may contain credentials in
                # userinfo/query/fragment; do not echo an invalid URL to the UI.
                return ''
        return value

    result = {group: {k: visible(k) for k in keys[:-1]} | {'has_secret': bool(values.get(keys[-1]))}
              for group, keys in FIELDS.items()}
    result['ai'].update(AI_ENABLED=ai_enabled(values), AI_SYSTEM_PROMPT=visible('AI_SYSTEM_PROMPT'),
                        AI_TIMEOUT_SECONDS=ai_timeout(values), AI_STREAM=values.get('AI_STREAM') is True)
    result['tg']['TG_TONE'] = 'plain' if values.get('TG_TONE') == 'plain' else 'cat'
    return result


def https(value):
    """Strict, unambiguous HTTPS URL syntax; private HTTPS services are supported.

    This is not an SSRF/DNS allowlist. The outbound connection must still verify
    the destination certificate and must not follow redirects with credentials.
    """
    try:
        if (not isinstance(value, str) or not value.isascii() or
                not all(' ' < c < '\x7f' for c in value) or
                any(c in value for c in ('?', '#', '\\'))):
            raise ValueError
        url = urlsplit(value)
        if (url.scheme != 'https' or not url.hostname or url.port == 0 or
                not re.fullmatch(r'(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:.]+\])(?::[0-9]+)?', url.netloc) or
                url.path.startswith('//')):
            raise ValueError
        host = url.hostname
        if url.netloc.startswith('['):
            ipaddress.IPv6Address(host)
        else:
            labels = host.rstrip('.').split('.')
            if (len(host.rstrip('.')) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                                       for label in labels) or host.endswith('..')):
                raise ValueError
            # Reject alternate integer, octal, hex and abbreviated IPv4 where
            # URL parsers and the OS resolver may disagree on the destination.
            if all(re.fullmatch(r'(?:[0-9]+|0x[0-9a-f]+)', label) for label in labels):
                ipaddress.IPv4Address(host)
        return value.rstrip('/')
    except ValueError:
        pass
    raise ValueError('请使用 HTTPS 地址，不含账户、查询参数及锚点，中文路径请用 URL 编码')


def user_id(value):
    if not re.fullmatch('[1-9][0-9]{0,15}', value) or int(value) > 2**53:
        raise ValueError('请输入有效的 Telegram 私聊数字 ID')
    return value


def ai_proposed(current, fields, action):
    """Validate a draft without ever reusing a secret at another base URL."""
    flag = fields.get('AI_ENABLED', True)
    if type(flag) is not bool:
        raise ValueError('AI 启用状态无效')
    required = action != 'save' or flag
    result = {}
    for key in FIELDS['ai']:
        # A save containing just the switch preserves the existing non-secret fields.
        value = fields.get(key, current.get(key, '') if action == 'save' and key != 'AI_API_KEY' else '')
        if not isinstance(value, str) or len(value) > 2048 or (value and not value.isprintable()):
            raise ValueError('请检查字段长度及特殊字符')
        result[key] = value.strip()
    base = result['AI_BASE_URL']
    if base:
        base = result['AI_BASE_URL'] = https(base)
    previous = current.get('AI_BASE_URL') or ''
    try:
        same = bool(base) and base == https(previous)
    except ValueError:
        same = False
    key = result['AI_API_KEY']
    if not key and same:
        key = current.get('AI_API_KEY') or ''
    if not isinstance(key, str) or len(key) > 2048 or not key.isascii() or (key and not key.isprintable()):
        raise ValueError('请检查 API Key')
    if key and not base:
        raise ValueError('请填写 API Key 对应的 HTTPS 地址')
    if required and (not base or not key):
        raise ValueError('请填写 HTTPS 地址及密钥；更改地址时须重新输入密钥')
    if required and action != 'models' and not result['AI_MODEL']:
        raise ValueError('请填写模型名称')
    result['AI_API_KEY'] = key
    if action in ('save', 'test'):
        timeout = fields.get('AI_TIMEOUT_SECONDS', ai_timeout(current))
        if not _valid_ai_timeout(timeout):
            raise ValueError('AI 网络读写超时须为 15–300 秒的整数')
        stream = fields.get('AI_STREAM', current.get('AI_STREAM') is True)
        if type(stream) is not bool:
            raise ValueError('AI 流式接收选项须为布尔值')
        result.update(AI_TIMEOUT_SECONDS=timeout, AI_STREAM=stream)
    if action == 'save':
        prompt = fields.get('AI_SYSTEM_PROMPT', current.get('AI_SYSTEM_PROMPT', ''))
        if (not isinstance(prompt, str) or len(prompt) > PROMPT_LIMIT or
                any(not c.isprintable() and c not in '\n\r\t' for c in prompt)):
            raise ValueError('请检查自定义系统提示词（最多 2000 字符）')
        result.update(AI_ENABLED=flag, AI_SYSTEM_PROMPT=prompt.strip())
    return result


def proposed(current, group, fields, action='save'):
    keys = FIELDS[group]
    if not isinstance(fields, dict) or set(fields) - set(group_keys(group)):
        raise ValueError('服务配置字段无效')
    if group == 'ai':
        return ai_proposed(current, fields, action)
    result = {}
    for key in keys:
        value = fields.get(key, '')
        if not isinstance(value, str) or len(value) > 2048 or not value.isprintable():
            raise ValueError('请检查字段长度及特殊字符')
        if key != 'DAV_PASSWORD':
            value = value.strip()
        if key == keys[-1] and not value:
            # Never send an existing credential to a newly supplied destination.
            if any(result[k] != current.get(k) for k in keys[:-1]):
                raise ValueError('首次设置或更改服务地址、账户时，请重新输入密钥或密码')
            value = current.get(key)
        if not isinstance(value, str) or not value or len(value) > 2048 or not value.isprintable():
            raise ValueError('请填写完整的服务配置')
        if key in ('AI_BASE_URL', 'DAV_URL'):
            value = https(value)
        elif key == 'TG_USER_ID':
            user_id(value)
        elif key == 'TG_TOKEN' and not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]+', value):
            raise ValueError('请填写 BotFather 提供的完整 Bot Token')
        elif key == 'DAV_USER' and ':' in value:
            raise ValueError('WebDAV 用户名不能包含冒号')
        result[key] = value
    if group == 'tg':
        tone = fields.get('TG_TONE', current.get('TG_TONE', 'cat'))
        if tone not in ('cat', 'plain'):
            raise ValueError('Telegram 提醒风格无效')
        result['TG_TONE'] = tone
    return result
