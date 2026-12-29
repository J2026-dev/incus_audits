"""File-backed integration credentials shared by the wizard and API, outside DB dumps."""
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import urlsplit

# The last key of each group is write-only.
FIELDS = {'ai': ('AI_BASE_URL', 'AI_MODEL', 'AI_API_KEY'),
          'tg': ('TG_USER_ID', 'TG_TOKEN'),
          'dav': ('DAV_URL', 'DAV_USER', 'DAV_PASSWORD')}
AI_OPTIONS = ('AI_ENABLED', 'AI_SYSTEM_PROMPT')
PROMPT_LIMIT = 2000
KEYS = frozenset(key for group in FIELDS.values() for key in group) | frozenset(AI_OPTIONS)
NAMES = {'ai': 'AI', 'tg': 'Telegram', 'dav': 'WebDAV'}


def load(path, fallback):
    source = fallback
    if path and Path(path).exists():
        if Path(path).is_symlink():
            raise ValueError('配置文件不能是符号链接')
        source = json.loads(Path(path).read_text(encoding='utf8'))
    return {k: source[k] for k in KEYS if k in source}


def save(path, values):
    if not path:
        raise ValueError('未设置独立配置目录，请升级主控')
    f = tempfile.NamedTemporaryFile('w', dir=Path(path).parent, delete=False, encoding='utf8')
    try:
        with f:
            json.dump({k: values[k] for k in KEYS if k in values}, f)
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


def ai_ready(values):
    return ai_enabled(values) and all(values.get(key) for key in FIELDS['ai'])


def group_keys(group):
    return FIELDS[group] + (AI_OPTIONS if group == 'ai' else ())


def public(values):
    result = {group: {k: values.get(k, '') for k in keys[:-1]} | {'has_secret': bool(values.get(keys[-1]))}
            for group, keys in FIELDS.items()}
    result['ai'].update(AI_ENABLED=ai_enabled(values), AI_SYSTEM_PROMPT=values.get('AI_SYSTEM_PROMPT', ''))
    return result


def https(value):
    try:
        url = urlsplit(value)
        if (url.scheme == 'https' and url.hostname and url.username is None and not url.query and
                not url.fragment and '?' not in value and '#' not in value and url.port != 0 and
                '\\' not in value and value.isascii() and
                all(' ' < c < '\x7f' for c in value)):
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
    if not isinstance(key, str) or not key.isascii() or (key and not key.isprintable()):
        raise ValueError('请检查 API Key')
    if key and not base:
        raise ValueError('请填写 API Key 对应的 HTTPS 地址')
    if required and (not base or not key):
        raise ValueError('请填写 HTTPS 地址及密钥；更改地址时须重新输入密钥')
    if required and action != 'models' and not result['AI_MODEL']:
        raise ValueError('请填写模型名称')
    result['AI_API_KEY'] = key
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
        if not value:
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
    return result
