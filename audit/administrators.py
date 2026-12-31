"""Persistent UI administrators. Mutations run in a database write transaction."""
import json
import re
import secrets

from . import auth

DEFAULT_USERNAME = 'incus'
PERMISSIONS = {
    'nodes': '节点与实例设置',
    'alerts': '确认告警',
    'audit': 'AI 审计与进程证据',
    'control': '封禁、解封与自动封禁策略',
    'backup': '主控与容器备份',
    'data': '数据库盘点与历史清理',
    'settings': '系统设置',
}
SCHEMA = '''
CREATE TABLE IF NOT EXISTS administrators(
    id TEXT PRIMARY KEY NOT NULL, username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL, revision TEXT NOT NULL,
    superuser INTEGER NOT NULL CHECK(superuser IN (0,1)), permissions TEXT NOT NULL
);
'''
# Use the same password-verification work whether or not a username exists.
DUMMY_HASH = 'pbkdf2-sha256$600000$' + '0' * 32 + '$' + '0' * 64


class Forbidden(Exception):
    pass


def username(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,31}', value.strip()):
        raise ValueError('用户名须为 1–32 个英文字母、数字、下划线、连字符或点，且以字母或数字开头')
    return value.strip().lower()


def password_hash(value):
    if not isinstance(value, str) or not 16 <= len(value) <= 1024:
        raise ValueError('密码长度须为 16–1024 个字符')
    if any(c in value for c in '\r\n\0'):
        raise ValueError('密码不能包含换行或空字符')
    return auth.encode(value)


def _insert(db, name, encoded, full, permissions):
    db.execute('INSERT INTO administrators(id,username,password_hash,revision,superuser,permissions) VALUES(?,?,?,?,?,?)',
               (secrets.token_hex(16), name, encoded, secrets.token_hex(16), int(full), json.dumps(permissions)))


def bootstrap(db, config, password):
    # No ordinary operation can empty the table. The legacy credential is used
    # only if this is a fresh database (including first upgrade of an old DB).
    if db.execute('SELECT 1 FROM administrators LIMIT 1').fetchone():
        return
    encoded = config.get('ADMIN_PASSWORD_HASH')
    if not encoded:
        encoded = auth.encode(password) if password else None
    if not auth.valid(encoded):
        raise ValueError('Missing or invalid initial administrator password hash')
    _insert(db, username(config.get('ADMIN_USERNAME', DEFAULT_USERNAME)), encoded, True, [])


def account(db, name):
    return db.execute('SELECT * FROM administrators WHERE username=?', (name,)).fetchone()


def current(db, ident, revision):
    return db.execute('SELECT username,superuser,permissions FROM administrators WHERE id=? AND revision=?',
                      (ident, revision)).fetchone()


def public(row, *, effective=False):
    full = bool(row['superuser'])
    configured = json.loads(row['permissions'])
    return dict(username=row['username'], superuser=full,
                permissions=list(PERMISSIONS) if full and effective else configured)


def authorize(row, needed):
    if needed is None or row['superuser']:
        return
    if needed == 'superuser' or needed not in json.loads(row['permissions']):
        raise Forbidden


def listing(db):
    return dict(administrators=[public(r) for r in db.execute('SELECT username,superuser,permissions '
                                                              'FROM administrators ORDER BY superuser DESC,username')],
                permissions=[dict(id=k, label=v) for k, v in PERMISSIONS.items()])


def reset(db, name, encoded):
    if not db.execute('UPDATE administrators SET password_hash=?,revision=? WHERE username=?',
                      (encoded, secrets.token_hex(16), username(name))).rowcount:
        raise ValueError('管理员不存在')


def prepare_change(data):
    """Validate and hash outside the DB write lock."""
    name, action = username(data.get('username')), data.get('action')
    if action == 'delete':
        if set(data) != {'action', 'username'}:
            raise ValueError('删除操作只接受用户名')
        return action, name, None, None, None
    if action not in ('create', 'update') or set(data) - {'action', 'username', 'superuser', 'permissions', 'password'}:
        raise ValueError('管理员操作无效')
    full, grants = data.get('superuser'), data.get('permissions')
    if not isinstance(full, bool) or not isinstance(grants, list) or any(
            not isinstance(p, str) or p not in PERMISSIONS for p in grants):
        raise ValueError('管理员权限配置无效')
    grants = [] if full else [p for p in PERMISSIONS if p in grants]
    encoded = password_hash(data.get('password')) if action == 'create' or 'password' in data else None
    return action, name, full, grants, encoded


def change(db, prepared):
    action, name, full, grants, encoded = prepared
    existing = account(db, name)
    if action == 'create':
        if existing:
            raise ValueError('用户名已存在')
        _insert(db, name, encoded, full, grants)
        return '新增管理员', name
    if not existing:
        raise ValueError('管理员不存在')
    if existing['superuser'] and (action == 'delete' or not full) and not db.execute(
            'SELECT 1 FROM administrators WHERE superuser=1 AND id<>? LIMIT 1', (existing['id'],)).fetchone():
        raise ValueError('必须保留至少一个拥有全部权限的管理员')
    if action == 'delete':
        from . import backup_schedules
        backup_schedules.clear_owner(db, existing['id'])
        db.execute('DELETE FROM administrators WHERE id=?', (existing['id'],))
        return '删除管理员', name
    if encoded or bool(existing['superuser']) != full or json.loads(existing['permissions']) != grants:
        if not full and 'backup' not in grants:
            from . import backup_schedules
            backup_schedules.clear_owner(db, existing['id'])
        db.execute('UPDATE administrators SET password_hash=?,revision=?,superuser=?,permissions=? WHERE id=?',
                   (encoded or existing['password_hash'], secrets.token_hex(16), int(full), json.dumps(grants), existing['id']))
    return '更新管理员', name
