"""Host-only, interactive entry points for the independent container backup.

The maintenance lock is acquired by deploy/iaudit for both this CLI and its
control-permission changes. Incus writers outside iaudit still require an
operator-coordinated maintenance window. Never call this as an Agent job.
"""
import argparse
from dataclasses import asdict, replace
from getpass import getpass
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile

from agent_backup import (BackupConfig, BackupError, BackupTarget, GIB,
                          WebDAVConfig, load_config, run_backup, validate_config)

CONF = Path('/etc/incus-audits')
CONFIG = CONF / 'container-backup.json'
PAIR = CONF / 'sampler' / 'agent.json'
STAGE = Path('/var/backups/incus-audits-containers')


def _unique(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError()
        data[key] = value
    return data


def control_disabled(path=PAIR):
    """Treat unknown, malformed and non-owner-only local permissions as unsafe."""
    try:
        p = Path(path)
        if p.resolve(strict=True) != p:
            return False
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            info = os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                    stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                return False
            raw = f.read(32769)
            if len(raw) > 32768:
                return False
        settings = json.loads(raw, object_pairs_hook=_unique)
        return (isinstance(settings, dict) and settings.get('allow_control', False) is False and
                settings.get('allow_auto_ban', False) is False)
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return False


def private_dir(path):
    p = Path(path)
    if p.resolve(strict=True) != p:
        raise BackupError('unsafe_local_directory')
    s = p.stat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or stat.S_IMODE(s.st_mode) != 0o700:
        raise BackupError('unsafe_local_directory')
    return p


def private_config_slot(p):
    private_dir(p.parent)
    try:
        s = p.lstat()
    except FileNotFoundError:
        return
    if (not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or
            stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1):
        raise BackupError('unsafe_backup_config')


def save_config(path, config):
    validate_config(config)
    p = Path(path)
    private_config_slot(p)
    fd, tmp = tempfile.mkstemp(prefix='.container-backup-', dir=p.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(asdict(config), f, ensure_ascii=False)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    finally:
        Path(tmp).unlink(missing_ok=True)


def int_prompt(label, default, lo, hi, ask=input):
    raw = ask(f'{label} [{default}]: ').strip()
    if raw and not re.fullmatch(r'[0-9]{1,4}', raw):
        raise BackupError('invalid_limits')
    value = int(raw) if raw else default
    if not lo <= value <= hi:
        raise BackupError('invalid_limits')
    return value


def configure():
    print('容器业务备份专用配置（与主控审计数据库 WebDAV 完全独立）。')
    print('归档可能含业务文件、密码和私钥。请使用专用账号、可信 HTTPS 目录，限制访问。')
    url = input('已存在 HTTPS WebDAV 目录：').strip()
    user = input('专用用户名：').strip()
    secret = getpass('专用应用密码（不回显）：')
    path = input(f'本机私密暂存目录 [{STAGE}]：').strip()
    path = Path(path) if path else STAGE
    if not path.is_absolute():
        raise BackupError('unsafe_staging')
    maximum = int_prompt('单个导出包上限 GiB', 10, 1, 1024)
    reserve = int_prompt('暂存文件系统预留 GiB', 1, 1, 1024)
    snapshots = int_prompt('达到已有快照数上限则拒绝新备份', 32, 1, 1024)
    binary = shutil.which('incus', path='/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin')
    if binary is None:
        raise BackupError('incus_cli_missing')
    config = BackupConfig(staging_dir=str(path), webdav=WebDAVConfig(url, user, secret), enabled=True,
                          incus_binary=binary, max_bytes=maximum*GIB, reserve_bytes=reserve*GIB,
                          max_snapshots=snapshots)
    validate_config(config)
    if input('仅在明确确认的本机维护窗口备份。输入 ENABLE 保存独立配置：').strip() != 'ENABLE':
        print('未保存任何配置。')
        return 1
    if path == STAGE:
        path.mkdir(mode=0o700, parents=False, exist_ok=True)
    private_dir(path)
    save_config(CONFIG, config)
    print('容器业务备份已配置（尚未执行任何停机、快照或外部上传）。')
    return 0


def run(project, name, identity):
    config = load_config(CONFIG)
    if not config.enabled:
        raise BackupError('backup_disabled')
    if not control_disabled():
        print('拒绝执行：无法确认现有 Agent 控制已关闭。请先在本机执行 sudo iaudit control-disable 并核对待执行任务。', file=sys.stderr)
        return 1
    if not all((project, name, identity)):
        if any((project, name, identity)):
            raise BackupError('provide_project_name_uuid')
        project = input('项目 [default]：').strip() or 'default'
        name = input('容器名称：').strip()
        identity = input('当前实例 UUID（可在管理台实例详情复制）：').strip()
    # Do not use an unsafe selector even in terminal output.
    if not all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,254}', x or '') for x in (project, name)) or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', identity or ''):
        raise BackupError('invalid_target')
    print('将对指定实例尝试非强制停机、创建本地快照、导出并上传。如果原为运行状态，仅在安全时恢复启动。')
    print('快照与导出可能长时间占用磁盘/IO。暂停其他 Incus 管理器、计划任务、迁移及快照操作，核查存储容量。')
    print('外部业务数据将发往本机配置的独立 WebDAV。失败或中断请人工核对，不自动重试或删除快照。')
    print(f'实例：{project}/{name} · UUID {identity}')
    if input(f'确认以上维护条件且同意停机，输入 BACKUP {project}/{name}：').strip() != f'BACKUP {project}/{name}':
        print('已取消，未执行。')
        return 1
    # Recheck immediately; the iaudit lock prevents concurrent local enable.
    if not control_disabled():
        raise BackupError('maintenance_exclusion_required')
    result = run_backup(replace(config, agent_control_disabled=True, exclusive_maintenance=True),
                        BackupTarget(project, name, identity))
    print(json.dumps(asdict(result), ensure_ascii=False, indent=2))
    if result.ok:
        print('备份上传已获 WebDAV 确认。请保存对象名称和 SHA-256，并另行进行恢复演练；服务器确认不等于已验证可恢复。')
        return 0
    print('备份未完整确认。请根据阶段状态核对 Incus、保留快照及 WebDAV 对象，勿直接重复执行。', file=sys.stderr)
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(description='Incus Audits 本机容器业务备份（不用于数据库）')
    parser.add_argument('action', choices=('configure', 'status', 'disable', 'run'))
    parser.add_argument('project', nargs='?')
    parser.add_argument('name', nargs='?')
    parser.add_argument('uuid', nargs='?')
    args = parser.parse_args(argv)
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        parser.error('请在被控 Linux 宿主机以 root 运行 iaudit')
    try:
        if args.action in ('run','configure','disable') and not sys.stdin.isatty():
            raise BackupError('interactive_terminal_required')
        if args.action == 'run':
            return run(args.project, args.name, args.uuid)
        if any((args.project, args.name, args.uuid)):
            raise BackupError('unexpected_arguments')
        if args.action == 'configure':
            return configure()
        if args.action == 'disable':
            private_config_slot(CONFIG)
            if input('移除本机独立备份配置及凭据（不删除已创建快照或远端对象）。输入 DISABLE：').strip() != 'DISABLE':
                return 1
            CONFIG.unlink(missing_ok=True)
            print('已移除独立配置。')
            return 0
        if not CONFIG.exists() and not CONFIG.is_symlink():
            print('未配置独立容器业务备份。')
            return 0
        config = load_config(CONFIG)
        print(json.dumps(dict(configured=True, enabled=config.enabled, max_gib=config.max_bytes//GIB,
                              reserve_gib=config.reserve_bytes//GIB, max_snapshots=config.max_snapshots,
                              local_control_disabled=control_disabled()), ensure_ascii=False))
        return 0
    except (BackupError, OSError, ValueError, EOFError, KeyboardInterrupt) as exc:
        # Only worker fixed labels can be printed. Never leak config/URL/error bodies.
        code = str(exc) if isinstance(exc, BackupError) else 'local_backup_config_or_io_failed'
        print('未完成：'+code, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
