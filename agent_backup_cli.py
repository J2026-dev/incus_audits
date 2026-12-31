"""Host-only, interactive entry points for the independent container backup.

The maintenance lock is acquired by deploy/iaudit for both this CLI and its
control-permission changes. Incus writers outside iaudit still require an
operator-coordinated maintenance window. Never call this as an Agent job.
"""
import argparse
from dataclasses import asdict, replace
from datetime import datetime, timezone
from getpass import getpass
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import time

from agent import (BACKUP_PUBLICATION_LIMIT, BACKUP_PUBLICATION_NAME, PAIR_CONFIG_LIMIT,
                   pairing_fingerprint, read_private_sampler_json, unique_json_object)
from agent_backup import (BackupConfig, BackupError, BackupTarget, GIB,
                          WebDAVConfig, load_config, run_backup, validate_config)
from backup_status import PHASES, RECEIPT_FIELDS, validate_backup_status, validate_receipt_state

CONF = Path('/etc/incus-audits')
CONFIG = CONF / 'container-backup.json'
RECEIPT = CONF / 'container-backup-last-run.json'
RECEIPT_LIMIT = 4096
PAIR = CONF / 'sampler' / 'agent.json'
STAGE = Path('/var/backups/incus-audits-containers')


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
        settings = json.loads(raw, object_pairs_hook=unique_json_object)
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


def _receipt_timestamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _pending_receipt():
    # Durable before the worker is invoked; interruption may have side effects.
    # No phase observations yet, even if this marker is read after a crash.
    return dict(version=1, outcome='uncertain', started_at=_receipt_timestamp(),
                finished_at=None, phases=None, size_bytes=None, sha256=None,
                manual_reconcile=True)


def _finished_receipt(pending, result):
    # Confirmation has the worker's meaning (server acknowledged creation),
    # not remote checksum verification, recoverability or a live Incus view.
    # Explicit allowlist: never persist asdict(result), target, object names,
    # error messages, config, status observations or response bodies.
    phases = {phase: getattr(result, phase) for phase in PHASES}
    reconcile = (result.manual_reconcile or bool(result.cleanup_error or result.recovery_error) or
                 'uncertain' in phases.values() or phases['recovery'] == 'manual_required')
    if reconcile:
        outcome = 'uncertain'
    elif result.ok and not (result.error or result.recovery_error):
        outcome = 'confirmed'
    elif 'confirmed' in phases.values():
        outcome = 'partial'
    else:
        outcome = 'failed'
    exported = phases['export'] == 'confirmed'
    return dict(pending, outcome=outcome, finished_at=_receipt_timestamp(), phases=phases,
                size_bytes=result.size_bytes if exported else None,
                sha256=result.sha256 if exported else None, manual_reconcile=reconcile)


def _validate_receipt(data):
    """Reject malformed, inconsistent or additional fields, including on read."""
    if type(data) is not dict or data.keys() != RECEIPT_FIELDS:
        raise ValueError()
    for key in ('started_at', 'finished_at'):
        stamp = data[key]
        if stamp is None and key == 'finished_at':
            continue
        if (not isinstance(stamp, str) or
                not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00', stamp)):
            raise ValueError()
        datetime.fromisoformat(stamp)
    validate_receipt_state(data)


def _private_receipt_file(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
            stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)


def _receipt_slot(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not _private_receipt_file(info):
        raise BackupError('unsafe_backup_receipt')
    return True


def _sync_receipt_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _receipt_temp(path):
    return path.with_name('.' + path.name + '.tmp')


def _save_receipt(path, data):
    """Called only under iaudit's existing maintenance lock; no history/rotation."""
    _validate_receipt(data)
    _save_private_receipt_data(path, data, RECEIPT_LIMIT)


def _save_private_receipt_data(path, data, limit):
    raw = (json.dumps(data, ensure_ascii=True, separators=(',', ':')) + '\n').encode('ascii')
    if len(raw) > limit:
        raise ValueError()
    private_dir(path.parent)
    _receipt_slot(path)
    # One fixed, private temporary slot also bounds residue after process death.
    # Remove only a safe, abandoned receipt temp under the maintenance lock.
    tmp = _receipt_temp(path)
    if _receipt_slot(tmp):
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        _sync_receipt_directory(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def _read_receipt(path):
    """Missing is an absent slot in a known-private directory, not a read error."""
    try:
        private_dir(path.parent)
        if not _receipt_slot(path):
            return dict(outcome='missing')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            if not _private_receipt_file(os.fstat(stream.fileno())):
                raise BackupError('unsafe_backup_receipt')
            raw = stream.read(RECEIPT_LIMIT + 1)
        if len(raw) > RECEIPT_LIMIT:
            raise ValueError()
        data = json.loads(raw, object_pairs_hook=unique_json_object)
        _validate_receipt(data)
        return data
    except (BackupError, OSError, ValueError, TypeError, RuntimeError):
        return dict(outcome='unavailable')


def _public_status(receipt, now):
    status = dict(receipt, published_at=now)
    try:
        for key in ('started_at', 'finished_at'):
            if status[key] is not None:
                status[key] = int(datetime.fromisoformat(status[key]).timestamp())
        return validate_backup_status(status, now=now)
    except (ValueError, OverflowError, OSError):
        raise BackupError('backup_receipt_unavailable') from None


def _current_pairing_fingerprint():
    try:
        return pairing_fingerprint(read_private_sampler_json(PAIR, PAIR_CONFIG_LIMIT))
    except (OSError, ValueError, RuntimeError):
        raise BackupError('backup_status_pairing_unavailable') from None


def publish_status():
    receipt = _read_receipt(RECEIPT)
    if receipt['outcome'] == 'missing':
        raise BackupError('backup_receipt_missing')
    if receipt['outcome'] == 'unavailable':
        raise BackupError('backup_receipt_unavailable')
    fingerprint = _current_pairing_fingerprint()
    _public_status(receipt, int(time.time()))  # Validate before asking for consent.
    print(f"最近一次本机回执：{receipt['started_at']}，状态 {receipt['outcome']}。")
    print('只向当前绑定的主控公开这一份回执（时间、阶段、结果、人工核对标记；如有则包含大小及 SHA-256）。')
    print('后续心跳仅重复此回执；以后执行的备份不会自动发布。不发送备份内容、对象名称、路径或凭据。')
    print('上传确认不等于已验证可恢复。撤回不会保证删除主控已保存的副本。')
    if input('输入 PUBLISH 同意发布这份回执：').strip() != 'PUBLISH':
        print('未发布；现有发布状态保持不变。')
        return 1
    if _current_pairing_fingerprint() != fingerprint or _read_receipt(RECEIPT) != receipt:
        raise BackupError('backup_status_pairing_or_receipt_changed')
    status = _public_status(receipt, int(time.time()))
    _save_private_receipt_data(PAIR.with_name(BACKUP_PUBLICATION_NAME),
                               dict(pairing_fingerprint=fingerprint, status=status), BACKUP_PUBLICATION_LIMIT)
    print('本机发布已保存；等待 Agent 的成功心跳。')
    return 0


def unpublish_status():
    path = PAIR.with_name(BACKUP_PUBLICATION_NAME)
    private_dir(path.parent)
    if _receipt_slot(path):
        path.unlink()
        _sync_receipt_directory(path.parent)
    tmp = _receipt_temp(path)
    if _receipt_slot(tmp):
        tmp.unlink()
        _sync_receipt_directory(path.parent)
    print('本机发布已撤回；下一次成功心跳将省略回执。无法保证主控已保存的副本被删除。')
    return 0


def _status():
    last_run = _read_receipt(RECEIPT)
    # Keep last-run visibility when configuration/credentials are removed or bad.
    try:
        if not CONFIG.exists() and not CONFIG.is_symlink():
            status = dict(configured=False)
        else:
            config = load_config(CONFIG)
            status = dict(configured=True, enabled=config.enabled, max_gib=config.max_bytes//GIB,
                          reserve_gib=config.reserve_bytes//GIB, max_snapshots=config.max_snapshots,
                          local_control_disabled=control_disabled())
    except (BackupError, OSError, ValueError, TypeError, RuntimeError):
        status = dict(configured=None)
    print(json.dumps(dict(status, last_run=last_run), ensure_ascii=False))
    return int(status['configured'] is None or last_run['outcome'] == 'unavailable')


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
    fuse = CONF / 'remote-restore-pending.json'
    if fuse.exists() or fuse.is_symlink():
        raise BackupError('restore_requires_local_review')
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
    pending = _pending_receipt()
    try:
        _save_receipt(RECEIPT, pending)
    except (BackupError, OSError, ValueError, TypeError, RuntimeError):
        # Never start a new operation while an older success could be mistaken for it.
        print('拒绝执行：无法保存本机备份记录（未启动本次备份）。', file=sys.stderr)
        return 1
    result = run_backup(replace(config, agent_control_disabled=True, exclusive_maintenance=True),
                        BackupTarget(project, name, identity))
    try:
        _save_receipt(RECEIPT, _finished_receipt(pending, result))
    except (BackupError, OSError, ValueError, TypeError, RuntimeError):
        # The pre-run marker remains uncertain if replacement did not complete.
        # Do not retry the worker or misreport its actual result/exit status.
        print('警告：无法确认本机最终备份记录已保存，请保存本次终端结果并人工核对。', file=sys.stderr)
    print(json.dumps(asdict(result), ensure_ascii=False, indent=2))
    if result.ok:
        print('备份上传已获 WebDAV 确认。请保存对象名称和 SHA-256，并另行进行恢复演练；服务器确认不等于已验证可恢复。')
        return 0
    print('备份未完整确认。请根据阶段状态核对 Incus、保留快照及 WebDAV 对象，勿直接重复执行。', file=sys.stderr)
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(description='Incus Audits 本机容器业务备份（不用于数据库）')
    parser.add_argument('action', choices=('configure', 'status', 'disable', 'run', 'publish-status', 'unpublish-status'))
    parser.add_argument('project', nargs='?')
    parser.add_argument('name', nargs='?')
    parser.add_argument('uuid', nargs='?')
    args = parser.parse_args(argv)
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        parser.error('请在被控 Linux 宿主机以 root 运行 iaudit')
    try:
        if args.action in ('run', 'configure', 'disable', 'publish-status') and not sys.stdin.isatty():
            raise BackupError('interactive_terminal_required')
        if args.action == 'run':
            return run(args.project, args.name, args.uuid)
        if any(arg is not None for arg in (args.project, args.name, args.uuid)):
            raise BackupError('unexpected_arguments')
        if args.action == 'publish-status':
            return publish_status()
        if args.action == 'unpublish-status':
            return unpublish_status()
        if args.action == 'configure':
            return configure()
        if args.action == 'disable':
            private_config_slot(CONFIG)
            if input('移除本机独立备份配置及凭据（不删除已创建快照或远端对象）。输入 DISABLE：').strip() != 'DISABLE':
                return 1
            CONFIG.unlink(missing_ok=True)
            print('已移除独立配置。')
            return 0
        return _status()
    except (BackupError, OSError, ValueError, RuntimeError, EOFError, KeyboardInterrupt) as exc:
        # Only worker fixed labels can be printed. Never leak config/URL/error bodies.
        code = str(exc) if isinstance(exc, BackupError) else 'local_backup_config_or_io_failed'
        print('未完成：'+code, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
