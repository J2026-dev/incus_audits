"""Read-only, bounded Incus storage observations. No physical grand total.

Pool counters can describe the same filesystem or shared backend. Instance
root volumes are driver-reported usage, not unique physical allocation (CoW).
Never add those scopes to each other or the host filesystem anchor.
"""
import hashlib
import http.client
import json
import os
import re
import stat
import time
from collections import Counter
from urllib.parse import quote, urlencode

TTL_SECONDS = 300
BUDGET_SECONDS = 3
CALL_TIMEOUT = 1
MAX_POOLS = 64
MAX_CONTAINERS = 5000
MAX_BREAKDOWN_ENTRIES = 1024
MAX_BREAKDOWN_CALLS = 24
MAX_LOG_DIRS = 256
MAX_LOG_ENTRIES = 4096
MAX_BYTES = 2**63 - 1
LOCAL_DRIVERS = {'dir', 'btrfs', 'lvm', 'zfs'}
SHARED_DRIVERS = {'ceph', 'cephfs', 'cephobject', 'lvmcluster', 'linstor', 'truenas'}
STANDARD_SOCKETS = {'/var/lib/incus/unix.socket', '/run/incus/unix.socket'}
HOST_LOG_META_DIR = '/etc/incus-audits/sampler/storage-meta'
DOCKER_LOG_META_DIR = '/etc/incus-audits/storage-meta'
LOG_META_FILE = 'logs.json'
LOG_META_VERSION = 1
LOG_META_MAX_AGE = 600
LOG_META_MAX_BYTES = 4096
LOG_FIELDS = ('logs_bytes', 'logs_measured', 'logs_status', 'logs_fs_total', 'logs_fs_used')
LOG_META_FIELDS = frozenset((*LOG_FIELDS, 'version', 'measured_at', 'container_count', 'inventory_signature'))


def mapping(value):
    return value if isinstance(value, dict) else {}


def byte_count(value):
    return value if type(value) is int and 0 <= value <= MAX_BYTES else None


def safe_name(value):
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', value) is not None


def coverage(measured, count, complete=True):
    if measured == count and complete:
        return 'ok'
    return 'partial' if measured else 'unavailable'


def root_device(item):
    # State.disk keys are device names, which need not be "root". Do not
    # count attached/shared custom volumes or paths mounted from the host.
    roots = [(name, device) for name, device in mapping(item.get('expanded_devices')).items()
             if isinstance(device, dict) and device.get('type') == 'disk' and device.get('path') == '/']
    if len(roots) != 1:
        return None
    name, device = roots[0]
    if not safe_name(device.get('pool')) or device.get('source'):
        return None
    return device['pool'], name


def root_usage(item):
    root = root_device(item)
    disk = mapping(mapping(mapping(item.get('state')).get('disk')).get(root[1])) if root else {}
    return byte_count(disk.get('usage'))


def log_dir_name(project, name):
    # Incus prefixes non-default project names with an underscore separator.
    # Reject ambiguous or unsafe identifiers instead of guessing a path.
    if not safe_name(project) or not safe_name(name) or '_' in project or '_' in name:
        return None
    return name if project == 'default' else project + '_' + name


def trusted_dir(path, parent=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        st = os.fstat(fd)
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise PermissionError('untrusted log directory')
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_log_root():
    # Fixed native daemon locations only, with every component checked and
    # pinned. No paths from configs, socket aliases, /proc/*/root or mounts.
    # If both layouts exist, the active daemon's log root is ambiguous.
    selected = None
    try:
        for parts in (('var', 'lib', 'incus', 'logs'), ('var', 'log', 'incus')):
            fd = trusted_dir('/')
            try:
                for part in parts:
                    child = trusted_dir(part, fd)
                    os.close(fd)
                    fd = child
                if selected is not None:
                    raise PermissionError('ambiguous Incus log root')
                selected, fd = fd, None
            except FileNotFoundError:
                continue
            finally:
                if fd is not None:
                    os.close(fd)
        if selected is None:
            raise FileNotFoundError('Incus log directory unavailable')
        result, selected = selected, None
        return result
    finally:
        if selected is not None:
            os.close(selected)


def measure_logs(names, deadline):
    """Allocated blocks of regular, single-link, direct instance log files.

    No reads of log content, recursion, symlinks, or cross-device traversal.
    Missing/unsafe files or subdirectories make this a lower-bound estimate.
    """
    if time.monotonic() >= deadline:
        return None, 0, False, None, None
    try:
        root = open_log_root()
    except (OSError, AttributeError, NotImplementedError):
        return None, 0, False, None, None
    used = measured = visited = 0
    complete = True
    fs_total = fs_used = None
    try:
        try:
            root_device = os.fstat(root).st_dev
        except OSError:
            return None, 0, False, None, None
        try:
            fs = os.fstatvfs(root)
            total = byte_count(fs.f_blocks * fs.f_frsize)
            allocated = byte_count((fs.f_blocks - fs.f_bfree) * fs.f_frsize)
            if total and allocated is not None and allocated <= total:
                fs_total, fs_used = total, allocated
        except (OSError, AttributeError, NotImplementedError):
            pass
        for index, name in enumerate(names):
            if index >= MAX_LOG_DIRS or visited >= MAX_LOG_ENTRIES or time.monotonic() >= deadline:
                complete = False
                break
            if name is None:
                complete = False
                continue
            try:
                fd = trusted_dir(name, root)
                try:
                    if os.fstat(fd).st_dev != root_device:
                        complete = False
                        continue
                    subtotal = 0
                    with os.scandir(fd) as entries:
                        for entry in entries:
                            if visited >= MAX_LOG_ENTRIES or time.monotonic() >= deadline:
                                complete = False
                                break
                            visited += 1
                            try:
                                st = entry.stat(follow_symlinks=False)
                            except OSError:
                                complete = False
                                continue
                            if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or
                                    st.st_mode & 0o022 or st.st_dev != root_device or st.st_nlink != 1):
                                complete = False
                                continue
                            size = byte_count(st.st_blocks * 512)
                            if size is None or subtotal + size > MAX_BYTES:
                                complete = False
                                continue
                            subtotal += size
                    if used + subtotal > MAX_BYTES:
                        complete = False
                        continue
                    used += subtotal
                    measured += 1
                finally:
                    os.close(fd)
            except (OSError, AttributeError, NotImplementedError):
                complete = False
    finally:
        os.close(root)
    return ((used if measured else None), measured, complete,
            fs_total if measured else None, fs_used if measured else None)


def log_names(local):
    names = [log_dir_name(*key) if item is not None else None for key, item in local.items()]
    duplicates = Counter(names)
    return [name if duplicates[name] == 1 else None for name in names]


def log_member(info):
    """Only the trusted local Incus daemon with its standard log layout."""
    info = mapping(info)
    env, config = mapping(info.get('environment')), info.get('config')
    if (info.get('auth') != 'trusted' or env.get('server') != 'incus' or
            not isinstance(config, dict) or config.get('storage.logs_volume', '') != ''):
        raise ValueError('untrusted log source')
    if env.get('server_clustered') is False:
        return None
    if env.get('server_clustered') is True and safe_name(env.get('server_name')):
        return env['server_name']
    raise ValueError('unknown local member')


def log_inventory(entries, member, info):
    """Exact, order-independent local container identity, or None if ambiguous.

    Use only a valid instance-local UUID, never inherited config or a name-only
    fallback (a deleted/recreated instance can have the same project/name).
    The digest is an on-host comparison token, never a metric.
    """
    try:
        if log_member(info) != member or not isinstance(entries, list):
            return None
    except ValueError:
        return None
    local, ids, uuids = {}, [], set()
    for item in entries:
        if not isinstance(item, dict) or item.get('type') not in ('container', 'virtual-machine'):
            return None
        if item['type'] != 'container':
            continue
        if member is not None:
            location = item.get('location')
            if not safe_name(location):
                return None
            if location != member:
                continue
        project, name = item.get('project'), item.get('name')
        uuid = mapping(item.get('config')).get('volatile.uuid')
        if (not safe_name(project) or not safe_name(name) or
                not isinstance(uuid, str) or re.fullmatch(
                    r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', uuid) is None):
            return None
        uuid = uuid.lower()
        key = project, name
        if (uuid == '00000000-0000-0000-0000-000000000000' or uuid in uuids or
                key in local or len(local) >= MAX_CONTAINERS):
            return None
        local[key] = item
        uuids.add(uuid)
        ids.append((project, name, uuid))
    data = json.dumps([member, sorted(ids)], separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return hashlib.sha256(data).hexdigest(), local


def open_meta_dir(directory):
    """Pin every component, including the pre-created private directory."""
    parts = directory.split('/')
    if parts[0] != '' or any(part in ('', '.', '..') for part in parts[1:]):
        raise ValueError('invalid metadata directory')
    fd = trusted_dir('/')
    try:
        for part in parts[1:]:
            child = trusted_dir(part, fd)
            os.close(fd)
            fd = child
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
            raise PermissionError('untrusted metadata directory')
        result, fd = fd, None
        return result
    finally:
        if fd is not None:
            os.close(fd)


def unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate metadata field')
        result[key] = value
    return result


def validate_log_metadata(raw, signature, count, now):
    """Strict snapshot schema; return only aggregate fields safe for reports."""
    if not isinstance(raw, dict) or raw.keys() != LOG_META_FIELDS:
        return None
    at, actual = raw['measured_at'], raw['inventory_signature']
    if (type(raw['version']) is not int or raw['version'] != LOG_META_VERSION or
            type(at) is not int or not 0 < at <= 2**53 or not 0 <= now - at <= LOG_META_MAX_AGE or
            not isinstance(actual, str) or re.fullmatch(r'[0-9a-f]{64}', actual) is None or actual != signature or
            type(raw['container_count']) is not int or raw['container_count'] != count or
            not 0 <= count <= MAX_CONTAINERS):
        return None
    measured, used, status = raw['logs_measured'], raw['logs_bytes'], raw['logs_status']
    if type(measured) is not int or not 0 <= measured <= min(count, MAX_LOG_DIRS):
        return None
    if not ((status == 'ok' and measured == count and byte_count(used) is not None and (count or used == 0)) or
            (status == 'partial' and measured > 0 and byte_count(used) is not None) or
            (status == 'unavailable' and measured == 0 and used is None)):
        return None
    total, fs_used = raw['logs_fs_total'], raw['logs_fs_used']
    if not ((total is None and fs_used is None) or
            (measured > 0 and byte_count(total) and byte_count(fs_used) is not None and fs_used <= total)):
        return None
    result = {key: raw[key] for key in LOG_FIELDS}
    if status != 'unavailable':
        result['logs_measured_at'] = at
    return result


def read_log_metadata(directory, signature, count):
    """No path supplied by Incus or by the snapshot is ever opened."""
    try:
        parent = open_meta_dir(directory)
        try:
            fd = os.open(LOG_META_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            try:
                st = os.fstat(fd)
                if (not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600 or
                        st.st_uid != 0 or st.st_nlink != 1 or not 0 < st.st_size <= LOG_META_MAX_BYTES):
                    return None
                raw = os.read(fd, LOG_META_MAX_BYTES + 1)
                if len(raw) != st.st_size:
                    return None
                snapshot = json.loads(raw, object_pairs_hook=unique_json_object)
            finally:
                os.close(fd)
        finally:
            os.close(parent)
        return validate_log_metadata(snapshot, signature, count, int(time.time()))
    except (OSError, ValueError, TypeError, AttributeError, NotImplementedError, RecursionError):
        return None


def incus_version(info):
    value = mapping(mapping(info).get('environment')).get('server_version')
    return value if isinstance(value, str) and re.fullmatch(r'[0-9][A-Za-z0-9._+-]{0,63}', value) else None


class StorageSampler:
    def __init__(self, get, native_logs=False, docker_logs=False):
        self.get = get  # fixed GET-only metadata reader with response cap
        self.native_logs = native_logs
        self.docker_logs = docker_logs
        self.inventory_signature = None
        self.cached = None
        self.expires = 0
        self.member = None

    def collect(self, entries, member, info, measured_at):
        now = time.monotonic()
        identity = log_inventory(entries, member, info) if self.docker_logs else None
        signature = identity[0] if identity is not None else None
        if (self.cached is not None and now < self.expires and member == self.member and
                signature == self.inventory_signature):
            return self.with_log_metadata(self.cached, identity) if self.docker_logs else self.cached
        self.member = member
        self.inventory_signature = signature
        self.expires = now + TTL_SECONDS  # cache failed attempts too
        deadline = now + BUDGET_SECONDS
        limitations = set()
        pools, pools_status = self.pools(member, deadline, limitations)
        local = {}
        inventory_complete = True
        for item in entries:
            if not isinstance(item, dict) or item.get('type') != 'container':
                continue
            if member is not None and item.get('location') != member:
                if not item.get('location'):
                    inventory_complete = False
                continue
            project, name = item.get('project', 'default'), item.get('name')
            if not all(isinstance(value, str) and 0 < len(value) <= 255 for value in (project, name)):
                inventory_complete = False
                continue
            key = project, name
            if key in local:
                # Ambiguous duplicate: neither measurement is authoritative.
                local[key] = None
                inventory_complete = False
                continue
            if len(local) >= MAX_CONTAINERS:
                inventory_complete = False
                continue
            local[key] = item
        count = len(local)
        used = measured = 0
        for item in local.values():
            value = root_usage(item) if item is not None else None
            if value is not None and used + value <= MAX_BYTES:
                used += value
                measured += 1
        containers_status = coverage(measured, count, inventory_complete)
        containers_bytes = used if measured or containers_status == 'ok' else None
        if not inventory_complete:
            limitations.add('container_inventory_incomplete')
        if containers_status != 'ok':
            limitations.add('root_usage_incomplete')

        logs_bytes, logs_measured, logs_status = None, 0, 'unavailable'
        logs_fs_total = logs_fs_used = None
        if self.docker_logs:
            limitations.add('logs_unavailable')
        elif not count and inventory_complete:
            logs_bytes, logs_status = 0, 'ok'
        elif (self.native_logs and info.get('auth') == 'trusted' and
              mapping(info.get('environment')).get('server') == 'incus' and
              isinstance(info.get('config'), dict) and not info['config'].get('storage.logs_volume')):
            logs_bytes, logs_measured, complete, logs_fs_total, logs_fs_used = measure_logs(log_names(local), deadline)
            logs_status = coverage(logs_measured, count, complete and inventory_complete)
            if logs_status != 'ok':
                limitations.add('logs_incomplete')
        else:
            limitations.add('logs_unavailable')
        self.breakdown(pools, entries, local, inventory_complete, member, info, deadline)
        self.cached = dict(measured_at=measured_at, pools=pools, pools_status=pools_status,
                           container_count=count, containers_bytes=containers_bytes,
                           containers_measured=measured, containers_status=containers_status,
                           containers_scope='local_root_volumes', logs_bytes=logs_bytes,
                           logs_measured=logs_measured, logs_status=logs_status,
                           logs_scope='local_instance_log_files', logs_fs_total=logs_fs_total,
                           logs_fs_used=logs_fs_used, limitations=sorted(limitations))
        version = incus_version(info)
        if version is not None:
            self.cached['incus_version'] = version
        return self.with_log_metadata(self.cached, identity) if self.docker_logs else self.cached

    @staticmethod
    def with_log_metadata(base, identity):
        # Re-open on EVERY report, even on a pool/root cache hit. A deleted,
        # expired or mismatched snapshot must never be served from that cache.
        if identity is None or len(identity[1]) != base['container_count']:
            return base
        logs = read_log_metadata(DOCKER_LOG_META_DIR, identity[0], len(identity[1]))
        if logs is None or logs['logs_status'] == 'unavailable':
            return base
        limitations = set(base['limitations']) - {'logs_unavailable'}
        if logs['logs_status'] == 'partial':
            limitations.add('logs_incomplete')
        return dict(base, **logs, limitations=sorted(limitations))

    def bounded_get(self, path, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        try:
            result = self.get(path, min(CALL_TIMEOUT, remaining))
            return result if time.monotonic() <= deadline else None
        except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException):
            return None

    def breakdown(self, pools, entries, local, inventory_complete, member, info, deadline):
        # Only numbers leave this method. No volume names, projects, config,
        # filesystem paths, contents, or recursive walks are sent to controller.
        trusted = (info.get('auth') == 'trusted' and
                   mapping(info.get('environment')).get('server') == 'incus')
        extensions = info.get('api_extensions')
        extensions = {e for e in extensions if isinstance(e, str)} if isinstance(extensions, list) else set()
        observed = {p['name']: p for p in pools}
        if not observed:
            return
        roots = {name: UsageGroup(inventory_complete) for name in observed}
        for item in local.values():
            root = root_device(item) if item is not None else None
            if root and root[0] in roots:
                roots[root[0]].add(root_usage(item))
            elif not root:
                for group in roots.values():
                    group.complete = False
        # Cluster-local instance records; shared volume inventory does not mean
        # we should read another member's instance snapshot.
        instances = {}
        if trusted and 'storage_volumes_all_projects' in extensions:
            for item in entries:
                if not isinstance(item, dict) or item.get('type') not in ('container', 'virtual-machine'):
                    continue
                if member is not None and item.get('location') != member:
                    continue
                project, name = item.get('project'), item.get('name')
                if not safe_name(project) or not safe_name(name):
                    continue
                key = (item['type'], project, name)
                instances[key] = item if key not in instances else None
                if len(instances) >= MAX_CONTAINERS:
                    break
        config = info.get('config')
        logs_config = config.get('storage.logs_volume', '') if trusted and isinstance(config, dict) else None
        logs_key = logs_config.split('/') if isinstance(logs_config, str) and logs_config else []
        logs_known = logs_config == '' or (len(logs_key) == 2 and all(map(safe_name, logs_key)))
        calls = MAX_BREAKDOWN_CALLS

        def fetch(path, **query):
            nonlocal calls
            if calls <= 0:
                return None
            calls -= 1
            if member is not None:
                query['target'] = member
            return self.bounded_get(path + ('?' + urlencode(query) if query else ''), deadline)

        # List inventories before spending the remaining budget on volume details.
        jobs = []
        for pool in pools:
            name, scope = pool['name'], pool['scope']
            prefix = '/1.0/storage-pools/' + name + '/volumes'
            listing = None
            if (trusted and pool['status'] == 'ok' and scope != 'unknown' and
                    'storage_volumes_all_projects' in extensions):
                listing = fetch(prefix, recursion=1, **{'all-projects': 'true'})
            volumes, complete = volume_inventory(listing, member, scope)
            logs_here = logs_known and bool(logs_key) and logs_key[0] == name
            # Without a trusted log-volume assignment the custom figures cannot
            # reliably exclude the logging volume.
            custom = UsageGroup(complete and logs_known)
            snaps = UsageGroup(complete)
            logs = UsageGroup(logs_here)
            jobs.append((prefix, volumes, logs_here, custom, snaps, logs))
            pool['breakdown'] = dict(roots=roots[name].wire())

        # Every GET is bounded by the existing overall sampler deadline and an
        # independent call cap. Inventories and snapshot counts are finite too.
        for pool, (prefix, volumes, logs_here, custom, snaps, logs) in zip(pools, jobs):
            if logs_here:
                path = prefix + '/custom/' + logs_key[1] + '/state'
                logs.add(volume_usage(fetch(path, project='default'))
                         if ('custom', 'default', logs_key[1]) in volumes and 'storage_volume_state' in extensions else None)
            for kind, project, name in volumes:
                path = f'{prefix}/{kind}/{name}'
                if kind == 'custom':
                    if logs_known and not (logs_here and project == 'default' and logs_key[1] == name):
                        custom.add(volume_usage(fetch(path + '/state', project=project))
                                   if 'storage_volume_state' in extensions else None)
                    snapshot_path = path + '/snapshots'
                    records = (fetch(snapshot_path, project=project)
                               if 'storage_api_volume_snapshots' in extensions else None)
                else:
                    item = instances.get((kind, project, name))
                    root = root_device(item) if item is not None else None
                    records = item.get('snapshots') if root and root[0] == pool['name'] else None
                    if root and root[0] == pool['name'] and 'snapshots' in item and records is None:
                        records = []  # Incus encodes an empty full snapshot list as null.
                names, complete = snapshot_names(records, snapshot_path + '/' if kind == 'custom' else None)
                snaps.complete &= complete
                for snap in names:
                    value = None
                    if kind != 'custom' and 'snapshot_disk_usage' in extensions:
                        result = fetch(f'/1.0/instances/{name}/snapshots/{snap}', project=project)
                        value = byte_count(mapping(result).get('size'))
                    elif kind == 'custom' and 'storage_volume_snapshot_state' in extensions:
                        value = volume_usage(fetch(path + f'/snapshots/{snap}/state', project=project))
                    snaps.add(value)
            pool['breakdown'].update(custom=custom.wire(), snapshots=snaps.wire(), logs=logs.wire())

    def pools(self, member, deadline, limitations):
        inventory = self.bounded_get('/1.0/storage-pools?recursion=1', deadline)
        if not isinstance(inventory, list):
            limitations.add('pool_inventory_unavailable')
            return [], 'unavailable'
        pools, names = [], set()
        complete = len(inventory) <= MAX_POOLS
        for item in inventory[:MAX_POOLS]:
            item = mapping(item)
            name, driver = item.get('name'), item.get('driver')
            if not safe_name(name) or not safe_name(driver) or name in names:
                complete = False
                continue
            names.add(name)
            scope = ('local' if driver in LOCAL_DRIVERS else 'shared' if driver in SHARED_DRIVERS else 'unknown')
            pool = dict(name=name, driver=driver, scope=scope, total=None, used=None, status='unavailable')
            pools.append(pool)
            # Pending or absent on the local member, do not query a remote member.
            locations = item.get('locations')
            if item.get('status') not in (None, 'Created') or (member is not None and
                    isinstance(locations, list) and member not in locations):
                continue
            path = '/1.0/storage-pools/' + quote(name, safe='') + '/resources'
            if member is not None:
                path += '?' + urlencode({'target': member})
            space = mapping(mapping(self.bounded_get(path, deadline)).get('space'))
            total = byte_count(space.get('total'))
            # Incus encodes Used with omitempty: absent is zero only when a
            # usable positive total confirms a real resource result.
            used = byte_count(space.get('used', 0))
            if total and used is not None and used <= total:
                pool.update(total=total, used=used, status='ok')
        measured = sum(pool['status'] == 'ok' for pool in pools)
        status = coverage(measured, len(pools), complete)
        if status != 'ok':
            limitations.add('pool_usage_incomplete')
        return pools, status


class UsageGroup:
    def __init__(self, complete):
        self.complete = complete
        self.count = self.measured = self.used = 0

    def add(self, value):
        if self.count >= MAX_CONTAINERS:
            self.complete = False
            return
        self.count += 1
        if value is not None and self.used + value <= MAX_BYTES:
            self.measured += 1
            self.used += value

    def wire(self):
        status = coverage(self.measured, self.count, self.complete)
        return dict(bytes=self.used if self.measured or status == 'ok' else None,
                    measured=self.measured, count=self.count if self.complete else None, status=status)


def volume_usage(raw):
    # Incus omits both zero and unavailable usage. Never substitute total/quota.
    return byte_count(mapping(mapping(raw).get('usage')).get('used'))


def volume_inventory(raw, member, scope):
    if not isinstance(raw, list):
        return [], False
    entries, duplicate = set(), set()
    complete = len(raw) <= MAX_BREAKDOWN_ENTRIES
    for entry in raw[:MAX_BREAKDOWN_ENTRIES]:
        entry = mapping(entry)
        kind, project, name = (entry.get(k) for k in ('type', 'project', 'name'))
        if kind == 'image':
            continue  # image caches aren't one of our categories
        if kind not in ('custom', 'container', 'virtual-machine') or not all(map(safe_name, (project, name))):
            complete = False
            continue
        location = entry.get('location')
        if member is not None and location != (member if scope == 'local' else ''):
            if scope != 'local' or not location:
                complete = False
            continue
        key = kind, project, name
        if key in entries or key in duplicate:
            complete = False
            entries.discard(key)
            duplicate.add(key)
            continue
        entries.add(key)
    return sorted(entries), complete


def snapshot_names(raw, prefix=None):
    if not isinstance(raw, list):
        return [], False
    names, duplicate = set(), set()
    complete = len(raw) <= MAX_BREAKDOWN_ENTRIES
    for item in raw[:MAX_BREAKDOWN_ENTRIES]:
        if prefix is None:
            name = mapping(item).get('name')
        else:
            name = item[len(prefix):] if isinstance(item, str) and item.startswith(prefix) else None
        if not safe_name(name):
            complete = False
            continue
        if name in names or name in duplicate:
            complete = False
            names.discard(name)
            duplicate.add(name)
            continue
        names.add(name)
    return sorted(names), complete


def with_host_capacity(storage, host):
    """The anchor is sampled each host report, not cached with Incus data."""
    total, used = byte_count(host.get('disk_total')), byte_count(host.get('disk'))
    host_status = 'ok' if total and used is not None and used <= total else 'unavailable'
    statuses = [storage['pools_status'], storage['containers_status'], storage['logs_status'], host_status]
    status = 'ok' if all(value == 'ok' for value in statuses) else (
        'unavailable' if all(value == 'unavailable' for value in statuses) else 'partial')
    limitations = set(storage['limitations'])
    if host_status != 'ok':
        limitations.add('host_capacity_unavailable')
        total = used = None
    return dict(storage, host_total=total, host_used=used, host_status=host_status,
                host_scope='filesystem_anchor', host_measured_at=int(time.time()), status=status,
                limitations=sorted(limitations))
