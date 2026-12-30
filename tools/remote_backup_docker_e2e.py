#!/usr/bin/env python3
"""Exercise the same isolated backup workflow with a real Docker sampler."""
import argparse
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit


APP_FILES = ('agent.py', 'agent_inspection.py', 'agent_storage.py', 'backup_status.py')
DOCKER = ('docker', '--host', 'unix:///var/run/docker.sock')
SAMPLE = '''
import json, os, platform, sys
from pathlib import Path
sys.path.insert(0, '/app')
import agent
name, uuid = sys.argv[1:3]
assert os.environ['IA_AGENT_MODE'] == 'docker'
assert not Path('/app/remote_backup_worker.py').exists()
assert not Path('/etc/incus-audits/container-backup.json').exists()
pair = agent.read_private_sampler_json(Path('/etc/incus-audits/agent.json'), agent.PAIR_CONFIG_LIMIT)

class Scope(agent.Sampler):
    def measure(self, entries, member, now):
        matched = [r for r in entries if r.get('name') == name and
                   (r.get('project') or 'default') == 'default' and agent.instance_uuid(r) == uuid]
        assert len(matched) == 1, 'isolated fixture not uniquely found'
        return super().measure(matched, member, now)

sampler = Scope(connections=False)
rows = sampler.collect()
assert len(rows) == 1 and rows[0]['uuid'] == uuid and rows[0]['ban_capable'] is False
reply = agent.post(pair['url'], '/api/v1/report', pair['token'], dict(sampled=sampler.sampled,
    instances=rows, host={'mode': 'docker'}, version=agent.VERSION, arch=platform.machine()))
assert type(reply.get('interval')) is int and 'command' not in reply and 'inspection' not in reply
'''


def report_from_docker(repo, pair_path, target, uuid, image):
    """Collect and submit just the test instance from a disposable Docker sampler."""
    import agent

    pair_path = Path(pair_path)
    pair = agent.read_private_sampler_json(pair_path, agent.PAIR_CONFIG_LIMIT)
    dest = urlsplit(pair['url'])
    if (pair['url'] != f'http://127.0.0.1:{dest.port}' or dest.port is None or
            not re.fullmatch(r'iaudit-(?:remote-)?(?:backup-)?(?:qa|e2e)-[a-z0-9-]{6,80}', target) or
            not agent.valid_uuid(uuid)):
        raise RuntimeError('Docker sampler requires a loopback controller and disposable fixture')
    socket_path = Path(os.environ['IA_INCUS_SOCKET'])
    if not Path('/var/run/docker.sock').is_socket() or not socket_path.is_socket():
        raise RuntimeError('Docker and Incus local daemon sockets are required')
    # Do not read global Docker client configuration or select a remote context.
    env = {key: value for key, value in os.environ.items() if not key.startswith('DOCKER_')}
    with tempfile.TemporaryDirectory(prefix='iaudit-docker-sampler-', dir=pair_path.parent) as folder:
        root = Path(folder)
        env['DOCKER_CONFIG'] = str(root / 'docker-config')
        cached = subprocess.run([*DOCKER, 'image', 'inspect', '--format', '{{.Id}} {{.Os}}', '--', image], env=env,
                                capture_output=True, text=True, timeout=15, check=False)
        fields = cached.stdout.split()
        if (cached.returncode or len(fields) != 2 or fields[1] != 'linux' or
                not re.fullmatch(r'sha256:[0-9a-f]{64}', fields[0])):
            raise RuntimeError('Docker mode requires an already cached Linux Python image')
        app = root / 'app'
        app.mkdir(mode=0o755)
        sampler_dir = root / 'sampler'
        sampler_dir.mkdir(mode=0o700)
        sampler_pair = sampler_dir / 'agent.json'
        shutil.copyfile(pair_path, sampler_pair)
        sampler_pair.chmod(0o600)
        for file in APP_FILES:
            shutil.copyfile(Path(repo) / file, app / file)
        name = 'iaudit-sampler-qa-' + secrets.token_hex(8)
        label = 'io.incus-audits.acceptance=' + name
        docker_args = [*DOCKER, 'run', '--rm', '--name', name, '--label', label, '--pull=never', '--network=host',
                       '--pid=host', '--log-driver=none', '--read-only', '--cap-drop=ALL',
                       '--security-opt=no-new-privileges:true', '--user=0:0', '--memory=192m', '--pids-limit=32',
                       '--cpus=0.25', '--env=IA_AGENT_MODE=docker', '--entrypoint=python',
                       '--mount', f'type=bind,src={app},dst=/app,readonly',
                       '--mount', f'type=bind,src={sampler_dir},dst=/etc/incus-audits,readonly',
                       '--mount', f'type=bind,src={socket_path},dst=/var/lib/incus/unix.socket,readonly',
                       fields[0], '-B', '-I', '-c', SAMPLE, target, uuid]
        try:
            subprocess.run(docker_args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=60, check=True)
        finally:
            # --rm normally handles this. Only reap a leftover if its exact
            # name and private label both belong to this one invocation.
            owned = subprocess.run([*DOCKER, 'container', 'list', '-aq', '--no-trunc', '--filter', f'name=^/{name}$',
                                    '--filter', f'label={label}'], env=env, capture_output=True, text=True,
                                   timeout=15, check=True).stdout.strip()
            if owned:
                if not re.fullmatch(r'[0-9a-f]{64}', owned):
                    raise RuntimeError('Docker fixture cleanup not confirmed')
                subprocess.run([*DOCKER, 'container', 'rm', '--force', owned], env=env, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=15, check=True)


def main(argv=None):
    from remote_backup_e2e import main as run

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--docker-image', default='python:3.12-slim-bookworm',
                        help='locally cached Linux Python image (never pulled)')
    parser.add_argument('--confirm', required=True, help='same explicit consent as the native acceptance test')
    args = parser.parse_args(argv)
    repo = Path(__file__).resolve().parents[1]

    def report(_fixture_root, _controller_url, pair_path, name, uuid):
        report_from_docker(repo, pair_path, name, uuid, args.docker_image)

    return run(['--confirm', args.confirm], report_hook=report)


if __name__ == '__main__':
    raise SystemExit(main())
