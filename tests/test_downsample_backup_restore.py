"""Offline archive tests: run the real TOC checks, never Docker or a live database."""
from pathlib import Path
import shlex
import shutil
import subprocess
import unittest
from unittest.mock import patch

from audit.database import dump_postgres


SCRIPT = (Path(__file__).resolve().parents[1] / 'deploy' / 'iaudit').read_text(encoding='utf-8')
NODES = '1; 0 1 TABLE DATA public nodes auditor\n'
ROLLUPS = '2; 0 2 TABLE DATA public history_rollups auditor\n'
POLICY = '3; 0 3 TABLE DATA public downsample_policy auditor\n'
RUNS = '4; 1259 4 TABLE public downsample_runs auditor\n'


class DownsampleBackup(unittest.TestCase):
    def test_both_dump_paths_keep_history_and_policy_not_run_data(self):
        with patch('audit.database.subprocess.run') as run:
            dump_postgres(Path('offline.dump'))
        api = run.call_args_list[0].args[0]
        cli, = (shlex.split(line) for line in SCRIPT.replace('\\\n', '').splitlines() if ' postgres pg_dump ' in line)
        for args in (api, cli):
            self.assertIn('--exclude-table-data=public.downsample_runs', args)
            self.assertNotIn('--exclude-table=public.downsample_runs', args)
            self.assertFalse(any('history_rollups' in arg or 'downsample_policy' in arg for arg in args))


@unittest.skipUnless(shutil.which('bash'), 'requires Bash for the restore preflight')
class DownsampleRestore(unittest.TestCase):
    def cleanup(self, toc):
        # Isolate only the preflight and the one cleanup command. The stub returns
        # the supplied TOC, then prints the final SQL argument instead of running it.
        probe = SCRIPT[SCRIPT.index('archive_toc='):SCRIPT.index("read -rp", SCRIPT.index('archive_toc='))]
        cleanup, = (line for line in SCRIPT.splitlines() if ' postgres psql ' in line and 'public.commands' in line)
        script = r'''set -euo pipefail
file=/dev/null
toc=$1
fake_dc() {
    case "$*" in
        'exec -T postgres pg_restore --list') printf '%s\n' "$toc";;
        'exec -T postgres psql '*) printf '%s\n' "${@: -1}";;
        *) return 99;;
    esac
}
dc=(fake_dc)
''' + probe + '\n' + cleanup.removesuffix(' >/dev/null')
        return subprocess.run(['bash', '--noprofile', '--norc', '-c', script, '--', toc],
                              capture_output=True, encoding='utf-8', timeout=10)

    def test_restore_keeps_archived_tables_but_always_resets_progress(self):
        for extra in ('', ROLLUPS, POLICY, ROLLUPS + POLICY + RUNS,
                      ROLLUPS + POLICY + RUNS + '5; 0 4 TABLE DATA public downsample_runs auditor\n'):
            with self.subTest(extra=extra):
                result = self.cleanup(NODES + extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('public.downsample_runs', result.stdout)
                self.assertEqual('public.history_rollups' in result.stdout, ROLLUPS not in extra)
                self.assertEqual('public.downsample_policy' in result.stdout, POLICY not in extra)

    def test_ambiguous_durable_table_entries_abort_before_cleanup(self):
        for extra in (ROLLUPS * 2, POLICY * 2, '2; 1259 2 TABLE public history_rollups auditor',
                      '3; 1259 3 TABLE public downsample_policy auditor', POLICY.replace('public', 'other')):
            with self.subTest(extra=extra):
                result = self.cleanup(NODES + extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
