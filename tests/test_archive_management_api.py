"""Archive management and worker contracts over loopback HTTP and disposable SQLite."""
import json
import unittest
from uuid import UUID

from audit import notify, store as s
import test_management_api as fixture


ARCHIVES = 'backup/archives'
PREVIEW = 'backup/archive/preview'
REQUEST = 'backup/archive/request'
CLAIM = 'backup/archive/claim'
RESULT = 'backup/archive/result'
SCOPE = 'a' * 64
NEW_SCOPE = 'b' * 64
READY = dict(ready=True, scope=SCOPE)
SOURCE = '33333333-3333-4333-8333-000000000001'
FAILED = '33333333-3333-4333-8333-000000000002'
FOREIGN = '33333333-3333-4333-8333-000000000003'
FOREIGN_ONLY = '33333333-3333-4333-8333-000000000004'


def member(index):
    return dict(object_name=f'ia-backup-{index:064x}.tar.gz', size_bytes=1234, modified=1700000000)


ARTIFACT = dict(object_name=member(1)['object_name'], size_bytes=1234, sha256='c' * 64)


class ArchiveHTTP(unittest.TestCase):
    setUpClass = classmethod(fixture.ManagementAPI.setUpClass.__func__)
    request = fixture.ManagementAPI.request
    login = fixture.ManagementAPI.login
    database_state = fixture.ManagementAPI.database_state

    def setUp(self):
        fixture.ManagementAPI.setUp(self)
        self.report(self.agent)
        self.report(self.other_agent)
        with s.connect(self.path, True) as db:
            self.revision = db.execute('SELECT management_revision FROM nodes WHERE id=?', (self.node,)).fetchone()[0]
            # Same target, instance UUID and object name on both hosts, but different bytes.
            for job, artifact in ((SOURCE, ARTIFACT), (FOREIGN, ARTIFACT | {'sha256': 'd' * 64}),
                                  (FAILED, ARTIFACT | {'object_name': member(3)['object_name']})):
                db.execute('UPDATE remote_backup_jobs SET artifact=? WHERE id=?', (json.dumps(artifact), job))
            db.execute('INSERT INTO remote_backup_jobs(id,node,target,uuid,allow_stop,status,created,expires,'
                       'claimed,finished,artifact) SELECT ?,node,target,uuid,allow_stop,status,created,expires,'
                       'claimed,finished,? FROM remote_backup_jobs WHERE id=?',
                       (FOREIGN_ONLY, json.dumps(ARTIFACT | {'object_name': member(2)['object_name']}), FOREIGN))
        self.listing = dict(node=self.node, node_revision=self.revision, action='list', confirm='读取归档目录')
        self.verify = dict(self.listing, action='verify', source_job=SOURCE, confirm='回读校验')

    def worker(self, route, data, expected=200, *, token=None, raw=None):
        headers = {'Authorization': 'Bearer ' + (token or self.agent), 'X-Audit': None, 'Origin': None,
                   'Sec-Fetch-Site': None}
        return self.request(route, expected, data, headers=headers, raw=raw)[0]

    def report(self, token):
        self.worker('report', dict(sampled=s.now(), version='test', arch='test', instances=[dict(
            project='project', name='container', uuid=fixture.UUID, status='Stopped', ban=False)]), token=token)

    def snapshot(self, node):
        data, _ = self.request(ARCHIVES, 200, {'node': node}, self.backup)
        self.assertEqual(set(data), {'ts', 'nodes'})
        self.assertIs(type(data['ts']), int)
        self.assertCountEqual([r['node'] for r in data['nodes']],
                              [self.node, self.other_node] if node is None else [node])
        for row in data['nodes']:
            self.assertEqual(set(row), {'node', 'node_revision', 'ready', 'restore_ready', 'restore_busy',
                                        'busy', 'latest', 'catalog'})
            for key in ('ready', 'restore_ready', 'restore_busy', 'busy'):
                self.assertIs(type(row[key]), bool)
        for private in (SCOPE, NEW_SCOPE, self.agent, self.other_agent, 'receipt_digest', 'owner_revision'):
            self.assertNotIn(private, json.dumps(data))
        return {r['node']: r for r in data['nodes']}

    def detail(self):
        return self.snapshot(self.node)[self.node]

    def enqueue(self, payload):
        job, _ = self.request(REQUEST, 200, payload, self.backup)
        self.assertEqual(job, dict(id=str(UUID(job['id'])), status='pending'))
        return job['id']

    def claim(self, job=None, *, scope=SCOPE, token=None):
        self.assertEqual(self.worker(CLAIM, dict(ready=True, scope=scope), token=token), {'job': job})

    def list_job(self, count=3):
        self.claim()
        ident = self.enqueue(self.listing)
        self.claim(dict(id=ident, scope=SCOPE, action='list'))
        catalog = dict(objects=[member(i) for i in range(1, count + 1)], quota_used=4000,
                       quota_available=6000, truncated=count == 256)
        return dict(id=ident, scope=SCOPE, result='listed', catalog=catalog)

    def verify_job(self):
        ident = self.enqueue(self.verify)
        self.claim(token=self.other_agent)  # Same scope alone cannot claim another node's pending work.
        self.claim(dict(id=ident, scope=SCOPE, action='verify', artifact=ARTIFACT))
        return dict(id=ident, scope=SCOPE, result='verified')

    def operation(self, ident, status):
        data, _ = self.request('operations', 200, None, self.full, method='GET')
        entry, = [r for r in data['operations'] if r['job'] == ident]
        self.assertEqual((entry['actor'], entry['action'], entry['node'], entry['outcome'], entry['status']),
                         ('backup', REQUEST, self.node, 'queued', status))
        if status in ('succeeded', 'failed'):
            self.assertIs(type(entry['finished']), int)
        for private in (SCOPE, ARTIFACT['object_name'], ARTIFACT['sha256']):
            self.assertNotIn(private, json.dumps(entry))

    def business_state(self):
        with s.connect(self.path) as db:
            return {table: [tuple(r) for r in db.execute('SELECT * FROM ' + table + ' ORDER BY 1')]
                    for table in ('remote_backup_jobs', 'remote_backup_workers', 'remote_restore_jobs',
                                  'remote_restore_workers', 'commands', 'backup_schedules')}

    def test_large_catalog_receipt_provenance_verify_and_read_only_snapshots(self):
        before = self.business_state()
        receipt = self.list_job(256)
        raw = json.dumps(receipt).encode('ascii')
        self.assertGreater(len(raw), 32768)  # Exceeds the controller's ordinary 8 KiB request limit.
        self.assertLessEqual(len(raw), 65536)
        self.claim()  # A claimed transfer cannot be delivered twice.
        self.assertTrue(self.detail()['busy'])
        self.assertEqual(self.worker(RESULT, receipt, raw=raw), {'ok': True})
        self.operation(receipt['id'], 'succeeded')

        unchanged = self.database_state()
        rows = self.snapshot(None)
        self.assertIsNone(rows[self.other_node]['catalog'])
        summary = rows[self.node]['catalog']
        self.assertEqual(summary, dict(count=256, observed=summary['observed'], quota_used=4000,
                                       quota_available=6000, truncated=True))
        self.assertIs(type(summary['observed']), int)
        self.assertNotIn('ia-backup-', json.dumps(rows))
        node = self.detail()
        self.assertEqual(node['node_revision'], self.revision)
        self.assertTrue(node['ready'])
        self.assertFalse(node['busy'] or node['restore_ready'] or node['restore_busy'])
        catalog = node['catalog']
        self.assertEqual({k: v for k, v in catalog.items() if k != 'objects'},
                         {k: v for k, v in summary.items() if k != 'count'})
        objects = {o['object_name']: o for o in catalog['objects']}
        self.assertEqual(len(objects), 256)
        self.assertEqual(len(catalog['objects']), 256)
        for original in receipt['catalog']['objects']:
            match = None
            if original['object_name'] == ARTIFACT['object_name']:
                match = dict(id=SOURCE, node=self.node, target='project/container', uuid=fixture.UUID,
                             status='succeeded', artifact=ARTIFACT)
            self.assertEqual(objects[original['object_name']], dict(original, receipt=match, verification=None))
        self.assertEqual(self.database_state(), unchanged)

        for invalid in (FOREIGN, FOREIGN_ONLY, FAILED):
            self.request(REQUEST, 400, dict(self.verify, source_job=invalid), self.backup)
        verified = self.verify_job()
        self.assertEqual(self.worker(RESULT, verified), {'ok': True})
        self.operation(verified['id'], 'succeeded')
        node = self.detail()
        self.assertEqual((node['latest']['id'], node['latest']['status'], node['latest']['result']),
                         (verified['id'], 'succeeded', 'verified'))
        checked, = [o for o in node['catalog']['objects'] if o['verification'] is not None]
        self.assertEqual(checked['object_name'], ARTIFACT['object_name'])
        self.assertEqual(checked['verification'], dict(observed=node['latest']['finished'], result='verified'))
        self.assertEqual(self.business_state(), before)

    def test_preview_is_read_only_and_uses_only_the_current_nodes_saved_directory(self):
        query = dict(node=self.node, node_revision=self.revision, keep_days=7, keep_last=2)
        self.request(PREVIEW, 401, query)
        self.request(PREVIEW, 403, query, self.monitor)
        self.request(PREVIEW, 409, query | {'node_revision': 'older'}, self.backup)
        for fields in ({'node': None}, {'keep_days': True}, {'keep_last': 0}, {'keep_days': 3651},
                       {'keep_last': 101}, {'objects': []}, {'scope': SCOPE}, {'action': 'delete'}):
            self.request(PREVIEW, 400, query | fields, self.backup)
        row = self.request(PREVIEW, 200, query, self.backup)[0]
        self.assertEqual(row['catalog_issue'], 'catalog_missing')
        self.worker(RESULT, self.list_job(3))
        self.worker(RESULT, self.verify_job())
        before = self.database_state()
        row = self.request(PREVIEW, 200, query, self.backup)[0]
        self.assertIsNone(row['catalog_issue'])
        self.assertEqual(row['node_revision'], self.revision)
        self.assertEqual(row['summary']['total'], dict(count=3, size_bytes=3702))
        self.assertEqual(row['summary']['keep']['count'], 1)
        self.assertEqual(row['summary']['review']['count'], 2)
        self.assertEqual(row['summary']['candidate']['count'], 0)
        self.assertEqual(self.database_state(), before)
        for private in (SCOPE, ARTIFACT['sha256'], self.agent, 'receipt_digest', 'owner_revision'):
            self.assertNotIn(private, json.dumps(row))

    def test_preview_does_not_hide_failed_listing_or_unconfirmed_read_behind_other_jobs(self):
        query = dict(node=self.node, node_revision=self.revision, keep_days=1, keep_last=1)
        self.worker(RESULT, self.list_job(1))
        self.worker(RESULT, self.verify_job())
        with s.connect(self.path, True) as db:
            db.execute('UPDATE remote_archive_jobs SET created=created-31')
        next_read = self.verify_job()
        row = self.request(PREVIEW, 200, query, self.backup)[0]
        self.assertEqual(row['items'][0]['decision'], 'review')
        self.worker(RESULT, next_read)
        failed_list = self.list_job(1)
        self.worker(RESULT, dict(id=failed_list['id'], scope=SCOPE, result='failed'))
        with s.connect(self.path, True) as db:
            db.execute('UPDATE remote_archive_jobs SET created=created-31')
        self.worker(RESULT, self.verify_job())
        row = self.request(PREVIEW, 200, query, self.backup)[0]
        self.assertEqual(row['catalog_issue'], 'catalog_unconfirmed')
        self.assertEqual(row['items'][0]['decision'], 'review')

    def test_browser_permissions_revision_confirmations_and_demo(self):
        self.assertFalse(self.detail()['ready'])
        self.request(REQUEST, 400, self.listing, self.backup)
        self.claim()
        for route, data in ((ARCHIVES, {'node': None}), (REQUEST, self.listing)):
            self.request(route, 401, data)
            self.request(route, 401, data, headers={'Authorization': 'Bearer ' + self.agent})
            self.request(route, 403, data, self.monitor)
            self.request(route, 401, data, self.backup, headers={'Origin': 'https://foreign.invalid'})
            self.request(route, 401, data, self.backup, headers={'X-Audit': None})
        for bad in ({}, {'node': True}, {'node': self.node, 'scope': SCOPE}):
            self.request(ARCHIVES, 400, bad, self.backup)
        for change in ({'node_revision': 'stale'}, {'node': self.other_node}):
            self.request(REQUEST, 409, self.listing | change, self.backup)
        for change in ({'confirm': '回读校验'}, {'action': 'delete'}, {'source_job': SOURCE},
                       {'scope': SCOPE}, {'url': 'https://foreign.invalid/'}):
            self.request(REQUEST, 400, self.listing | change, self.backup)
        self.api.demo = True
        try:
            self.request(REQUEST, 400, self.listing, self.backup)
            self.worker(CLAIM, READY, 401)
            self.worker(RESULT, dict(id=SOURCE, scope=SCOPE, result='failed'), 401)
        finally:
            self.api.demo = False
        self.claim()
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM remote_archive_jobs').fetchone()[0], 0)
            rejected = db.execute('SELECT actor,outcome FROM operations WHERE action=?', (REQUEST,)).fetchall()
        self.assertTrue(rejected)
        self.assertTrue(all(tuple(row) == ('backup', 'rejected') for row in rejected))

    def test_agent_only_closed_catalog_and_canonical_receipt_deduplication(self):
        for invalid in ({'ready': True}, {'ready': 1, 'scope': SCOPE}, dict(READY, ready=False),
                        dict(READY, scope=SCOPE.upper()), dict(READY, scope=SCOPE[:-1])):
            self.worker(CLAIM, invalid, 400)
        receipt = self.list_job()
        for route, body in ((CLAIM, READY), (RESULT, receipt)):
            self.request(route, 401, body, self.full)
            self.worker(route, body, 401, token='not-enrolled')
        self.api.demo = True
        try:
            self.worker(RESULT, receipt, 401)  # Otherwise valid, already claimed and correctly scoped.
        finally:
            self.api.demo = False
        self.worker(RESULT, receipt, 401, token=self.other_agent)
        self.worker(RESULT, dict(receipt, scope=NEW_SCOPE), 401)
        self.worker(RESULT, dict(receipt, extra=True), 400)
        self.worker(RESULT, dict(id=receipt['id'], scope=SCOPE, result='verified'), 400)
        for change in ({'objects': [member(1), member(1)]}, {'objects': [member(i) for i in range(257)]},
                       {'objects': [dict(member(1), object_name='../secret')]}, {'quota_used': True},
                       {'objects': [dict(member(1), receipt=ARTIFACT)]}, {'truncated': 0}):
            self.worker(RESULT, dict(receipt, catalog=receipt['catalog'] | change), 400)
        self.assertIsNone(self.detail()['catalog'])
        self.assertEqual(self.worker(RESULT, receipt), {'ok': True})
        canonical = json.dumps(receipt, sort_keys=True, separators=(',', ':'))
        with s.connect(self.path) as db:
            row = db.execute('SELECT receipt_digest FROM remote_archive_jobs WHERE id=?', (receipt['id'],)).fetchone()
        self.assertEqual(row[0], s.digest(canonical))
        before = self.database_state()
        self.assertEqual(self.worker(RESULT, receipt, raw=canonical), {'ok': True})
        self.worker(RESULT, dict(receipt, catalog=dict(receipt['catalog'], quota_used=999)), 400)
        self.assertEqual(self.database_state(), before)
        self.request(REQUEST, 400, self.listing, self.backup)  # No immediate repeat transfer.

    def test_failed_verification_is_immutable_and_alerts_once(self):
        self.worker(RESULT, self.list_job())
        for change in ({'confirm': '读取归档目录'}, {'artifact': ARTIFACT}, {'object_name': ARTIFACT['object_name']}):
            self.request(REQUEST, 400, self.verify | change, self.backup)
        with s.connect(self.path, True) as db:
            s.put(db, notify.BACKUP_ENABLED, 1)  # Only an outbox; fixture starts no delivery workers.
        verified = self.verify_job()
        mismatch = dict(verified, result='mismatch')
        self.worker(RESULT, mismatch)
        self.worker(RESULT, mismatch)
        self.worker(RESULT, verified, 400)
        self.operation(verified['id'], 'failed')
        row = self.detail()
        matched, = [o for o in row['catalog']['objects'] if o['receipt']]
        self.assertEqual(matched['verification'], dict(result='mismatch', observed=row['latest']['finished']))
        with s.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM outbox WHERE kind=?',
                                        (notify.BACKUP_RESULT + 'archive:verification:mismatch',)).fetchone()[0], 1)

    def test_history_restore_cannot_ignore_known_mismatch_and_can_retry_after_verification(self):
        self.worker('restore/claim', dict(ready=True, project='recovery', pool='pool'))
        self.worker(RESULT, self.list_job(1))
        restore = dict(id=self.node, node_revision=self.revision, source_job=SOURCE,
                       new_name='copy', confirm='recovery/copy')
        first = self.verify_job()
        self.worker(RESULT, dict(first, result='mismatch'))
        self.request('restore/request', 400, restore, self.backup)
        with s.connect(self.path, True) as db:
            db.execute('UPDATE remote_archive_jobs SET created=created-31 WHERE id=?', (first['id'],))
        self.worker(RESULT, self.verify_job())
        self.request('restore/request', 200, restore, self.backup)

    def test_restore_rejects_known_length_conflict_before_queueing(self):
        self.worker('restore/claim', dict(ready=True, project='recovery', pool='pool'))
        receipt = self.list_job(1)
        receipt['catalog']['objects'][0]['size_bytes'] += 1
        self.worker(RESULT, receipt)
        restore = dict(id=self.node, node_revision=self.revision, source_job=SOURCE,
                       new_name='copy', confirm='recovery/copy')
        self.request('restore/request', 400, restore, self.backup)
        with s.connect(self.path) as db:
            self.assertFalse(db.execute("SELECT 1 FROM remote_restore_jobs WHERE target='recovery/copy'").fetchone())

    def test_scope_rotation_and_withdrawal_discard_catalog_and_inflight_work(self):
        listed = self.list_job()
        self.worker(RESULT, listed)
        pending = self.enqueue(self.verify)
        self.claim(scope=NEW_SCOPE)
        self.operation(pending, 'failed')
        self.worker(RESULT, listed, 401)
        self.assertIsNone(self.detail()['catalog'])
        self.request(REQUEST, 400, self.verify, self.backup)
        ident = self.enqueue(self.listing)  # New scope does not inherit the previous scope's cooldown.
        self.claim(dict(id=ident, action='list', scope=NEW_SCOPE), scope=NEW_SCOPE)
        self.assertEqual(self.worker(CLAIM, {'ready': False}), {'job': None})
        self.worker(RESULT, dict(listed, id=ident, scope=NEW_SCOPE), 401)
        self.operation(ident, 'failed')
        self.assertFalse(self.detail()['ready'])
        self.request(REQUEST, 400, self.listing, self.backup)

    def test_same_node_ambiguous_successes_are_not_verification_sources(self):
        with s.connect(self.path, True) as db:
            db.execute('UPDATE remote_backup_jobs SET node=?,artifact=? WHERE id=?',
                       (self.node, json.dumps(ARTIFACT), FOREIGN_ONLY))
        self.worker(RESULT, self.list_job(1))
        obj, = self.detail()['catalog']['objects']
        self.assertIsNone(obj['receipt'])
        for source in (SOURCE, FOREIGN_ONLY):
            self.request(REQUEST, 400, dict(self.verify, source_job=source), self.backup)
        self.claim()

    def test_restore_grant_is_separate_and_changed_node_revision_blocks_delivery(self):
        self.worker('restore/claim', dict(ready=True, project='recovery', pool='pool'))
        row = self.detail()
        self.assertTrue(row['restore_ready'])
        self.assertFalse(row['ready'])
        self.request(REQUEST, 400, self.listing, self.backup)
        self.claim()
        ident = self.enqueue(self.listing)
        self.operation(ident, 'pending')
        with s.connect(self.path, True) as db:
            s.rotate_node_revision(db, self.node)
        self.claim()
        self.operation(ident, 'failed')
        self.assertIsNone(self.detail()['catalog'])

    def test_revoked_owner_cannot_dispatch_even_after_permission_returns(self):
        self.claim()
        ident = self.enqueue(self.listing)
        update = dict(action='update', username='backup', superuser=False, permissions=[])
        self.request('administrators', 200, update, self.full)
        self.request(ARCHIVES, 401, {'node': None}, self.backup)
        self.request(ARCHIVES, 403, {'node': None}, self.login('backup'))
        self.request('administrators', 200, dict(update, permissions=['backup']), self.full)
        self.claim()  # Regrant does not restore the old owner revision.
        self.operation(ident, 'failed')

    def test_rebind_invalidates_token_revision_and_archive_but_preserves_operation(self):
        listed = self.list_job()
        self.worker(RESULT, listed)
        code, _ = self.request('rebind', 200, dict(id=self.node, confirm='management-node',
                                                    node_revision=self.revision), self.full)
        self.claim()  # The old token cannot advertise readiness while pairing is pending.
        self.assertFalse(self.detail()['ready'])
        replacement = self.worker('enroll', {}, token=code['code'])['token']
        self.worker(CLAIM, READY, 401)
        self.worker(RESULT, listed, 401)
        self.report(replacement)
        self.claim(token=replacement)
        current = self.detail()
        self.assertNotEqual(current['node_revision'], self.revision)
        self.assertIsNone(current['catalog'])
        self.assertIsNone(current['latest'])
        self.request(REQUEST, 409, self.listing, self.backup)
        self.worker(RESULT, listed, 401, token=replacement)
        self.operation(listed['id'], 'succeeded')

    def test_expired_claim_cannot_write_catalog_and_snapshot_does_not_run_maintenance(self):
        listed = self.list_job()
        with s.connect(self.path, True) as db:
            db.execute('UPDATE remote_archive_jobs SET expires=claimed WHERE id=?', (listed['id'],))
            db.execute('UPDATE remote_archive_workers SET seen=? WHERE node=?', (s.now() - 600, self.node))
        before = self.database_state()
        row = self.detail()
        self.assertFalse(row['ready'] or row['busy'])
        self.assertIsNone(row['catalog'])
        self.worker(RESULT, listed, 400)
        self.assertEqual(self.database_state(), before)


if __name__ == '__main__':
    unittest.main()
