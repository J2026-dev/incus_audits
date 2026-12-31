"""In-memory fixtures matching the single-node remote_archive.listing response."""
from copy import deepcopy
import unittest
from uuid import UUID

from audit.archive_retention import preview

DAY = 86400
TS = 1900000000
INSTANCE = str(UUID(int=0xabc))


def entry(index, age, *, target='p/web', uuid=INSTANCE, size=100):
    name = f'ia-backup-{index:064x}.tar.gz'
    artifact = dict(object_name=name, size_bytes=size, sha256='a' * 64)
    receipt = dict(id=str(UUID(int=index)), node=1, target=target, uuid=uuid,
                   status='succeeded', artifact=artifact)
    return dict(object_name=name, modified=TS - age * DAY, size_bytes=size, receipt=receipt,
                verification=dict(result='verified', observed=TS))


def snapshot(*objects):
    catalog = dict(observed=TS - 60, truncated=False, objects=list(objects), quota_used=None, quota_available=None)
    return dict(ts=TS, nodes=[dict(node=1, catalog=catalog, latest=None)])


class ArchiveRetention(unittest.TestCase):
    def test_age_boundary_ties_order_and_no_mutation(self):
        data = snapshot(entry(1, 7, size=17), entry(2, 3), entry(3, 2), entry(4, 3), entry(5, 7))
        data['nodes'][0]['catalog']['objects'][0]['modified'] -= 1
        before = deepcopy(data)
        result = preview(data, TS, keep_days=7, keep_last=2)
        self.assertEqual(result['cutoff'], TS - 7 * DAY)
        self.assertEqual([i['reason'] for i in result['items']],
                         ['outside_policy', 'keep_last', 'keep_last', 'keep_last', 'within_days'])
        self.assertEqual(result['summary'], dict(total=dict(count=5, size_bytes=417),
                                                 keep=dict(count=4, size_bytes=400),
                                                 candidate=dict(count=1, size_bytes=17),
                                                 review=dict(count=0, size_bytes=0)))
        self.assertEqual(data, before)
        self.assertEqual(result, preview(data, TS, 7, 2))
        self.assertTrue(result['notes'])
        self.assertNotIn('receipt', result['items'][0])
        result['items'][0]['modified'] = 0
        self.assertEqual(data, before)

    def test_scope_by_exact_target_uuid_and_node(self):
        data = snapshot(entry(1, 19), entry(2, 15, uuid=str(UUID(int=123))),
                        entry(3, 12, target='P/web'), entry(4, 10, target='p/other'),
                        entry(5, 8, uuid=INSTANCE.upper()), entry(6, 4))
        data['nodes'][0]['catalog']['objects'][-1]['receipt']['node'] = 2
        items = preview(data, TS, 1, 1)['items']
        self.assertEqual([i['decision'] for i in items], ['candidate', 'keep', 'keep', 'keep', 'keep', 'review'])
        self.assertIsNone(items[-1]['target'])
        self.assertEqual(items[-2]['uuid'], INSTANCE)

    def test_newest_unusable_does_not_replace_last_verified(self):
        newest, second = entry(1, 2), entry(2, 3)
        newest['verification'] = None
        second['verification']['result'] = 'mismatch'
        usable = entry(3, 10)
        usable['verification']['observed'] = TS - 8 * DAY
        result = preview(snapshot(newest, second, usable, entry(4, 12)), TS, 1, 2)
        self.assertEqual([i['reason'] for i in result['items']],
                         ['verification_missing', 'verification_failed', 'keep_verified', 'outside_policy'])
        self.assertEqual(result['summary']['keep']['count'], 1)
        self.assertEqual(result['summary']['review']['count'], 2)
        self.assertEqual(preview(snapshot(newest, second), TS, 1, 1)['summary']['candidate']['count'], 0)

    def test_conflict_cannot_serve_as_verified_fallback(self):
        changed, wrong_size = entry(1, 2), entry(2, 3)
        changed['verification']['observed'] = TS - 4 * DAY
        wrong_size['size_bytes'] += 1
        result = preview(snapshot(changed, wrong_size, entry(3, 10)), TS, 1, 1)
        self.assertEqual([i['decision'] for i in result['items']], ['review', 'review', 'keep'])
        self.assertEqual(result['summary']['candidate']['count'], 0)

    def test_incomplete_or_conflicting_evidence_never_qualifies(self):
        cases = [({'size_bytes': None}, 'size_unknown'), ({'size_bytes': 101}, 'size_mismatch'),
                 ({'modified': None}, 'modified_invalid'), ({'modified': TS - 1}, 'modified_invalid'),
                 ({'receipt': None}, 'unmatched'), ({'verification': None}, 'verification_missing')]
        for result in ('missing', 'mismatch', 'failed', 'other'):
            cases.append((dict(verification=dict(result=result, observed=TS)), 'verification_failed'))
        for stamp in (None, False, TS + 1, TS - 31 * DAY):
            cases.append((dict(verification=dict(result='verified', observed=stamp)), 'verification_invalid'))
        cases.append((dict(verification=dict(result='verified', observed=TS - 11 * DAY)),
                      'modified_after_verification'))
        for fields, reason in cases:
            with self.subTest(fields=fields):
                obj = entry(2, 10) | fields
                result = preview(snapshot(entry(1, 2), obj), TS, 1, 1)
                self.assertEqual(result['items'][1]['reason'], reason)
                self.assertEqual(result['summary']['candidate'], dict(count=0, size_bytes=0))

    def test_malformed_receipts_and_ambiguous_matches(self):
        for fields in (dict(node=True), dict(status='failed'), dict(target='p/../x'), dict(uuid=''),
                       dict(id='?'), dict(artifact=None)):
            with self.subTest(fields=fields):
                obj = entry(2, 10)
                obj['receipt'].update(fields)
                self.assertEqual(preview(snapshot(entry(1, 1), obj), TS, 1, 1)['items'][1]['reason'], 'unmatched')
        for fields in (dict(object_name=entry(3, 1)['object_name']), dict(sha256='bad'), dict(size_bytes=True)):
            obj = entry(2, 10)
            obj['receipt']['artifact'].update(fields)
            self.assertEqual(preview(snapshot(entry(1, 1), obj), TS, 1, 1)['items'][1]['reason'], 'unmatched')
        old, other = entry(2, 10), entry(3, 12)
        other['receipt']['id'] = old['receipt']['id']
        for duplicate in (deepcopy(old), other):
            result = preview(snapshot(entry(1, 2), old, duplicate), TS, 1, 1)
            self.assertEqual([i['reason'] for i in result['items']], ['keep_last', 'ambiguous', 'ambiguous'])

    def test_catalog_guard_uses_evaluation_time_not_snapshot_time(self):
        data = snapshot(entry(1, 2), entry(2, 10))
        row = data['nodes'][0]
        row['catalog']['observed'] = TS - DAY
        self.assertEqual(preview(data, TS, 1, 1)['summary']['candidate']['count'], 1)
        for fields, now, issue in (({}, TS + 1, 'catalog_stale'), (dict(truncated=True), TS, 'catalog_truncated'),
                                   (dict(truncated=0), TS, 'catalog_invalid'), (dict(observed=TS + 1), TS, 'catalog_invalid'),
                                   (dict(observed=None), TS, 'catalog_invalid')):
            with self.subTest(issue=issue):
                changed = deepcopy(data)
                changed['nodes'][0]['catalog'].update(fields)
                result = preview(changed, now, 1, 1)
                self.assertEqual(result['catalog_issue'], issue)
                self.assertEqual([i['decision'] for i in result['items']], ['review', 'review'])
                self.assertEqual(result['summary']['candidate']['count'], 0)
        row['latest'] = dict(action='list', result='failed')
        self.assertEqual(preview(data, TS, 1, 1)['catalog_issue'], 'catalog_unconfirmed')

    def test_missing_is_not_empty_and_overview_is_not_detail(self):
        data = snapshot()
        self.assertIsNone(preview(data, TS, 1, 1)['catalog_issue'])
        data['nodes'][0]['catalog'] = None
        result = preview(data, TS, 1, 1)
        self.assertEqual(result['catalog_issue'], 'catalog_missing')
        self.assertEqual(result['items'], [])
        data['nodes'][0]['catalog'] = dict(count=2, observed=TS, truncated=False)
        with self.assertRaises(ValueError):
            preview(data, TS, 1, 1)

    def test_no_rounding_or_partial_byte_totals(self):
        for size in (None, True, 2**53, 2**53 - 1):
            with self.subTest(size=size):
                unknown = entry(3, 12)
                unknown.update(size_bytes=size, receipt=None)
                result = preview(snapshot(entry(1, 2), entry(2, 10), unknown), TS, 1, 1)
                self.assertEqual(result['summary']['candidate'], dict(count=1, size_bytes=100))
                self.assertIsNone(result['summary']['total']['size_bytes'])
                expected = size if size == 2**53 - 1 else None
                self.assertEqual(result['items'][2]['size_bytes'], expected)
                self.assertEqual(result['summary']['review']['size_bytes'], expected)

    def test_strict_parameters_and_single_node(self):
        data = snapshot(entry(1, 2))
        self.assertEqual(preview(data, TS, 3650, 100)['summary']['keep']['count'], 1)
        for days, last in ((0, 1), (3651, 1), (True, 1), ('7', 1), (1, 0), (1, 101), (1, True), (1, 1.0)):
            with self.subTest(days=days, last=last), self.assertRaises(ValueError):
                preview(data, TS, days, last)
        for ts in (False, TS - 1, float(TS), 2**53):
            with self.assertRaises(ValueError):
                preview(data, ts, 1, 1)
        for nodes in ([], data['nodes'] * 2):
            with self.assertRaises(ValueError):
                preview(dict(ts=TS, nodes=nodes), TS, 1, 1)
