"""Opt-in PostgreSQL integration test. Requires a disposable DB named ia_test."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from audit import store as s
from audit.database import dump_postgres
from audit.services import evidence, telegram_command


@unittest.skipUnless(os.getenv('PGDATABASE') == 'ia_test', 'requires isolated ia_test database')
class PostgreSQL(unittest.TestCase):
    def test_postgres(self):
        s.init(None)
        with s.connect(None,True) as db:
            self.assertEqual(s.dashboard(db)['nodes'], [], 'requires a fresh database')
            db.execute('ALTER TABLE reports DROP COLUMN node')
            db.execute('ALTER TABLE outbox DROP COLUMN kind')
            db.execute('ALTER TABLE events DROP COLUMN end_reason')
        s.init(None)
        with s.connect(None,True) as db:
            self.assertEqual(db.execute('SELECT current_database()').fetchone()[0], 'ia_test')
            self.assertEqual(s.dashboard(db)['nodes'], [], 'requires a fresh database')
            token = s.enroll(db,s.issue(db,'test'))
            s.issue(db,'pending')
            s.configure(db,{'disk':70})
            for i in range(2):
                s.report(db,token,dict(arch='x86_64',version='test',sampled=s.now(),host=dict(cpu=42),instances=[dict(
                    name='demo',project='default',status='Running',disk=8,disk_total=10,tcp=25+i,rx_bytes=9,tx_bytes=3)]))
            s.maintain(db)
            data = s.dashboard(db)
            self.assertEqual(data['nodes'][0]['host']['cpu'],42)
            self.assertEqual(data['events'][0]['hits'],2)
            self.assertEqual(sum(x['rx'] for x in data['trend']),18)
            self.assertIn('series',evidence(db,1,'default/demo','hour')[1])
            self.assertIn('demo',telegram_command(db,{'chat':{'type':'private','id':3},'from':{'id':3},'text':'/alerts'},3))
            self.assertEqual(data['unacked'], 1)
            s.acknowledge(db,1)
            self.assertEqual(s.dashboard(db)['unacked'], 0)
            s.configure(db, {'alert_disk': 0})
            self.assertEqual(s.dashboard(db)['events'][0]['end_reason'], 'disabled')
            history = s.network(db, dict(id=1, target='default/demo', hours=1))
            self.assertEqual(sum(b['traffic'] for b in history['rows']), 24)
            json.dumps(data)
            from audit import storage
            scope = dict(node=1, start=0, end=s.now()+1)
            preview = storage.preview(db, scope)
            self.assertGreater(preview['size'], 0)
            self.assertEqual(preview['counts']['samples'], 2)
            storage.purge(db, dict(scope, counts=preview['counts'], confirm='清除历史'))
            self.assertEqual(storage.preview(db, scope)['counts']['samples'], 0)
            self.assertEqual(len(s.dashboard(db)['nodes'][0]['instances']), 1)
        with tempfile.TemporaryDirectory() as tmp:
            archive=Path(tmp)/'db.dump'
            dump_postgres(archive)
            subprocess.run(['pg_restore','--exit-on-error','--no-owner','--dbname=ia_restore',str(archive)],check=True)
            import psycopg
            with psycopg.connect(dbname='ia_restore') as restored:
                self.assertEqual(restored.execute('SELECT count(*) FROM nodes').fetchone()[0],1)
                for table in ['pairing','outbox']:
                    self.assertEqual(restored.execute('SELECT count(*) FROM '+table).fetchone()[0],0)
