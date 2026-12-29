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
            s.acknowledge(db,1)
            history = s.network(db, dict(id=1, target='default/demo', hours=1))
            self.assertEqual(sum(b['traffic'] for b in history['rows']), 24)
            json.dumps(data)
        with tempfile.TemporaryDirectory() as tmp:
            archive=Path(tmp)/'db.dump'
            dump_postgres(archive)
            subprocess.run(['pg_restore','--exit-on-error','--no-owner','--dbname=ia_restore',str(archive)],check=True)
            import psycopg
            with psycopg.connect(dbname='ia_restore') as restored:
                self.assertEqual(restored.execute('SELECT count(*) FROM nodes').fetchone()[0],1)
                for table in ['pairing','outbox']:
                    self.assertEqual(restored.execute('SELECT count(*) FROM '+table).fetchone()[0],0)
