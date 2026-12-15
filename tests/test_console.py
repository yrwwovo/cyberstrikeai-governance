import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from demo import audit,workbench

class ConsoleTest(unittest.TestCase):
    def setUp(self):
        root=Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(audit,'DB',root / 'registry.sqlite'))
        self.enterContext(patch.object(audit,'ARCHIVE',root / 'archive.txt'))
        audit.init()
        self.c=workbench.app.test_client()

    def register(self,name):
        x=self.c.post('/api/agents',json={'name':name})
        self.assertEqual(x.status_code,201)
        return x.json

    def submit(self,agent,value='approve'):
        return self.c.post('/api/inbox/'+agent['id'],json={'ref':'001','decision':value},
                           headers={'Authorization':'Bearer '+agent['token']})

    def test_isolation_and_dedup(self):
        a=self.register('课程一')
        b=self.register('课程二')
        self.assertEqual(self.submit(a).status_code,201)
        self.assertTrue(self.submit(a).json['duplicate'])
        self.assertEqual(self.submit(a,'deny').status_code,409)
        self.assertEqual(self.submit(dict(id=b['id'],token=a['token'])).status_code,403)
        self.assertEqual(self.submit(b).status_code,201)
        data=self.c.get('/api/console')
        self.assertNotIn(a['token'],data.text)
        self.assertEqual(len(data.json['events']),2)

    def test_lifecycle(self):
        a=self.register('课程三')
        url='/api/agents/'+a['id']
        self.c.post(url,json={'op':'pause'})
        self.assertEqual(self.submit(a).status_code,403)
        self.c.post(url,json={'op':'resume'})
        b=self.c.post(url,json={'op':'rotate'}).json
        self.assertEqual(self.submit(a).status_code,403)
        self.assertEqual(self.submit(b).status_code,201)
        self.assertEqual(self.submit(b,'unknown').status_code,400)
        self.assertEqual(self.c.post('/api/agents',json={'name':'课程三'}).status_code,409)

    def test_host_samples(self):
        row=['abc','guard','completed',123,'EV-0003','approve',False]
        for _ in range(2):
            audit.save_sample('ok',100,0,None,[row])
        audit.init()
        data=self.c.get('/api/console').json
        self.assertEqual(len(data['events']),1)
        self.assertEqual([x['delta'] for x in data['logs']],[0,1])
        self.assertEqual(data['events'][0]['executed'],0)
        self.c.post('/api/agents/cyberstrikeai',json={'op':'pause'})
        audit.save_sample('ok',105,1,None,[])
        self.assertEqual(len(self.c.get('/api/console').json['logs']),2)

    def test_archive_minimization(self):
        audit.ARCHIVE.write_text('{"verdict":"approve","executed":false,"action_id":"ACT-0123","evidence_id":"EV-0123","secret":"hidden-test"}')
        data=self.c.get('/api/console')
        self.assertEqual(data.json['archive']['items'][0]['ref'],'EV-0123')
        self.assertNotIn('hidden-test',data.text)
        self.assertEqual(self.c.post('/api/agents',json={'name':'abc'},headers={'Origin':'https://example.com'}).status_code,403)
