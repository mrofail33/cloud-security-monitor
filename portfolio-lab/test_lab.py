import unittest
from lab import correlate,fixture
class Tests(unittest.TestCase):
    def test_incidents(self): self.assertEqual([i['severity'] for i in correlate(fixture())],['medium','high','high'])
    def test_sorted(self): self.assertEqual(correlate(fixture()),correlate(fixture()[::-1]))
    def test_duplicate(self): self.assertEqual(correlate(fixture()),correlate(fixture()+fixture()))
    def test_noise(self): self.assertEqual(correlate(fixture()[-2:]),[])
    def test_unprivileged(self):
        e=fixture()[6]; e['privileged_group']=False; self.assertEqual(correlate([e]),[])
    def test_account_isolation(self):
        e=fixture(); e[5]['account']='other'; self.assertNotIn('success after repeated failures',[i['type'] for i in correlate(e)])
    def test_expiry(self):
        e=fixture(); e[5]['time']='2026-01-01T01:00:00+00:00'; self.assertNotIn('success after repeated failures',[i['type'] for i in correlate(e)])
