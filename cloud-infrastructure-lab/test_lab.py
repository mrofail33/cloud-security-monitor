import unittest
from lab import template, findings
class Tests(unittest.TestCase):
    def test_baseline(self): self.assertEqual(findings(template()),[])
    def test_public_ip(self):
        t=template(); t['Resources']['Private0']['Properties']['MapPublicIpOnLaunch']=True; self.assertTrue(findings(t))
    def test_route(self):
        t=template(); t['Resources']['Private1Route']['Properties']['RouteTableId']={'Ref':'PublicRouteTable'}; self.assertTrue(findings(t))
    def test_ingress(self):
        t=template(); t['Resources']['AppSecurity']['Properties']['SecurityGroupIngress']=[{'CidrIp':'0.0.0.0/0'}]; self.assertTrue(findings(t))
    def test_storage(self):
        t=template(); del t['Resources']['Logs']['Properties']['BucketEncryption']; self.assertTrue(findings(t))
    def test_access(self):
        t=template(); t['Resources']['Logs']['Properties']['PublicAccessBlockConfiguration']['BlockPublicAcls']=False; self.assertTrue(findings(t))
    def test_iam(self):
        t=template(); t['Resources']['AppRole']['Properties']['Policies'][0]['PolicyDocument']['Statement'][0]['Resource']='*'; self.assertTrue(findings(t))
    def test_backup(self):
        t=template(); t['Resources']['Logs']['Properties']['VersioningConfiguration']['Status']='Suspended'; self.assertTrue(findings(t))
