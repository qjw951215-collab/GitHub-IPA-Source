import importlib.util
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

P=Path(__file__).resolve().parents[1]/"scripts"/"sync.py"
spec=importlib.util.spec_from_file_location("sync",P)
sync=importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync)

def asset(name="Example.ipa",url=None,size=100):
    return {"name":name,"browser_download_url":url or "https://github.com/example/project/releases/download/v1.0/"+name,"size":size,"state":"uploaded"}

class SourceTests(unittest.TestCase):
    def test_official_asset(self):
        self.assertTrue(sync.official(asset(),"example/project","v1.0"))
        for name in ["Example-tvOS.ipa","Example.tipa","Example-nightly.ipa","Example-simulator.ipa","Example.ipa.zip"]:
            self.assertFalse(sync.official(asset(name),"example/project","v1.0"))
        self.assertFalse(sync.official(asset(url="https://other.example/example.ipa"),"example/project","v1.0"))
        self.assertFalse(sync.official(asset(url="https://github.com/notmine/project/releases/download/v1.0/Example.ipa"),"example/project","v1.0"))
        self.assertFalse(sync.official(asset(size=0),"example/project","v1.0"))
    def test_safe_discovery(self):
        m={"full_name":"example/app","description":"An iOS notes app","topics":["ios-app"],"license":{"spdx_id":"MIT"},"stargazers_count":500}
        self.assertTrue(sync.safe_discovery(m))
        for change in [{"fork":True},{"archived":True},{"license":None},{"description":"cracked app"},{"stargazers_count":0}]:
            self.assertFalse(sync.safe_discovery({**m,**change}))
    def test_untrusted_candidate_stays_quarantined(self):
        m={"full_name":"unknown/app","owner":{"login":"unknown"},"topics":["ios-app"]}
        self.assertIsNone(sync.publisher_entry(m,{},[]))
    def test_official_publisher_discovery_can_promote(self):
        import io, json
        a=asset("Example.ipa","https://github.com/rrroyal/example/releases/download/v1.0/Example.ipa")
        m={"full_name":"rrroyal/example","owner":{"login":"rrroyal"},"topics":["ios-app"],"default_branch":"main"}
        feed={"apps":[{"name":"Example","bundleIdentifier":"org.example.app","developerName":"rrroyal","iconURL":"https://raw.githubusercontent.com/rrroyal/example/main/icon.png","localizedDescription":"Example notes","versions":[{"downloadURL":a["browser_download_url"]}]}]}
        with patch.object(sync,"open_public",return_value=io.BytesIO(json.dumps(feed).encode())):
            e=sync.publisher_entry(m,{},[a])
        self.assertEqual(e["bundleIdentifier"],"org.example.app")
        self.assertEqual(e["publisherSource"],"altstore-source.json")
    def test_seed_feed(self):
        data=sync.read_json(sync.ROOT/"source.json")
        sync.validate(data)
    def test_version_matches_flat_fields(self):
        row={"name":"Example","bundleIdentifier":"org.example.app","developerName":"Example","type":1,"lock":0,"version":"1.0","versionDate":"2026-12-01T00:00:00Z","versionDescription":"Demo","localizedDescription":"Demo","iconURL":"https://raw.githubusercontent.com/example/project/main/icon.png","downloadURL":"https://github.com/example/project/releases/download/v1.0/Example.ipa","size":100,"repository":"https://github.com/example/project","license":"MIT","versions":[{"version":"1.1","date":"2026-12-01T00:00:00Z","downloadURL":"https://github.com/example/project/releases/download/v1.0/Example.ipa","size":100}]}
        with self.assertRaises(AssertionError): sync.validate(sync.source([row]))
    def test_duplicate_rejected(self):
        data=sync.read_json(sync.ROOT/"source.json")
        data["apps"].append(data["apps"][0])
        with self.assertRaises(AssertionError): sync.validate(data)

if __name__=="__main__":
    unittest.main()
