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
    def test_unknown_publisher_can_safely_promote(self):
        import io, json
        a=asset("Example.ipa","https://github.com/unknown/example/releases/download/v1.0/Example.ipa")
        a["digest"]="sha256:"+"a"*64
        m={"full_name":"unknown/example","owner":{"login":"unknown"},"topics":["ios-app"],"default_branch":"main","description":"An iOS notes app","license":{"spdx_id":"MIT"},"stargazers_count":5000,"created_at":"2020-01-01T00:00:00Z"}
        rel={"tag_name":"v1.0","published_at":"2026-12-01T00:00:00Z"}
        feed={"apps":[{"name":"Example","bundleIdentifier":"org.example.app","developerName":"unknown","iconURL":"https://raw.githubusercontent.com/unknown/example/main/icon.png","localizedDescription":"Example notes","versions":[{"downloadURL":a["browser_download_url"],"size":100,"version":"1.0","sha256":"a"*64}]}]}
        with patch.object(sync,"manifest_sources",return_value=[("altstore-source.json","https://raw.githubusercontent.com/unknown/example/main/altstore-source.json")]), patch.object(sync,"open_public",return_value=io.BytesIO(json.dumps(feed).encode())):
            e=sync.publisher_entry(m,rel,[a])
        self.assertEqual(e["bundleIdentifier"],"org.example.app")
        self.assertEqual(e["publisherSource"],"altstore-source.json")
        self.assertEqual(e["publisherSHA256"],"a"*64)
    def test_unsafe_and_low_trust_auto_review(self):
        m={"full_name":"unknown/example","topics":["ios-app"],"description":"An iOS notes app","license":{"spdx_id":"MIT"},"stargazers_count":5000,"created_at":"2020-01-01T00:00:00Z"}
        self.assertIsNone(sync.auto_metadata_reason(m))
        for change in [{"description":"YouTube streaming downloader"},{"description":"notes app that uses jailbreak tools"},{"description":"a powerful app"},{"stargazers_count":50},{"fork":True},{"created_at":"2026-12-25T00:00:00Z"},{"topics":["windows"]}]:
            self.assertIsNotNone(sync.auto_metadata_reason({**m,**change}))
    def test_manifest_hash_cannot_disagree(self):
        x={"digest":"sha256:"+"a"*64}
        self.assertEqual(sync.manifest_hash({"sha256":"a"*64},x),"a"*64)
        self.assertIsNone(sync.manifest_hash({"sha256":"b"*64},x))
        self.assertIsNone(sync.manifest_hash({},{}))
    def test_auto_binary_privacy_checks(self):
        fixture={"privacyKeys":["NSCalendarsUsageDescription"],"backgroundModes":[],"extensionPoints":[],"containsConfigurationProfiles":False}
        self.assertTrue(sync.low_risk_binary(fixture))
        for change in [{"privacyKeys":["NSContactsUsageDescription"]},{"backgroundModes":["location"]},{"extensionPoints":["com.apple.keyboard-service"]},{"containsConfigurationProfiles":True}]:
            self.assertFalse(sync.low_risk_binary({**fixture,**change}))
        self.assertFalse(sync.low_risk_binary({}))
    def test_native_client_categories(self):
        self.assertEqual(sync.category_info("games")[0],2)
        self.assertEqual(sync.category_info("entertainment")[0],3)
        self.assertEqual(sync.category_info("utilities")[0],4)
        self.assertEqual(sync.category_info("books")[0],1)
    def test_crawl_cursor_rotates_and_advances_pages(self):
        state={"queryCursor":0,"queryPages":{}}
        jobs=sync.crawl_plan(state)
        self.assertEqual(jobs[0][0],0)
        sync.crawl_page_done(state,0,1,800)
        self.assertEqual(state["queryPages"]["0"],2)
        self.assertEqual(sync.crawl_plan(state)[0][0],sync.SEARCH_BATCH)
        state["queryCursor"]=0
        self.assertEqual(sync.crawl_plan(state)[0][2],2)
        sync.crawl_page_done(state,0,2,75)
        self.assertEqual(state["queryPages"]["0"],1)
    def test_release_manifest_same_publisher(self):
        a={"name":"source.json","size":100,"state":"uploaded","browser_download_url":"https://github.com/example/project/releases/download/v1.0/source.json"}
        self.assertTrue(sync.official_manifest_asset(a,"example/project","v1.0"))
        self.assertFalse(sync.official_manifest_asset({**a,"browser_download_url":"https://github.com/mirror/project/releases/download/v1.0/source.json"},"example/project","v1.0"))
    def test_deep_download_budget(self):
        with patch.object(sync,"deep_download_bytes",sync.MAX_DEEP_BYTES):
            with self.assertRaises(sync.DeferredValidation):
                sync.inspect_ipa("https://github.com/example/project/releases/download/v1/Example.ipa",100,None,None)
    def test_curated_discovery_entries_unique(self):
        seeds=sync.read_json(sync.ROOT/"catalog.json",[])
        self.assertEqual(len({sync.catalog_key(e) for e in seeds}),len(seeds))
        self.assertTrue(all(e.get("bundleIdentifier") or e.get("reviewedOrigin") for e in seeds))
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
