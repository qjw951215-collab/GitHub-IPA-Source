#!/usr/bin/env python3
"""Generate an original-release-only iOS source with conservative discovery."""
import datetime as dt
import hashlib
import json
import os
import plistlib
import re
import sys
import tempfile
import urllib.error
import urllib.parse as u
import urllib.request as http
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
URL = "https://raw.githubusercontent.com/qjw951215-collab/GitHub-IPA-Source/main/source.json"
WEB = "https://github.com/qjw951215-collab/GitHub-IPA-Source"
TOKEN = os.environ.get("GITHUB_TOKEN", "")
SPDX = {"MIT","Apache-2.0","BSD-2-Clause","BSD-3-Clause","GPL-2.0","GPL-3.0","LGPL-2.1","LGPL-3.0","AGPL-3.0","MPL-2.0","GPL-2.0-only","GPL-3.0-only","GPL-2.0-or-later","GPL-3.0-or-later","AGPL-3.0-only","AGPL-3.0-or-later","Unlicense","ISC","0BSD"}
# Unknown sources are quarantined. In particular these terms disqualify
# candidates from unattended inclusion; approved seeds are individually reviewed.
UNSAFE = re.compile(r"crack|pirat|decrypted|appdecrypt|jailbreak|exploit|trollstore|troll.?apps|bypass|unlock|modded|inject|tweak|patched|drm|cheat|hack|砸壳|破解|去广告|越狱",re.I)
PLATFORM = re.compile(r"tvOS|visionOS|watchOS|macOS|simulator|jailbreak|trollstore|debug|nightly|alpha|beta|pre.?release|\.tipa|\.deb",re.I)
SAFE_TOPICS = {"ios-app","ios-apps","swiftui","utility","utilities","productivity","file-manager","note-taking","rss","education","accessibility","developer-tools","open-source","opensource","game-emulator","emulator"}
TRUSTED_OWNERS = {"rileytestut","utmapp","claration","rrroyal","xitrix","hrydgard"}
PROFILES = ("altstore-source.json","app-repo.json","source.json","altsource.json","appstore.json")
MAX_SIZE = 400_000_000
MAX_CANDIDATES = 75

def read_json(path, default=None):
    try:
        return json.loads(path.read_text("utf-8"))
    except FileNotFoundError:
        return default

def write_json(path, obj):
    text = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False)+"\n"
    if not path.exists() or path.read_text("utf-8") != text:
        path.write_text(text, encoding="utf-8")

def api(path):
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError("invalid API path")
    headers={"Accept":"application/vnd.github+json","User-Agent":"github-ipa-source/1.0","X-GitHub-Api-Version":"2022-11-28"}
    if TOKEN:
        headers["Authorization"]="Bearer "+TOKEN
    with http.urlopen(http.Request("https://api.github.com"+path,headers=headers),timeout=30) as r:
        return json.load(r)

def official(asset, repo, tag):
    if asset.get("state") != "uploaded":
        return False
    name=asset.get("name","")
    p=u.urlsplit(asset.get("browser_download_url",""))
    paths=u.unquote(p.path).split("/")
    return (
        p.scheme=="https" and p.netloc=="github.com" and not p.query and not p.fragment
        and paths[1:3] and "/".join(paths[1:3]).lower()==repo.lower()
        and paths[3:5]==["releases","download"]
        and "/".join(paths[5:])==tag+"/"+name
        and name.lower().endswith(".ipa") and not PLATFORM.search(name)
        and 0<asset.get("size",0)<=MAX_SIZE
    )

def get_meta(repo):
    m=api("/repos/"+repo)
    if m["full_name"].lower()!=repo.lower() or m.get("private") or m.get("archived") or m.get("disabled"):
        raise ValueError("not an active original public repository")
    return m

def license_for(m, e):
    spdx=(m.get("license") or {}).get("spdx_id")
    if spdx in SPDX:
        return spdx
    override=e.get("licenseOverride")
    if not override or override["spdx"] not in SPDX:
        raise ValueError("license not recognized")
    raw=raw_url(e["repo"],m["default_branch"],override["path"])
    with open_public(raw) as r:
        value=r.read(1000000).decode("utf-8","replace")
    if override["contains"] not in value:
        raise ValueError("reviewed license did not match")
    return override["spdx"]

def latest(repo):
    r=api("/repos/"+repo+"/releases/latest")
    if r.get("draft") or r.get("prerelease") or not r.get("published_at") or PLATFORM.search(r.get("tag_name","")):
        raise ValueError("no stable release")
    return r

def raw_url(repo, ref, path):
    return "https://raw.githubusercontent.com/"+repo+"/"+u.quote(ref,safe="")+"/"+u.quote(path,safe="/")

def open_public(url, headers=None):
    p=u.urlsplit(url)
    if p.scheme!="https" or p.netloc not in ("github.com","raw.githubusercontent.com","avatars.githubusercontent.com"):
        raise ValueError("unexpected source host")
    h={"User-Agent":"github-ipa-source/1.0","Accept-Encoding":"identity"}
    h.update(headers or {})
    # No token is attached to binary requests or redirects.
    r=http.urlopen(http.Request(url,headers=h),timeout=45)
    if u.urlsplit(r.geturl()).scheme!="https" or u.urlsplit(r.geturl()).hostname not in ("github.com","raw.githubusercontent.com","avatars.githubusercontent.com","release-assets.githubusercontent.com","objects.githubusercontent.com","github-releases.githubusercontent.com"):
        r.close()
        raise ValueError("non-GitHub binary redirect")
    return r

def probe_asset(url, size):
    with open_public(url,{"Range":"bytes=0-3"}) as r:
        prefix=r.read(4)
        if prefix not in (b"PK\x03\x04",b"PK\x05\x06"):
            raise ValueError("asset is not ZIP")
        cr=r.headers.get("Content-Range","")
        remote=int(cr.rsplit("/",1)[1]) if "/" in cr else int(r.headers.get("Content-Length","0"))
        if remote!=size:
            raise ValueError(f"asset size {remote} != {size}")
        return {"http":r.status,"bytes":remote,"zipMagic":True}

def probe_icon(url):
    with open_public(url,{"Range":"bytes=0-15"}) as r:
        b=r.read(16)
        if not (b.startswith(b"\x89PNG\r\n\x1a\n") or b.startswith(b"\xff\xd8\xff") or b.startswith(b"GIF8") or (b.startswith(b"RIFF") and b[8:12]==b"WEBP")):
            raise ValueError("icon is not a supported raster image")
        return r.status

def inspect_ipa(url, size, sha, expected_id):
    digest=hashlib.sha256()
    with tempfile.TemporaryFile() as f:
        with open_public(url) as r:
            n=0
            while True:
                b=r.read(1024*1024)
                if not b:
                    break
                n+=len(b)
                if n>size or n>MAX_SIZE:
                    raise ValueError("binary exceeds declared size")
                digest.update(b)
                f.write(b)
        if n!=size or (sha and sha!=digest.hexdigest()):
            raise ValueError("size or upstream hash mismatch")
        f.seek(0)
        with zipfile.ZipFile(f) as z:
            entries=[i for i in z.infolist() if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist",i.filename)]
            if len(entries)!=1 or entries[0].file_size>512000:
                raise ValueError("cannot identify main iPhone application")
            info=plistlib.loads(z.read(entries[0]))
            bid=info.get("CFBundleIdentifier")
            platforms=info.get("CFBundleSupportedPlatforms",[])
            family=info.get("UIDeviceFamily",[])
            if bid!=expected_id or ("iPhoneOS" not in platforms and not any(x in family for x in (1,2))):
                raise ValueError("unexpected bundle identifier / platform: "+str(bid))
            version=info.get("CFBundleShortVersionString")
            build=info.get("CFBundleVersion")
            if not isinstance(version,str) or not re.fullmatch(r"\d+(?:\.\d+){0,2}",version):
                raise ValueError("invalid IPA version")
            executable=info.get("CFBundleExecutable","")
            if not executable or "/" in executable or entries[0].filename.rsplit("/",1)[0]+"/"+executable not in z.namelist():
                raise ValueError("missing executable")
            return {"bundleIdentifier":bid,"version":version,"buildVersion":str(build) if build else None,"minOSVersion":info.get("MinimumOSVersion"),"sha256":digest.hexdigest(),"size":n}

def entry_from_release(e,m,r,previous):
    tag=r["tag_name"]
    assets=[a for a in r.get("assets",[]) if re.fullmatch(e["pattern"],a.get("name",""),re.I) and official(a,e["repo"],tag)]
    if len(assets)!=1:
        raise ValueError("no unique matching iPhone IPA")
    a=assets[0]
    spdx=license_for(m,e)
    raw_icon=e.get("iconURL") or raw_url(e["repo"],tag,e["iconPath"])
    if not raw_icon:
        raise ValueError("missing official icon")
    wire=probe_asset(a["browser_download_url"],a["size"])
    icon_status=probe_icon(raw_icon)
    upstream_sha=(a.get("digest") or "").removeprefix("sha256:") or None
    old=previous.get(e["bundleIdentifier"],{})
    stamp=[a["id"],a.get("updated_at"),upstream_sha,a["size"]]
    if old.get("stamp")==stamp and old.get("inspection",{}).get("bundleIdentifier")==e["bundleIdentifier"]:
        inspection=old["inspection"]
    else:
        inspection=inspect_ipa(a["browser_download_url"],a["size"],upstream_sha,e["bundleIdentifier"])
    version=inspection["version"]
    row={"name":e["name"],"bundleIdentifier":e["bundleIdentifier"],"developerName":e["developer"],
         "type":1,"lock":0,"isLanZouCloud":"0","tintColor":"2563EB","version":version,"versionDate":r["published_at"],
         "versionDescription":e["description"],"localizedDescription":e["description"],
         "subtitle":e["description"],"iconURL":raw_icon,"downloadURL":a["browser_download_url"],
         "size":a["size"],"category":e.get("category","utilities"),
         "repository":"https://github.com/"+e["repo"],"license":spdx,"releaseTag":tag,
         "stars":m["stargazers_count"],"downloads":a["download_count"],"sha256":inspection["sha256"]}
    v={"version":version,"date":r["published_at"],"localizedDescription":e["description"],
       "downloadURL":row["downloadURL"],"size":row["size"]}
    if inspection.get("minOSVersion"):
        v["minOSVersion"]=str(inspection["minOSVersion"])
    if inspection.get("buildVersion"):
        v["buildVersion"]=inspection["buildVersion"]
    # App permissions are not guessed; AltStore Classic may need accurate
    # publisher-provided permission metadata to authorize installation.
    if isinstance(e.get("appPermissions"),dict):
        row["appPermissions"]=e["appPermissions"]
    row["versions"]=[v]
    return row,{"stamp":stamp,"inspection":inspection,"wire":wire,"iconHTTP":icon_status}

def safe_discovery(m):
    license=(m.get("license") or {}).get("spdx_id")
    text=" ".join([m.get("full_name",""),m.get("description") or "", " ".join(m.get("topics",[]))])
    return not m.get("fork") and not m.get("archived") and not m.get("private") and license in SPDX and m.get("stargazers_count",0)>=250 and not UNSAFE.search(text)

def publisher_entry(m,r,assets):
    """Promote only a pre-vetted publisher with explicit official source
    metadata referring to this exact original release. Unknowns stay pending."""
    repo=m["full_name"]
    if m["owner"]["login"].lower() not in TRUSTED_OWNERS or not SAFE_TOPICS.intersection(m.get("topics",[])):
        return None
    for path in PROFILES:
        try:
            with open_public(raw_url(repo,m["default_branch"],path)) as h:
                source=json.loads(h.read(1_000_000))
        except (urllib.error.HTTPError, urllib.error.URLError, ValueError, OSError):
            continue
        for app in source.get("apps",[]):
            matches=[v for v in app.get("versions",[]) if isinstance(v,dict)]+[app]
            for v in matches:
                asset=next((a for a in assets if a["browser_download_url"]==v.get("downloadURL")),None)
                if not asset:
                    continue
                bid=app.get("bundleIdentifier","")
                icon=app.get("iconURL","")
                desc=app.get("localizedDescription") or ""
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]+\.[A-Za-z0-9.-]+",bid) or not icon.startswith("https://raw.githubusercontent.com/"+repo+"/") or UNSAFE.search(desc+" "+app.get("name","")):
                    continue
                return {"repo":repo,"name":app["name"],"bundleIdentifier":bid,
                        "developer":app.get("developerName") or m["owner"]["login"],"pattern":re.escape(asset["name"]),
                        "iconURL":icon,"description":desc[:350] or "上游开发者发布的开源 iOS 应用（官方安装包）。",
                        "category":"utilities","publisherSource":path,
                        **({"appPermissions":app["appPermissions"]} if isinstance(app.get("appPermissions"),dict) else {})}
    return None

def discover(existing_repos):
    seen={}
    for query in ("topic:ios-app stars:>=250","topic:iphone stars:>=250","topic:ios stars:>=500 language:Swift","topic:ipad stars:>=250","topic:altstore stars:>=250","topic:sidestore stars:>=250"):
        q=u.urlencode({"q":query+" fork:false archived:false","sort":"stars","order":"desc","per_page":30})
        data=api("/search/repositories?"+q)
        for m in data.get("items",[]):
            if m["full_name"].lower() not in existing_repos and safe_discovery(m):
                seen[m["full_name"]]=m
    candidate=[]; automatic=[]
    # Inspect each bounded query together; popularity orders but does not
    # eliminate less famous verified official-release results in this window.
    for m in sorted(seen.values(),key=lambda a:(-a["stargazers_count"],a["full_name"].lower()))[:MAX_CANDIDATES]:
        repo=m["full_name"]
        try:
            r=latest(repo)
        except (ValueError,urllib.error.HTTPError) as exc:
            if isinstance(exc,urllib.error.HTTPError) and exc.code not in (404,):
                raise
            continue
        assets=[a for a in r.get("assets",[]) if official(a,repo,r["tag_name"]) and not UNSAFE.search(a["name"])]
        if not assets:
            continue
        record={"repository":"https://github.com/"+repo,"stars":m["stargazers_count"],"license":m["license"]["spdx_id"],
                "release":"https://github.com/"+repo+"/releases/tag/"+u.quote(r["tag_name"],safe=""),
                "assets":[{"name":a["name"],"size":a["size"],"downloads":a["download_count"]} for a in assets],
                "status":"pending-review","reason":"未经过发布者、授权及功能审查；仅进入新发现清单，未进入签名软件下载源"}
        e=publisher_entry(m,r,assets)
        if e:
            record["status"]="eligible-reviewed-publisher"
            automatic.append(e)
        candidate.append(record)
    return candidate,automatic

def source(apps):
    return {"name":"GitHub 开源 IPA 软件源","identifier":"org.github.opensource.ipa.source",
            "message":"免费软件源 · 官方 Release 直链 · 使用合法证书签名 · 添加后下拉刷新",
            "sourceURL":URL,"website":WEB,
            "iconURL":"https://avatars.githubusercontent.com/u/359839135?v=4","sourceicon":"https://avatars.githubusercontent.com/u/359839135?v=4",
            "localizedDescription":"开源 iOS IPA，按 GitHub Star 排序，引用上游官方发布。",
            "apps":apps,"news":[]}

def validate(s):
    assert s["sourceURL"]==URL and s["name"] and s["identifier"] and s["message"]
    assert s["apps"], "refusing empty catalog"
    bids=set();urls=set()
    for a in s["apps"]:
        for k in ("name","bundleIdentifier","developerName","version","versionDate","versionDescription","localizedDescription","iconURL","downloadURL","size","versions","repository","license"):
            assert a.get(k),k
        assert a["type"]==1 and a["lock"]==0 and isinstance(a["size"],int) and a["size"]>0
        assert a["bundleIdentifier"] not in bids and a["downloadURL"] not in urls
        assert a["downloadURL"].startswith(a["repository"]+"/releases/download/") or a["downloadURL"].lower().startswith((a["repository"]+"/releases/download/").lower())
        assert a["downloadURL"].lower().endswith(".ipa")
        v=a["versions"][0]
        assert (v["version"],v["downloadURL"],v["size"],v["date"])==(a["version"],a["downloadURL"],a["size"],a["versionDate"])
        assert dt.datetime.fromisoformat(a["versionDate"].replace("Z","+00:00")).tzinfo
        bids.add(a["bundleIdentifier"]);urls.add(a["downloadURL"])

def main():
    seeds=read_json(ROOT/"catalog.json",[])
    previous=read_json(ROOT/"verification.json",{}).get("apps",{})
    old_source=read_json(ROOT/"source.json",{"apps":[]})
    old_rows={a["bundleIdentifier"]:a for a in old_source["apps"]}
    known={x["repo"].lower() for x in seeds}
    prior_auto=read_json(ROOT/"approved-discovered.json",[])
    known.update(x["repo"].lower() for x in prior_auto)
    candidates,auto=discover(known)
    auto_by_id={x["bundleIdentifier"]:x for x in prior_auto+auto}
    accepted=[]; checks={}; errors=[]; seen=set()
    for e in seeds+list(auto_by_id.values()):
        bid=e["bundleIdentifier"]
        if bid in seen:
            continue
        seen.add(bid)
        try:
            m=get_meta(e["repo"])
            if m.get("fork") or (e in list(auto_by_id.values()) and not safe_discovery(m)):
                raise ValueError("not an eligible upstream project")
            r=latest(e["repo"])
            if e.get("publisherSource"):
                fresh=publisher_entry(m,r,[a for a in r.get("assets",[]) if official(a,e["repo"],r["tag_name"])])
                if not fresh or fresh["bundleIdentifier"]!=bid:
                    raise ValueError("publisher no longer provides matching app metadata")
                e=fresh
                auto_by_id[bid]=fresh
            row,check=entry_from_release(e,m,r,previous)
            accepted.append(row)
            checks[bid]=check
            print("VERIFIED",row["name"],row["version"],row["size"],"HTTP",check["wire"]["http"],flush=True)
        except Exception as exc:
            errors.append({"app":e["name"],"reason":str(exc)})
            print("QUARANTINE",e["name"],str(exc),file=sys.stderr,flush=True)
            # Network errors do not silently delete a previously checked app;
            # a permanent metadata mismatch or denied license removes it.
            transient=isinstance(exc,(urllib.error.URLError,TimeoutError,OSError)) and not isinstance(exc,urllib.error.HTTPError)
            if transient and bid in old_rows and bid in previous:
                accepted.append(old_rows[bid]); checks[bid]=previous[bid]
    if not accepted:
        raise RuntimeError("no checked IPA; previous catalog remains untouched")
    accepted.sort(key=lambda a:(-a["stars"],-a["downloads"],a["name"].casefold()))
    s=source(accepted)
    checked=dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).replace(microsecond=0)
    s["updatedAt"]=checked.isoformat()
    s["Time"]=checked.strftime("%Y-%m-%d %H:%M:%S")
    s["message"]+=" · 核验于 "+checked.strftime("%Y-%m-%d %H:%M")+" 北京时间"
    validate(s)
    write_json(ROOT/"source.json",s)
    write_json(ROOT/"approved-discovered.json",[x for x in auto_by_id.values() if x["bundleIdentifier"] in checks or x in prior_auto])
    write_json(ROOT/"discovered.json",{"candidates":candidates})
    write_json(ROOT/"verification.json",{"checkedAt":checked.isoformat(),"verifiedCount":len(checks),"apps":checks,"errors":errors})
    print("RESULT",len(accepted),"published;",len(candidates),"discovered;",len(errors),"errors",flush=True)

if __name__=="__main__":
    main()
