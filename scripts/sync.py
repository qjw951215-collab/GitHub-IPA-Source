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
import time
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
PROFILES = ("altstore-source.json","alt_store.json","altstore.json","app-repo.json","source.json","altsource.json","appstore.json","apps.json")
# Unknown publishers can qualify without a manual allowlist, but only mature
# original projects with a clearly low-risk utility purpose and a self-published
# source manifest matching the exact upstream release asset.
AUTO_MIN_STARS = 100
AUTO_MIN_AGE = 180
AUTO_MAX_PER_RUN = 5
IOS_TOPICS = {"ios","ios-app","ios-apps","iphone","iphone-app","ipad","ipados","swiftui"}
AUTO_PURPOSE = re.compile(r"note.taking|notes app|todo|task.manager|calendar app|expense.tracker|password.generator|rss.reader|feed.reader|code.editor|text.editor|document.reader|ebook.reader|pdf.reader|photo.editor|drawing app|weather app|language.learning|accessibility|file.organiz|unit.converter|watchlist|anime.tracker|media.tracker|追番记录|观看记录|记账|待办事项|笔记工具|日历工具|代码编辑器|文本编辑器|文件整理|电子书阅读|天气预报",re.I)
AUTO_RISK = re.compile(r"(?:app.?store.{0,24}(?:download|extract|decrypt)|ipa.?download|third.?party.{0,20}(?:store|installer)|streaming|youtube|spotify|music.player|comic|adult|porn|certificate|sideload|root access|remote.control|computer.use|screen.capture|screen.record|automation|surveillance|proxy|vpn|torrent|keyboard|jailbreak|malware|reverse.engineer|device.manage|inject|tv installer|installer|piracy|破解|砸壳|去广告|越狱|监控|证书|签名工具|远程控制|自动操控|影视|漫画)",re.I)
AUTO_BLOCKED_PRIVACY = ("NSContacts","NSLocationAlways","NSHealth","NSMotion","NSBluetooth","NSSpeechRecognition","NSNearbyInteraction","NSHomeKit","NSFaceID")
AUTO_BLOCKED_EXTENSIONS = ("keyboard","networkextension","vpn","packet-tunnel","app-proxy","content-filter","device-activity","app-shield")
AUTO_BLOCKED_BACKGROUND = {"location","bluetooth-central","bluetooth-peripheral","external-accessory","voip"}
MAX_SIZE = 400_000_000
# Crawl budget: rotate pages across official GitHub repository search
# partitions. This is an incremental catalog, not the top-N query repeated.
DISCOVERY_QUERIES = (
    "topic:ios-app stars:>=100",
    "topic:iphone stars:>=100",
    "topic:ios stars:>=100 language:Swift",
    "topic:ipad stars:>=100",
    "topic:altstore stars:>=100",
    "topic:sidestore stars:>=100",
    "topic:ipados stars:>=100",
    "topic:sideloading stars:>=100",
    "ipa in:description stars:>=100",
    "altstore in:readme stars:>=100 language:Swift",
    "ios ipa in:readme stars:>=100 language:Swift",
    "ios ipa in:readme stars:>=100 language:Dart",
    "topic:ios-apps stars:>=100",
    "topic:swiftui stars:>=100",
    "topic:ios topic:productivity stars:>=50",
    "topic:ios topic:ebook-reader stars:>=40",
    "topic:ios topic:music-player stars:>=40",
    "topic:ios topic:photo-editor stars:>=40",
    "topic:ios topic:rss-reader stars:>=40",
    "topic:ios topic:game stars:>=40",
    "topic:ios topic:openwrt stars:>=40",
    "topic:ios topic:utilities stars:>=40",
    "topic:ios topic:note-taking stars:>=40",
    "topic:ios topic:jellyfin stars:>=40",
    "topic:ios topic:subsonic stars:>=40",
    "topic:ios topic:swift stars:>=100",
)
SEARCH_PAGE_SIZE = 50
SEARCH_BATCH = 6
MAX_SCAN_PER_RUN = 60
MAX_QUEUE = 12000
MAX_REFRESH_PER_RUN = 100
MAX_API_CALLS = 500
MAX_DEEP_BYTES = 1_500_000_000
MAX_NEW_VALIDATIONS = 45
RUN_DEADLINE = time.monotonic() + 14*60
api_calls=0
deep_download_bytes=0
full_inspections=0

class DeferredValidation(Exception):
    """Temporary crawl or download budget exhausted; retain verified data."""

def time_available():
    return time.monotonic() < RUN_DEADLINE

def now_utc():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)

def due_on(future):
    try:
        return dt.datetime.fromisoformat(future) <= now_utc()
    except (ValueError,TypeError):
        return True

def next_check(days):
    return (now_utc()+dt.timedelta(days=days)).isoformat()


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
    global api_calls
    if api_calls>=MAX_API_CALLS or not time_available():
        raise DeferredValidation("本轮 GitHub API 或运行时间预算已达到，保留队列")
    api_calls+=1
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
    global deep_download_bytes, full_inspections
    if not time_available() or deep_download_bytes+size>MAX_DEEP_BYTES or full_inspections>=MAX_NEW_VALIDATIONS:
        raise DeferredValidation("本轮完整 IPA 校验带宽、数量或时间预算已达到")
    deep_download_bytes+=size
    full_inspections+=1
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
            if not isinstance(bid,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]+\.[A-Za-z0-9.-]+",bid) or (expected_id and bid!=expected_id) or bid.lower().startswith("com.apple.") or ("iPhoneOS" not in platforms and not any(x in family for x in (1,2))):
                raise ValueError("unexpected bundle identifier / platform: "+str(bid))
            version=info.get("CFBundleShortVersionString")
            build=info.get("CFBundleVersion")
            if not isinstance(version,str) or not re.fullmatch(r"\d+(?:\.\d+){0,2}",version):
                raise ValueError("invalid IPA version")
            executable=info.get("CFBundleExecutable","")
            if not executable or "/" in executable or entries[0].filename.rsplit("/",1)[0]+"/"+executable not in z.namelist():
                raise ValueError("missing executable")
            privacy=sorted(k for k in info if k.startswith("NS") and k.endswith("UsageDescription"))
            modes=sorted(x for x in info.get("UIBackgroundModes",[]) if isinstance(x,str))
            extensions=[]
            for item in z.infolist():
                if item.file_size<=512000 and re.fullmatch(r"Payload/[^/]+\.app/PlugIns/[^/]+\.appex/Info\.plist",item.filename):
                    plugin=plistlib.loads(z.read(item))
                    point=plugin.get("NSExtension",{}).get("NSExtensionPointIdentifier")
                    if isinstance(point,str):
                        extensions.append(point)
            profiles=any(x.lower().endswith(".mobileconfig") for x in z.namelist())
            return {"bundleIdentifier":bid,"version":version,"buildVersion":str(build) if build else None,"minOSVersion":info.get("MinimumOSVersion"),"sha256":digest.hexdigest(),"size":n,"privacyKeys":privacy,"backgroundModes":modes,"extensionPoints":sorted(extensions),"containsConfigurationProfiles":profiles}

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
    declared=e.get("publisherSHA256")
    if declared and upstream_sha and declared!=upstream_sha:
        raise ValueError("publisher manifest hash differs from GitHub Release digest")
    expected_sha=upstream_sha or declared
    expected_id=e.get("bundleIdentifier")
    if not expected_id and not e.get("reviewedOrigin"):
        raise ValueError("unreviewed entry has no declared Bundle ID")
    old=previous.get(expected_id,{})
    stamp=[a["id"],a.get("updated_at"),expected_sha,a["size"]]
    if old.get("stamp")==stamp and old.get("inspection",{}).get("bundleIdentifier")==expected_id and (not e.get("publisherSource") or "privacyKeys" in old.get("inspection",{})):
        inspection=old["inspection"]
    else:
        inspection=inspect_ipa(a["browser_download_url"],a["size"],expected_sha,expected_id)
    if e.get("publisherSource"):
        if not low_risk_binary(inspection):
            raise ValueError("automatic review: privacy-sensitive capabilities require review")
        if declared and inspection["sha256"]!=declared:
            raise ValueError("actual IPA hash differs from publisher manifest")
        if e.get("publisherVersion") and inspection["version"]!=e["publisherVersion"]:
            raise ValueError("publisher manifest version differs from IPA Info.plist")
    version=inspection["version"]
    native_type,category_label=category_info(e.get("category","utilities"))
    row={"name":e["name"],"bundleIdentifier":inspection["bundleIdentifier"],"developerName":e["developer"],
         "type":native_type,"lock":0,"isLanZouCloud":"0","tintColor":"2563EB","version":version,"versionDate":r["published_at"],
         "versionDescription":"分类："+category_label+"\n"+e["description"]+"\n官方 Release："+tag,"localizedDescription":e["description"],
         "subtitle":e["description"],"iconURL":raw_icon,"downloadURL":a["browser_download_url"],
         "size":a["size"],"category":e.get("category","utilities"),"categoryName":category_label,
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
    return row,{"stamp":stamp,"inspection":inspection,"wire":wire,"iconHTTP":icon_status,"checkedAt":now_utc().isoformat()}

def safe_discovery(m):
    license=(m.get("license") or {}).get("spdx_id")
    text=" ".join([m.get("full_name",""),m.get("description") or "", " ".join(m.get("topics",[]))])
    return not m.get("fork") and not m.get("archived") and not m.get("private") and license in SPDX and m.get("stargazers_count",0)>=100 and not UNSAFE.search(text)

def auto_metadata_reason(m):
    if not safe_discovery(m):
        return "不符合原始公开仓库、合法开源许可或安全筛选要求"
    stars=m.get("stargazers_count",0)
    if stars<AUTO_MIN_STARS:
        return f"未达到自动发布门槛（{AUTO_MIN_STARS} Stars）"
    try:
        created=dt.datetime.fromisoformat(m["created_at"].replace("Z","+00:00"))
        age_days=(now_utc()-created).days
        required_age=180 if stars>=1000 else 365 if stars>=250 else 730
        if age_days<required_age:
            return f"仓库热度与历史未达成熟门槛（{stars} Stars / 至少 {required_age} 天）"
    except (TypeError,KeyError,ValueError):
        return "仓库创建日期不明确"
    if not IOS_TOPICS.intersection(m.get("topics",[])):
        return "缺少明确 iOS 项目分类"
    desc=m.get("description") or ""
    text=" ".join([m.get("full_name",""),desc," ".join(m.get("topics",[]))])
    if AUTO_RISK.search(text):
        return "项目用途存在需审查的版权、隐私、签名或安全敏感能力"
    if not AUTO_PURPOSE.search(desc):
        return "缺少可明确判断的低风险应用用途"
    return None

def low_risk_binary(info):
    if not all(k in info for k in ("privacyKeys","backgroundModes","extensionPoints","containsConfigurationProfiles")):
        return False
    return not (
        any(x.startswith(AUTO_BLOCKED_PRIVACY) for x in info["privacyKeys"])
        or AUTO_BLOCKED_BACKGROUND.intersection(info["backgroundModes"])
        or any(any(restricted in p.lower() for restricted in AUTO_BLOCKED_EXTENSIONS) for p in info["extensionPoints"])
        or info["containsConfigurationProfiles"]
    )

def manifest_hash(v,asset):
    value=v.get("sha256")
    api_hash=(asset.get("digest") or "").removeprefix("sha256:")
    if value is not None and (not isinstance(value,str) or not re.fullmatch(r"[0-9a-fA-F]{64}",value)):
        return None
    if api_hash and not re.fullmatch(r"[0-9a-fA-F]{64}",api_hash):
        return None
    value=value.lower() if value else None
    api_hash=api_hash.lower() if api_hash else None
    if value and api_hash and value!=api_hash:
        return None
    return value or api_hash

def official_manifest_asset(asset,repo,tag):
    name=asset.get("name","")
    p=u.urlsplit(asset.get("browser_download_url",""))
    parts=u.unquote(p.path).split("/")
    return (name.lower() in PROFILES and asset.get("state")=="uploaded"
            and 0<asset.get("size",0)<=1_000_000 and p.scheme=="https"
            and p.netloc=="github.com" and not p.query and not p.fragment
            and "/".join(parts[1:3]).lower()==repo.lower()
            and parts[3:5]==["releases","download"] and "/".join(parts[5:])==tag+"/"+name)

def manifest_sources(m,r):
    """Discover only publisher-owned, read-only source metadata in the
    official repository or same stable release, not a third-party feed."""
    repo=m["full_name"]
    result=[]
    def branch_sources(ref,default=False):
        try:
            items=api("/repos/"+repo+"/contents?"+u.urlencode({"ref":ref}))
        except urllib.error.HTTPError as exc:
            if exc.code==404:
                return
            raise
        for item in items if isinstance(items,list) else []:
            name=item.get("name","")
            if item.get("type")=="file" and name.lower() in PROFILES and item.get("size",0)<=1_000_000:
                result.append((name if default else ref+"/"+name,raw_url(repo,ref,name)))
    branch_sources(m["default_branch"],True)
    for a in r.get("assets",[]):
        if official_manifest_asset(a,repo,r["tag_name"]):
            result.append(("release:"+a["name"],a["browser_download_url"]))
    if not result:
        try:
            branches=api("/repos/"+repo+"/branches?per_page=100")
        except urllib.error.HTTPError as exc:
            if exc.code!=404:
                raise
            branches=[]
        for b in branches if isinstance(branches,list) else []:
            name=b.get("name","")
            if name.lower() in {"altstore","sidestore","gh-pages","source","sideload"} and name!=m["default_branch"]:
                branch_sources(name)
    return result[:12]

def publisher_entry(m,r,assets):
    """Automatically qualify a new mature, low-risk, open-source upstream only
    when it publishes its own matching source manifest and hash."""
    if auto_metadata_reason(m):
        return None
    repo=m["full_name"]
    if r.get("draft") or r.get("prerelease") or not r.get("published_at"):
        return None
    for path,manifest_url in manifest_sources(m,r):
        try:
            with open_public(manifest_url) as h:
                source=json.loads(h.read(1_000_000))
        except (urllib.error.HTTPError,urllib.error.URLError,ValueError,OSError):
            continue
        if not isinstance(source,dict) or not isinstance(source.get("apps"),list):
            continue
        for app in source["apps"][:100]:
            if not isinstance(app,dict):
                continue
            versions=app.get("versions") or []
            if not isinstance(versions,list):
                continue
            matches=[v for v in versions if isinstance(v,dict)]+[app]
            for v in matches[:100]:
                asset=next((a for a in assets if a["browser_download_url"]==v.get("downloadURL") and official(a,repo,r["tag_name"])),None)
                if not asset or v.get("size")!=asset["size"]:
                    continue
                sha=manifest_hash(v,asset)
                version=v.get("version")
                if not sha or not isinstance(version,str) or not re.fullmatch(r"\d+(?:\.\d+){0,2}",version):
                    continue
                bid=app.get("bundleIdentifier","")
                icon=app.get("iconURL","")
                desc=app.get("localizedDescription") or ""
                name=app.get("name","")
                if not all(isinstance(x,str) for x in (bid,icon,desc,name)):
                    continue
                if not name or len(name)>100 or len(desc)>20000 or re.search(r"[\x00-\x1f]",name):
                    continue
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]+\.[A-Za-z0-9.-]+",bid) or not icon.lower().startswith(("https://raw.githubusercontent.com/"+repo+"/").lower()) or UNSAFE.search(desc+" "+name) or AUTO_RISK.search(desc+" "+name):
                    continue
                developer=app.get("developerName")
                if not isinstance(developer,str) or not developer or len(developer)>100 or re.search(r"[\x00-\x1f]",developer):
                    developer=m["owner"]["login"]
                return {"repo":repo,"name":name,"bundleIdentifier":bid,
                        "developer":developer,"pattern":re.escape(asset["name"]),
                        "iconURL":icon,"description":desc[:350] or "上游开发者发布的开源 iOS 应用（官方安装包）。",
                        "category":("entertainment" if re.search(r"追番记录|watchlist|anime.tracker|media.tracker",m.get("description",""),re.I) else "productivity"),"publisherSource":path,
                        "publisherSHA256":sha,"publisherVersion":version,"publisherManifestURL":manifest_url,
                        "qualification":"mature-original-oss-ios-self-published-manifest",
                        **({"appPermissions":app["appPermissions"]} if isinstance(app.get("appPermissions"),dict) else {})}
    return None

def crawl_plan(state):
    """Persistent rotating query/page cursor. Small queries never monopolize
    the crawl, and later runs continue beyond page one."""
    n=len(DISCOVERY_QUERIES)
    cursor=int(state.get("queryCursor",0))%n
    pages=state.setdefault("queryPages",{})
    jobs=[]
    for i in range(min(SEARCH_BATCH,n)):
        idx=(cursor+i)%n
        key=str(idx)
        page=max(1,min(20,int(pages.get(key,1))))
        jobs.append((idx,DISCOVERY_QUERIES[idx],page))
    state["queryCursor"]=(cursor+len(jobs))%n
    return jobs

def crawl_page_done(state,idx,page,total):
    cap=min(1000,max(0,int(total)))
    # Search API caps result set to 1,000. When this partition is exhausted,
    # start again at its first page on a later rotation.
    state.setdefault("queryPages",{})[str(idx)]=page+1 if page*SEARCH_PAGE_SIZE<cap and page<20 else 1

def discover(existing_repos,state):
    queue=state.setdefault("queue",{})
    registry=state.setdefault("registry",{})
    stats={"queries":[],"newRepositories":0,"scanned":0,"deferred":0}
    for idx,query,page in crawl_plan(state):
        if not time_available():
            break
        # Search qualifiers are explicit; result pages are bounded independently.
        q=u.urlencode({"q":query+" fork:false archived:false","sort":"stars","order":"desc","per_page":SEARCH_PAGE_SIZE,"page":page})
        try:
            data=api("/search/repositories?"+q)
        except (DeferredValidation,urllib.error.URLError,TimeoutError) as exc:
            stats["queries"].append({"query":query,"page":page,"status":"deferred","reason":str(exc)[:200]})
            if isinstance(exc,urllib.error.HTTPError) and exc.code==422:
                crawl_page_done(state,idx,page,0)
                continue
            break
        total=data.get("total_count",0)
        crawl_page_done(state,idx,page,total)
        stats["queries"].append({"query":query,"page":page,"total":total,"returned":len(data.get("items",[])),"status":"ok"})
        for m in data.get("items",[]):
            repo=m.get("full_name","")
            k=repo.lower()
            if not k or k in existing_repos or not safe_discovery(m):
                continue
            if k not in queue:
                if len(queue)>=MAX_QUEUE:
                    # Preserve existing checked/candidate records and avoid unbounded
                    # registry growth; a later maintenance sweep can free space.
                    continue
                queue[k]={"repository":repo,"stars":m.get("stargazers_count",0),"nextCheckAt":None}
                stats["newRepositories"]+=1
            else:
                queue[k]["stars"]=m.get("stargazers_count",queue[k].get("stars",0))
            queue[k]["lastSeenAt"]=now_utc().isoformat()
    for k in list(queue):
        if k in existing_repos:
            queue.pop(k,None)
    pending=[(k,v) for k,v in queue.items() if due_on(v.get("nextCheckAt"))]
    pending.sort(key=lambda p:(bool(p[1].get("lastCheckedAt")),p[1].get("lastCheckedAt") or "",-p[1].get("stars",0),p[0]))
    automatic=[]
    for k,current in pending[:MAX_SCAN_PER_RUN]:
        if not time_available() or api_calls>=MAX_API_CALLS-120:
            break
        repo=current["repository"]
        try:
            m=get_meta(repo)
            if not safe_discovery(m):
                current.update({"lastCheckedAt":now_utc().isoformat(),"nextCheckAt":next_check(30),"status":"ineligible"})
                stats["scanned"]+=1
                registry.pop(k,None)
                continue
            r=latest(repo)
            assets=[a for a in r.get("assets",[]) if official(a,repo,r["tag_name"]) and not UNSAFE.search(a["name"])]
            current.update({"lastCheckedAt":now_utc().isoformat(),"nextCheckAt":next_check(7),"status":"checked"})
            stats["scanned"]+=1
            if not assets:
                registry.pop(k,None)
                continue
            record={"repository":"https://github.com/"+repo,"stars":m["stargazers_count"],"license":m["license"]["spdx_id"],
                    "release":"https://github.com/"+repo+"/releases/tag/"+u.quote(r["tag_name"],safe=""),
                    "assets":[{"name":a["name"],"size":a["size"],"downloads":a["download_count"]} for a in assets],
                    "status":"pending-review","reason":auto_metadata_reason(m) or "没有与官方稳定版 IPA、大小、版本及 SHA-256 一致的自发布软件源清单",
                    "checkedAt":now_utc().isoformat()}
            if len(automatic)<AUTO_MAX_PER_RUN and not auto_metadata_reason(m):
                e=publisher_entry(m,r,assets)
                if e:
                    record["status"]="eligible-for-binary-review"
                    record["reason"]="成熟原始开源项目、低风险用途、自发布软件源及官方 Release 元数据一致，等待真实二进制自动核验"
                    automatic.append(e)
            elif len(automatic)>=AUTO_MAX_PER_RUN and not auto_metadata_reason(m):
                record["reason"]="达到本轮自动深度核验上限，后续同步继续评估"
                current["nextCheckAt"]=next_check(1)
            registry[k]=record
        except (ValueError,urllib.error.HTTPError) as exc:
            if isinstance(exc,urllib.error.HTTPError) and exc.code not in (404,410,422):
                current["nextCheckAt"]=next_check(1)
                stats["deferred"]+=1
                if exc.code in (403,429):
                    break
                continue
            current.update({"lastCheckedAt":now_utc().isoformat(),"nextCheckAt":next_check(7),"status":"no-stable-ipa"})
            registry.pop(k,None)
            stats["scanned"]+=1
        except (DeferredValidation,urllib.error.URLError,TimeoutError):
            current["nextCheckAt"]=next_check(1)
            stats["deferred"]+=1
            if not time_available():
                break
    stats["queuedRepositories"]=len(queue)
    stats["pendingDue"]=sum(due_on(v.get("nextCheckAt")) for v in queue.values())
    stats["checkedRepositories"]=sum(bool(v.get("lastCheckedAt")) for v in queue.values())
    candidates=sorted(registry.values(),key=lambda x:(-x.get("stars",0),x["repository"].lower()))
    return candidates,automatic,stats

def category_info(category):
    return {
        "games":(2,"游戏／模拟器"),"entertainment":(3,"影音"),"music":(3,"音乐"),
        "developer":(4,"开发与服务器"),"utilities":(4,"实用工具"),
        "books":(1,"阅读"),"news":(1,"资讯"),"productivity":(1,"效率"),
        "social":(1,"社交"),"lifestyle":(1,"生活"),"education":(1,"学习"),
    }.get(category,(1,"应用"))

def source(apps):
    return {"name":"GitHub 开源 IPA 软件源","identifier":"org.github.opensource.ipa.source",
            "message":"免费软件源 · 官方 Release 直链 · 使用合法证书签名 · 添加后下拉刷新",
            "sourceURL":URL,"website":WEB,
            "iconURL":"https://avatars.githubusercontent.com/u/359839135?v=4","sourceicon":"https://avatars.githubusercontent.com/u/359839135?v=4",
            "localizedDescription":"开源 iOS IPA，按 GitHub Star 排序，引用上游官方发布。",
            "categories":[{"type":1,"name":"应用"},{"type":2,"name":"游戏"},{"type":3,"name":"影音"},{"type":4,"name":"工具"}],
            "apps":apps,"news":[]}

def validate(s):
    assert s["sourceURL"]==URL and s["name"] and s["identifier"] and s["message"]
    assert s["apps"], "refusing empty catalog"
    bids=set();urls=set()
    for a in s["apps"]:
        for k in ("name","bundleIdentifier","developerName","version","versionDate","versionDescription","localizedDescription","iconURL","downloadURL","size","versions","repository","license"):
            assert a.get(k),k
        assert a["type"] in (1,2,3,4) and a["lock"]==0 and isinstance(a["size"],int) and a["size"]>0
        assert a["bundleIdentifier"] not in bids and a["downloadURL"] not in urls
        assert a["downloadURL"].startswith(a["repository"]+"/releases/download/") or a["downloadURL"].lower().startswith((a["repository"]+"/releases/download/").lower())
        assert a["downloadURL"].lower().endswith(".ipa")
        v=a["versions"][0]
        assert (v["version"],v["downloadURL"],v["size"],v["date"])==(a["version"],a["downloadURL"],a["size"],a["versionDate"])
        assert dt.datetime.fromisoformat(a["versionDate"].replace("Z","+00:00")).tzinfo
        bids.add(a["bundleIdentifier"]);urls.add(a["downloadURL"])

def update_jailbreak_info(checked):
    """Metadata index only, never an installable source or a binary link."""
    projects=read_json(ROOT/"jailbreak-projects.json",[])
    records=[]
    for p in projects:
        row={"name":p["name"],"category":"越狱相关（仅资料）",
             "projectURL":"https://github.com/"+p["repo"],"purpose":p["purpose"],
             "compatibility":p["compatibility"],"note":p["note"],"installable":False,
             "metadataStatus":"pending"}
        try:
            m=api("/repos/"+p["repo"])
            if m.get("full_name","").lower()!=p["repo"].lower():
                raise ValueError("repository identity mismatch")
            row.update({"stars":m["stargazers_count"],"license":(m.get("license") or {}).get("spdx_id"),
                        "lastCodeUpdate":m.get("pushed_at"),"archived":m.get("archived",False),"metadataStatus":"verified"})
        except (DeferredValidation,urllib.error.URLError, ValueError, KeyError, TimeoutError):
            row["metadataStatus"]="unverified-this-run"
        records.append(row)
    records.sort(key=lambda x:(-x.get("stars",0),x["name"].lower()))
    write_json(ROOT/"jailbreak-info.json",{"name":"越狱相关官方项目资料目录","type":"information-only","checkedAt":checked.isoformat(),
               "warning":"仅供了解项目来源及历史设备兼容；不是 IPA 软件源，不能使用全能签直接安装。未确认 iPhone 15 Pro Max（A17 Pro）/ iOS 27.3.1 支持。越狱可能导致系统安全降低、失去数据、支付和账户功能异常。这里只提供官方项目主页，不提供利用包、绕过方法、签名证书或安装指令。",
               "projects":records})

def catalog_key(e):
    return e["repo"].lower()+"|"+e["name"].casefold()

def main():
    seeds=read_json(ROOT/"catalog.json",[])
    previous_report=read_json(ROOT/"verification.json",{})
    previous=previous_report.get("apps",{})
    old_source=read_json(ROOT/"source.json",{"apps":[]})
    old_rows={a["bundleIdentifier"]:a for a in old_source["apps"]}
    old_by_key={a["repository"].removeprefix("https://github.com/").lower()+"|"+a["name"].casefold():a for a in old_source["apps"]}
    known={x["repo"].lower() for x in seeds}
    prior_auto=read_json(ROOT/"approved-discovered.json",[])
    known.update(x["repo"].lower() for x in prior_auto)
    state=read_json(ROOT/"crawl-state.json",{"queryCursor":0,"queryPages":{},"queue":{},"registry":{},"refreshCursor":0})
    # Preserve the earlier candidate history when the rotating crawler starts.
    if not state.get("registry"):
        past=read_json(ROOT/"discovered.json",{}).get("candidates",[])
        state["registry"]={record["repository"].removeprefix("https://github.com/").lower():record for record in past}
    candidates,auto,crawl_stats=discover(known,state)
    seed_ids={x.get("bundleIdentifier") for x in seeds if x.get("bundleIdentifier")}
    auto_by_id={x["bundleIdentifier"]:x for x in prior_auto if x["bundleIdentifier"] not in seed_ids}
    for x in auto:
        bid=x["bundleIdentifier"]
        if bid not in seed_ids and (bid not in auto_by_id or auto_by_id[bid]["repo"].lower()==x["repo"].lower()):
            auto_by_id[bid]=x
    entries=[]
    for x in seeds+list(auto_by_id.values()):
        e=x.copy()
        old=old_rows.get(e.get("bundleIdentifier")) or old_by_key.get(catalog_key(e))
        if old and old["repository"].removeprefix("https://github.com/").lower()==e["repo"].lower():
            e.setdefault("bundleIdentifier",old["bundleIdentifier"])
            e["_old"]=old
        entries.append(e)
    # New applications get priority. Already checked apps are refreshed in
    # rotating windows. Skipped rows keep their known-good data and timestamps.
    new=[x for x in entries if "_old" not in x]
    existing=[x for x in entries if "_old" in x]
    cursor=int(state.get("refreshCursor",0))%max(1,len(existing))
    count=min(len(existing),MAX_REFRESH_PER_RUN)
    rotated=existing[cursor:]+existing[:cursor]
    refresh=rotated[:count]
    carry=rotated[count:]
    state["refreshCursor"]=(cursor+count)%max(1,len(existing))
    accepted=[]; checks={}; errors=[]; seen=set(); used_urls=set(); checked_now=0; deferred=0
    def append(row,check):
        bid=row["bundleIdentifier"]
        if bid in seen or row["downloadURL"] in used_urls:
            raise ValueError("duplicate Bundle ID or official IPA URL")
        accepted.append(row)
        checks[bid]=check
        seen.add(bid);used_urls.add(row["downloadURL"])
    # Keep existing known-good rows first to prevent a newly discovered repo
    # with a copied bundle identifier from replacing a previously vetted app.
    for e in carry:
        row=e["_old"]
        bid=row["bundleIdentifier"]
        if bid in previous:
            append(row,previous[bid])
    for e in refresh+new:
        old=e.get("_old")
        bid=e.get("bundleIdentifier")
        if bid and bid in seen:
            errors.append({"app":e["name"],"reason":"duplicate catalog Bundle ID"})
            continue
        try:
            if not time_available() or api_calls>=MAX_API_CALLS-15:
                raise DeferredValidation("本轮维护时间或 API 预算已达到")
            m=get_meta(e["repo"])
            if m.get("fork") or (e.get("publisherSource") and not safe_discovery(m)):
                raise ValueError("not an eligible upstream project")
            r=latest(e["repo"])
            if e.get("publisherSource"):
                fresh=publisher_entry(m,r,[a for a in r.get("assets",[]) if official(a,e["repo"],r["tag_name"])])
                if not fresh or fresh["bundleIdentifier"]!=bid:
                    raise ValueError("publisher no longer provides matching app metadata")
                e=fresh
                auto_by_id[bid]=fresh
            row,check=entry_from_release(e,m,r,previous)
            append(row,check)
            checked_now+=1
            print("VERIFIED",row["name"],row["version"],row["size"],"HTTP",check["wire"]["http"],flush=True)
        except Exception as exc:
            temporary=isinstance(exc,DeferredValidation) or (isinstance(exc,urllib.error.HTTPError) and exc.code in (403,429,500,502,503,504)) or (isinstance(exc,(urllib.error.URLError,TimeoutError,OSError)) and not isinstance(exc,urllib.error.HTTPError))
            if temporary:
                deferred+=1
                if old and old["bundleIdentifier"] in previous:
                    append(old,previous[old["bundleIdentifier"]])
            errors.append({"app":e["name"],"reason":str(exc),"deferred":temporary})
            print("DEFERRED" if temporary else "QUARANTINE",e["name"],str(exc),file=sys.stderr,flush=True)
    if not accepted:
        raise RuntimeError("no checked IPA; previous catalog remains untouched")
    accepted.sort(key=lambda a:(-a["stars"],-a["downloads"],a["name"].casefold()))
    result=source(accepted)
    checked=dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).replace(microsecond=0)
    result["updatedAt"]=checked.isoformat()
    result["Time"]=checked.strftime("%Y-%m-%d %H:%M:%S")
    result["message"]+=f" · {len(accepted)} 款 · 核验于 "+checked.strftime("%Y-%m-%d %H:%M")+" 北京时间"
    validate(result)
    write_json(ROOT/"source.json",result)
    published_auto=[x for x in auto_by_id.values() if x["bundleIdentifier"] in checks]
    accepted_repos={x["repo"].lower() for x in published_auto}
    errors_by_name={x["app"]:x for x in errors}
    for record in candidates:
        repo=record["repository"].removeprefix("https://github.com/").lower()
        if repo in accepted_repos:
            record["status"]="auto-published"
            record["reason"]="官方源、许可证、稳定 IPA、哈希、Bundle ID、平台、图标及基础隐私能力核验通过，已自动加入应用库"
        elif record["status"]=="eligible-for-binary-review" or record["status"]=="auto-published":
            e=next((x for x in auto if x["repo"].lower()==repo),None)
            error=errors_by_name.get((e or {}).get("name",""),{})
            record["status"]="pending-review"
            record["reason"]="真实包核验未通过、预算顺延或 Bundle ID 重复："+error.get("reason","需审查")
            if error.get("deferred") and repo in state["queue"]:
                state["queue"][repo]["nextCheckAt"]=next_check(1)
    crawl_stats.update({"apiCalls":api_calls,"deepDownloadedBytes":deep_download_bytes,"fullInspections":full_inspections,"catalogCheckedThisRun":checked_now,"catalogDeferred":deferred})
    state["lastRunAt"]=checked.isoformat()
    write_json(ROOT/"approved-discovered.json",published_auto)
    write_json(ROOT/"discovered.json",{"checkedAt":checked.isoformat(),"autoPublishedTotal":len(published_auto),
               "autoPublished":[{"repository":"https://github.com/"+x["repo"],"bundleIdentifier":x["bundleIdentifier"],"name":x["name"],"publisherSource":x["publisherSource"]} for x in published_auto],
               "crawl":crawl_stats,"candidates":candidates})
    write_json(ROOT/"crawl-state.json",state)
    write_json(ROOT/"verification.json",{"checkedAt":checked.isoformat(),"verifiedCount":len(checks),"checkedThisRun":checked_now,"fullInspections":full_inspections,"deepDownloadedBytes":deep_download_bytes,"deferredCount":deferred,"apps":checks,"errors":errors})
    update_jailbreak_info(checked)
    print("RESULT",len(accepted),"published;",len(published_auto),"auto-published;",len(candidates),"candidates;",crawl_stats["scanned"],"repos scanned;",deep_download_bytes,"deep bytes;",len(errors),"errors",flush=True)

if __name__=="__main__":
    main()
