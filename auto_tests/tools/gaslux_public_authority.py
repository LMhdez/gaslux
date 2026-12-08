"""Staged, disabled trusted authority bootstrap. No candidate execution."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

ENABLED=False
AUTONOMY_ENABLED=True
PUBLIC="LMhdez/gaslux"
PUBLIC_ID="1460159259"
PRIVATE="LMhdez/gaslux-safety-control"
BRANCH="authority/public-controller-v1"
WORKFLOW=PUBLIC+"/.github/workflows/gaslux-agent-integrator.yml@refs/heads/"+BRANCH
JOB="public_hosted_authority"
MAX_BYTES=4*1024*1024
MAX_FILES=512
RECORD_VAR="GASLUX_PUBLIC_AUTHORITY_RECORD"
DIGEST_VAR="GASLUX_PUBLIC_AUTHORITY_REVIEW_SHA256"
AUTONOMY_RECORD_VAR="GASLUX_MAIN_AUTONOMY_RECORD"
AUTONOMY_DIGEST_VAR="GASLUX_MAIN_AUTONOMY_REVIEW_SHA256"
AUTONOMY_EVENTS=("schedule","workflow_dispatch")
KEYS=("GASLUX_SAFETY_LEDGER_APP_KEY","GASLUX_STATUS_APP_KEY","GASLUX_MAIN_MERGE_APP_KEY",
      "GASLUX_PUBLISHER_LEDGER_APP_KEY","SAFETY_SIGNING_KEY")
CONTEXT=("GITHUB_ACTIONS","GITHUB_REPOSITORY","GITHUB_REPOSITORY_ID","GITHUB_REF","GITHUB_WORKFLOW_REF",
         "GITHUB_WORKFLOW_SHA","GITHUB_SHA","GITHUB_RUN_ID","GITHUB_RUN_NUMBER","GITHUB_RUN_ATTEMPT",
         "GITHUB_JOB","GITHUB_EVENT_NAME","RUNNER_ENVIRONMENT","RUNNER_OS","RUNNER_ARCH",
         "GASLUX_CONTROL_RELEASE_SHA","GASLUX_CONTROL_RELEASE_TREE",RECORD_VAR,DIGEST_VAR)
AUTONOMY_CONTEXT=("GITHUB_ACTIONS","GITHUB_REPOSITORY","GITHUB_REPOSITORY_ID","GITHUB_REF","GITHUB_WORKFLOW_REF",
                  "GITHUB_WORKFLOW_SHA","GITHUB_SHA","GITHUB_RUN_ID","GITHUB_RUN_NUMBER","GITHUB_RUN_ATTEMPT",
                  "GITHUB_JOB","GITHUB_EVENT_NAME","RUNNER_ENVIRONMENT","RUNNER_OS","RUNNER_ARCH",
                  "GASLUX_CONTROL_RELEASE_SHA","GASLUX_CONTROL_RELEASE_TREE",
                  AUTONOMY_RECORD_VAR,AUTONOMY_DIGEST_VAR)

def need(ok):
    if not ok: raise ValueError("authority bootstrap denied")

def sha(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{40}",value) is not None

def canonical(row):
    return json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def strict(raw):
    def pairs(items):
        row={}
        for k,v in items:
            need(k not in row);row[k]=v
        return row
    return json.loads(raw,object_pairs_hook=pairs)

def context(env):
    need(ENABLED is True)
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("GITHUB_REPOSITORY")==PUBLIC
         and env.get("GITHUB_REPOSITORY_ID")==PUBLIC_ID and env.get("GITHUB_REF")=="refs/heads/"+BRANCH
         and env.get("GITHUB_WORKFLOW_REF")==WORKFLOW and env.get("GITHUB_JOB")==JOB
         and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_RUN_ATTEMPT")=="1"
         and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("RUNNER_OS")=="Linux"
         and env.get("RUNNER_ARCH")=="X64" and "GASLUX_CONTROL_NATIVE_TOKEN" not in env)
    raw=env.get(RECORD_VAR,"")
    need(0<len(raw.encode("utf-8"))<=4096)
    record=strict(raw)
    need(type(record) is dict and hashlib.sha256(canonical(record)).hexdigest()==env.get(DIGEST_VAR)
         and record["schema"]=="gaslux-public-authority-release-v1"
         and all(sha(record[k]) for k in ("public_sha","private_sha","private_tree"))
         and record["public_sha"]==env.get("GITHUB_SHA")==env.get("GITHUB_WORKFLOW_SHA")==env.get("EXPECTED_PUBLIC")
         and record["private_sha"]==env.get("GASLUX_CONTROL_RELEASE_SHA")==env.get("EXPECTED_PRIVATE")
         and record["private_tree"]==env.get("GASLUX_CONTROL_RELEASE_TREE")
         and env.get(DIGEST_VAR)==env.get("EXPECTED_REVIEW")
         and type(record["number"]) is int and str(record["number"])==env.get("GITHUB_RUN_NUMBER")==env.get("EXPECTED_RUN"))
    import time
    need(type(record["valid_from"]) is int and type(record["valid_until"]) is int
         and 0<record["valid_until"]-record["valid_from"]<=3600
         and record["valid_from"]<=time.time()<record["valid_until"])
    return record

def autonomy_context(env):
    need(AUTONOMY_ENABLED is True)
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("GITHUB_REPOSITORY")==PUBLIC
         and env.get("GITHUB_REPOSITORY_ID")==PUBLIC_ID and env.get("GITHUB_REF")=="refs/heads/"+BRANCH
         and env.get("GITHUB_WORKFLOW_REF")==WORKFLOW and env.get("GITHUB_JOB")==JOB
         and env.get("GITHUB_EVENT_NAME") in AUTONOMY_EVENTS and env.get("GITHUB_RUN_ATTEMPT")=="1"
         and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("RUNNER_OS")=="Linux"
         and env.get("RUNNER_ARCH")=="X64" and "GASLUX_CONTROL_NATIVE_TOKEN" not in env)
    raw=env.get(AUTONOMY_RECORD_VAR,"")
    need(0<len(raw.encode("utf-8"))<=4096)
    record=strict(raw)
    need(type(record) is dict and hashlib.sha256(canonical(record)).hexdigest()==env.get(AUTONOMY_DIGEST_VAR)
         and record.get("schema")=="gaslux-public-autonomy-release-v1"
         and all(sha(record.get(k)) for k in ("public_sha","private_sha","private_tree"))
         and record["public_sha"]==env.get("GITHUB_SHA")==env.get("GITHUB_WORKFLOW_SHA")
         and record["private_sha"]==env.get("GASLUX_CONTROL_RELEASE_SHA")
         and record["private_tree"]==env.get("GASLUX_CONTROL_RELEASE_TREE")
         and type(record.get("public_rule")) is int and record["public_rule"]>0)
    return record

def clean(home):
    return {"PATH":"/usr/bin:/bin","HOME":str(home),"LANG":"C.UTF-8","LC_ALL":"C.UTF-8",
            "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0","GIT_ASKPASS":"/bin/false"}

def git(args,env,cwd,timeout=60):
    return subprocess.check_output(["/usr/bin/git",*args],cwd=cwd,env=env,stderr=subprocess.DEVNULL,timeout=timeout)

def safe_path(raw):
    need(type(raw) is str and raw and not raw.startswith("/") and "\\" not in raw
         and not any(x in ("",".","..",".git") for x in raw.split("/"))
         and all(ord(x)>=32 and ord(x)!=127 for x in raw))
    return raw

def blob_hash(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()

def extract(archive,root,expected):
    total=0
    count=0
    found=set()
    seen=set()
    with tarfile.open(archive,mode="r:") as tar:
        for member in tar:
            name=safe_path(member.name.rstrip("/"))
            count+=1
            need(count<=MAX_FILES and name not in seen and (member.isdir() or member.isfile()))
            seen.add(name)
            path=root/name
            if member.isdir():
                path.mkdir(parents=True,exist_ok=True)
                continue
            need(name in expected and name not in found and 0<=member.size<=MAX_BYTES)
            total+=member.size
            need(total<=MAX_BYTES)
            data=tar.extractfile(member).read(MAX_BYTES+1)
            need(len(data)==member.size and blob_hash(data)==expected[name])
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open("xb") as out: out.write(data)
            path.chmod(0o400)
            found.add(name)
    need(found==set(expected) and ".github/main-bootstrap/successor_runtime.py" in found)

def fetch(record,root,token):
    need(type(token) is str and 20<=len(token)<=512 and re.fullmatch(r"[A-Za-z0-9_]+",token))
    with tempfile.TemporaryDirectory(prefix="gaslux-authority-fetch-") as raw:
        temp=Path(raw);bare=temp/"objects"
        env=clean(temp)
        git(["init","--bare",str(bare)],env,temp)
        header=base64.b64encode(("x-access-token:"+token).encode()).decode()
        auth={**env,"GIT_CONFIG_COUNT":"3","GIT_CONFIG_KEY_0":"http.extraHeader",
              "GIT_CONFIG_VALUE_0":"Authorization: Basic "+header,
              "GIT_CONFIG_KEY_1":"http.followRedirects","GIT_CONFIG_VALUE_1":"false",
              "GIT_CONFIG_KEY_2":"core.hooksPath","GIT_CONFIG_VALUE_2":"/dev/null"}
        git(["fetch","--no-tags","--depth=1","https://github.com/"+PRIVATE+".git",record["private_sha"]],auth,bare,120)
        del auth,header,token
        need(git(["rev-parse","FETCH_HEAD"],env,bare).decode().strip()==record["private_sha"])
        need(git(["rev-parse","FETCH_HEAD^{tree}"],env,bare).decode().strip()==record["private_tree"])
        raw=git(["ls-tree","-r","-z",record["private_sha"]],env,bare)
        need(len(raw)<=MAX_BYTES and raw.endswith(b"\0"))
        expected={}
        for item in raw[:-1].split(b"\0"):
            header,name=item.split(b"\t",1)
            mode,kind,oid=header.decode("ascii").split(" ")
            name=safe_path(name.decode("utf-8"))
            need(name not in expected and kind=="blob" and mode in ("100644","100755") and sha(oid))
            expected[name]=oid
        need(0<len(expected)<=MAX_FILES)
        archive=temp/"source.tar"
        git(["archive","--format=tar","--output="+str(archive),record["private_sha"]],env,bare)
        need(archive.stat().st_size<=MAX_BYTES+1024*1024)
        extract(archive,root/"src",expected)
        manifest={"private_sha":record["private_sha"],"private_tree":record["private_tree"],"blobs":expected}
        with (root/"manifest.json").open("xb") as out: out.write(canonical(manifest))
        (root/"manifest.json").chmod(0o400)

def verify_source(record,root):
    manifest=strict((root/"manifest.json").read_bytes())
    need(manifest["private_sha"]==record["private_sha"] and manifest["private_tree"]==record["private_tree"])
    expected=manifest["blobs"]
    need(type(expected) is dict and 0<len(expected)<=MAX_FILES)
    found={}
    total=0
    for p in (root/"src").rglob("*"):
        mode=p.lstat().st_mode
        if stat.S_ISDIR(mode): continue
        need(stat.S_ISREG(mode) and not p.is_symlink())
        total+=p.stat().st_size
        need(total<=MAX_BYTES and len(found)<MAX_FILES)
        found[safe_path(str(p.relative_to(root/"src")))]=blob_hash(p.read_bytes())
    need(found==expected)
    return root/"src"

def execute(record,root,env):
    source=verify_source(record,root)
    need("GASLUX_PRIVATE_CONTRACT_READ_TOKEN" not in env and all(env.get(k) for k in KEYS)
         and env.get("GASLUX_PUBLIC_RUN_TOKEN"))
    home=root/"home";home.mkdir(mode=0o700,exist_ok=False)
    child={**clean(home),**{k:env[k] for k in CONTEXT},
           **{k:env[k] for k in KEYS},"GASLUX_PUBLIC_RUN_TOKEN":env["GASLUX_PUBLIC_RUN_TOKEN"]}
    # Trusted exact source needs network/role keys. No candidate code,
    # raw output, untrusted cache, artifact or inherited command-file env.
    code="import sys; sys.path.insert(0,'.github/main-bootstrap'); import successor_runtime as r; r.public_successor_main()"
    result=subprocess.run(["/usr/bin/python3","-I","-B","-c",code],cwd=source,env=child,
                          stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                          timeout=1500,check=False)
    need(result.returncode==0)

def execute_autonomy(record,root,env):
    source=verify_source(record,root)
    need((source/".github/main-bootstrap/main_autonomy_runtime.py").is_file())
    need("GASLUX_PRIVATE_CONTRACT_READ_TOKEN" not in env and all(env.get(k) for k in KEYS)
         and env.get("GASLUX_PUBLIC_RUN_TOKEN"))
    home=root/"home";home.mkdir(mode=0o700,exist_ok=False)
    child={**clean(home),**{k:env.get(k,"") for k in AUTONOMY_CONTEXT},
           **{k:env[k] for k in KEYS},"GASLUX_PUBLIC_RUN_TOKEN":env["GASLUX_PUBLIC_RUN_TOKEN"]}
    code="import sys; sys.path.insert(0,'.github/main-bootstrap'); import main_autonomy_runtime as r; r.public_autonomy_main()"
    result=subprocess.run(["/usr/bin/python3","-I","-B","-c",code],cwd=source,env=child,
                          stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                          timeout=1500,check=False)
    need(result.returncode==0)

def main(mode):
    is_autonomy=mode in ("preflight-autonomy","fetch-autonomy","execute-autonomy")
    record=autonomy_context(os.environ) if is_autonomy else context(os.environ)
    root=Path(os.environ["RUNNER_TEMP"])/"gaslux-public-authority-source"
    os.umask(0o077)
    if mode in ("preflight","preflight-autonomy"):
        print("GASLUX_PUBLIC_AUTHORITY_CONTEXT_ACCEPTED")
    elif mode in ("fetch","fetch-autonomy"):
        need(not any(k in os.environ for k in KEYS))
        root.mkdir(mode=0o700,exist_ok=False)
        (root/"src").mkdir(mode=0o700)
        try: fetch(record,root,os.environ.pop("GASLUX_PRIVATE_CONTRACT_READ_TOKEN",""))
        except BaseException:
            shutil.rmtree(root,ignore_errors=True)
            raise
        print("GASLUX_PUBLIC_AUTHORITY_TREE_VERIFIED")
    elif mode=="execute":
        try: execute(record,root,os.environ)
        finally: shutil.rmtree(root,ignore_errors=True)
        print("GASLUX_PUBLIC_AUTHORITY_EXECUTION_COMPLETED")
    elif mode=="execute-autonomy":
        try: execute_autonomy(record,root,os.environ)
        finally: shutil.rmtree(root,ignore_errors=True)
        print("GASLUX_MAIN_AUTONOMY_EXECUTION_COMPLETED")
    else: raise ValueError("Unknown mode")

if __name__=="__main__":
    try: main(sys.argv[1] if len(sys.argv)==2 else "")
    except BaseException:
        print("GASLUX_PUBLIC_AUTHORITY_DENIED",file=sys.stderr)
        raise SystemExit(1) from None
