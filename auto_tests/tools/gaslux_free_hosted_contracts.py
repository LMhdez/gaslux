"""Read-only public-runner controller contract adapter; no merge authority.

Private source is acquired only after explicit protected dispatch and pinned
Git commit/tree verification. The sandbox has neither repository credentials
nor a network, and stdout/stderr of the private tests are never published.
"""
import base64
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

PUBLIC="LMhdez/gaslux"
PUBLIC_ID="1460159259"
BRANCH="lab/free-hosted-controller-ci-v1"
PRIVATE="LMhdez/gaslux-safety-control"
PRIVATE_HEAD="64317f5cb2b2b8e8e3ebd3b246d2a11650ce4c7b"
PRIVATE_TREE="8d8960e4ec278989f15e9b8330e4290d4b2b3d20"
WORKFLOW="LMhdez/gaslux/.github/workflows/gaslux-agent-integrator.yml@refs/heads/"+BRANCH
TESTDIR=".github/main-bootstrap"
MAX_BYTES=4*1024*1024
MAX_FILES=512

def need(ok):
    if not ok:
        raise ValueError("private contract admission denied")

def sha(x):
    return isinstance(x,str) and re.fullmatch(r"[a-f0-9]{40}",x) is not None

def context(env,private=False):
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and env.get("GITHUB_REPOSITORY")==PUBLIC and env.get("GITHUB_REPOSITORY_ID")==PUBLIC_ID
         and env.get("GITHUB_REF")=="refs/heads/"+BRANCH and env.get("GITHUB_WORKFLOW_REF")==WORKFLOW
         and env.get("GITHUB_RUN_ATTEMPT")=="1" and sha(env.get("GITHUB_SHA"))
         and env.get("RUNNER_OS")=="Linux" and env.get("RUNNER_ARCH")=="X64")
    if private:
        need(env.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
             and env.get("EXPECTED_VERIFIER")==env.get("REVIEWED_VERIFIER")==env.get("GITHUB_SHA")
             and env.get("EXPECTED_RUN")==env.get("REVIEWED_RUN")==env.get("GITHUB_RUN_NUMBER")
             and re.fullmatch(r"[1-9][0-9]{0,8}",env.get("EXPECTED_RUN",""))
             and env.get("EXPECTED_PRIVATE_HEAD")==env.get("REVIEWED_PRIVATE_HEAD")==PRIVATE_HEAD)
    else:
        need(env.get("GITHUB_EVENT_NAME") in ("push","workflow_dispatch"))

def clean_env(home):
    return {"PATH":"/usr/bin:/bin","HOME":str(home),"LANG":"C.UTF-8",
            "LC_ALL":"C.UTF-8","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
            "GIT_TERMINAL_PROMPT":"0","GIT_ASKPASS":"/bin/false"}

def run_git(args,env,cwd,timeout=60):
    return subprocess.check_output(["/usr/bin/git",*args],cwd=cwd,env=env,
                                   stderr=subprocess.DEVNULL,timeout=timeout)

def extract(archive,dest):
    """Only regular files/directories from the verified Git tree; no links."""
    total=0
    count=0
    seen=set()
    with tarfile.open(archive,mode="r:") as t:
        for member in t:
            p=Path(member.name)
            need(not p.is_absolute() and p.parts and ".." not in p.parts
                 and not any(x in (".git",) for x in p.parts)
                 and str(p) not in seen and (member.isdir() or member.isfile()))
            seen.add(str(p))
            count+=1
            total+=member.size
            need(count<=MAX_FILES and 0<=total<=MAX_BYTES)
            path=dest/p
            if member.isdir():
                path.mkdir(parents=True,exist_ok=True)
            else:
                path.parent.mkdir(parents=True,exist_ok=True)
                with t.extractfile(member) as src,path.open("xb") as out:
                    shutil.copyfileobj(src,out)
                path.chmod(0o755 if member.mode&0o111 else 0o644)
    need((dest/TESTDIR).is_dir() and len(list((dest/TESTDIR).glob("test_*.py")))>=1)

def fetch(dest,token):
    need(isinstance(token,str) and 20<=len(token)<=512
         and re.fullmatch(r"[A-Za-z0-9_]+",token) is not None)
    with tempfile.TemporaryDirectory(prefix="gaslux-fetch-") as raw:
        root=Path(raw)
        env=clean_env(root)
        bare=root/"objects"
        run_git(["init","--bare",str(bare)],env,root)
        header=base64.b64encode(("x-access-token:"+token).encode()).decode()
        # Git credential exists only in the fetch subprocess environment.
        # No GitHub writes, remote-selected refs, checkout hooks or credential store.
        fetch_env={**env,"GIT_CONFIG_COUNT":"3",
                   "GIT_CONFIG_KEY_0":"http.extraHeader",
                   "GIT_CONFIG_VALUE_0":"Authorization: Basic "+header,
                   "GIT_CONFIG_KEY_1":"http.followRedirects",
                   "GIT_CONFIG_VALUE_1":"false",
                   "GIT_CONFIG_KEY_2":"core.hooksPath",
                   "GIT_CONFIG_VALUE_2":"/dev/null"}
        run_git(["fetch","--no-tags","--depth=1","https://github.com/"+PRIVATE+".git",PRIVATE_HEAD],
                fetch_env,bare,120)
        del fetch_env,header,token
        need(run_git(["rev-parse","FETCH_HEAD"],env,bare).decode().strip()==PRIVATE_HEAD)
        need(run_git(["rev-parse","FETCH_HEAD^{tree}"],env,bare).decode().strip()==PRIVATE_TREE)
        archive=root/"source.tar"
        run_git(["archive","--format=tar","--output="+str(archive),PRIVATE_HEAD],env,bare)
        need(archive.stat().st_size<=MAX_BYTES+1024*1024)
        extract(archive,dest)
    # Private Git metadata and auth configuration are never mounted in sandbox.

def sandbox_args(source,home):
    cmd=["/usr/bin/bwrap","--unshare-all","--unshare-user","--die-with-parent","--new-session",
         "--disable-userns","--cap-drop","ALL","--clearenv","--ro-bind","/usr","/usr",
         "--symlink","usr/bin","/bin","--symlink","usr/sbin","/sbin",
         "--symlink","usr/lib","/lib","--symlink","usr/lib64","/lib64",
         "--proc","/proc","--dev","/dev","--tmpfs","/tmp","--dir","/home",
         "--dir","/home/sandbox","--dir","/etc"]
    for path in ("/etc/passwd","/etc/group","/etc/nsswitch.conf","/etc/ld.so.cache"):
        if Path(path).is_file():
            cmd+=["--ro-bind",path,path]
    cmd+=["--ro-bind",str(source),"/src","--chdir","/src",
          "--setenv","PATH","/usr/bin:/bin","--setenv","HOME","/home/sandbox",
          "--setenv","LANG","C.UTF-8","--setenv","LC_ALL","C.UTF-8",
          "--setenv","PYTHONDONTWRITEBYTECODE","1"]
    return cmd

# This wrapper is public, never private test output. Capture only counts.
WRAPPER=r"""
import contextlib, io, json, os, socket, sys, unittest
from pathlib import Path
assert not any(k in os.environ for k in ("GH_TOKEN","GITHUB_TOKEN","PRIVATE_CONTRACT_READ_TOKEN","ACTIONS_RUNTIME_TOKEN","GITHUB_ENV"))
assert not Path("/tmp/gaslux-public-host-sentinel").exists()
assert not Path("/home/sandbox/.config/gh/hosts.yml").exists()
s=socket.socket()
s.settimeout(1)
try:
    s.connect(("192.0.2.1",443))
except OSError:
    pass
else:
    raise RuntimeError("network reachable")
finally:
    s.close()
try:
    Path("/src/.unexpected-write").write_text("bad")
except OSError:
    pass
else:
    raise RuntimeError("writable source")
with open(os.devnull,"w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
    result=unittest.TextTestRunner(stream=sink,verbosity=0).run(
        unittest.defaultTestLoader.discover(".github/main-bootstrap",pattern="test_*.py"))
print(json.dumps({"tests":result.testsRun,"passed":result.wasSuccessful()},separators=(",",":")))
"""

def test_source(source,minimum,*,synthetic=False):
    # All raw output, even on failure, stays in a temporary private file.
    # No public artifacts, command annotations, exception strings or path dumps.
    sentinel=Path("/tmp/gaslux-public-host-sentinel")
    with sentinel.open("x") as f:
        f.write("inert host sentinel")
    try:
        with tempfile.TemporaryDirectory(prefix="gaslux-contract-output-") as raw:
            root=Path(raw)
            out=root/"result"
            with out.open("xb") as stream:
                result=subprocess.run(sandbox_args(source,root)+["/usr/bin/python3","-B","-c",WRAPPER],
                    env=clean_env(root),stdin=subprocess.DEVNULL,stdout=stream,
                    stderr=None if synthetic else subprocess.DEVNULL,timeout=420,check=False)
            if synthetic:
                print("GASLUX_SYNTHETIC_SANDBOX_RC",result.returncode, "output_bytes",out.stat().st_size)
            need(result.returncode==0 and out.stat().st_size<=512)
            report=json.loads(out.read_text())
            need(set(report)=={"tests","passed"} and type(report["tests"]) is int
                 and minimum<=report["tests"]<=10000 and report["passed"] is True)
            return report
    finally:
        sentinel.unlink(missing_ok=True)

def main(mode):
    context(os.environ,private=mode=="fetch")
    root=Path(os.environ["RUNNER_TEMP"])/"gaslux-private-controller-source"
    if mode=="fetch":
        # Token is not available in the next workflow step.
        token=os.environ.pop("PRIVATE_CONTRACT_READ_TOKEN","")
        root.mkdir(mode=0o700,exist_ok=False)
        try:
            fetch(root,token)
        except BaseException:
            shutil.rmtree(root,ignore_errors=True)
            raise
        print("GASLUX_PRIVATE_PINNED_TREE_FETCHED")
        return
    if mode=="private-tests":
        context(os.environ,private=True)
        need(root.is_dir() and not root.is_symlink() and "PRIVATE_CONTRACT_READ_TOKEN" not in os.environ)
        try:
            report=test_source(root,400)
            print(json.dumps({"private_offline_contracts":report,"merge_authorized":False}))
        finally:
            shutil.rmtree(root,ignore_errors=True)
        return
    need(mode=="synthetic")
    with tempfile.TemporaryDirectory(prefix="gaslux-synthetic-") as d:
        source=Path(d)
        (source/TESTDIR).mkdir(parents=True)
        (source/TESTDIR/"test_inert.py").write_text(
            "import unittest\nclass Inert(unittest.TestCase):\n def test_contract(self): self.assertEqual(2+2,4)\n")
        report=test_source(source,1,synthetic=True)
        print(json.dumps({"synthetic_only":True,"sandbox":report,"merge_authorized":False}))

if __name__=="__main__":
    try:
        need(len(sys.argv)==2 and sys.argv[1] in ("fetch","private-tests","synthetic"))
        main(sys.argv[1])
    except BaseException as exc:
        if sys.argv[1:]==["synthetic"]:
            print("GASLUX_SYNTHETIC_FAILURE",type(exc).__name__)
            for k in ("GITHUB_ACTIONS","RUNNER_ENVIRONMENT","GITHUB_REPOSITORY","GITHUB_REPOSITORY_ID","GITHUB_REF","GITHUB_WORKFLOW_REF","GITHUB_RUN_ATTEMPT","GITHUB_SHA","RUNNER_OS","RUNNER_ARCH","GITHUB_EVENT_NAME"):
                print(k,os.environ.get(k,""))
        # Never publish an exception with private paths, source, URL or token.
        print("GASLUX_PRIVATE_CONTRACT_EXECUTION_DENIED",file=sys.stderr)
        raise SystemExit(1) from None
