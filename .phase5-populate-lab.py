import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

root = Path(".phase5-population").resolve()
root.mkdir()
source = Path("install-party-kit/AdjacentFilepool")
seed = Path("Libertix.Tests/TestData/catalog.json").read_text(encoding="utf-8")
public_base = "https://lmhdez.github.io/gaslux/dev"
release_base = "https://github.com/LMhdez/gaslux/releases/download/abcdef0/"
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
def xml_num(n):
    return base64.b64encode(n.to_bytes((n.bit_length()+7)//8, "big")).decode()
public = key.public_key()
num = public.public_numbers()
xml = f"<RSAKeyValue><Modulus>{xml_num(num.n)}</Modulus><Exponent>{xml_num(num.e)}</Exponent></RSAKeyValue>"
(root / "public.xml").write_text(xml)
mapping = {}
for generation in ("v2", "legacy"):
    base = public_base + ("/v2" if generation == "v2" else "")
    catalog = json.loads(seed)
    artifacts = catalog["artifacts"]
    wpf = artifacts["wpf"]
    wpf["fileName"] = "GASLUX-abcdef0-windows-x64.zip" if generation == "v2" else "Libertix-abcdef0.zip"
    minis = list(artifacts["miniIso"].values())
    if generation == "v2":
        for iso in minis:
            iso["fileName"] = iso["fileName"].replace("libertix-", "gaslux-")
    directory = root / generation
    directory.mkdir()
    for artifact in [wpf, *minis, *artifacts["support"].values()]:
        filename = artifact["fileName"]
        url = release_base + filename if artifact in [wpf, *minis] else filename
        data = (generation + ":" + filename).encode()
        artifact.update(url=url, sizeBytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        payload = directory / filename
        payload.write_bytes(data)
        mapping[url if url.startswith("https://") else base + "/" + url] = str(payload)
    manifest = json.dumps(catalog).encode()
    signature = base64.b64encode(key.sign(manifest, padding.PKCS1v15(), hashes.SHA256()))
    for name, value in (("catalog.json", manifest), ("catalog.json.sig", signature)):
        payload = directory / name
        payload.write_bytes(value)
        mapping[base + "/" + name] = str(payload)
(root / "routes.json").write_text(json.dumps(mapping))
curl_text = """import json, os, shutil, sys
args = sys.argv[1:]
url = args[-1]
with open(os.path.join(os.environ['LAB_ROOT'], 'routes.json')) as src:
    routes = json.load(src)
with open(os.path.join(os.environ['LAB_ROOT'], 'curl.log'), 'a') as out:
    print(url, file=out)
shutil.copyfile(routes[url], args[args.index('-o')+1])
"""
(root / "curl.py").write_text(curl_text)
for name, text in {
    "curl": '#!/usr/bin/env bash\nexec "$LAB_PYTHON" "$LAB_ROOT/curl.py" "$@"\n',
    "python3": '#!/usr/bin/env bash\nexec "$LAB_PYTHON" "$@"\n',
}.items():
    (root / name).write_bytes(text.encode())
bash_script = (source / "populate-filepool.sh").read_text()
bash_script = bash_script.replace("set -Eeuo pipefail", """set -Eeuo pipefail
curl() { "$LAB_PYTHON" "$LAB_ROOT/curl.py" "$@"; }
python3() { "$LAB_PYTHON" "$@"; }""", 1)
pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode().strip()
bash_script = re.sub(r"(?s)CATALOG_PUBLIC_KEY='.*?'", lambda _: f"CATALOG_PUBLIC_KEY='{pem}'", bash_script, count=1)
(root / "populate.sh").write_bytes(bash_script.encode())
ps_script = (source / "populate-filepool.ps1").read_text()
ps_script = re.sub(r"\$CatalogPublicKeyXml = '.*?'", lambda _: f"$CatalogPublicKeyXml = '{xml}'", ps_script, count=1)
ps_script = ps_script.replace("function Get-WebBytes {", """
$labRoutes = Get-Content (Join-Path $env:LAB_ROOT 'routes.json') -Raw | ConvertFrom-Json
function Read-Host { '4' }
function Get-LabAsset([string]$Url) {
    Add-Content (Join-Path $env:LAB_ROOT 'ps.log') $Url
    return $labRoutes.PSObject.Properties[$Url].Value
}
function Get-WebBytes {""")
ps_script = ps_script.replace("    $client = New-Object Net.WebClient", "    return [IO.File]::ReadAllBytes((Get-LabAsset $Url))\n    $client = New-Object Net.WebClient", 1)
ps_script = ps_script.replace("    $existing = 0", "    Copy-Item -LiteralPath (Get-LabAsset $Url) -Destination $Partial\n    return\n    $existing = 0", 1)
(root / "populate.ps1").write_text(ps_script, encoding="utf-8-sig")
env = dict(os.environ, LAB_ROOT=str(root).replace("\\", "/"), LAB_PYTHON=sys.executable,
           PATH=str(root)+os.pathsep+os.environ["PATH"])
bash = "C:/Program Files/Git/bin/bash.exe"
subprocess.run([bash, "-c", "chmod +x .phase5-population/curl .phase5-population/python3"], env=env, check=True)
for generation in ("v2", "legacy"):
    for tool in ("bash", "ps"):
        out = f".phase5-population/{tool}-{generation}"
        option = [] if generation == "v2" else ["--generation" if tool == "bash" else "-Generation", "legacy"]
        cmd = [bash, ".phase5-population/populate.sh", "--channel", "dev", "--output", out] if tool == "bash" else [
            "powershell.exe", "-NoProfile", "-File", ".phase5-population/populate.ps1", "-Channel", "dev", "-Output", out]
        subprocess.run(cmd + option, env=env, input=b"4\n", check=True)
        assert (Path(out)/"catalog.json").read_bytes() == (root/generation/"catalog.json").read_bytes()
        assert (Path(out)/"catalog.json.sig").read_bytes() == (root/generation/"catalog.json.sig").read_bytes()
print("Both tools verified selected signed fixture bytes and hashes in both generations.")
