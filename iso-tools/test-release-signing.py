#!/usr/bin/env python3
"""Verify real staged release metadata with an ephemeral, lab-only key."""

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


pages = Path(sys.argv[1])
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
numbers = key.public_key().public_numbers()


def encode(value: int) -> str:
    return base64.b64encode(value.to_bytes((value.bit_length() + 7) // 8, "big")).decode()


manifests = [pages / name for name in ("catalog.json", "releases.json")]
with tempfile.TemporaryDirectory() as temporary:
    private = Path(temporary) / "key.pem"
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    public = pages.parent / "lab-catalog-public-key.xml"
    public.write_text(
        f"<RSAKeyValue><Modulus>{encode(numbers.n)}</Modulus>"
        f"<Exponent>{encode(numbers.e)}</Exponent></RSAKeyValue>",
        encoding="utf-8",
    )
    subprocess.run(
        [sys.executable, "iso-tools/sign-release-metadata.py", "--private-key", str(private),
         "--public-key", str(public), *(str(path) for path in manifests)],
        check=True,
    )
    for path in manifests:
        key.public_key().verify(
            base64.b64decode(path.with_suffix(".json.sig").read_bytes().strip(), validate=True),
            path.read_bytes(), padding.PKCS1v15(), hashes.SHA256(),
        )
catalogue = json.loads(manifests[0].read_bytes())
print(json.dumps(catalogue["artifacts"], indent=2))
