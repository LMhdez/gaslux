from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.errors import WorkflowError
from app.published_release import download_published_dev_release


def _application_key(tmp_path: Path) -> tuple[rsa.RSAPrivateKey, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()

    def encode(number: int) -> str:
        return base64.b64encode(number.to_bytes((number.bit_length() + 7) // 8, "big")).decode()

    path = tmp_path / "CatalogPublicKey.xml"
    path.write_text(
        f"<RSAKeyValue><Modulus>{encode(numbers.n)}</Modulus>"
        f"<Exponent>{encode(numbers.e)}</Exponent></RSAKeyValue>",
        encoding="utf-8",
    )
    return key, path


def _signed(key: rsa.RSAPrivateKey, value: object) -> tuple[bytes, bytes]:
    payload = (json.dumps(value) + "\n").encode()
    signature = key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    return payload, base64.b64encode(signature) + b"\n"


@pytest.mark.parametrize(
    "scenario",
    [
        "v2", "legacy", "bad-signature", "missing-signature", "server-error",
        "mixed", "wrong-tag", "hash", "sidecar", "wrong-member", "missing-release", "redirect",
    ],
)
def test_published_dev_release_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str,
) -> None:
    private_key, public_key = _application_key(tmp_path)
    tag = "a881918"
    commit = tag + "0" * 33
    legacy = scenario == "legacy"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive_file:
        member = "Libertix.exe" if legacy or scenario == "wrong-member" else "GASLUX.exe"
        archive_file.writestr(member, b"published executable")
        if scenario == "sidecar":
            archive_file.writestr("unexpected.dll", b"sidecar")
    archive = buffer.getvalue()
    prefix = f"https://github.com/LMhdez/gaslux/releases/download/{tag}/"

    def artifact(name: str, payload: bytes) -> dict[str, str | int]:
        return {
            "fileName": name,
            "url": prefix + name,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "sizeBytes": len(payload),
        }

    wpf = artifact(f"Libertix-{tag}.zip" if legacy else f"GASLUX-{tag}-windows-x64.zip", archive)
    iso_prefix = "libertix" if legacy else "gaslux"
    bios = artifact(f"{iso_prefix}-installer-bios.iso", b"bios")
    uefi = artifact(
        f"{'libertix' if scenario == 'mixed' else iso_prefix}-installer-uefi.iso", b"uefi",
    )
    if scenario == "wrong-tag":
        uefi["url"] = str(uefi["url"]).replace(f"/{tag}/", "/abcdef0/")
    if scenario == "hash":
        wpf["sha256"] = "0" * 64
    releases, releases_signature = _signed(
        private_key,
        {"schemaVersion": 1, "channel": "dev", "latest": {"tag": tag, "commit": commit}},
    )
    catalog, catalog_signature = _signed(
        private_key,
        {
            "schemaVersion": 1,
            "artifacts": {"wpf": wpf, "miniIso": {"bios": bios, "uefi": uefi}},
        },
    )
    channel = "https://pages.test/dev"
    preferred = channel + "/v2"
    selected = channel if legacy else preferred
    responses = {
        f"{selected}/releases.json": releases,
        f"{selected}/releases.json.sig": releases_signature,
        f"{selected}/catalog.json": catalog + (b" " if scenario == "bad-signature" else b""),
        f"{selected}/catalog.json.sig": catalog_signature,
        str(wpf["url"]): archive,
    }
    if scenario == "missing-signature":
        del responses[f"{selected}/catalog.json.sig"]
    if scenario == "missing-release":
        del responses[f"{selected}/releases.json"]
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requests.append(url)
        if scenario == "server-error":
            return httpx.Response(503, request=request)
        if scenario == "redirect":
            return httpx.Response(302, headers={"location": "https://pages.test/missing"}, request=request)
        if url not in responses:
            return httpx.Response(404, request=request)
        return httpx.Response(200, content=responses[url], request=request)

    real_client = httpx.Client
    monkeypatch.setattr(
        "app.published_release.httpx.Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs),
    )

    def download():
        return download_published_dev_release(
            metadata_base_url=channel if legacy else preferred,
            public_key_path=public_key,
            work_directory=tmp_path / "work",
            timeout_seconds=10,
        )

    if scenario in {"v2", "legacy"}:
        release = download()
        assert release.tag == tag
        assert release.commit == commit
        assert release.sha256 == hashlib.sha256(archive).hexdigest()
        assert (release.directory / "GASLUX.exe").read_bytes() == b"published executable"
        assert sorted(path.name for path in release.directory.iterdir()) == ["GASLUX.exe"]
    else:
        with pytest.raises(WorkflowError, match="latest signed dev build"):
            download()
        assert not (tmp_path / "work" / "release").exists()

    assert requests[0] == preferred + "/catalog.json"
    if legacy:
        assert requests[1:3] == [channel + "/catalog.json", channel + "/catalog.json.sig"]
    else:
        assert not any(url.startswith(channel + "/catalog.") for url in requests)
    if scenario == "redirect":
        assert requests == [preferred + "/catalog.json"]
