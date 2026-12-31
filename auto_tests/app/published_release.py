from __future__ import annotations

import base64
import hashlib
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path, PurePosixPath

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.errors import WorkflowError

SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
SHA7_PATTERN = re.compile(r"^[0-9a-f]{7}$")
MAXIMUM_METADATA_BYTES = 1024 * 1024
MAXIMUM_SIGNATURE_BYTES = 16 * 1024
MAXIMUM_WPF_ARCHIVE_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class PublishedRelease:
    directory: Path
    tag: str
    commit: str
    sha256: str


def _download_bytes(
    client: httpx.Client, url: str, maximum_bytes: int, *, follow_redirects: bool = True,
) -> bytes:
    with client.stream("GET", url, follow_redirects=follow_redirects) as response:
        response.raise_for_status()
        content_length = response.headers.get("content-length")
        if content_length is not None and int(content_length) > maximum_bytes:
            raise ValueError(f"published file exceeds {maximum_bytes} bytes: {url}")
        payload = bytearray()
        for chunk in response.iter_bytes():
            payload.extend(chunk)
            if len(payload) > maximum_bytes:
                raise ValueError(f"published file exceeds {maximum_bytes} bytes: {url}")
    return bytes(payload)


def _load_public_key(path: Path) -> rsa.RSAPublicKey:
    root = ET.fromstring(path.read_text(encoding="utf-8"))
    modulus = root.findtext("Modulus")
    exponent = root.findtext("Exponent")
    if not modulus or not exponent:
        raise ValueError("application catalog public key is incomplete")
    numbers = rsa.RSAPublicNumbers(
        int.from_bytes(base64.b64decode(exponent, validate=True), "big"),
        int.from_bytes(base64.b64decode(modulus, validate=True), "big"),
    )
    return numbers.public_key()


def _verify_signed_payload(
    client: httpx.Client,
    base_url: str,
    file_name: str,
    public_key: rsa.RSAPublicKey,
    payload: bytes,
) -> bytes:
    encoded_signature = _download_bytes(
        client,
        f"{base_url}/{file_name}.sig",
        MAXIMUM_SIGNATURE_BYTES,
        follow_redirects=False,
    )
    signature = base64.b64decode(encoded_signature.strip(), validate=True)
    public_key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
    return encoded_signature


def _signed_catalogue(client, metadata_base_url, public_key):
    base = metadata_base_url.rstrip("/")
    legacy = base.removesuffix("/v2")
    preferred = legacy + "/v2"
    try:
        payload = _download_bytes(
            client, f"{preferred}/catalog.json", MAXIMUM_METADATA_BYTES, follow_redirects=False,
        )
        base = preferred
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code != 404:
            raise
        base = legacy
        payload = _download_bytes(
            client, f"{base}/catalog.json", MAXIMUM_METADATA_BYTES, follow_redirects=False,
        )
    signature = _verify_signed_payload(client, base, "catalog.json", public_key, payload)
    return base, payload, signature


def _json_object(payload: bytes, file_name: str) -> dict[str, object]:
    value = json.loads(payload.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{file_name} is not a JSON object")
    return value


def _validate_release_metadata(metadata: dict[str, object]) -> tuple[str, str]:
    latest = metadata.get("latest")
    if (
        metadata.get("schemaVersion") != 1
        or metadata.get("channel") != "dev"
        or not isinstance(latest, dict)
    ):
        raise ValueError("published dev release metadata is invalid")
    tag = latest.get("tag")
    commit = latest.get("commit")
    if (
        not isinstance(tag, str)
        or not SHA7_PATTERN.fullmatch(tag)
        or not isinstance(commit, str)
        or not re.fullmatch(r"[0-9a-f]{40}", commit)
        or not commit.startswith(tag)
    ):
        raise ValueError("published dev tag and commit do not match")
    return tag, commit


def _validate_wpf_artifact(catalog: dict[str, object], tag: str, legacy: bool) -> tuple[str, str, int]:
    artifacts = catalog.get("artifacts")
    wpf = artifacts.get("wpf") if isinstance(artifacts, dict) else None
    if catalog.get("schemaVersion") != 1 or not isinstance(wpf, dict):
        raise ValueError("published catalog does not define the WPF artifact")
    url = wpf.get("url")
    sha256 = wpf.get("sha256")
    size_bytes = wpf.get("sizeBytes")
    expected_name = f"Libertix-{tag}.zip" if legacy else f"GASLUX-{tag}-windows-x64.zip"
    expected_url = f"https://github.com/LMhdez/gaslux/releases/download/{tag}/{expected_name}"
    if (
        wpf.get("fileName") != expected_name
        or url != expected_url
        or not isinstance(sha256, str)
        or not SHA256_PATTERN.fullmatch(sha256)
        or type(size_bytes) is not int
        or size_bytes <= 0
        or size_bytes > MAXIMUM_WPF_ARCHIVE_BYTES
    ):
        raise ValueError("published WPF artifact metadata is invalid")
    mini_isos = artifacts.get("miniIso")
    if not isinstance(mini_isos, dict):
        raise ValueError("published catalog does not define both mini-ISOs")
    for firmware in ("bios", "uefi"):
        iso = mini_isos.get(firmware)
        name = f"{'libertix' if legacy else 'gaslux'}-installer-{firmware}.iso"
        expected_iso_url = f"https://github.com/LMhdez/gaslux/releases/download/{tag}/{name}"
        if (
            not isinstance(iso, dict)
            or iso.get("fileName") != name
            or iso.get("url") != expected_iso_url
            or not isinstance(iso.get("sha256"), str)
            or not SHA256_PATTERN.fullmatch(iso["sha256"])
            or type(iso.get("sizeBytes")) is not int
            or iso["sizeBytes"] <= 0
        ):
            raise ValueError("published mini-ISO artifact metadata is invalid")
    return expected_url, sha256, size_bytes


def _extract_wpf_archive(payload: bytes, destination: Path, legacy: bool) -> None:
    expected_name = "Libertix.exe" if legacy else "GASLUX.exe"
    with zipfile.ZipFile(BytesIO(payload)) as archive:
        members = archive.infolist()
        if len(members) != 1 or members[0].filename != expected_name:
            raise ValueError(f"published WPF archive must contain only {expected_name}")
        for member in members:
            path = PurePosixPath(member.filename)
            if path.is_absolute() or ".." in path.parts or not path.parts:
                raise ValueError("published WPF archive contains an unsafe path")
            if ((member.external_attr >> 16) & 0o170000) == 0o120000:
                raise ValueError("published WPF archive contains a symbolic link")
        destination.mkdir(parents=True, exist_ok=False)
        archive.extractall(destination)
    if legacy:
        # The lab stages either verified launcher under its existing deployment name.
        (destination / expected_name).rename(destination / "GASLUX.exe")


def download_published_dev_release(
    *,
    metadata_base_url: str,
    public_key_path: Path,
    work_directory: Path,
    timeout_seconds: float,
) -> PublishedRelease:
    try:
        public_key = _load_public_key(public_key_path)
        with httpx.Client(
            follow_redirects=True,
            timeout=httpx.Timeout(timeout_seconds),
        ) as client:
            base, catalog_bytes, _ = _signed_catalogue(client, metadata_base_url, public_key)
            legacy = not base.endswith("/v2")
            release_bytes = _download_bytes(
                client, f"{base}/releases.json", MAXIMUM_METADATA_BYTES, follow_redirects=False,
            )
            _verify_signed_payload(client, base, "releases.json", public_key, release_bytes)
            releases = _json_object(release_bytes, "releases.json")
            catalog = _json_object(catalog_bytes, "catalog.json")
            tag, commit = _validate_release_metadata(releases)
            url, expected_sha256, expected_size = _validate_wpf_artifact(catalog, tag, legacy)
            payload = _download_bytes(client, url, MAXIMUM_WPF_ARCHIVE_BYTES)
        if len(payload) != expected_size:
            raise ValueError("published WPF archive size does not match the signed catalog")
        actual_sha256 = hashlib.sha256(payload).hexdigest()
        if actual_sha256 != expected_sha256:
            raise ValueError("published WPF archive hash does not match the signed catalog")
        destination = work_directory / "release"
        _extract_wpf_archive(payload, destination, legacy)
        return PublishedRelease(destination, tag, commit, actual_sha256)
    except (
        InvalidSignature,
        OSError,
        ValueError,
        httpx.HTTPError,
        zipfile.BadZipFile,
    ) as exc:
        raise WorkflowError(
            "published_release.download",
            "The latest signed dev build could not be downloaded or verified",
            details={"metadata_base_url": metadata_base_url, "error": str(exc)},
        ) from exc
