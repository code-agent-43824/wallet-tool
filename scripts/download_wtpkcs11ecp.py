#!/usr/bin/env python3
"""Download a pinned wtpkcs11ecp library from the static vendor archive."""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Optional

# The archive locations are deployment configuration, not code: they are
# supplied per environment (CI repo variables or the caller's CLI flags /
# env). Nothing is hard-coded here, so the archive can move freely without
# touching the repository. The downloaded artifacts are always verified by
# the per-artifact SHA-256 pins, so the trust model does not depend on the
# URLs either.
REQUIRED_ENV_BASE_URL = "WTPKCS11_BASE_URL"
REQUIRED_ENV_ARCHIVE_URL = "WTPKCS11_ARCHIVE_URL"
DEFAULT_CACHE_DIR = Path(".cache") / "wtpkcs11ecp"
DEFAULT_CHECKSUM_FILE = Path(__file__).resolve().with_name("wtpkcs11ecp.sha256")
HEX_DIGITS = set("0123456789abcdef")
ARCHIVE_README_NAME = "README.txt"
ARCHIVE_LINK_PATTERN = re.compile(r"https?://\S+", re.IGNORECASE)
ARCHIVE_LINK_LABELS = ("скачать", "download", "zip", "архив")
ARCHIVE_ZIP_TOP = "v{version}"


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalise_digest(value: str, source: str) -> str:
    digest = value.strip().lower()
    if len(digest) != 64 or not set(digest) <= HEX_DIGITS:
        raise SystemExit(f"{source}: '{value}' is not a SHA-256 digest")
    return digest


def load_checksums(path: Path) -> dict[str, str]:
    """Read a sha256sum-style file into {artifact path: digest}."""

    checksums: dict[str, str] = {}
    if not path.exists():
        return checksums

    for number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise SystemExit(
                f"{path}:{number}: expected '<sha256>  <artifact path>', got {raw_line!r}"
            )
        digest = normalise_digest(parts[0], f"{path}:{number}")
        checksums[parts[1].strip().lstrip("*")] = digest
    return checksums


def resolve_expected_digest(
    artifact: str,
    override: Optional[str],
    checksums: dict[str, str],
    checksum_file: Path,
) -> str:
    if override:
        return normalise_digest(override, "--sha256")

    digest = checksums.get(artifact)
    if digest is None:
        raise SystemExit(
            f"No SHA-256 pinned for artifact '{artifact}' in {checksum_file}. "
            "Vendor binaries must be pinned: add the digest to that file, or pass "
            "--sha256 explicitly for a one-off download."
        )
    return digest


def verify_digest(path: Path, artifact: str, expected: str) -> None:
    actual = sha256_of(path)
    if actual != expected:
        raise SystemExit(
            f"SHA-256 mismatch for artifact '{artifact}':\n"
            f"  expected {expected}\n"
            f"  actual   {actual}\n"
            "The downloaded file does not match the pinned digest. Refusing to use it."
        )


def normalise_relative_path(value: str, source: str) -> str:
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
        raise SystemExit(f"{source}: expected a safe relative path, got {value!r}")
    return path.as_posix()


def download_file(url: str, destination: Path) -> None:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "wallet-tool-build-scripts"},
    )
    with urllib.request.urlopen(request) as response, destination.open("wb") as handle:  # type: ignore[arg-type]
        shutil.copyfileobj(response, handle)


def download_version_zip(url: str, destination: Path) -> None:
    """Download the whole-version zip archive (fallback source)."""
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "wallet-tool-build-scripts"},
    )
    with urllib.request.urlopen(request) as response, destination.open("wb") as handle:  # type: ignore[arg-type]
        shutil.copyfileobj(response, handle)


def fetch_text(url: str) -> str:
    """Download a small text resource (index page / README)."""
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "wallet-tool-build-scripts"},
    )
    with urllib.request.urlopen(request) as response:
        return response.read().decode("utf-8", errors="replace")


def resolve_zip_url(index_url: str) -> str:
    """Resolve the current whole-version zip URL from the archive index.

    The index directory lists a README.txt whose first URL (labelled
    «Скачать»/«Download») points at the current zip location. Resolving on
    every fallback run means the zip can move (different host/share) without
    touching this script; the downloaded zip is still pinned by SHA-256.
    """
    html = fetch_text(index_url.rstrip("/") + "/")
    readme_names = {ARCHIVE_README_NAME, ARCHIVE_README_NAME.lower()}
    readme_href = None
    for match in re.finditer(r'href="([^"]+)"', html):
        href = match.group(1)
        name = href.rstrip("/").rsplit("/", 1)[-1]
        if name in readme_names:
            readme_href = href
            break
    if readme_href is None:
        raise SystemExit(
            f"Archive index {index_url} does not list {ARCHIVE_README_NAME}. "
            "Cannot resolve the current zip location."
        )
    readme_url = urllib.parse.urljoin(index_url, readme_href)
    readme_text = fetch_text(readme_url)

    candidates = []
    for line in readme_text.splitlines():
        for match in ARCHIVE_LINK_PATTERN.finditer(line):
            url = match.group(0).rstrip(".,;)")
            lowered = line.lower()
            if any(label in lowered for label in ARCHIVE_LINK_LABELS) or url.lower().endswith(".zip"):
                candidates.append(url)
    if not candidates:
        raise SystemExit(
            f"{readme_url} does not contain a download URL "
            "(expected a line with a download link)."
        )
    zip_url = candidates[0]
    # Nextcloud-style share links point at the preview page; the file itself
    # lives behind the /download suffix.
    if "/index.php/s/" in zip_url and not zip_url.rstrip("/").endswith("/download"):
        zip_url = zip_url.rstrip("/") + "/download"
    return zip_url


def extract_from_zip(zip_path: Path, zip_member: str, destination: Path) -> None:
    """Extract one file from the downloaded zip into destination."""
    with zipfile.ZipFile(zip_path) as archive:
        names = {info.filename for info in archive.infolist() if not info.is_dir()}
        if zip_member not in names:
            raise SystemExit(
                f"Zip archive {zip_path} does not contain '{zip_member}'. "
                "The archive layout changed: update ARCHIVE_ZIP_TOP/artifact paths."
            )
        with archive.open(zip_member) as source, destination.open("wb") as target:
            shutil.copyfileobj(source, target)


def resolve_cache_dir(cache_dir: Optional[Path]) -> Path:
    if cache_dir:
        base = cache_dir
    else:
        env_value = os.environ.get("WTPKCS11_CACHE_DIR")
        base = Path(env_value) if env_value else DEFAULT_CACHE_DIR
    return base if base.is_absolute() else Path.cwd() / base


def build_url(base_url: str, version: str, artifact: str) -> str:
    relative_url = "/".join(
        urllib.parse.quote(part, safe="")
        for part in PurePosixPath(version, artifact).parts
    )
    return f"{base_url.rstrip('/')}/{relative_url}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Download wtpkcs11ecp from the static archive")
    parser.add_argument(
        "--base-url",
        help=(
            "Archive base URL for per-file downloads. Required unless set "
            f"via ${REQUIRED_ENV_BASE_URL} (supplied per environment; not "
            "hard-coded in the repository)."
        ),
    )
    parser.add_argument(
        "--version",
        help=(
            "Library version directory. Required unless set via "
            "$WTPKCS11_VERSION (kept out of the code: the version follows "
            "the pinned checksum file, which the environment configures)."
        ),
    )
    parser.add_argument(
        "--artifact",
        required=True,
        help="Library path inside the version directory.",
    )
    parser.add_argument(
        "--target",
        type=Path,
        help="Destination path. Defaults to the artifact filename.",
    )
    parser.add_argument(
        "--checksum-file",
        type=Path,
        default=DEFAULT_CHECKSUM_FILE,
        help=(
            "File pinning the SHA-256 of each artifact, in sha256sum format "
            f"(default: {DEFAULT_CHECKSUM_FILE.name} next to this script)."
        ),
    )
    parser.add_argument(
        "--archive-url",
        help=(
            "Fallback: URL of the archive index directory that contains a "
            "README.txt pointing at the current whole-version zip. Required "
            f"unless set via ${REQUIRED_ENV_ARCHIVE_URL}."
        ),
    )
    parser.add_argument(
        "--sha256",
        help="Expected SHA-256. Overrides the checksum file for a one-off download.",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        help=(
            "Directory where downloaded libraries are cached. Defaults to "
            ".cache/wtpkcs11ecp or WTPKCS11_CACHE_DIR."
        ),
    )
    args = parser.parse_args()

    base_url = args.base_url or os.environ.get(REQUIRED_ENV_BASE_URL)
    if not base_url:
        raise SystemExit(
            "No archive base URL: pass --base-url or set "
            f"${REQUIRED_ENV_BASE_URL}. The URL is deployment configuration "
            "and is intentionally not hard-coded in the repository."
        )
    version_value = args.version or os.environ.get("WTPKCS11_VERSION")
    if not version_value:
        raise SystemExit(
            "No library version: pass --version or set $WTPKCS11_VERSION. "
            "It must match the pinned checksum file."
        )
    archive_url = args.archive_url or os.environ.get(REQUIRED_ENV_ARCHIVE_URL)
    if not archive_url:
        raise SystemExit(
            "No archive index URL: pass --archive-url or set "
            f"${REQUIRED_ENV_ARCHIVE_URL}. The URL is deployment configuration "
            "and is intentionally not hard-coded in the repository."
        )

    version = normalise_relative_path(version_value, "--version")
    artifact = normalise_relative_path(args.artifact, "--artifact")
    target = args.target or Path(PurePosixPath(artifact).name)
    target = target if target.is_absolute() else Path.cwd() / target

    checksums = load_checksums(args.checksum_file)
    expected = resolve_expected_digest(artifact, args.sha256, checksums, args.checksum_file)
    cache_path = resolve_cache_dir(args.cache_dir) / version / Path(artifact)
    cache_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmpdir:
        downloaded = Path(tmpdir) / Path(artifact).name
        if cache_path.exists():
            print(f"Using cached artifact {cache_path}")
            shutil.copy2(cache_path, downloaded)
        else:
            url = build_url(base_url, version, artifact)
            print(f"Downloading '{artifact}' from {url}...")
            try:
                download_file(url, downloaded)
            except urllib.error.HTTPError as error:
                if error.code != 404:
                    raise
                # Per-file URL missing: fall back to the whole-version zip.
                # Its location is resolved from the archive index each time.
                zip_member = f"{ARCHIVE_ZIP_TOP.format(version=version)}/{artifact}"
                zip_url = resolve_zip_url(archive_url)
                print(
                    f"HTTP 404 for the per-file URL; falling back to the "
                    f"version archive {zip_url} (member '{zip_member}')..."
                )
                zip_path = Path(tmpdir) / "version.zip"
                download_version_zip(zip_url, zip_path)
                extract_from_zip(zip_path, zip_member, downloaded)

        verify_digest(downloaded, artifact, expected)
        print(f"SHA-256 verified: {expected}")
        if not cache_path.exists():
            shutil.copy2(downloaded, cache_path)

        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(downloaded, target)

    print(f"Library saved to {target}")


if __name__ == "__main__":
    main()
