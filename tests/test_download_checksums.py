import hashlib
import importlib.util
import io
import os
import shutil
import sys
import urllib.error
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

_spec = importlib.util.spec_from_file_location(
    "download_wtpkcs11ecp", REPO_ROOT / "scripts" / "download_wtpkcs11ecp.py"
)
download = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(download)

DIGEST_OF_EMPTY = hashlib.sha256(b"").hexdigest()


def write(tmp_path, text, name="checksums.sha256"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_sha256_of_matches_hashlib(tmp_path):
    payload = b"wtpkcs11ecp" * 100
    target = tmp_path / "asset.zip"
    target.write_bytes(payload)
    assert download.sha256_of(target) == hashlib.sha256(payload).hexdigest()


def test_load_checksums_parses_sha256sum_format(tmp_path):
    path = write(
        tmp_path,
        "# комментарий\n"
        "\n"
        f"{DIGEST_OF_EMPTY}  linux-x64/libwtpkcs11ecp.so\n"
        f"{DIGEST_OF_EMPTY.upper()} *windows-x64/wtpkcs11ecp.dll\n",
    )
    assert download.load_checksums(path) == {
        "linux-x64/libwtpkcs11ecp.so": DIGEST_OF_EMPTY,
        "windows-x64/wtpkcs11ecp.dll": DIGEST_OF_EMPTY,
    }


def test_load_checksums_missing_file_is_empty(tmp_path):
    assert download.load_checksums(tmp_path / "absent.sha256") == {}


def test_load_checksums_rejects_malformed_line(tmp_path):
    path = write(tmp_path, f"{DIGEST_OF_EMPTY}\n")
    with pytest.raises(SystemExit) as excinfo:
        download.load_checksums(path)
    assert "expected" in str(excinfo.value)


def test_load_checksums_rejects_non_digest(tmp_path):
    path = write(tmp_path, "not-a-digest  linux-x86_64.zip\n")
    with pytest.raises(SystemExit) as excinfo:
        download.load_checksums(path)
    assert "not a SHA-256 digest" in str(excinfo.value)


def test_resolve_expected_digest_uses_checksum_file(tmp_path):
    digest = download.resolve_expected_digest(
        "linux-x64/libwtpkcs11ecp.so",
        None,
        {"linux-x64/libwtpkcs11ecp.so": DIGEST_OF_EMPTY},
        tmp_path / "checksums.sha256",
    )
    assert digest == DIGEST_OF_EMPTY


def test_resolve_expected_digest_override_wins(tmp_path):
    other = hashlib.sha256(b"other").hexdigest()
    digest = download.resolve_expected_digest(
        "linux-x64/libwtpkcs11ecp.so",
        other.upper(),
        {"linux-x64/libwtpkcs11ecp.so": DIGEST_OF_EMPTY},
        tmp_path / "checksums.sha256",
    )
    assert digest == other


def test_resolve_expected_digest_fails_closed_when_unpinned(tmp_path):
    with pytest.raises(SystemExit) as excinfo:
        download.resolve_expected_digest(
            "linux-arm64/libwtpkcs11ecp.so", None, {}, tmp_path / "checksums.sha256"
        )
    message = str(excinfo.value)
    assert "No SHA-256 pinned" in message
    assert "linux-arm64/libwtpkcs11ecp.so" in message


def test_verify_digest_accepts_match(tmp_path):
    target = tmp_path / "library.so"
    target.write_bytes(b"")
    download.verify_digest(target, "linux-x64/libwtpkcs11ecp.so", DIGEST_OF_EMPTY)


def test_verify_digest_rejects_mismatch(tmp_path):
    target = tmp_path / "library.so"
    target.write_bytes(b"tampered")
    with pytest.raises(SystemExit) as excinfo:
        download.verify_digest(target, "linux-x64/libwtpkcs11ecp.so", DIGEST_OF_EMPTY)
    message = str(excinfo.value)
    assert "SHA-256 mismatch" in message
    assert "Refusing to use it" in message


@pytest.mark.parametrize("value", ["/library.so", "../library.so", "linux/../library.so"])
def test_normalise_relative_path_rejects_unsafe_paths(value):
    with pytest.raises(SystemExit) as excinfo:
        download.normalise_relative_path(value, "--artifact")
    assert "safe relative path" in str(excinfo.value)


def test_build_url_uses_versioned_artifact_path():
    assert download.build_url(
        "https://example.test/archive/",
        "2.18.2.0",
        "linux-x64/libwtpkcs11ecp.so",
    ) == "https://example.test/archive/2.18.2.0/linux-x64/libwtpkcs11ecp.so"


def test_shipped_checksum_file_covers_the_assets_ci_downloads():
    """Пины должны быть на месте для всех трёх платформ из build-*.yml."""

    checksums = download.load_checksums(download.DEFAULT_CHECKSUM_FILE)
    for artifact in (
        "Linux/x64/lib/libwtpkcs11ecp.so",
        "Mac/x64+arm64/framework/wtpkcs11ecp.framework/Versions/2.22.0.0/wtpkcs11ecp",
        "Windows/x64/wtpkcs11ecp.dll",
    ):
        assert artifact in checksums, f"нет пина для {artifact}"
        assert len(checksums[artifact]) == 64


def test_no_archive_urls_hardcoded_in_script():
    """Ссылки на архив — конфигурация окружения, в коде их быть не должно."""
    source = download.__file__
    text = Path(source).read_text(encoding="utf-8")
    for forbidden in ("http://", "https://", "mescheryakov"):
        assert forbidden not in text, f"в download_wtpkcs11ecp.py найден '{forbidden}'"


def test_main_fails_closed_without_urls(tmp_path, monkeypatch):
    """Без --base-url/--archive-url и env-переменных скрипт не должен работать."""
    checksum_file = tmp_path / "pinned.sha256"
    checksum_file.write_text(
        f"{DIGEST_OF_EMPTY}  Linux/x64/lib/libwtpkcs11ecp.so\n", encoding="utf-8"
    )
    monkeypatch.delenv("WTPKCS11_BASE_URL", raising=False)
    monkeypatch.delenv("WTPKCS11_ARCHIVE_URL", raising=False)
    monkeypatch.delenv("WTPKCS11_VERSION", raising=False)
    monkeypatch.setattr(
        sys, "argv",
        [
            "download_wtpkcs11ecp.py",
            "--artifact", "Linux/x64/lib/libwtpkcs11ecp.so",
            "--checksum-file", str(checksum_file),
            "--cache-dir", str(tmp_path / "cache"),
        ],
    )
    with pytest.raises(SystemExit) as excinfo:
        download.main()
    assert "No archive base URL" in str(excinfo.value)


def test_main_uses_env_urls(tmp_path, monkeypatch):
    """URL можно передать только через env — CLI-флаги не обязательны."""
    payload = b"env-payload"
    digest = hashlib.sha256(payload).hexdigest()
    checksum_file = tmp_path / "pinned.sha256"
    checksum_file.write_text(f"{digest}  Linux/x64/lib/libwtpkcs11ecp.so\n", encoding="utf-8")
    zip_path = tmp_path / "archive.zip"
    _build_version_zip(zip_path, "2.22.0.0", {"Linux/x64/lib/libwtpkcs11ecp.so": payload})
    monkeypatch.setenv("WTPKCS11_BASE_URL", "https://cfg.test/files")
    monkeypatch.setenv("WTPKCS11_ARCHIVE_URL", "https://cfg.test/archive/")
    monkeypatch.setenv("WTPKCS11_VERSION", "2.22.0.0")

    def fake_download_file(url, destination):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))

    monkeypatch.setattr(download, "download_file", fake_download_file)
    monkeypatch.setattr(
        download, "fetch_text",
        lambda url: '<a href="./README.txt">README.txt</a>' if url.rstrip("/").endswith("archive") else "Скачать: https://nc.test/index.php/s/XYZ/download\n",
    )
    monkeypatch.setattr(
        download, "download_version_zip",
        lambda url, destination: shutil.copy2(zip_path, destination),
    )

    target = tmp_path / "libwtpkcs11ecp.so"
    monkeypatch.setattr(
        sys, "argv",
        [
            "download_wtpkcs11ecp.py",
            "--artifact", "Linux/x64/lib/libwtpkcs11ecp.so",
            "--checksum-file", str(checksum_file),
            "--cache-dir", str(tmp_path / "cache"),
            "--target", str(target),
        ],
    )
    download.main()
    assert target.read_bytes() == payload


def _build_version_zip(path, version, members):
    """Create a version zip with layout v<version>/<member> like the real archive."""
    with zipfile.ZipFile(path, "w") as archive:
        for member, payload in members.items():
            archive.writestr(f"v{version}/{member}", payload)


def test_extract_from_zip_pulls_requested_member(tmp_path):
    digest = hashlib.sha256(b"payload").hexdigest()
    zip_path = tmp_path / "version.zip"
    _build_version_zip(zip_path, "2.22.0.0", {"Linux/x64/lib/libwtpkcs11ecp.so": b"payload"})
    target = tmp_path / "out.so"

    download.extract_from_zip(zip_path, "v2.22.0.0/Linux/x64/lib/libwtpkcs11ecp.so", target)

    assert target.read_bytes() == b"payload"
    assert download.sha256_of(target) == digest


def test_extract_from_zip_fails_closed_on_missing_member(tmp_path):
    zip_path = tmp_path / "version.zip"
    _build_version_zip(zip_path, "2.22.0.0", {"Linux/x64/lib/libwtpkcs11ecp.so": b"payload"})

    with pytest.raises(SystemExit) as excinfo:
        download.extract_from_zip(
            zip_path, "v2.22.0.0/Windows/x64/wtpkcs11ecp.dll", tmp_path / "out.dll"
        )
    assert "does not contain" in str(excinfo.value)


def test_extract_from_zip_ignores_directory_entries(tmp_path):
    zip_path = tmp_path / "version.zip"
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr("v2.22.0.0/", "")
        archive.writestr("v2.22.0.0/Linux/x64/lib/", "")
        archive.writestr("v2.22.0.0/Linux/x64/lib/libwtpkcs11ecp.so", b"payload")

    download.extract_from_zip(
        zip_path, "v2.22.0.0/Linux/x64/lib/libwtpkcs11ecp.so", tmp_path / "out.so"
    )
    assert (tmp_path / "out.so").read_bytes() == b"payload"


INDEX_HTML = (
    '<html><body><a href="../">..</a>'
    '<a href="./README.txt">README.txt</a>'
    '<a href="./notes.txt">notes.txt</a></body></html>'
)


def test_resolve_zip_url_follows_readme(tmp_path, monkeypatch):
    """Индекс → README.txt → первая ссылка «Скачать» = текущий зип."""
    monkeypatch.setattr(download, "fetch_text", lambda url: INDEX_HTML if url.rstrip("/").endswith("wtpkcs11ecp") else "Архив перенесён.\nСкачать: https://nc.example.test/index.php/s/ABC123\n")
    assert download.resolve_zip_url("https://mescheryakov.pro/downloads/wtpkcs11ecp") == "https://nc.example.test/index.php/s/ABC123/download"


def test_resolve_zip_url_prefers_download_label_over_other_urls(tmp_path, monkeypatch):
    readme = "Документация: https://example.test/docs\nСкачать: https://nc.example.test/index.php/s/ZIP9\n"
    monkeypatch.setattr(download, "fetch_text", lambda url: INDEX_HTML if url.rstrip("/").endswith("archive") else readme)
    assert download.resolve_zip_url("https://example.test/archive") == "https://nc.example.test/index.php/s/ZIP9/download"


def test_resolve_zip_url_accepts_plain_zip_link(tmp_path, monkeypatch):
    readme = "https://example.test/files/wtpkcs11ecp-2.22.0.0.zip\n"
    monkeypatch.setattr(download, "fetch_text", lambda url: INDEX_HTML if url.rstrip("/").endswith("archive") else readme)
    assert download.resolve_zip_url("https://example.test/archive") == (
        "https://example.test/files/wtpkcs11ecp-2.22.0.0.zip"
    )


def test_resolve_zip_url_fails_closed_without_readme(tmp_path, monkeypatch):
    monkeypatch.setattr(download, "fetch_text", lambda url: "<html><a href=\"./file.zip\">x</a></html>")
    with pytest.raises(SystemExit) as excinfo:
        download.resolve_zip_url("https://example.test/archive")
    assert "does not list" in str(excinfo.value)


def test_resolve_zip_url_fails_closed_without_link(tmp_path, monkeypatch):
    monkeypatch.setattr(download, "fetch_text", lambda url: INDEX_HTML if url.rstrip("/").endswith("archive") else "ничего нет")
    with pytest.raises(SystemExit) as excinfo:
        download.resolve_zip_url("https://example.test/archive")
    assert "does not contain a download URL" in str(excinfo.value)


def test_main_falls_back_to_zip_on_per_file_404(tmp_path, monkeypatch):
    """404 пофайлового URL → индекс → README → зип, member извлекается, пин проверяется."""
    payload = b"zip-payload"
    digest = hashlib.sha256(payload).hexdigest()
    checksum_file = tmp_path / "pinned.sha256"
    checksum_file.write_text(f"{digest}  Linux/x64/lib/libwtpkcs11ecp.so\n", encoding="utf-8")
    zip_path = tmp_path / "archive.zip"
    _build_version_zip(zip_path, "2.22.0.0", {"Linux/x64/lib/libwtpkcs11ecp.so": payload})

    calls = []

    def fake_download_file(url, destination):
        calls.append(("file", url))
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))

    def fake_fetch_text(url):
        calls.append(("text", url))
        if url.rstrip("/").endswith("archive"):
            return INDEX_HTML
        return "Скачать: https://nc.example.test/index.php/s/ABC123\n"

    def fake_download_version_zip(url, destination):
        calls.append(("zip", url))
        shutil.copy2(zip_path, destination)

    monkeypatch.setenv("WTPKCS11_BASE_URL", "https://cfg.test/files")
    monkeypatch.setenv("WTPKCS11_ARCHIVE_URL", "https://cfg.test/archive/")
    monkeypatch.setattr(download, "download_file", fake_download_file)
    monkeypatch.setattr(download, "fetch_text", fake_fetch_text)
    monkeypatch.setattr(download, "download_version_zip", fake_download_version_zip)

    target = tmp_path / "libwtpkcs11ecp.so"
    monkeypatch.setattr(
        sys, "argv",
        [
            "download_wtpkcs11ecp.py",
            "--version", "2.22.0.0",
            "--artifact", "Linux/x64/lib/libwtpkcs11ecp.so",
            "--checksum-file", str(checksum_file),
            "--cache-dir", str(tmp_path / "cache"),
            "--target", str(target),
        ],
    )
    download.main()

    assert [kind for kind, _ in calls] == ["file", "text", "text", "zip"]
    assert calls[-1][1] == "https://nc.example.test/index.php/s/ABC123/download"
    assert target.read_bytes() == payload


def test_main_reraises_non_404_http_errors(tmp_path, monkeypatch):
    checksum_file = tmp_path / "pinned.sha256"
    checksum_file.write_text(
        f"{DIGEST_OF_EMPTY}  Linux/x64/lib/libwtpkcs11ecp.so\n", encoding="utf-8"
    )

    def fake_download_file(url, destination):
        raise urllib.error.HTTPError(url, 500, "Server Error", {}, io.BytesIO(b""))

    monkeypatch.setenv("WTPKCS11_BASE_URL", "https://cfg.test/files")
    monkeypatch.setenv("WTPKCS11_ARCHIVE_URL", "https://cfg.test/archive/")
    monkeypatch.setattr(download, "download_file", fake_download_file)

    target = tmp_path / "libwtpkcs11ecp.so"
    monkeypatch.setattr(
        sys, "argv",
        [
            "download_wtpkcs11ecp.py",
            "--version", "2.22.0.0",
            "--artifact", "Linux/x64/lib/libwtpkcs11ecp.so",
            "--checksum-file", str(checksum_file),
            "--cache-dir", str(tmp_path / "cache"),
            "--target", str(target),
        ],
    )
    with pytest.raises(urllib.error.HTTPError) as excinfo:
        download.main()
    assert excinfo.value.code == 500
