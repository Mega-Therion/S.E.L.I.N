#!/usr/bin/env python3
"""Tests for scripts/import_guard.py — the air-gap guard must fail CLOSED.

Contract (module docstring): exit 2 = error during scan = treat as unsafe.
"""

import io
import os
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import import_guard  # noqa: E402
from import_guard import check_import_safety, check_path  # noqa: E402


def test_nonexistent_path_is_not_approved(tmp_path):
    missing = tmp_path / "does_not_exist.json"
    result, code = check_path(str(missing))
    assert not result.safe, "nonexistent path must not report safe"
    assert code == 2


def test_corrupt_archive_fails_closed(tmp_path):
    bad = tmp_path / "evil.tar.gz"
    bad.write_bytes(os.urandom(4096))
    result, code = check_path(str(bad))
    assert not result.safe, "unreadable archive must not report safe"


def test_unreadable_file_fails_closed(tmp_path):
    secret = tmp_path / "unreadable.txt"
    secret.write_text("nothing")
    secret.chmod(0)
    try:
        result, code = check_path(str(secret))
        assert not result.safe, "unreadable file must not report safe"
    finally:
        secret.chmod(0o644)


def test_missing_main_exit_code(capsys):
    with pytest.raises(SystemExit) as e:
        sys.argv = ["import_guard.py", "--check", "/definitely/missing/x.json"]
        import_guard.main()
    assert e.value.code == 2


@pytest.mark.parametrize(
    "ip",
    [
        "10.0.0.1",
        "10.255.255.255",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "169.254.169.254",  # cloud metadata endpoint — link-local
        "169.254.1.1",
        "100.64.0.1",  # CGNAT shared space
        "100.127.255.254",
        "127.0.0.1",  # loopback
    ],
)
def test_private_and_nonpublic_ips_blocked(ip):
    r = check_import_safety(f'{{"endpoint": "http://{ip}:8080/x"}}')
    assert not r.safe, f"{ip} should be flagged as non-public"


@pytest.mark.parametrize(
    "ip",
    [
        "172.32.0.1",   # 172.x outside 172.16-31 is PUBLIC
        "172.15.255.1",  # below the private range
        "192.167.0.1",  # 192.x outside 192.168 is PUBLIC
        "192.169.1.1",
        "8.8.8.8",
        "1.1.1.1",
        "100.63.0.1",  # below CGNAT range is public
        "100.128.0.1",  # above CGNAT range is public
    ],
)
def test_public_ips_not_blocked(ip):
    r = check_import_safety(f'{{"endpoint": "http://{ip}:8080/x"}}')
    assert r.safe, f"{ip} is public and must not trip the guard"


def test_clean_text_approved():
    r = check_import_safety("ordinary documentation about the gate")
    assert r.safe


def test_clean_dir_approved(tmp_path):
    (tmp_path / "a.md").write_text("gate docs")
    (tmp_path / "b.json").write_text('{"ok": true}')
    result, code = check_path(str(tmp_path))
    assert result.safe
    assert code == 0


def test_archive_member_with_pii_blocked(tmp_path):
    arch = tmp_path / "export.tar.gz"
    with tarfile.open(arch, "w:gz") as tar:
        data = b'{"identity_basepoint": "sealed"}'
        info = tarfile.TarInfo("manifest.json")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    result, code = check_path(str(arch))
    assert not result.safe
