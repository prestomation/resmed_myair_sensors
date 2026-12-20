"""Tests for HACS release archive validation."""

from collections.abc import Sequence
import importlib.util
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
import zipfile

import pytest

SCRIPT_PATH = Path(__file__).parents[1] / ".github" / "scripts" / "verify_hacs_archive.py"
SCRIPT_SPEC = importlib.util.spec_from_file_location("verify_hacs_archive", SCRIPT_PATH)
assert SCRIPT_SPEC is not None
assert SCRIPT_SPEC.loader is not None
archive_verifier = importlib.util.module_from_spec(SCRIPT_SPEC)
SCRIPT_SPEC.loader.exec_module(archive_verifier)

RELEASE_TAG = "v1.2.3"


def _archive(
    path: Path,
    extra: Sequence[tuple[str | zipfile.ZipInfo, bytes | str]] | None = None,
    *,
    manifest: bytes | str | None = None,
    const: bytes | str | None = None,
    compression: int = zipfile.ZIP_STORED,
) -> None:
    """Build a small archive with valid version files and optional members.

    Args:
        path (Path): Destination ZIP path.
        extra (Sequence[tuple[str | zipfile.ZipInfo, bytes | str]] | None): Optional members.
        manifest (bytes | str | None): Optional manifest.json contents.
        const (bytes | str | None): Optional const.py contents.
        compression (int): ZIP compression method for string-named members.
    """
    members: list[tuple[str | zipfile.ZipInfo, bytes | str]] = [
        (
            "manifest.json",
            manifest if manifest is not None else json.dumps({"version": RELEASE_TAG}).encode(),
        ),
        ("const.py", const if const is not None else f'VERSION = "{RELEASE_TAG}"\n'),
    ]
    members.extend(extra or [])
    with zipfile.ZipFile(path, "w", compression=compression) as output:
        for name, contents in members:
            output.writestr(name, contents)


def test_release_command_fails_only_for_a_bad_archive(tmp_path: Path) -> None:
    """Exit with an error that stops the release workflow when the archive is bad.

    Args:
        tmp_path (Path): Temporary test directory.
    """
    archive = tmp_path / "integration.zip"
    _archive(archive)

    valid, bad = (
        subprocess.run(
            [sys.executable, SCRIPT_PATH, archive, version],
            capture_output=True,
            check=False,
            text=True,
        )
        for version in (RELEASE_TAG, "v1.2.4")
    )

    assert (valid.returncode, valid.stderr) == (0, "")
    assert bad.returncode != 0
    assert "Archive manifest version does not match" in bad.stderr


def test_verify_archive_accepts_release_please_version_marker(tmp_path: Path) -> None:
    """Accept an archive using the integration's marked version assignment.

    Args:
        tmp_path (Path): Temporary test directory.
    """
    archive = tmp_path / "marked-version.zip"
    _archive(
        archive,
        manifest=json.dumps({"version": "1.2.3"}),
        const='VERSION = "1.2.3"  # x-release-please-version\n',
    )

    assert archive_verifier.main([str(archive), "1.2.3"]) == 0


def test_verify_archive_allows_safe_directory_entries(tmp_path: Path) -> None:
    """Allow directories emitted by git archive while validating their contents.

    Args:
        tmp_path (Path): Temporary test directory.
    """
    archive = tmp_path / "directory.zip"
    _archive(archive, [("client/", b""), ("client/module.py", b"VALUE = 1\n")])

    archive_verifier.verify_archive(str(archive), RELEASE_TAG)


@pytest.mark.parametrize(
    "member", ["", "/absolute.py", "../manifest.json", "nested/../../const.py"]
)
def test_verify_archive_rejects_unsafe_member_paths(tmp_path: Path, member: str) -> None:
    """Reject empty, absolute, and traversal member paths.

    Args:
        tmp_path (Path): Temporary test directory.
        member (str): Unsafe archive member path.
    """
    archive = tmp_path / "unsafe.zip"
    _archive(archive, [(member, b"unsafe")])

    with pytest.raises(archive_verifier.ArchiveError, match="Invalid archive member path"):
        archive_verifier.verify_archive(str(archive), RELEASE_TAG)


def test_verify_archive_rejects_duplicate_members(tmp_path: Path) -> None:
    """Reject duplicate member names before an archive is uploaded.

    Args:
        tmp_path (Path): Temporary test directory.
    """
    archive = tmp_path / "duplicate.zip"
    with pytest.warns(UserWarning, match="Duplicate name"):
        _archive(archive, [("const.py", f'VERSION = "{RELEASE_TAG}"\n')])

    with pytest.raises(archive_verifier.ArchiveError, match="Duplicate archive member"):
        archive_verifier.verify_archive(str(archive), RELEASE_TAG)


@pytest.mark.parametrize("file_type", [stat.S_IFLNK, stat.S_IFIFO])
def test_verify_archive_rejects_non_regular_members(tmp_path: Path, file_type: int) -> None:
    """Reject symlink and other non-regular POSIX members.

    Args:
        tmp_path (Path): Temporary test directory.
        file_type (int): POSIX type encoded in the ZIP member metadata.
    """
    archive = tmp_path / "non-regular.zip"
    info = zipfile.ZipInfo("linked.py")
    info.external_attr = (file_type | 0o644) << 16
    _archive(archive, [(info, b"const.py")])

    with pytest.raises(archive_verifier.ArchiveError, match="not a regular file"):
        archive_verifier.verify_archive(str(archive), RELEASE_TAG)


def test_verify_archive_rejects_empty_and_oversized_file_lists(tmp_path: Path) -> None:
    """Reject empty archives and archives above the member-count bound.

    Args:
        tmp_path (Path): Temporary test directory.
    """
    empty = tmp_path / "empty.zip"
    with zipfile.ZipFile(empty, "w"):
        pass
    with pytest.raises(archive_verifier.ArchiveError, match="invalid number of files"):
        archive_verifier.verify_archive(str(empty), RELEASE_TAG)

    oversized = tmp_path / "many-files.zip"
    extras = [(f"payload-{index}.txt", b"") for index in range(archive_verifier.MAX_FILES)]
    _archive(oversized, extras)
    with pytest.raises(archive_verifier.ArchiveError, match="invalid number of files"):
        archive_verifier.verify_archive(str(oversized), RELEASE_TAG)


@pytest.mark.parametrize(
    ("limit", "value", "payload_size", "compression", "error"),
    [
        ("MAX_FILE_BYTES", 32, 40, zipfile.ZIP_STORED, "size limit: 'payload.bin'"),
        ("MAX_EXPANDED_BYTES", 64, 72, zipfile.ZIP_STORED, "expanded size"),
        ("MAX_COMPRESSION_RATIO", 2, 1_024, zipfile.ZIP_DEFLATED, "compression ratio"),
    ],
)
def test_verify_archive_enforces_expansion_limits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limit: str,
    value: int,
    payload_size: int,
    compression: int,
    error: str,
) -> None:
    """Reject members that are too large, expand too far, or compress suspiciously well.

    Args:
        tmp_path (Path): Temporary test directory.
        monkeypatch (pytest.MonkeyPatch): Fixture reducing the limit under test.
        limit (str): Name of the enforced limit.
        value (int): Reduced limit.
        payload_size (int): Size of a member that exceeds the reduced limit.
        compression (int): ZIP compression method.
        error (str): Expected failure message.
    """
    archive = tmp_path / "limits.zip"
    _archive(archive, [("payload.bin", b"x" * payload_size)], compression=compression)
    monkeypatch.setattr(archive_verifier, limit, value)

    with pytest.raises(archive_verifier.ArchiveError, match=error):
        archive_verifier.verify_archive(str(archive), RELEASE_TAG)


def test_verify_archive_rejects_nonzero_file_with_zero_compressed_size(tmp_path: Path) -> None:
    """Reject a malformed member claiming no compressed bytes for payload data.

    Args:
        tmp_path (Path): Temporary test directory.
    """
    archive = tmp_path / "zero-compression.zip"
    _archive(archive, [("payload.bin", b"payload")])
    data = bytearray(archive.read_bytes())
    # The payload is the last member, so it owns the last central-directory record.
    struct.pack_into("<I", data, data.rindex(b"PK\x01\x02") + 20, 0)
    archive.write_bytes(data)

    with pytest.raises(archive_verifier.ArchiveError, match="invalid compression"):
        archive_verifier.verify_archive(str(archive), RELEASE_TAG)


@pytest.mark.parametrize("missing", ["manifest.json", "const.py"])
def test_verify_archive_rejects_missing_version_files(tmp_path: Path, missing: str) -> None:
    """Reject archives missing either required version file.

    Args:
        tmp_path (Path): Temporary test directory.
        missing (str): Required member omitted from the archive.
    """
    archive = tmp_path / f"missing-{missing.replace('.', '-')}.zip"
    members = {
        "manifest.json": json.dumps({"version": RELEASE_TAG}),
        "const.py": f'VERSION = "{RELEASE_TAG}"\n',
    }
    with zipfile.ZipFile(archive, "w") as output:
        for name, contents in members.items():
            if name != missing:
                output.writestr(name, contents)

    with pytest.raises(archive_verifier.ArchiveError, match="required version files"):
        archive_verifier.verify_archive(str(archive), RELEASE_TAG)


def test_verify_archive_rejects_manifest_and_const_version_mismatches(tmp_path: Path) -> None:
    """Reject manifest and const.py versions that differ from the release tag.

    Args:
        tmp_path (Path): Temporary test directory.
    """
    manifest_mismatch = tmp_path / "manifest-mismatch.zip"
    _archive(manifest_mismatch)
    with pytest.raises(archive_verifier.ArchiveError, match="manifest version"):
        archive_verifier.verify_archive(str(manifest_mismatch), "v1.2.4")

    const_mismatch = tmp_path / "const-mismatch.zip"
    _archive(const_mismatch, const='VERSION = "v1.2.4"\n')
    with pytest.raises(archive_verifier.ArchiveError, match=r"const\.py version"):
        archive_verifier.verify_archive(str(const_mismatch), RELEASE_TAG)


def test_verify_archive_rejects_invalid_const_encoding(tmp_path: Path) -> None:
    """Wrap invalid const.py encoding as an archive validation failure.

    Args:
        tmp_path (Path): Temporary test directory.
    """
    archive = tmp_path / "invalid-encoding.zip"
    _archive(archive, const=b"\xff")

    with pytest.raises(archive_verifier.ArchiveError, match="Unable to validate"):
        archive_verifier.verify_archive(str(archive), RELEASE_TAG)


@pytest.mark.parametrize("archive_name", ["missing.zip", "broken.zip"])
def test_verify_archive_rejects_unreadable_archives(tmp_path: Path, archive_name: str) -> None:
    """Wrap missing and malformed ZIP files as archive validation failures.

    Args:
        tmp_path (Path): Temporary test directory.
        archive_name (str): Missing or malformed archive filename.
    """
    archive = tmp_path / archive_name
    if archive_name == "broken.zip":
        archive.write_bytes(b"not a zip archive")

    with pytest.raises(archive_verifier.ArchiveError, match="Unable to validate"):
        archive_verifier.verify_archive(str(archive), RELEASE_TAG)
