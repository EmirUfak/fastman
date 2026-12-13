"""Package and verify a native, locked Fastman desktop build."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_checksum(path):
    sidecar = path.with_name(path.name + ".sha256")
    sidecar.write_bytes(f"{digest(path)}  {path.name}\n".encode("ascii"))
    if sidecar.read_bytes() != f"{digest(path)}  {path.name}\n".encode("ascii"):
        raise ValueError(f"SHA-256 verification failed: {path}")


def write_notices(metadata, desktop, directory):
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    pending = [desktop["id"]]
    visited = set()
    lines = ["Fastman: see LICENSE.", "", "Third-party Rust dependencies and build inputs:"]
    while pending:
        package_id = pending.pop()
        if package_id in visited:
            continue
        visited.add(package_id)
        pending.extend(
            dep["pkg"] for dep in nodes[package_id]["deps"]
            if any(kind["kind"] != "dev" for kind in dep["dep_kinds"])
        )
        package = packages[package_id]
        if package["source"] is None:
            continue
        name = f'{package["name"]}-{package["version"]}'
        license_name = package["license"] or "see supplied license file"
        source = package["source"]
        if source == "registry+https://github.com/rust-lang/crates.io-index":
            source = f'https://static.crates.io/crates/{package["name"]}/{name}.crate'
        lines.append(f"{name}: {license_name} — source: {source}")
        root = Path(package["manifest_path"]).parent.resolve()
        files = {
            path.resolve() for path in root.iterdir()
            if path.is_file() and path.name.upper().startswith(
                ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE")
            )
        }
        if package["license_file"]:
            candidate = (root / package["license_file"]).resolve()
            if candidate.is_file() and candidate.is_relative_to(root):
                files.add(candidate)
        if files:
            dest = directory / "licenses" / name
            for file in sorted(files):
                target_path = dest / file.relative_to(root)
                target_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(file, target_path)
    (directory / "THIRD-PARTY-NOTICES.txt").write_text(
        "\n".join(lines[:3] + sorted(lines[3:])) + "\n", encoding="utf-8"
    )
    shutil.copyfile("LICENSE", directory / "LICENSE")


def normalize_tarinfo(info):
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    return info


def main(platform, target, dist):
    if platform not in ("windows-x86_64", "linux-x86_64"):
        raise ValueError(f"Unsupported release platform: {platform}")
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target,
    ]))
    desktop = next(
        p for p in metadata["packages"]
        if p["name"] == "fastman-desktop" and p["id"] in metadata["workspace_members"]
    )
    release = Path(metadata["target_directory"]) / "release"
    name = f'fastman-desktop-v{desktop["version"]}-{platform}'
    dist.mkdir()
    with tempfile.TemporaryDirectory() as temp:
        payload = Path(temp) / f"{name}-unsigned"
        payload.mkdir()
        write_notices(metadata, desktop, payload)

        if platform == "windows-x86_64":
            executable = dist / f"{name}.exe"
            shutil.copyfile(release / "fastman-desktop.exe", executable)
            if digest(executable) != digest(release / "fastman-desktop.exe"):
                raise ValueError("Portable executable differs from release build")
            notices = Path(shutil.make_archive(str(dist / f"{name}-licenses"), "zip", payload))
            with zipfile.ZipFile(notices) as archive:
                if archive.testzip() or not {"LICENSE", "THIRD-PARTY-NOTICES.txt"} <= set(archive.namelist()):
                    raise ValueError("Invalid Windows license archive")
            write_checksum(executable)
            write_checksum(notices)
        else:
            executable = payload / "fastman-desktop"
            shutil.copyfile(release / executable.name, executable)
            executable.chmod(0o755)
            archive_path = dist / f"{payload.name}.tar.gz"
            with tarfile.open(archive_path, "w:gz") as archive:
                archive.add(payload, arcname=payload.name, filter=normalize_tarinfo)
            with tarfile.open(archive_path) as archive:
                extracted = Path(temp) / "extracted"
                archive.extractall(extracted, filter="data")
            for original in payload.rglob("*"):
                if original.is_file():
                    restored = extracted / original.relative_to(payload.parent)
                    if digest(restored) != digest(original):
                        raise ValueError(f"Archive file differs after extraction: {original.name}")
            if not os.access(extracted / payload.name / executable.name, os.X_OK):
                raise ValueError("Desktop binary lost executable permissions")
            write_checksum(archive_path)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], Path(sys.argv[3]))
