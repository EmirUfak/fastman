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


# Reviewed exceptions for incomplete crate archives. See ../licenses/README.md.
LICENSE_FALLBACKS = {
    "accesskit-0.24.1": "Apache-2.0",
    "accesskit_atspi_common-0.19.1": "Apache-2.0",
    "accesskit_consumer-0.38.0": "Apache-2.0",
    "accesskit_unix-0.22.1": "Apache-2.0",
    "accesskit_windows-0.34.0": "Apache-2.0",
    "alloc-stdlib-0.3.0": "alloc-stdlib",
    "anes-0.1.6": "Apache-2.0",
    "gpui-kit-0.11.0": "Apache-2.0",
    "harfrust-0.5.2": "harfrust",
    "lyon_geom-1.0.20": "Apache-2.0",
    "lyon_path-1.0.19": "Apache-2.0",
    "mac-0.1.1": "Apache-2.0",
    "pathfinder_geometry-0.5.1": "Apache-2.0",
    "pathfinder_simd-0.5.6": "Apache-2.0",
    "perf-event-open-sys2-5.0.6": "Apache-2.0",
    "perf-event2-0.7.4": "Apache-2.0",
    "plotters-0.3.7": "plotters",
    "plotters-backend-0.3.7": "plotters",
    "plotters-svg-0.3.7": "plotters",
    "profiling-1.0.18": "Apache-2.0",
    "profiling-procmacros-1.0.18": "Apache-2.0",
    "rust-i18n-macro-4.2.4": "rust-i18n",
    "rust-i18n-support-4.2.4": "rust-i18n",
    "seahash-4.1.0": "seahash",
    "simd_helpers-0.1.0": "simd_helpers",
    "spirv-0.4.0+sdk-1.4.341.0": "Apache-2.0",
    "svg_fmt-0.4.5": "Apache-2.0",
    "taffy-0.15.1": "taffy",
    "xim-ctext-0.3.0": "xim",
    "xim-parser-0.2.2": "xim",
    "zune-core-0.4.12": "Apache-2.0",
    "zune-inflate-0.2.54": "Apache-2.0",
    "zune-jpeg-0.4.21": "Apache-2.0",
}


def has_license_text(path, explicit=False):
    # Exclude short SPDX labels and archived symlinks such as Plotters' "../LICENSE".
    valid_name = explicit or path.name.upper().startswith(
        ("LICENSE", "LICENCE", "COPYING", "UNLICENSE")
    )
    return valid_name and len(path.read_bytes().strip()) > 200


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_checksum(path):
    sidecar = path.with_name(path.name + ".sha256")
    sidecar.write_bytes(f"{digest(path)}  {path.name}\n".encode("ascii"))
    if sidecar.read_bytes() != f"{digest(path)}  {path.name}\n".encode("ascii"):
        raise ValueError(f"SHA-256 verification failed: {path}")


def normalize_text(path):
    return path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n").strip()


def write_notices(metadata, desktop, directory):
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    pending = [desktop["id"]]
    visited = set()
    summary_lines = []
    # Deduplicate identical license/notice texts across crates (same style as cargo-about).
    texts_to_crates = {}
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
        summary_lines.append(f"{name}: {license_name} — source: {source}")
        root = Path(package["manifest_path"]).parent.resolve()
        files = set()
        for path in root.iterdir():
            if not path.name.upper().startswith(
                ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE")
            ):
                continue
            candidate = path.resolve()
            if candidate.is_file() and candidate.is_relative_to(root):
                files.add(candidate)
        explicit_license = None
        if package["license_file"]:
            candidate = (root / package["license_file"]).resolve()
            if candidate.is_file() and candidate.is_relative_to(root):
                files.add(candidate)
                explicit_license = candidate

        has_primary = False
        crate_texts = []
        for file in sorted(files):
            if has_license_text(file, explicit=(file == explicit_license)):
                has_primary = True
                crate_texts.append(normalize_text(file))
            elif file.name.upper().startswith(("NOTICE", "COPYRIGHT")):
                text = normalize_text(file)
                if text and not text.startswith("../"):
                    crate_texts.append(text)

        if not has_primary:
            fallback = LICENSE_FALLBACKS.get(name)
            if not fallback:
                raise ValueError(f"Missing license text for {name}; review .github/licenses/README.md")
            source_file = Path(__file__).parents[1] / "licenses" / f"{fallback}.txt"
            if not has_license_text(source_file, explicit=True):
                raise ValueError(f"Incomplete license fallback for {name}")
            crate_texts.append(normalize_text(source_file))

        for text in crate_texts:
            texts_to_crates.setdefault(text, set()).add(name)

    sections = [
        "Fastman: see LICENSE.\n\nThird-party Rust dependencies and build inputs:\n"
        + "\n".join(sorted(summary_lines))
    ]
    ordered_texts = sorted(
        ((sorted(crates), text) for text, crates in texts_to_crates.items()),
        key=lambda item: (item[0][0], len(item[1]), item[1]),
    )
    divider = "=" * 80
    subdivider = "-" * 80
    for crates, text in ordered_texts:
        header = "Licenses and notices for:\n" + "\n".join(f"  {c}" for c in crates)
        sections.append(f"{divider}\n{header}\n{subdivider}\n\n{text}")

    (directory / "THIRD-PARTY-NOTICES.txt").write_text(
        "\n\n".join(sections) + "\n", encoding="utf-8"
    )
    shutil.copyfile(Path(__file__).parents[2] / "LICENSE", directory / "LICENSE")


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
    dist.mkdir(parents=True, exist_ok=True)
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
                if archive.testzip() or set(archive.namelist()) != {"LICENSE", "THIRD-PARTY-NOTICES.txt"}:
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
