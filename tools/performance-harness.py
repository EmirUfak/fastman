#!/usr/bin/env python3
"""Reproducible local performance benchmark harness for Fastman.

Runs the opt-in ignored benchmark tests plus binary-size and CLI process-start
measurements, writing one machine-readable JSON report. Scenarios that require
an interactive GUI session or external competitor builds are recorded as
unsupported rather than estimated.

Usage:
  python3 tools/performance-harness.py [--output PATH] [--skip-desktop]
                                       [--build-release]
                                       [--baseline-ref GIT_REV]

Defaults: output docs/performance/baseline-<short-sha>.json
"""
import argparse
import io
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = {  # provisional engineering targets, not guarantees
    "cold_interactive_frame_ms": "<500 (CLI process-start only in headless mode)",
    "idle_private_memory_mib": "<50",
    "idle_cpu_percent_of_one_core": "<0.5 (window: 60 s idle, one core = 100%)",
    "open_request_ms": "<10",
    "binary_mib": "<30",
    "cancel_local_ms": "<100",
}


def run(argv, timeout, env=None, cwd=ROOT):
    started = time.monotonic()
    try:
        proc = subprocess.run(
            argv, cwd=cwd, env={**os.environ, **(env or {})},
            capture_output=True, text=True, timeout=timeout,
        )
        return {
            "command": argv, "exit_code": proc.returncode,
            "duration_s": round(time.monotonic() - started, 3),
            "stdout": proc.stdout, "stderr_tail": proc.stderr[-4000:],
        }
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        return {
            "command": argv, "exit_code": None,
            "duration_s": round(time.monotonic() - started, 3),
            "stdout": stdout,
            "stderr_tail": f"TIMEOUT after {timeout}s",
        }


def sh_text(argv):
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=60).stdout.strip()
    except Exception:
        return ""


def provenance():
    cpu = ""
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    if not cpu:
        cpu = platform.processor() or platform.machine()
    governor = ""
    gov = Path("/sys/devices/system/cpu/cpufreq/policy0/scaling_governor")
    if gov.exists():
        governor = gov.read_text(encoding="utf-8", errors="replace").strip()
    battery = sh_text(["upower", "-i", "/org/freedesktop/UPower/devices/battery_BAT0"])
    battery = "; ".join(
        ln.strip() for ln in battery.splitlines()
        if "state:" in ln or "percentage:" in ln
    )
    status = sh_text(["git", "status", "--porcelain"])
    os_release = ""
    os_release_path = Path("/etc/os-release")
    if os_release_path.exists():
        for line in os_release_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_release = line.split("=", 1)[1].strip('"')
    curl_ver = sh_text(["curl", "--version"])
    return {
        "commit": sh_text(["git", "rev-parse", "HEAD"]),
        "branch": sh_text(["git", "rev-parse", "--abbrev-ref", "HEAD"]),
        "dirty": bool(status),
        "dirty_files": status.splitlines() if status else [],
        "rustc": sh_text(["rustc", "-Vv"]),
        "cargo": sh_text(["cargo", "-V"]),
        "os": os_release or platform.platform(),
        "kernel": f"{platform.system()} {platform.release()} {platform.machine()}",
        "cpu": cpu,
        "cores": os.cpu_count(),
        "cpu_governor": governor,
        "power": battery or "unknown (no battery API)",
        "python": sys.version.split()[0],
        "curl": curl_ver.splitlines()[0] if curl_ver else "",
        "profile": "release (workspace Cargo.toml: strip=true, lto=thin, codegen-units=1)",
        "features": "workspace defaults; RUSTFLAGS=%r CARGO_BUILD_TARGET=%r"
                    % (os.environ.get("RUSTFLAGS"), os.environ.get("CARGO_BUILD_TARGET")),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def pct(samples, p):
    if not samples:
        return None
    s = sorted(samples)
    return s[max(0, -(-len(s) * p // 100) - 1)]


def cli_startup(binary):
    """Process-start only (--version exits before any GUI). Not first frame."""
    samples_ms = []
    for _ in range(21):
        started = time.monotonic()
        subprocess.run([str(binary), "--version"], capture_output=True, timeout=30)
        samples_ms.append((time.monotonic() - started) * 1000)
    return {
        "scenario": "fastman-cli --version process start (NOT first interactive frame)",
        "first_run_ms": round(samples_ms[0], 3),
        "warm_median_ms": round(statistics.median(samples_ms[1:]), 3),
        "warm_p95_ms": round(pct(samples_ms[1:], 95), 3),
        "warm_min_ms": round(min(samples_ms[1:]), 3),
        "runs": len(samples_ms),
        "samples_ms": [round(s, 3) for s in samples_ms],
    }


def binary_size(path):
    if not path.exists():
        return {"path": str(path), "exists": False}
    size = path.stat().st_size
    return {"path": str(path.relative_to(ROOT)), "bytes": size, "mib": round(size / 1048576, 3)}


def baseline_cli_size(work, ref):
    """CLI-only release binary size at a reference Git revision via git archive."""
    src = Path(work) / "baseline"
    src.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(
        ["git", "archive", "--format=tar", ref],
        cwd=ROOT, capture_output=True, timeout=120,
    )
    if archive.returncode != 0:
        return {"commit": ref, "error": archive.stderr.decode("utf-8", "replace")[-1000:]}
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as tar:
        tar.extractall(src, filter="data")
    result = run(["cargo", "build", "--locked", "--release", "-p", "fastman-cli"],
                 timeout=1800, cwd=src)
    binary = src / "target/release/fastman-cli"
    out = {"commit": ref, "build_exit_code": result["exit_code"],
           "duration_s": result["duration_s"]}
    if binary.exists():
        size = binary.stat().st_size
        out.update(bytes=size, mib=round(size / 1048576, 3))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--output")
    ap.add_argument("--skip-desktop", action="store_true")
    ap.add_argument("--build-release", action="store_true",
                    help="Build release binaries before measuring sizes and CLI startup")
    ap.add_argument("--baseline-ref",
                    help="Optional Git revision to compare fastman-cli release binary size against")
    args = ap.parse_args()

    prov = provenance()
    short = prov["commit"][:7]
    output = Path(args.output) if args.output else ROOT / "docs/performance" / f"baseline-{short}.json"
    release = ROOT / "target/release"

    if args.build_release:
        build_argv = ["cargo", "build", "--locked", "--release", "-p", "fastman-cli"]
        if not args.skip_desktop:
            build_argv = ["cargo", "build", "--locked", "--release", "--workspace"]
        print(f"[build_release] {' '.join(build_argv)}", flush=True)
        build_res = run(build_argv, 1800)
        if build_res["exit_code"] != 0:
            print(build_res["stderr_tail"], file=sys.stderr)
            return 1

    report = {
        "schema_version": 1,
        "provenance": prov,
        "targets_provisional": TARGETS,
        "binaries_head": {
            "fastman-cli": binary_size(release / "fastman-cli"),
            "fastman-desktop": binary_size(release / "fastman-desktop"),
        },
        "scenarios": {},
        "startup": {},
        "unsupported": [],
    }

    cli = release / "fastman-cli"
    if cli.exists():
        report["startup"]["cli_version_process_start"] = cli_startup(cli)
    else:
        report["unsupported"].append({
            "scenario": "cli process-start timing",
            "reason": "target/release/fastman-cli missing; pass --build-release or build release first"})

    def timed(name, argv, timeout, env=None):
        print(f"[{name}] {' '.join(argv)}", flush=True)
        result = run(argv, timeout, env=env)
        report["scenarios"][name] = result
        print(f"[{name}] exit={result['exit_code']} {result['duration_s']}s", flush=True)

    timed("core_localhost_and_chain",
          ["cargo", "test", "--locked", "-p", "fastman-core", "--release",
           "--test", "performance", "--", "--ignored", "--nocapture", "--test-threads=1"], 1200)
    timed("core_storage_scale_and_portable",
          ["cargo", "test", "--locked", "-p", "fastman-core", "--release",
           "--test", "scale", "storage_load_save_scale_baseline",
           "--", "--ignored", "--nocapture"], 1800)

    if args.skip_desktop:
        report["unsupported"].append({
            "scenario": "desktop explorer/response headless baselines",
            "reason": "--skip-desktop given"})
    else:
        timed("desktop_explorer_baseline",
              ["cargo", "test", "--locked", "-p", "fastman-desktop", "--release",
               "explorer_filter_and_tree_preparation_baseline",
               "--", "--ignored", "--nocapture"], 1800)
        # Response preview: run the built test binary directly under GNU time
        # when available so peak RSS measures the test process, not cargo.
        desc = run(["cargo", "test", "--locked", "-p", "fastman-desktop",
                    "--release", "--no-run", "--message-format=json"],
                   1800)
        binary = None
        for line in desc["stdout"].splitlines():
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if (obj.get("target", {}).get("name") == "fastman-desktop"
                    and obj.get("profile", {}).get("test")
                    and obj.get("executable")):
                binary = obj["executable"]
        gnu_time = shutil.which("time") or ("/usr/bin/time" if Path("/usr/bin/time").exists() else None)
        if binary and gnu_time:
            for case in ["small", "json", "large"]:
                timed(f"desktop_response_preview_{case}",
                      [gnu_time, "-f", "PEAK_RSS_KIB %M", binary,
                       "localhost_response_preview_performance",
                       "--ignored", "--nocapture"], 600,
                      env={"FASTMAN_RESPONSE_FIXTURE": case})
        elif binary:
            report["unsupported"].append({
                "scenario": "desktop_response_preview_*",
                "reason": "GNU time binary not found; cannot capture peak RSS"})
        else:
            report["unsupported"].append({
                "scenario": "desktop_response_preview_*",
                "reason": f"test binary not found in cargo json; build exit={desc['exit_code']}"})

    if args.baseline_ref:
        with tempfile.TemporaryDirectory(prefix="fastman-perf-baseline-") as work:
            report["binaries_baseline"] = {
                "fastman-cli": baseline_cli_size(work, args.baseline_ref)
            }
            report["unsupported"].append({
                "scenario": f"fastman-desktop size delta vs {args.baseline_ref}",
                "reason": "desktop baseline rebuild skipped; CLI delta measured only"})
    else:
        report["unsupported"].append({
            "scenario": "CLI binary size delta vs prior revision",
            "reason": "not requested; rerun with --baseline-ref <git-rev>"})

    report["unsupported"] += [
        {"scenario": "desktop cold/warm startup to first interactive frame",
         "reason": "headless harness: no interactive GUI launch; process-start (CLI) "
                   "is labelled separately and GPUI draws are headless TestAppContext "
                   "costs, not interactive latency"},
        {"scenario": "desktop idle CPU + RSS/private memory",
         "reason": "requires a running interactive GUI session; no DISPLAY/WAYLAND "
                   "launch attempted"},
        {"scenario": "open-request latency in GUI (open saved request)",
         "reason": "interactive action; core HttpEngine localhost numbers are the "
                   "transport proxy recorded in core_localhost_and_chain"},
        {"scenario": "explorer search/scroll interactive frame p95 (60 Hz)",
         "reason": "headless GPUI harness measures filter scan, row metadata, and "
                   "40 visible headless draws; not interactive scroll/frame latency"},
        {"scenario": "competitor comparison",
         "reason": "no pinned competitor revision/binary available in this environment; "
                   "recorded unsupported instead of estimating"},
    ]

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {output}")
    failed = False
    for name, s in report["scenarios"].items():
        ok = s["exit_code"] == 0
        failed |= not ok
        status = "OK" if ok else "FAIL"
        print(f"{status} {name}: {s['duration_s']}s")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
