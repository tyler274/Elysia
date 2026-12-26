#!/usr/bin/env python3

import argparse
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

REPO_ROOT = Path(__file__).resolve().parent.parent
TIMEOUT_EXIT_CODE = 124
DEFAULT_ENV_TIMEOUT_VAR = "ELYSIA_QEMU_TIMEOUT"


def resolve_rootfs(raw: str) -> str:
    candidate = Path(raw)
    if candidate.is_absolute() or candidate.exists():
        return str(candidate)
    repo_candidate = REPO_ROOT / candidate
    if repo_candidate.exists():
        return str(repo_candidate)
    return str(candidate)


def find_objcopy():
    for candidate in ["aarch64-none-elf-objcopy", "llvm-objcopy", "rust-objcopy"]:
        if shutil.which(candidate):
            return candidate
    raise FileNotFoundError("No objcopy found. Install gcc-aarch64-embedded or llvm.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="QEMU runner")
    parser.add_argument("elf_executable", help="Location of compiled ELF executable to run")
    # QEMU options
    parser.add_argument("--init", default="/bin/sh", help="Location of the init process (in the rootfs)")
    parser.add_argument("--rootfs", default=str(REPO_ROOT / "elysia.img"), help="Location of the root filesystem image to use")
    parser.add_argument("--cpu", default="cortex-a72")
    parser.add_argument("--smp", default=4, help="Number of CPU cores to use")
    parser.add_argument("--memory", default="2G")
    parser.add_argument("--debug", action="store_true", help="Enable QEMU debugging (-s -S)")
    parser.add_argument("--display", action="store_true", help="Add a display device to the VM")
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help=(
            f"Maximum runtime in seconds (0 = unlimited). "
            f"Defaults to ${DEFAULT_ENV_TIMEOUT_VAR} or 0 if unset."
        ),
    )
    return parser


def resolve_timeout_secs(cli_timeout: float | None, env: dict[str, str] | None = None) -> float:
    if cli_timeout is not None:
        timeout_secs = float(cli_timeout)
    else:
        source_env = os.environ if env is None else env
        raw = source_env.get(DEFAULT_ENV_TIMEOUT_VAR, "").strip()
        if not raw:
            return 0.0
        try:
            timeout_secs = float(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid {DEFAULT_ENV_TIMEOUT_VAR} value: {raw!r}") from exc

    if not math.isfinite(timeout_secs) or timeout_secs < 0:
        raise ValueError(f"Timeout must be a finite number >= 0, got {timeout_secs!r}")
    return timeout_secs


def build_qemu_command(args: argparse.Namespace, bin_executable_location: str) -> list[str]:
    if args.init.split("/")[-1] in ["bash", "sh"]:
        append_args = f"--init={args.init} --init-arg=-i"
    else:
        append_args = f"--init={args.init}"

    default_args = {
        "-M": "virt,gic-version=3",
        "-initrd": resolve_rootfs(args.rootfs),
        "-cpu": args.cpu,
        "-m": args.memory,
        "-smp": str(args.smp),
        "-rtc": "base=utc,clock=host",
        "-nographic": None,
        "-kernel": bin_executable_location,
        "-append": f"{append_args} --rootfs=ext4fs --automount=/dev,devfs --automount=/tmp,tmpfs --automount=/proc,procfs --automount=/sys,sysfs",
    }

    # Arguments that can appear multiple times (e.g. -device)
    extra_args = ["-device", "virtio-rng-device"]

    if args.debug:
        # Gate GDB stub on --debug so concurrent runners do not collide on :1234.
        default_args["-s"] = None
        default_args["-S"] = None

    if args.display:
        del default_args["-nographic"]
        default_args["-global"] = "virtio-mmio.force-legacy=false"
        default_args["-nic"] = "none"
        # Add uart
        default_args["-serial"] = "stdio"
        extra_args += ["-device", "virtio-gpu-device"]

    qemu_command = ["qemu-system-aarch64"]

    for key, value in default_args.items():
        qemu_command.append(key)
        if value is not None:
            qemu_command.append(value)

    qemu_command += extra_args
    return qemu_command


def run_command_with_timeout(command: list[str], timeout_secs: float) -> int:
    start = time.monotonic()
    proc = subprocess.Popen(command)
    try:
        return proc.wait(timeout=timeout_secs if timeout_secs > 0 else None)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        elapsed = time.monotonic() - start
        print(
            f"qemu_runner: command timed out after {elapsed:.1f}s "
            f"(limit: {timeout_secs:g}s): {' '.join(command)}",
            file=sys.stderr,
            flush=True,
        )
        return TIMEOUT_EXIT_CODE


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        timeout_secs = resolve_timeout_secs(args.timeout)
    except ValueError as exc:
        parser.error(str(exc))

    elf_executable = args.elf_executable
    bin_executable_location = elf_executable.replace(".elf", "") + ".bin"
    # Convert the ELF executable to a binary format
    subprocess.run([find_objcopy(), "-O", "binary", elf_executable, bin_executable_location], check=True)

    qemu_command = build_qemu_command(args, bin_executable_location)
    return run_command_with_timeout(qemu_command, timeout_secs)


if __name__ == "__main__":
    raise SystemExit(main())
