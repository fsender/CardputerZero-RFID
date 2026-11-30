#!/usr/bin/env python3
"""Monitor an opt-in disk-backed native solver on a small Linux device."""
import argparse
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import tempfile
import time


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--solver', required=True)
    p.add_argument('--input', required=True)
    p.add_argument('--directory', required=True)
    p.add_argument('--timeout', type=int, default=1200)
    p.add_argument('--output', required=True)
    args = p.parse_args()
    root = Path(args.directory).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    fs = os.statvfs(root)
    if fs.f_bavail * fs.f_frsize < 4 * 1024**3:
        raise RuntimeError('At least 4 GiB of disk space required')
    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3,) * 2)
        resource.setrlimit(resource.RLIMIT_DATA, (96 * 1024**2,) * 2)
        resource.setrlimit(resource.RLIMIT_STACK, (4 * 1024**2,) * 2)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.nice(10)
    with tempfile.TemporaryDirectory(prefix='hardnested-', dir=root) as backing:
        env = dict(os.environ, RFID_HARDNESTED_DISK_DIR=backing,
                   RFID_HARDNESTED_THREADS='1', MALLOC_ARENA_MAX='1')
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as log:
            process = subprocess.Popen([args.solver, str(Path(args.input).resolve())], env=env,
                    cwd=backing, stdout=log, stderr=subprocess.STDOUT,
                    start_new_session=True, preexec_fn=limits)
            started = time.monotonic()
            last_report = 0
            low = 0
            failure = None
            try:
                while process.poll() is None:
                    elapsed = time.monotonic() - started
                    info = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
                    available = int(info['MemAvailable'].split()[0])
                    low = low + 1 if available < 32 * 1024 else 0
                    if low >= 3:
                        failure = 'Available RAM below 32 MiB for three checks'
                        break
                    if elapsed > args.timeout:
                        failure = 'Solver deadline exceeded'
                        break
                    if elapsed - last_report >= 20:
                        try:
                            status = dict(line.split(':', 1) for line in Path(f'/proc/{process.pid}/status').read_text().splitlines() if ':' in line)
                        except FileNotFoundError:
                            break
                        print(json.dumps(dict(seconds=int(elapsed), available_kib=available,
                            rss=status.get('VmRSS', '').strip(), anonymous=status.get('RssAnon', '').strip(),
                            file_rss=status.get('RssFile', '').strip())), flush=True)
                        last_report = elapsed
                    time.sleep(1)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                code = process.wait()
            print(json.dumps(dict(returncode=code, reason=failure,
                                  seconds=round(time.monotonic()-started))), flush=True)
            if failure:
                raise RuntimeError(failure)
            return code


if __name__ == '__main__':
    raise SystemExit(main())
