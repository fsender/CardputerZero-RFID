#!/usr/bin/env python3
"""Run one saved firmware input; measure wall time, RSS, faults and disk I/O."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import time


def memory():
    return {k: int(v.split()[0]) for k, v in
            (line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())}


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_DATA, (96 * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_STACK, (4 * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.nice(10)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--binary', required=True)
    p.add_argument('--input', required=True)
    p.add_argument('--output', required=True)
    p.add_argument('--ram-mib', type=int, default=0)
    p.add_argument('--scratch', action='store_true')
    p.add_argument('--writeback-mib', type=int, default=0)
    p.add_argument('--timeout', type=int, default=1500)
    a = p.parse_args()
    root = Path(a.output).resolve()
    root.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ, RFID_HARDNESTED_DISK_DIR=str(root),
               RFID_HARDNESTED_THREADS='1', RFID_HARDNESTED_RAM_MIB=str(a.ram_mib),
               RFID_HARDNESTED_RAM_TILES='1' if a.scratch else '0',
               RFID_HARDNESTED_WRITEBACK_MIB=str(a.writeback_mib), MALLOC_ARENA_MAX='1')
    start = time.monotonic()
    peak_rss = peak_anon = peak_dirty = peak_swap = 0
    min_available = memory()['MemAvailable']
    phases, seen, last_io, last_stat = [], set(), {}, []
    stop_reason = None
    log_path = root / 'solver.log'
    with log_path.open('wb') as out, (root / 'samples.jsonl').open('w') as samples:
        proc = subprocess.Popen([str(Path(a.binary).resolve()), str(Path(a.input).resolve())],
                                cwd=root, env=env, stdout=out, stderr=subprocess.STDOUT,
                                preexec_fn=limits)
        next_sample = 0
        low_memory = 0
        try:
            while proc.poll() is None:
                elapsed = time.monotonic() - start
                mem = memory()
                min_available = min(min_available, mem['MemAvailable'])
                peak_dirty = max(peak_dirty, mem.get('Dirty', 0) + mem.get('Writeback', 0))
                low_memory = low_memory + 1 if mem['MemAvailable'] < 24 * 1024 else 0
                if elapsed > a.timeout or low_memory >= 6:
                    stop_reason = 'timeout' if elapsed > a.timeout else 'memory pressure'
                    break
                try:
                    base = Path('/proc') / str(proc.pid)
                    status = dict(line.split(':', 1) for line in (base / 'status').read_text().splitlines() if ':' in line)
                    rss = int(status.get('VmRSS', '0').split()[0])
                    anon = int(status.get('RssAnon', '0').split()[0])
                    peak_rss = max(peak_rss, rss)
                    peak_anon = max(peak_anon, anon)
                    peak_swap = max(peak_swap, int(status.get('VmSwap', '0').split()[0]))
                    last_io = {k: int(v) for k, v in (line.split(':', 1) for line in (base / 'io').read_text().splitlines())}
                    last_stat = (base / 'stat').read_text().split(') ', 1)[1].split()
                except FileNotFoundError:
                    break
                for line in log_path.read_text(errors='replace').splitlines():
                    if line.startswith('@SOLVER ') and not line.startswith('@SOLVER progress ') and line not in seen:
                        seen.add(line)
                        phases.append(dict(seconds=round(elapsed, 2), phase=line))
                        print(json.dumps(phases[-1]), flush=True)
                if elapsed >= next_sample:
                    samples.write(json.dumps(dict(seconds=round(elapsed, 2), rss_kib=rss,
                        anon_kib=anon, available_kib=mem['MemAvailable'], dirty_kib=mem.get('Dirty', 0),
                        io=last_io)) + '\n')
                    samples.flush()
                    next_sample = elapsed + 5
                time.sleep(.5)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            returncode = proc.wait()
    text = log_path.read_text(errors='replace')
    candidates = sorted(set(re.findall(r'(?i)Key found:\s*([0-9a-f]{12})', text)))
    result = dict(seconds=round(time.monotonic() - start, 2), returncode=returncode,
        stop_reason=stop_reason, input_sha256=hashlib.sha256(Path(a.input).read_bytes()).hexdigest(),
        binary_sha256=hashlib.sha256(Path(a.binary).read_bytes()).hexdigest(), ram_mib=a.ram_mib,
        scratch=a.scratch, writeback_mib=a.writeback_mib,
        peak_rss_kib=peak_rss, peak_anon_kib=peak_anon,
        peak_swap_kib=peak_swap, min_available_kib=min_available, peak_dirty_kib=peak_dirty,
        io=last_io, phases=phases, candidate_count=len(candidates),
        candidate_digest=hashlib.sha256('|'.join(c.upper() for c in candidates).encode()).hexdigest())
    if last_stat:
        ticks = os.sysconf('SC_CLK_TCK')
        result['cpu_seconds'] = (int(last_stat[11]) + int(last_stat[12])) / ticks
        result['major_faults'] = int(last_stat[9])
    (root / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result), flush=True)
    return 0 if returncode == 0 and candidates else 1


if __name__ == '__main__':
    raise SystemExit(main())
