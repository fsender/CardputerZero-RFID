"""Bounded on-device solving of firmware records using regular-disk state maps.

The solver never talks to the reader. Its output contains candidates only;
callers must authenticate and read the target trailer before accepting a key.
"""
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import tempfile
import time


def _available_memory_kib():
    memory = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
    return int(memory['MemAvailable'].split()[0])


def _process_rss_kib(pid):
    status = dict(line.split(':', 1) for line in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in line)
    return int(status.get('VmRSS', '0 kB').split()[0])


def _solver_status(output):
    """Expose allowlisted phases and completed tile counts, never key material."""
    phases = {
        'init bitflip tables': 'tables',
        'init partial sums': 'partial sums',
        'init sum arrays': 'sum arrays',
        'init nonce states': 'nonce states',
        'reduce captured nonces': 'reduce nonces',
        'applying captured bitflip constraints': 'bitflip',
        'tiled constraints even': 'even filter',
        'tiled constraints odd': 'odd filter',
        'phase merge': 'merge',
        'phase sum even': 'sum even',
        'phase sum odd': 'sum odd',
        'phase estimate': 'estimate',
    }
    status = dict(phase='starting', current=0, total=0)
    for line in output.splitlines():
        match = re.fullmatch(r'@SOLVER progress (even|odd) (\d+)/(\d+)', line)
        if match:
            current, total = int(match[2]), int(match[3])
            if 0 <= current <= total <= 1000000 and total > 0:
                status = dict(phase=match[1] + ' filter', current=current, total=total)
        elif line.startswith('@SOLVER phase search') or 'Offline capture reduced' in line:
            status = dict(phase='search', current=0, total=0)
        elif line.startswith('@SOLVER loaded ') and 'applying sum constraints' in line:
            status = dict(phase='sum filter', current=0, total=0)
        elif line.startswith('@SOLVER '):
            phase = phases.get(line[len('@SOLVER '):].strip())
            if phase:
                status = dict(phase=phase, current=0, total=0)
    return status


def _solver_phase(output):
    return _solver_status(output)['phase']


class _PhaseEstimate:
    """Estimate only the active measured phase, not total key-recovery time."""
    def __init__(self):
        self.phase = None

    def update(self, status, seconds):
        phase = (status['phase'], status['total'])
        current, total = status['current'], status['total']
        if phase != self.phase or current < getattr(self, 'first_current', 0):
            self.phase = phase
            self.first_current = current
            self.started = seconds
        completed = current - self.first_current
        if completed > 0 and total > current:
            return max(1, int((seconds - self.started) * (total - current) / completed))
        return 0


def solve_firmware_records(uid, target_block, role, records, solver, directory,
                           progress=None, timeout=1200, parity_xor=0):
    if not isinstance(uid, bytes) or len(uid) not in (4, 7, 10):
        raise ValueError('Full UID required')
    if role not in ('A', 'B') or not 0 <= target_block <= 255:
        raise ValueError('Invalid target')
    if not records or any(not isinstance(r, bytes) or len(r) != 9 for r in records):
        raise ValueError('Validated 9-byte firmware records required')
    if parity_xor not in (0, 0x88):
        raise ValueError('Only documented parity conventions supported')
    root = Path(directory).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    fs = os.statvfs(root)
    if fs.f_bavail * fs.f_frsize < 4 * 1024**3:
        raise RuntimeError('Local solve requires 4 GiB free disk space')
    binary = str(Path(solver).resolve())
    if not os.access(binary, os.X_OK):
        raise RuntimeError('Native solver executable missing')
    last_emit = -10
    peak_rss = 0
    reason = None
    candidates = []

    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3,) * 2)
        resource.setrlimit(resource.RLIMIT_DATA, (96 * 1024**2,) * 2)
        resource.setrlimit(resource.RLIMIT_STACK, (4 * 1024**2,) * 2)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.nice(10)

    with tempfile.TemporaryDirectory(prefix='solve-', dir=root) as work:
        work = Path(work)
        payload = uid[-4:] + bytes([target_block, role == 'B'])
        payload += b''.join(r[:8] + bytes([r[8] ^ parity_xor]) for r in records)
        input_file = work / 'firmware.bin'
        input_file.write_bytes(payload)
        input_file.chmod(0o600)
        env = dict(os.environ, RFID_HARDNESTED_DISK_DIR=str(work),
                   RFID_HARDNESTED_THREADS='1', RFID_HARDNESTED_RAM_MIB='72',
                   RFID_HARDNESTED_RAM_TILES='1', RFID_HARDNESTED_WRITEBACK_MIB='32',
                   MALLOC_ARENA_MAX='1')
        log_file = work / 'solver.log'
        fd = os.open(log_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as log:
            process = subprocess.Popen([binary, str(input_file)], stdout=log,
                stderr=subprocess.STDOUT, cwd=work, env=env, start_new_session=False,
                preexec_fn=limits)
            started = time.monotonic()
            low_memory = 0
            estimate = _PhaseEstimate()
            try:
                while process.poll() is None:
                    elapsed = time.monotonic() - started
                    available = _available_memory_kib()
                    low_memory = low_memory + 1 if available < 32 * 1024 else 0
                    if low_memory >= 3:
                        reason = 'Local solve stopped: memory pressure'
                        break
                    if elapsed > timeout:
                        reason = 'Local solve deadline exceeded'
                        break
                    try:
                        rss = _process_rss_kib(process.pid)
                        peak_rss = max(peak_rss, rss)
                    except FileNotFoundError:
                        break
                    if progress and elapsed - last_emit >= 2:
                        status = _solver_status(log_file.read_text(errors='replace'))
                        remaining = estimate.update(status, elapsed)
                        progress(dict(status, seconds=int(elapsed), timeout=timeout,
                                      remaining_s=remaining,
                                      rss_kib=rss, available_kib=available, parity_xor=parity_xor))
                        last_emit = elapsed
                    time.sleep(.5)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                code = process.wait()
        output = log_file.read_text(errors='replace')
        # A short protocol result is inspected, never forwarded to UI logs.
        candidates = list(dict.fromkeys(key.upper() for key in re.findall(
            r'(?i)(?:found\s+key\s*:?\s*\[?|key\s+found\s*:?\s*\[?)\s*([0-9a-f]{12})(?![0-9a-f])', output)))
        if not candidates and reason is None:
            reason = 'Native solver found no candidate' if code == 0 else f'Native solver exited {code}'
        return dict(candidates=candidates, returncode=code, reason=reason,
                    seconds=int(time.monotonic()-started), peak_rss_kib=peak_rss,
                    source='on-device', parity_xor=parity_xor)
