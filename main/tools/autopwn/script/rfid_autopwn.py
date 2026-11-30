#!/usr/bin/env python3
"""Read-only AutoPwn adapter with compact CardputerZero progress events.

The parent lends exclusive serial ownership. Only @MFC progress and @LOG short
summaries reach the UI. Complete backups require a matching reread and all keys.
Hardnested collects in firmware and solves locally using bounded disk-backed states.
"""
import argparse
import contextlib
import copy
import hashlib
import json
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python_deps"))
REPORTER = None


class UiReporter:
    def __init__(self, stream=None, clock=time.monotonic):
        self.stream = stream
        self.clock = clock
        self.state = dict(stage="prepare", detail="", current=0, total=0,
                          keys_found=0, keys_total=0, method="",
                          sector=-1, block=-1, keys=(), remaining_s=0, candidate_key='', elapsed_s=0)
        self.stage_started = self.clock()
        self.last_emit = -1e9
        self.last_state = None
        self.last_log = None

    def _write(self, line):
        target = self.stream or sys.stdout
        target.write(line + "\n")
        target.flush()

    def update(self, stage=None, detail=None, current=None, total=None,
               keys_found=None, keys_total=None, method=None, sector=None,
               block=None, keys=None, remaining_s=None, candidate_key=None, elapsed_s=None, force=False):
        if stage is not None and stage != self.state['stage']:
            self.state.update(stage=stage, current=0, total=0, detail="",
                              remaining_s=0, sector=-1, block=-1, candidate_key='', elapsed_s=0)
            self.stage_started = self.clock()
        elif current is not None and total is not None and (
                total != self.state['total'] or current < self.state['current']):
            # A new capture/solve phase must not inherit time spent on a prior target.
            self.stage_started = self.clock()
            self.state['remaining_s'] = 0
        for name, value in dict(detail=detail, current=current, total=total,
                                keys_found=keys_found, keys_total=keys_total,
                                method=method, sector=sector, block=block, elapsed_s=elapsed_s).items():
            if value is None:
                continue
            if name == 'detail':
                self.state[name] = str(value)[:38]
            elif name == 'method':
                self.state[name] = ' '.join(str(value).split())[:24]
            elif name in ('sector', 'block'):
                self.state[name] = int(value)
            else:
                self.state[name] = max(0, int(value))
        if candidate_key is not None:
            value = str(candidate_key).upper()
            self.state['candidate_key'] = value if re.fullmatch(r'[0-9A-F]{12}', value) else ''
        if keys is not None:
            self.state['keys'] = tuple(int(s) for s in keys)[:80]
        if remaining_s is not None:
            self.state['remaining_s'] = max(0, int(remaining_s))
        elif current is not None and self.state['total'] > 0:
            done = self.state['current']
            total = self.state['total']
            if 0 < done < total:
                elapsed = max(0.0, self.clock() - self.stage_started)
                self.state['remaining_s'] = int(elapsed * (total - done) / done)
            else:
                self.state['remaining_s'] = 0
        now = self.clock()
        if force or (self.state != self.last_state and now - self.last_emit >= .25):
            self._write('@MFC ' + json.dumps(self.state, separators=(',', ':')))
            self.last_emit = now
            self.last_state = dict(self.state)

    def set_key_status(self, statuses):
        self.state['keys'] = tuple(int(s) for s in statuses)[:80]

    def mark_key(self, index, status):
        keys = list(self.state['keys'])
        if 0 <= index < len(keys):
            keys[index] = int(status)
        self.state['keys'] = tuple(keys)

    def log(self, text):
        line = ' '.join(str(text).split()).encode('ascii', 'replace').decode()[:38]
        if line and line != self.last_log:
            self._write('@LOG ' + line)
            self.last_log = line

    def observe(self, line):
        # Upstream Nested writes target labels instead of a progress callback.
        match = re.search(r'Nested sector (\d+) key ([AB])', line)
        if match:
            self.update(stage='nested', detail=f'S{int(match[1])} {match[2]}')


class HardnestedActivity:
    """Readable phase transitions and bounded heartbeats for the small log area."""
    PHASES = {
        'nonce': 'nonce collecting', 'starting': 'starting', 'tables': 'load tables',
        'partial sums': 'partial sums', 'sum arrays': 'sum arrays',
        'nonce states': 'init states', 'reduce nonces': 'reduce nonces',
        'sum filter': 'sum filter', 'bitflip': 'bitflip',
        'even filter': 'even filter', 'odd filter': 'odd filter',
        'merge': 'merge states', 'sum even': 'sum even', 'sum odd': 'sum odd',
        'estimate': 'estimate states', 'search': 'search candidates',
    }

    def __init__(self, reporter, label, interval=15):
        self.reporter, self.label, self.interval = reporter, label, interval
        self.last_phase = None
        self.last_at = -1e9

    @staticmethod
    def duration(seconds):
        seconds = max(0, int(seconds))
        return f'{seconds // 60}m{seconds % 60:02d}s' if seconds >= 60 else f'{seconds}s'

    def update(self, phase, current=0, total=0, seconds=0, remaining_s=0):
        phase = phase if phase in self.PHASES else 'starting'
        now = self.reporter.clock()
        if phase == self.last_phase and now - self.last_at < self.interval:
            return
        name = self.PHASES[phase]
        if total > 0:
            # Use short phase names so count and elapsed time remain visible.
            name = {'nonce': 'nonce', 'even filter': 'even', 'odd filter': 'odd'}.get(phase, name)
            message = f'{self.label} {name} {current}/{total}'
            message += (' ETA ' + self.duration(remaining_s) if remaining_s > 0
                        else ' ' + self.duration(seconds))
        else:
            message = f'{self.label} {name} {self.duration(seconds)}'
        self.reporter.log(message)
        self.last_phase, self.last_at = phase, now


class PlainOutput:
    """Keep upstream terminal chatter and raw hex out of the small UI log."""
    def __init__(self, stream):
        self.stream = stream
        self.pending = ""

    def write(self, text):
        self.pending += re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text).replace("\r", "\n")
        while "\n" in self.pending:
            line, self.pending = self.pending.split("\n", 1)
            if line.startswith(('@MFC ', '@LOG ')):
                self.stream.write(line[:2048] + '\n')
                self.stream.flush()
            elif REPORTER is not None:
                REPORTER.observe(line)
        if len(self.pending) > 8192:
            self.pending = self.pending[-8192:]
        return len(text)

    def flush(self):
        self.stream.flush()


class Progress:
    METHOD = {'dictionary': 'Dictionary', 'dump': 'Read', 'verify': 'Verify',
              'hardnested': 'Hardnested', 'darkside': 'Darkside',
              'staticnested': 'Static nested', 'nested': 'Nested',
              'prepare': 'Prepare', 'scan': 'Identify'}

    def __init__(self, total=0, *args, **kwargs):
        self.prefix = kwargs.get('prefix', 'Progress')
        self.total = total
        self.stage = ('dictionary' if self.prefix == 'Dictionary' else
                      'verify' if self.prefix == 'Verify' else
                      'dump' if self.prefix == 'Reading' else
                      'staticnested' if self.prefix == 'Static nested' else 'darkside')
        if REPORTER is not None:
            REPORTER.update(stage=self.stage, method=self.METHOD.get(self.stage, self.stage),
                            current=0, total=self.total, force=True)

    @staticmethod
    def _sector_of(block):
        return block // 4 if block < 128 else 32 + (block - 128) // 16

    @staticmethod
    def key_index(sector, role):
        return sector * 2 + (0 if role == 'A' else 1)

    def set(self, done, *args, **kwargs):
        if REPORTER is None:
            return
        values = dict(stage=self.stage, method=self.METHOD.get(self.stage, self.stage),
                      current=done, total=self.total)
        if self.stage == 'dictionary':
            values.update(keys_found=done, keys_total=self.total)
        elif self.stage in ('dump', 'verify') and done > 0:
            block = max(0, done - 1)
            sector = self._sector_of(block)
            values.update(sector=sector, block=block, detail=f'S{sector} B{block}')
        REPORTER.update(**values)

    def detail(self, text='', *args, **kwargs):
        if REPORTER is None:
            return
        match = re.search(r'sector (\d+) Key([AB]) try (\d+)/(\d+)', text)
        if match:
            sector = int(match[1]); role = match[2]
            REPORTER.set_key_status(0 if s == 2 else s for s in REPORTER.state['keys'])
            REPORTER.mark_key(self.key_index(sector, role), 2)
            candidate = re.search(r'\b([0-9a-fA-F]{12})\s*$', text)
            REPORTER.update(stage=self.stage, method=self.METHOD.get(self.stage, self.stage),
                            candidate_key=candidate[1] if candidate else '',
                            sector=sector, detail=f'S{sector} {role}  key {match[3]}/{match[4]}')
            return
        match = re.search(r'block (\d+) (ok|missing)', text)
        if match and self.stage in ('dump', 'verify'):
            block = int(match[1]); sector = self._sector_of(block)
            REPORTER.update(stage=self.stage, method=self.METHOD.get(self.stage, self.stage),
                            sector=sector, block=block,
                            detail=f'S{sector} B{block} ' + match[2])

    def key_status(self, sector_keys):
        if REPORTER is not None:
            count = max(sector_keys, default=-1) + 1
            emit_key_status(sector_keys, count)
            REPORTER.update(candidate_key='', force=True)

    def finish(self, detail=''):
        if REPORTER is not None:
            REPORTER.set_key_status(0 if s == 2 else s for s in REPORTER.state['keys'])
            REPORTER.update(candidate_key='', force=True)

    def abort(self, *args, **kwargs):
        pass

    def log(self, text):
        pass  # Sector keys remain in the result image, never in UI chatter.


def emit_key_status(sector_keys, sector_count):
    """Paint the 2-row key grid from known A/B credentials."""
    if REPORTER is None:
        return
    statuses = [0] * (sector_count * 2)
    for sector in range(sector_count):
        pair = sector_keys.get(sector, {}) or {}
        if isinstance(pair.get('A'), bytes):
            statuses[sector * 2] = 1
        if isinstance(pair.get('B'), bytes):
            statuses[sector * 2 + 1] = 1
    REPORTER.set_key_status(statuses)


def reliable_auth_reader(read):
    """Retry known credentials only when authentication itself was unsuccessful."""
    learned = {bytes([255] * 6)}

    def reliable_auth_read(cmd, block, key, key_type, uid, *, auth_result=None):
        def attempt():
            if auth_result is None:
                return read(cmd, block, key, key_type, uid)
            return read(cmd, block, key, key_type, uid, auth_result=auth_result)

        data = attempt()
        authenticated = auth_result is not None and auth_result.get('authenticated', False)
        if data is None and key in learned and not authenticated:
            cmd.device.set_work_mode()
            time.sleep(.15)
            data = attempt()
        if isinstance(data, bytes) and len(data) == 16:
            learned.add(key)
        return data

    return reliable_auth_read


def report_dump_block(reporter, block, data, sector_keys):
    """Stream a block immediately, restoring known trailer keys as in the export."""
    if not isinstance(data, bytes) or len(data) != 16:
        reporter.log(f'{block:02d}:<UNREADABLE>')
        return
    sector = Progress._sector_of(block)
    trailer = sector * 4 + 3 if sector < 32 else 128 + (sector - 32) * 16 + 15
    if block == trailer:
        pair = sector_keys.get(sector, {})
        key_a, key_b = pair.get('A'), pair.get('B')
        if isinstance(key_a, bytes) and len(key_a) == 6:
            data = key_a + data[6:]
        if isinstance(key_b, bytes) and len(key_b) == 6:
            data = data[:10] + key_b
    reporter.log(f'{block:02d}:' + data.hex().upper())


def configure_recovery(args):
    args.hardnested_source = 'native'
    args.skip_hardnested = False  # Collect in firmware; the adapter skips only solving.
    args.rfid_firmware_attempts = 5
    args.rfid_native_solve = True
    args.rfid_solver_timeout = 1500
    args.rfid_solver_directory = str(Path.home() / 'rfid' / 'autopwn-work')
    return args


class Flow:
    def __init__(self, reporter=None):
        self.states = {}
        self.active = None
        self.stream = sys.stdout
        self.transcript = None
        self.reporter = reporter or REPORTER
        self.firmware_collection = []
        self.key_recovery = []

    def collection_summary(self):
        complete = sum(bool(item.get('complete')) for item in self.firmware_collection)
        total = len(self.firmware_collection)
        return complete, total

    def set(self, stage, state, reason):
        if stage == 'hardnested' and state == 'PARTIAL' and self.firmware_collection:
            complete, total = self.collection_summary()
            reason = f'Firmware capture: {complete}/{total} targets complete; some key slots unresolved'
        self.states[stage] = dict(status=state, reason=reason)
        self.active = stage if state == 'RUN' else None
        out = self.reporter
        if out is None:
            return
        if state == 'RUN':
            out.update(stage=stage,
                method='Nonce collecting' if stage == 'hardnested' else Progress.METHOD.get(stage, stage),
                detail={'prepare':'Candidate keys', 'scan':'Identify card',
                'dictionary':'Check sector keys', 'darkside':'Find seed key',
                'staticnested':'Check static nonce', 'nested':'Calibrate nonce distance',
                'hardnested':'Nonce collecting', 'dump':'Read blocks',
                'verify':'Second read'}.get(stage, ''), force=True)
        if stage == 'scan' and state == 'PASS':
            match = re.search(r'(\d+) sectors', reason)
            if match:
                sectors = int(match[1])
                out.update(keys_total=sectors * 2, keys=[0] * (sectors * 2), force=True)
        if stage == 'dictionary' and state in ('PASS', 'PARTIAL'):
            match = re.search(r'(\d+)/(\d+)', reason)
            if match:
                out.update(keys_found=int(match[1]), keys_total=int(match[2]), force=True)
                out.log(f'Dictionary: {match[1]}/{match[2]} keys')
        elif stage == 'darkside' and state in ('PASS', 'PARTIAL', 'FAIL'):
            out.log('Darkside: seed found' if state == 'PASS' else 'Darkside: no seed')
        elif stage == 'staticnested' and state in ('PASS', 'PARTIAL', 'FAIL'):
            out.log('Staticnested: keys recovered' if state == 'PASS' else 'Staticnested: no new key')
        elif stage == 'nested' and state in ('PASS', 'PARTIAL', 'FAIL'):
            message = ('Nested: keys recovered' if state == 'PASS' else
                       'Nested: unstable nonce' if 'unstable' in reason.lower() else
                       'Nested: no new key')
            out.log(message)
        elif stage in ('dump', 'verify') and state in ('PASS', 'PARTIAL', 'FAIL'):
            match = re.search(r'(\d+)/(\d+)', reason)
            if stage == 'dump' and match:
                out.log(f'Read: {match[1]}/{match[2]} blocks')
            elif stage == 'verify':
                out.log('Verify: all blocks match' if state == 'PASS' else 'Verify: partial blocks match' if reason.startswith('0 block mismatch') else 'Verify: mismatch / missing data')
        elif state == 'FAIL':
            out.log('ERR ' + stage + ': ' + reason)


def recover_opposite_keys(engine, uid, sector_keys, flow, reporter):
    from rfid_key_recovery import recover_readable_keys
    emit_key_status(sector_keys, len(sector_keys))

    def progress(event):
        flow.key_recovery.append(dict(event))
        if event['kind'] == 'trailer':
            label = f'S{event["sector"]} {event["known_role"]}>{event["wanted_role"]}'
            outcome = event['outcome']
            reporter.log(f'Trailer {label}: ' + ('key read' if outcome in ('recovered', 'readable_data')
                         else 'masked' if outcome == 'masked' else 'not readable'))
        elif event['kind'] == 'reuse' and event['outcome'] == 'recovered':
            reporter.log(f'Known key: S{event["sector"]} {event["wanted_role"]} verified')

    recovered = recover_readable_keys(engine, uid, sector_keys, progress=progress, attempts=3)
    emit_key_status(sector_keys, len(sector_keys))
    return recovered


def install_firmware_recovery(engine, flow, reporter, collector=None, solver=None):
    """Collect only in firmware, then solve with bounded on-device disk states."""
    if solver is None:
        from rfid_native_solver import solve_firmware_records
        solver = solve_firmware_records
    if collector is None:
        from rfid_firmware_collect import collect_firmware
        collector = collect_firmware

    def recover(args, uid, missing_slots, seed, sector_keys):
        recovered = recover_opposite_keys(engine, uid, sector_keys, flow, reporter)
        for sector, role in missing_slots:
            if isinstance(sector_keys.get(sector, {}).get(role), bytes):
                continue
            label = f'S{sector} {role}'
            activity = HardnestedActivity(reporter, label)
            capture_started = reporter.clock()
            activity.update('nonce', total=args.nonce_count)
            reporter.mark_key(Progress.key_index(sector, role), 2)
            reporter.update(stage='hardnested', method='Nonce collecting', sector=sector,
                            detail=label + ' nonce', current=0, total=args.nonce_count, force=True)

            def progress(event):
                activity.update('nonce', current=event.get('pairs', 0),
                                total=event.get('target_pairs', args.nonce_count),
                                seconds=reporter.clock() - capture_started)
                detail = f'{label} nonce'
                reporter.update(stage='hardnested', method='Nonce collecting', sector=sector,
                                detail=detail, current=event.get('pairs', 0),
                                total=event.get('target_pairs', args.nonce_count),
                                force=event.get('kind') in ('retry', 'result'))
                if event.get('kind') == 'retry':
                    next_attempt = min(args.rfid_firmware_attempts, event.get('attempt', 0) + 1)
                    reason = str(event.get('reason', '')).lower()
                    hint = ('seed auth' if 'seed' in reason else
                            'UID changed' if 'uid' in reason else
                            'timeout' if 'timeout' in reason or 'budget' in reason else
                            'firmware error' if 'error' in reason else 'top-up')
                    reporter.log(f'FW {label} retry {next_attempt}/{args.rfid_firmware_attempts}: {hint}')

            result = collector(engine, uid, seed, sector, role, progress=progress,
                               attempts=args.rfid_firmware_attempts, pair_count=args.nonce_count)
            records = result.pop('records', [])
            summary = dict(result)
            summary['sha256'] = hashlib.sha256(b''.join(records)).hexdigest()
            flow.firmware_collection.append(summary)
            if summary.get('fatal_transport'):
                raise RuntimeError('Reader reconnect failed after firmware collection')
            if summary.get('complete'):
                reporter.log(f'FW {label}: {summary["pairs"]} pairs OK {summary["coverage"]}/256')
                if getattr(args, 'rfid_native_solve', False) and records:
                    target_block = summary.get('target_block', sector * 4 + 3 if sector < 32 else 128 + (sector - 32) * 16 + 15)
                    autopwn_root = Path(__file__).resolve().parents[1]
                    solver_bin = autopwn_root / 'build' / 'hardnested'
                    work_dir = getattr(args, 'rfid_solver_directory', None) or str(autopwn_root / 'work')
                    from pn532_enum import MfcKeyType
                    kt = MfcKeyType.A if role == 'A' else MfcKeyType.B
                    reporter.update(stage='hardnested', method='Hardnested', sector=sector,
                                    detail=f'{label} solving', current=0, total=0, remaining_s=0, force=True)
                    solve_started = time.monotonic()
                    activity.update('starting')

                    def solve_progress(event):
                        activity.update(event.get('phase', 'starting'),
                                        current=event.get('current', 0), total=event.get('total', 0),
                                        seconds=time.monotonic() - solve_started,
                                        remaining_s=event.get('remaining_s', 0))
                        phase = event.get('phase', 'solving').replace(' filter', '')
                        reporter.update(stage='hardnested', method='Hardnested', sector=sector,
                                        detail=f'{label} {phase}',
                                        elapsed_s=int(time.monotonic() - solve_started),
                                        current=event.get('current', 0), total=event.get('total', 0),
                                        remaining_s=event.get('remaining_s', 0), force=True)

                    solved_key = None
                    for parity in (0, 0x88):
                        if solved_key:
                            break
                        solve = solver(uid, target_block, role, records, solver_bin, work_dir,
                                       timeout=getattr(args, 'rfid_solver_timeout', 1500), parity_xor=parity,
                                       progress=solve_progress)
                        flow.firmware_collection[-1].setdefault('solve', []).append(
                            {k: v for k, v in solve.items() if k != 'candidates'})
                        for candidate_hex in solve.get('candidates', []):
                            candidate = bytes.fromhex(candidate_hex)
                            if engine._verify_recovery_candidate(uid, target_block, kt, candidate):
                                solved_key = candidate
                                sector_keys[sector][role] = candidate
                                recovered[(sector, role)] = candidate
                                reporter.log(f'Solved {label} on device')
                                break
                    if solved_key:
                        # A newly solved key may reveal the opposite trailer field.
                        recovered.update(recover_opposite_keys(engine, uid, sector_keys, flow, reporter))
            else:
                reporter.log(f'FW {label}: {summary.get("pairs", 0)}/{args.nonce_count} partial')
                errors = summary.get('errors', [])
                if errors:
                    hint = str(errors[-1].get('reason', 'failed')).replace('firmware header ', '')
                    reporter.log(f'FW {label}: {hint}')
                if 'changed' in summary.get('reason', '').lower():
                    raise RuntimeError('Card changed during firmware collection')
        if flow.firmware_collection:
            complete, total = flow.collection_summary()
            reporter.log(f'FW capture: {complete}/{total} targets complete')
            if complete < total:
                reporter.log('FW capture incomplete; see target log')
        return recovered

    engine._recover_with_hardnested = recover


def make_result(uid, reads, flow, cli):
    result = dict(complete=False, uid=uid, sector_count=0, blocks=[], keys=[],
                  reason='No blocks read', stages=flow.states,
                  firmware_collection=flow.firmware_collection, key_recovery=flow.key_recovery)
    if not reads:
        failed = [v['reason'] for v in flow.states.values() if v['status'] in ('FAIL', 'BLOCKED')]
        if failed:
            result['reason'] = failed[-1]
        return result
    count, blocks, missing, keys = reads[0]
    result['sector_count'] = 40 if count == 256 else count // 4
    payload = cli._dump_export_bytes(blocks, keys, count)
    result['blocks'] = [payload[i*16:(i+1)*16].hex().upper() if i not in missing else '' for i in range(count)]
    result['keys'] = [dict(sector=s, key_b=role == 'B', key=key.hex().upper())
        for s, pair in sorted(keys.items()) for role, key in pair.items()
        if isinstance(key, bytes) and len(key) == 6]
    verified = (len(reads) == 2 and not missing and not reads[1][2]
                and count == reads[1][0] and blocks == reads[1][1])
    result.update(verified=verified, missing_blocks=missing,
                  sha256=hashlib.sha256(payload).hexdigest())
    missing_keys = [(s, role) for s in range(result['sector_count']) for role in ('A', 'B')
                    if not isinstance(keys.get(s, {}).get(role), bytes) or len(keys[s][role]) != 6]
    result['missing_keys'] = [dict(sector=s, key_b=role == 'B') for s, role in missing_keys]
    result['complete'] = verified and not missing_keys
    if result['complete']:
        result['reason'] = f'Verified {count}/{count} blocks and {len(result["keys"])} key slots'
    else:
        result['reason'] = (f'Partial dump: {count-len(missing)}/{count} blocks, {len(missing_keys)} key slots missing; '
                            + ('reread matched' if verified else 'reread incomplete or mismatched'))
        if missing_keys and flow.firmware_collection:
            complete, total = flow.collection_summary()
            result['reason'] += f'; firmware capture {complete}/{total} targets complete; {len(missing_keys)} key slots unresolved'
    return result


def main():
    global REPORTER
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', required=True)
    parser.add_argument('--baud', type=int, default=115200)
    parser.add_argument('--uid', required=True)
    parser.add_argument('--dictionary', required=True)
    parser.add_argument('--result', required=True)
    opts = parser.parse_args()
    import resource
    # Disk-backed solving maps ~1.7 GiB of virtual address space; the old
    # 192 MiB VSZ cap would be inherited by the solver child and block its
    # file maps. The child re-asserts a low RLIMIT_DATA and the disk allocator
    # rejects tmpfs/ramfs, so the helper only relaxes the VSZ ceiling here.
    _, hard = resource.getrlimit(resource.RLIMIT_AS)
    ceiling = 4 * 1024**3
    if hard != resource.RLIM_INFINITY:
        ceiling = min(ceiling, hard)
    resource.setrlimit(resource.RLIMIT_AS, (ceiling,) * 2)
    REPORTER = UiReporter()
    flow = Flow(REPORTER)
    result = dict(complete=False, uid=opts.uid.upper(), sector_count=0, blocks=[], keys=[], reason='AutoPwn did not start')
    device = None
    reads = []
    try:
        import pn532_cli_unit as cli
        import pn532_com
        import autopwn_dump
        from pn532_communication import SerialCommunication
        cli.ProgressBar = Progress
        autopwn_dump.render_dump = lambda *args, **kwargs: None
        original_open = SerialCommunication.open

        def settled_open(communication, address):
            opened = original_open(communication, address)
            if opened:
                communication.serial_instance.baudrate = opts.baud
                time.sleep(.5)
            return opened

        SerialCommunication.open = settled_open
        engine = cli.HfMfAutopwn()
        device = pn532_com.Pn532Com()
        for attempt in range(3):
            try:
                device.open(opts.port)
                break
            except pn532_com.OpenFailException:
                if attempt == 2:
                    raise
                REPORTER.log(f'Reader: reconnect {attempt+1}/3')
                time.sleep(.5)
        engine.device_com = device
        original_scan = engine.cmd.hf_14a_scan

        def guarded_scan(*args, **kwargs):
            scan = original_scan(*args, **kwargs)
            if not scan and device.get_device_name() == 'PN532Killer':
                device.set_work_mode()
                time.sleep(.15)
                scan = original_scan(*args, **kwargs)
            profile = cli._card_profile_from_scan(scan)
            if profile is not None and profile['uid'].hex().upper() != opts.uid.upper():
                from rfid_firmware_collect import _CardUidChanged
                raise _CardUidChanged('Card changed; rescan the intended card')
            return scan

        engine.cmd.hf_14a_scan = guarded_scan
        cli._try_auth_read_trailer_with_uid = reliable_auth_reader(cli._try_auth_read_trailer_with_uid)
        if cli._card_profile_from_scan(guarded_scan()) is None:
            raise RuntimeError('No supported MIFARE Classic card found')
        original_read = cli._dump_with_sector_keys

        def capture_read(cmd, uid, count, keys, pool, *args, **kwargs):
            recovered = recover_opposite_keys(engine, uid, keys, flow, REPORTER)
            cli._prepend_unique_keys(pool, list(recovered.values()))
            if not reads:
                kwargs['block_cb'] = lambda block, data: report_dump_block(REPORTER, block, data, keys)
            value = original_read(cmd, uid, count, keys, pool, *args, **kwargs)
            reads.append((count, copy.deepcopy(value[0]), list(value[1]), copy.deepcopy(keys)))
            return value

        cli._dump_with_sector_keys = capture_read
        install_firmware_recovery(engine, flow, REPORTER)
        args = configure_recovery(engine.args_parser().parse_args(['-k', opts.dictionary, '--verify']))
        args.hardnested_dir = str(Path(opts.result).parent / 'nonces')
        try:
            engine._execute_flow(args, flow)
        finally:
            if args.k:
                args.k.close()
        result = make_result(opts.uid.upper(), reads, flow, cli)
    except Exception as exc:
        result.update(reason=str(exc), stages=flow.states, firmware_collection=flow.firmware_collection)
        REPORTER.log('ERR ' + str(exc))
    finally:
        if device is not None:
            try:
                device.in_release()
            except Exception:
                pass
            device.close()
        path = Path(opts.result)
        temporary = path.with_suffix('.tmp')
        temporary.write_text(json.dumps(result), encoding='utf-8')
        temporary.replace(path)
    count = len(result['blocks'])
    readable = sum(bool(b) for b in result['blocks'])
    key_count = len(result['keys'])
    key_total = result['sector_count'] * 2
    if result.get('missing_keys'):
        slots = [f'S{item["sector"]}{"B" if item["key_b"] else "A"}' for item in result['missing_keys']]
        for start in range(0, len(slots), 5):
            REPORTER.log('Missing keys: ' + ','.join(slots[start:start+5]))
    REPORTER.update(stage='done', method='Done' if result['complete'] else 'Partial',
                    detail='Complete' if result['complete'] else 'Partial - missing keys / blocks',
                    current=readable, total=count, keys_found=key_count, keys_total=key_total, force=True)
    REPORTER.log(f'{"Complete" if result["complete"] else "Partial"}: {readable}/{count} blocks, {key_count}/{key_total} keys')
    return 0 if result['complete'] else 1


if __name__ == '__main__':
    output = PlainOutput(sys.stdout)
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        sys.exit(main())
