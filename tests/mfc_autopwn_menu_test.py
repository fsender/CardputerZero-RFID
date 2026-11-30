#!/usr/bin/env python3
"""Exercise the actual RFID UI's USB_CONNECT/SCAN/DUMP/SAVE entry points.

Read-only against the tag; SAVE writes a local record on CardputerZero. Requires
RFID running and an authorized MFC test card on the USB PN532Killer antenna.
"""
import argparse
from pathlib import Path
import subprocess

REMOTE = r'''
import json, re, time
from pathlib import Path
cmd = Path('/tmp/applaunch_nfc_automation.cmd')
status = Path('/tmp/applaunch_nfc_automation.status')

last_read_status = None

def command(value, timeout=20, expect_error=False):
    global last_read_status
    before = status.stat().st_mtime_ns if status.exists() else 0
    cmd.write_text(value + '\n')
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if status.exists() and status.stat().st_mtime_ns != before:
            text = status.read_text()
            if not text.startswith(('OK ', 'ERR ')):
                time.sleep(.1)
                continue
            header = text.splitlines()[0]
            if value != 'READ_RESULT' or header != last_read_status:
                print(value + ': ' + header, flush=True)
            if value == 'READ_RESULT':
                last_read_status = header
                if 'running=0 ' in header:
                    marker = text.rfind('> MFC AutoPwn:')
                    if marker >= 0:
                        progress = next((line for line in text.splitlines() if line.startswith('MFC_PROGRESS ')), '')
                        text = header + '\n' + progress + '\n' + text[marker:]
                    print(text, flush=True)
            if text.startswith('ERR ') and not expect_error:
                raise RuntimeError(text)
            if expect_error and not text.startswith('ERR '):
                raise RuntimeError('Expected rejection: ' + value)
            return text
        time.sleep(.25)
    raise TimeoutError('No UI automation response to ' + value)

def wait_read(timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        text = command('READ_RESULT')
        if 'running=0 ' in text:
            return text
        time.sleep(2)
    raise TimeoutError('RFID operation did not finish')

command('USB_CONNECT')
command('SCAN')
scan = wait_read(90)
command('DUMP')
result = wait_read(TIMEOUT_SECONDS)
if EXPECT_PARTIAL:
    assert 'status=Dump failed' in result, 'Expected protected-card partial result'
    assert 'Partial dump:' in result
    assert 'RAM limit' not in result and 'insufficient RAM' not in result
    assert 'key recovery not run' in result
    if EXPECT_FIRMWARE:
        progress_line = next(line for line in result.splitlines() if line.startswith('MFC_PROGRESS '))
        progress = json.loads(progress_line[len('MFC_PROGRESS '):])
        assert progress['visible'] and progress['stage'] == 'partial'
        assert progress['visible_lines'] == 5
        assert progress['log_lines'] <= 600, 'Read view exceeded its bounded history'
        assert progress['current'] < progress['total']
        assert progress['keys_found'] < progress['keys_total']
        captures = re.findall(r'FW S\d+ [AB]: (\d+) pairs OK', result)
        assert len(captures) == 3 and all(int(n) >= 1500 for n in captures), 'A later target failed firmware collection'
        assert progress['firmware_complete'] == progress['firmware_total'] == 3
        assert 'FW capture: 3/3 targets complete' in result
        streamed = re.findall(r'^(\d{2,3}):(?:[0-9A-F]{32}|<UNREADABLE>)$', result, re.M)
        assert len(streamed) <= progress['total'], 'Block rows duplicated during verification'
        print('COMPACT_UI ' + json.dumps(progress), flush=True)
        print('FIRMWARE_CAPTURES ' + json.dumps(captures), flush=True)
    else:
        assert '<UNREADABLE>' in result or 'unreadable' in result
    folder = Path('/home/pi/rfid/dumps')
    before = {str(p): p.stat().st_mtime_ns for p in folder.glob('*.json')}
    command('SAVE', expect_error=True)
    after = {str(p): p.stat().st_mtime_ns for p in folder.glob('*.json')}
    assert before == after, 'Rejected SAVE modified a dump record'
    print('PASS: all firmware targets captured, accurate partial result and Save rejection', flush=True)
    raise SystemExit(0)
if 'status=Dump ready' not in result:
    raise RuntimeError('Menu Dump did not produce a verified complete result')
command('SAVE')
files = list(Path('/home/pi/rfid/dumps').glob('*.json'))
latest = max(files, key=lambda p:p.stat().st_mtime_ns)
record = json.loads(latest.read_text())
dump = record['mifare_classic_dump']
expected_blocks = {5: 20, 16: 64, 32: 128, 40: 256}[dump['sector_count']]
assert dump['block_count'] == len(dump['blocks_hex']) == expected_blocks
assert all(len(block) == 32 for block in dump['blocks_hex'])
# Verified AutoPwn data must enter the normal full-height colored block view.
progress_line = next(line for line in result.splitlines() if line.startswith('MFC_PROGRESS '))
progress = json.loads(progress_line[len('MFC_PROGRESS '):])
assert progress['visible_lines'] == 8, 'Completed dump still reserves the progress card'
rows = re.findall(r'^(\d{2,3}):([0-9A-F]{32})$', result, re.M)
assert len(rows) == expected_blocks, 'Verified blocks never reached the Read view'
assert [int(index) for index, _ in rows] == list(range(expected_blocks))
assert [data for _, data in rows] == dump['blocks_hex']
assert dump['attack_summary']['method'] == 'autopwn'
assert dump['attack_summary']['status'] == 'success'
assert dump['attack_summary']['dump_obtained'] is True
print('SAVED_RECORD_PATH ' + str(latest), flush=True)
print('SAVED_RECORD_JSON ' + json.dumps(record), flush=True)
print('PASS: actual menu Dump and Save completed', flush=True)
'''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--device', required=True)
    p.add_argument('--control-path')
    p.add_argument('--timeout', type=int, default=600)
    p.add_argument('--expect-partial', action='store_true',
                   help='Check partial output, accurate collection summary and rejected Save')
    p.add_argument('--expect-firmware', action='store_true',
                   help='Require successful firmware collection and compact five-row progress layout')
    p.add_argument('--output', default='tests/results/mfc-autopwn-menu.log')
    args = p.parse_args()
    ssh = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10']
    if args.control_path:
        ssh += ['-o', 'ControlPath=' + args.control_path]
    ssh += [args.device, 'python3', '-u', '-']
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    source = REMOTE.replace('TIMEOUT_SECONDS', str(args.timeout)).replace(
        'EXPECT_PARTIAL', repr(args.expect_partial)).replace('EXPECT_FIRMWARE', repr(args.expect_firmware))
    with output.open('w') as log:
        child = subprocess.Popen(ssh, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True)
        child.stdin.write(source)
        child.stdin.close()
        for line in child.stdout:
            log.write(line)
            log.flush()
            print(line, end='', flush=True)
        code = child.wait()
    raise SystemExit(code)


if __name__ == '__main__':
    main()
