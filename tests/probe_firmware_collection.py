#!/usr/bin/env python3
"""Probe firmware-only Hardnested acquisition with an idle app/serial endpoint.

Run this on the authorized device after closing RFID so only this probe owns
PN532Killer. It performs no card writes and never calls a host collector/solver.
"""
import argparse
import json
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', default='/usr/share/APPLaunch/apps/rfid/autopwn')
    parser.add_argument('--port', default='/dev/ttyACM0')
    parser.add_argument('--uid', required=True)
    parser.add_argument('--sector', type=int, default=0)
    parser.add_argument('--key-type', choices=['A', 'B'], default='A')
    parser.add_argument('--seed-block', type=int, default=4)
    parser.add_argument('--seed-key', default=bytes([255] * 6).hex())
    parser.add_argument('--output', required=True)
    parser.add_argument('--attempts', type=int, default=5)
    parser.add_argument('--nonce-output', help='Save newly collected firmware records for on-device solving')
    args = parser.parse_args()
    root = Path(args.root)
    sys.path[:0] = [str(root/'script'), str(root/'python_deps')]
    import pn532_com
    from pn532_cli_unit import HfMfAutopwn
    from rfid_firmware_collect import collect_firmware
    device = pn532_com.Pn532Com()
    unit = HfMfAutopwn()
    events = []
    def report(event):
        # Log only verified batches/retries, preserving all fields in the result.
        if event['kind'] != 'progress' or not event.get('provisional'):
            events.append(event)
            print(json.dumps(event), flush=True)
    try:
        device.open(args.port)
        unit.device_com = device
        result = collect_firmware(unit, bytes.fromhex(args.uid),
            (args.seed_block, 'A', bytes.fromhex(args.seed_key)), args.sector,
            args.key_type, progress=report, attempts=args.attempts, pair_count=1500)
        records = result.pop('records', [])
        if args.nonce_output and result['complete']:
            import os
            data = bytes.fromhex(args.uid)[-4:] + bytes([result['target_block'], args.key_type == 'B']) + b''.join(records)
            fd = os.open(args.nonce_output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as output:
                output.write(data)
        result['events'] = events
        Path(args.output).write_text(json.dumps(result, indent=2))
        print(json.dumps(result), flush=True)
        return 0 if result['complete'] else 1
    finally:
        device.close()


if __name__ == '__main__':
    sys.exit(main())
