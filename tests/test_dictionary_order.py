"""Mocked dictionary ordering and authenticated trailer-data proof tests."""
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'main/tools/autopwn/script'
sys.path.insert(0, str(SCRIPT))
import pn532_cli_unit as cli

UID = bytes.fromhex('11223344')
KA, KB, KC = (bytes([value] * 6) for value in (1, 2, 3))


def trailer(key_b=KB, code=1):
    c1, c2, c3 = ((code >> shift & 1) << 3 for shift in (2, 1, 0))
    access = bytes([((c2 ^ 15) << 4) | (c1 ^ 15),
                    (c1 << 4) | (c3 ^ 15), (c3 << 4) | c2, 0x69])
    return bytes(6) + access + key_b


class RecordingProgress:
    def __init__(self, total, prefix):
        self.total, self.prefix = total, prefix
        self.details, self.statuses, self.positions = [], [], []

    def detail(self, text):
        self.details.append(text)

    def key_status(self, keys):
        self.statuses.append({sector: dict(pair) for sector, pair in keys.items()})

    def set(self, value, detail=''):
        self.positions.append(value)

    def log(self, message):
        pass

    def finish(self, message):
        self.finished = message


class DictionaryOrderTest(unittest.TestCase):
    def discover(self, probe, pool=None, end=1, uid=UID, progress=False, device=None):
        cmd = SimpleNamespace(device=device if device is not None else object())
        helper = '_try_auth_read_trailer_with_uid' if uid is not None else '_try_auth_read_trailer'
        # Existing trailer-only mocks provide no independent auth evidence.
        def read_probe(*args, **kwargs):
            return probe(*args)

        with patch.object(cli, helper, side_effect=read_probe) as mocked:
            result = cli._discover_sector_keys(cmd, list(pool or [KA, KB]), 0, end,
                                               uid=uid, print_progress=progress)
        return result, mocked

    def test_all_a_dictionary_trials_precede_any_b_dictionary_trial(self):
        calls = []

        def probe(cmd, block, key, role, uid):
            self.assertEqual(uid, UID)
            calls.append((block // 4, role, key))
            expected = KA if role == cli.MfcKeyType.A else KB
            return trailer(code=3) if key == expected else None

        keys, _ = self.discover(probe)
        self.assertEqual(keys, {0: {'A': KA, 'B': KB}, 1: {'A': KA, 'B': KB}})
        self.assertEqual([(sector, role) for sector, role, _ in calls],
                         [(0, cli.MfcKeyType.A), (1, cli.MfcKeyType.A),
                          (0, cli.MfcKeyType.B), (0, cli.MfcKeyType.B),
                          (1, cli.MfcKeyType.B), (1, cli.MfcKeyType.B)])

    def test_readable_b_is_repeated_and_skips_b_dictionary_trials(self):
        calls = []

        def probe(cmd, block, key, role, uid):
            calls.append((block // 4, role))
            if role == cli.MfcKeyType.A and key == KA:
                return trailer(KC) if block == 3 else trailer(code=3)
            if role == cli.MfcKeyType.B and key == KB:
                return trailer(code=3)
            return None

        keys, _ = self.discover(probe)
        self.assertEqual(keys[0], {'A': KA, 'B': KC})
        self.assertEqual(keys[1], {'A': KA, 'B': KB})
        self.assertEqual(calls[:3], [(0, cli.MfcKeyType.A), (1, cli.MfcKeyType.A),
                                    (0, cli.MfcKeyType.A)])
        self.assertNotIn((0, cli.MfcKeyType.B), calls)

    def test_invalid_access_bits_and_inconsistent_repeat_do_not_prove_b(self):
        valid = trailer(KC)
        invalid = valid[:6] + bytes(4) + valid[10:]
        for first, second in [(invalid, invalid), (valid, trailer(KB)),
                              (valid, trailer(KC, code=2)), (valid, None)]:
            with self.subTest(first=first, second=second):
                reads = iter([first, second])

                def probe(cmd, block, key, role, uid):
                    return next(reads) if role == cli.MfcKeyType.A else None

                keys, mocked = self.discover(probe, pool=[KA], end=0)
                self.assertIsNone(keys[0]['B'])
                self.assertTrue(any(call.args[3] == cli.MfcKeyType.B
                                    for call in mocked.call_args_list))

    def test_readable_zero_b_is_valid_data(self):
        keys, mocked = self.discover(lambda *args: trailer(bytes(6)), end=0)
        self.assertEqual(keys[0], {'A': KA, 'B': bytes(6)})
        self.assertEqual(mocked.call_count, 2)
        self.assertTrue(all(call.args[3] == cli.MfcKeyType.A
                            for call in mocked.call_args_list))

    def test_b_trailer_never_supplies_unverified_a(self):
        def probe(cmd, block, key, role, uid):
            if role == cli.MfcKeyType.B and key == KB:
                return KC + trailer(code=3)[6:]
            return None

        keys, _ = self.discover(probe, end=0)
        self.assertEqual(keys[0], {'A': None, 'B': KB})

    def test_progress_hook_receives_each_change_and_trial_hex(self):
        bar = RecordingProgress(2, 'Dictionary')
        with patch.object(cli, 'ProgressBar', return_value=bar):
            keys, _ = self.discover(lambda *args: trailer(KC), end=0, progress=True)
        self.assertEqual(bar.statuses,
                         [{0: {'A': KA, 'B': None}}, {0: {'A': KA, 'B': KC}}])
        self.assertEqual(bar.statuses[-1], keys)
        self.assertEqual(bar.details, [f'sector 00 KeyA try 1/2 {KA.hex().upper()}'])
        self.assertEqual(bar.positions[-1], 2)
        self.assertEqual(bar.finished, '2/2 key slots found')

    def test_progress_without_optional_hook_and_without_uid(self):
        bar = RecordingProgress(2, 'Dictionary')
        # Match the original ProgressBar interface, which has no key_status.
        old_bar = SimpleNamespace(detail=bar.detail, set=bar.set, log=bar.log,
                                  finish=bar.finish)
        with patch.object(cli, 'ProgressBar', return_value=old_bar):
            keys, mocked = self.discover(lambda *args: trailer(KB), end=0,
                                         uid=None, progress=True)
        self.assertEqual(keys[0], {'A': KA, 'B': KB})
        self.assertEqual(mocked.call_count, 2)
        self.assertTrue(all(len(call.args) == 4 for call in mocked.call_args_list))

    def test_reader_resets_before_each_dictionary_sector_phase(self):
        class Device:
            def __init__(self):
                self.resets = 0

            def get_device_name(self):
                return 'PN532Killer'

            def set_work_mode(self):
                self.resets += 1

        device = Device()
        resets = []

        def probe(cmd, block, key, role, uid):
            resets.append(device.resets)
            return None

        with patch.object(cli.pn532_com, 'Pn532Com', Device), patch.object(cli.time, 'sleep'):
            self.discover(probe, pool=[KA], device=device)
        self.assertEqual(resets, [1, 2, 3, 4])

    def test_uid_mismatch_on_repeat_leaves_b_unresolved(self):
        class Command:
            device = SimpleNamespace(send_cmd_sync=lambda *args: SimpleNamespace(data=trailer(KC)))

            def __init__(self):
                self.scans = 0
                self.auths = []

            def hf_14a_scan(self):
                self.scans += 1
                return [{'uid': UID if self.scans == 1 else b'WRNG'}]

            def mf1_auth_one_key_block(self, block, role, key, uid):
                self.auths.append((block, role, key, uid))
                return True

        cmd = Command()
        with patch.object(cli.time, 'sleep'):
            keys = cli._discover_sector_keys(cmd, [KA], 0, 0, uid=UID, print_progress=False)
        self.assertEqual(keys[0], {'A': KA, 'B': None})
        self.assertEqual(cmd.auths, [(3, cli.MfcKeyType.A, KA, UID)])


class DictionaryAuthOnlyTest(unittest.TestCase):
    def command(self, b_auths, b_uids=None, read_error=None):
        """Exercise the real select/auth/read helper with bounded fake I/O."""
        auth_results = iter(b_auths)
        selected_uids = iter(b_uids) if b_uids is not None else None
        auths, scans, reads = [], [], []

        def scan():
            # A fails for each candidate before the B phase begins.
            in_b_phase = len(auths) >= 2
            selected = next(selected_uids) if in_b_phase and selected_uids else UID
            scans.append(selected)
            return [{'uid': selected}]

        def auth(block, role, key, uid):
            auths.append((block, role, key, uid))
            return next(auth_results) if role == cli.MfcKeyType.B else False

        def read(*args):
            reads.append(args)
            if read_error is not None:
                raise read_error
            return None

        return SimpleNamespace(hf_14a_scan=scan, mf1_auth_one_key_block=auth,
                               device=SimpleNamespace(send_cmd_sync=read),
                               auths=auths, scans=scans, reads=reads)

    def discover(self, cmd):
        with patch.object(cli.time, 'sleep'):
            return cli._discover_sector_keys(cmd, [KA, KB], 0, 0,
                                             uid=UID, print_progress=False)

    def test_b_auth_success_with_unavailable_trailer_confirms_and_stops(self):
        for read_error in (None, RuntimeError('trailer unavailable')):
            with self.subTest(read_error=read_error):
                cmd = self.command([True, True], read_error=read_error)
                keys = self.discover(cmd)
                self.assertEqual(keys[0], {'A': None, 'B': KA})
                self.assertEqual(cmd.auths,
                                 [(3, cli.MfcKeyType.A, KA, UID),
                                  (3, cli.MfcKeyType.A, KB, UID),
                                  (3, cli.MfcKeyType.B, KA, UID),
                                  (3, cli.MfcKeyType.B, KA, UID)])
                self.assertEqual(cmd.scans, [UID] * 4)
                self.assertEqual(len(cmd.reads), 1)

    def test_failed_first_or_confirmation_auth_is_not_accepted(self):
        for results, expected_b_keys in [([False, False], [KA, KB]),
                                         ([True, False, False], [KA, KA, KB])]:
            with self.subTest(results=results):
                cmd = self.command(results)
                keys = self.discover(cmd)
                self.assertEqual(keys[0], {'A': None, 'B': None})
                self.assertEqual([key for _, role, key, _ in cmd.auths
                                  if role == cli.MfcKeyType.B], expected_b_keys)

    def test_full_uid_mismatch_on_first_or_confirmation_select_rejects(self):
        # Matching CUID suffixes must not hide a changed full UID.
        changed_uid = b'\x99\x88\x77' + UID
        for selected, results, expected_b_keys in [
                ([changed_uid, UID], [False], [KB]),
                ([UID, changed_uid, UID], [True, False], [KA, KB])]:
            with self.subTest(selected=selected):
                cmd = self.command(results, b_uids=selected)
                keys = self.discover(cmd)
                self.assertEqual(keys[0], {'A': None, 'B': None})
                self.assertEqual([key for _, role, key, _ in cmd.auths
                                  if role == cli.MfcKeyType.B], expected_b_keys)
                self.assertTrue(all(uid == UID for _, _, _, uid in cmd.auths))

    def test_a_auth_without_trailer_does_not_supply_key(self):
        cmd = self.command([False, False])
        original_auth = cmd.mf1_auth_one_key_block

        def auth(block, role, key, uid):
            result = original_auth(block, role, key, uid)
            return True if role == cli.MfcKeyType.A else result

        cmd.mf1_auth_one_key_block = auth
        self.assertEqual(self.discover(cmd)[0], {'A': None, 'B': None})

    def test_trailer_helper_keeps_bytes_none_api_and_separate_auth_metadata(self):
        for success in (False, True):
            with self.subTest(success=success):
                cmd = SimpleNamespace(
                    hf_14a_scan=lambda: [{'uid': UID}],
                    mf1_auth_one_key_block=lambda *args: success,
                    device=SimpleNamespace(send_cmd_sync=lambda *args: None))
                metadata = {'authenticated': True}
                with patch.object(cli.time, 'sleep'):
                    self.assertIsNone(cli._try_auth_read_trailer_with_uid(
                        cmd, 3, KA, cli.MfcKeyType.B, UID, auth_result=metadata))
                self.assertEqual(metadata, {'authenticated': success})


if __name__ == '__main__':
    unittest.main()
