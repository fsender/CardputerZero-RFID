"""Fake-card tests for read-only trailer/key-reuse recovery."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'main/tools/autopwn/script'
sys.path.insert(0, str(SCRIPT))
spec = importlib.util.spec_from_file_location('rfid_key_recovery', SCRIPT / 'rfid_key_recovery.py')
recovery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)
UID = bytes.fromhex('11223344')
KA, KB, KC = (bytes([value] * 6) for value in (1, 2, 3))


def access(code):
    c1, c2, c3 = ((code >> shift & 1) << 3 for shift in (2, 1, 0))
    return bytes([((c2 ^ 15) << 4) | (c1 ^ 15), (c1 << 4) | (c3 ^ 15),
                  (c3 << 4) | c2, 0x69])


class FakeUnit:
    def __init__(self, cards):
        self.cmd = self
        self.device = self
        self.cards = cards
        self.uid = UID
        self.calls = []
        self.credential = None
        self.failed_auth = {}
        self.failed_read = {}
        self.scans = 0
        self.change_after = None

    def reset_workmode(self):
        self.calls.append(('reset',))
        self.credential = None

    def hf_14a_scan(self):
        self.scans += 1
        self.calls.append(('scan',))
        return [{'uid': b'WRNG' if self.change_after is not None and self.scans > self.change_after else self.uid}]

    def mf1_auth_one_key_block(self, block, key_type, key, uid):
        assert uid == UID
        assert block % 4 == 3
        sector, role = block // 4, 'A' if int(key_type) == 0x60 else 'B'
        self.calls.append(('auth', sector, role, key))
        self.credential = None
        slot = (sector, role)
        if self.failed_auth.get(slot, 0):
            self.failed_auth[slot] -= 1
            return False
        card = self.cards[sector]
        if role == 'B' and card.get('readable_b'):
            return False
        if card.get(role) != key:
            return False
        self.credential = (sector, role)
        return True

    def send_cmd_sync(self, command, payload):
        from pn532_enum import Command
        if command == Command.WriteRegister:
            self.calls.append(('registers',))
            return SimpleNamespace(status=0, data=b'')
        assert command == Command.InDataExchange
        assert payload[:2] == bytes([1, 0x30]), 'Only a card read is permitted'
        sector = payload[2] // 4
        assert self.credential is not None and self.credential[0] == sector
        self.calls.append(('read', sector))
        if self.failed_read.get(sector, 0):
            self.failed_read[sector] -= 1
            self.credential = None
            return SimpleNamespace(status=1, data=bytes(16))
        card = self.cards[sector]
        raw_a = card['A'] if card.get('visible_a') else bytes(6)
        raw_b = card['B'] if card.get('readable_b') or card.get('visible_b') else bytes(6)
        bits = card.get('access', access(1 if card.get('readable_b') else 3))
        return SimpleNamespace(status=0, data=raw_a + bits + raw_b)


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        sleeper = patch.object(recovery.time, 'sleep')
        sleeper.start()
        self.addCleanup(sleeper.stop)

    def recover(self, unit, keys, **kwargs):
        return recovery.recover_readable_keys(unit, UID, keys, **kwargs)

    def test_known_b_does_not_turn_masked_zero_a_into_a_key(self):
        unit = FakeUnit({0: dict(A=KA, B=KB)})
        keys = {0: {'A': None, 'B': KB}}
        events = []
        self.assertEqual(self.recover(unit, keys, progress=events.append), {})
        self.assertIsNone(keys[0]['A'])
        self.assertTrue(any(e['outcome'] == 'masked' for e in events))
        self.assertTrue(any(call[:3] == ('auth', 0, 'A') and call[3] == bytes(6) for call in unit.calls))

    def test_real_zero_a_is_accepted_only_after_auth_and_read(self):
        unit = FakeUnit({0: dict(A=bytes(6), B=KB)})
        keys = {0: {'A': None, 'B': KB}}
        self.assertEqual(self.recover(unit, keys), {(0, 'A'): bytes(6)})
        self.assertEqual(keys[0]['A'], bytes(6))

    def test_known_b_visible_a_requires_real_candidate_authentication(self):
        unit = FakeUnit({0: dict(A=KA, B=KB, visible_a=True)})
        keys = {0: {'A': None, 'B': KB}}
        self.assertEqual(self.recover(unit, keys), {(0, 'A'): KA})
        self.assertIn(('auth', 0, 'A', KA), unit.calls)

    def test_known_a_readable_b_is_data_proven_by_two_reads(self):
        unit = FakeUnit({0: dict(A=KA, B=KB, readable_b=True)})
        keys = {0: {'A': KA, 'B': None}}
        events = []
        self.assertEqual(self.recover(unit, keys, progress=events.append), {(0, 'B'): KB})
        self.assertEqual(sum(call == ('read', 0) for call in unit.calls), 2)
        self.assertFalse(any(call[:3] == ('auth', 0, 'B') for call in unit.calls))
        self.assertTrue(any(e['outcome'] == 'readable_data' and e['method'] == 'trailer_data' for e in events))
        self.assertTrue(recovery._readable_b(bytes(6) + bytes.fromhex('FF078069') + KB))

    def test_invalid_access_bits_do_not_prove_readable_b(self):
        unit = FakeUnit({0: dict(A=KA, B=KB, readable_b=True, access=bytes(4))})
        keys = {0: {'A': KA, 'B': None}}
        self.assertEqual(self.recover(unit, keys), {})
        self.assertIsNone(keys[0]['B'])

    def test_nonreadable_b_candidate_is_authenticated(self):
        unit = FakeUnit({0: dict(A=KA, B=KB, visible_b=True)})
        keys = {0: {'A': KA, 'B': None}}
        self.assertEqual(self.recover(unit, keys), {(0, 'B'): KB})
        self.assertIn(('auth', 0, 'B', KB), unit.calls)

    def test_auth_and_read_transients_retry_after_full_reset(self):
        unit = FakeUnit({0: dict(A=KA, B=KB, readable_b=True)})
        unit.failed_auth[(0, 'A')] = 1
        unit.failed_read[0] = 1
        keys = {0: {'A': KA, 'B': None}}
        self.assertEqual(self.recover(unit, keys), {(0, 'B'): KB})
        for index, call in enumerate(unit.calls):
            if call[0] == 'auth':
                self.assertEqual(unit.calls[index-3:index], [('reset',), ('registers',), ('scan',)])

    def test_auth_ack_without_readable_trailer_does_not_prove_key(self):
        unit = FakeUnit({0: dict(A=KA, B=KB, visible_a=True)})
        unit.failed_read[0] = 20
        keys = {0: {'A': None, 'B': KB}}
        self.assertEqual(self.recover(unit, keys), {})
        self.assertIsNone(keys[0]['A'])

    def test_new_readable_data_key_is_reused_then_unlocks_next_trailer(self):
        unit = FakeUnit({0: dict(A=KA, B=KB, readable_b=True),
                         1: dict(A=KB, B=KC, readable_b=True),
                         2: dict(A=KC, B=KC)})
        keys = {0: {'A': KA, 'B': None}, 1: {'A': None, 'B': None},
                2: {'A': None, 'B': None}}
        result = self.recover(unit, keys)
        self.assertEqual(result[(0, 'B')], KB)
        self.assertEqual(result[(1, 'A')], KB)
        self.assertEqual(result[(1, 'B')], KC)
        self.assertEqual(result[(2, 'A')], KC)
        self.assertEqual(result[(2, 'B')], KC)

    def test_uid_change_before_probe_stops_immediately(self):
        unit = FakeUnit({0: dict(A=KA, B=KB)})
        unit.uid = b'WRNG'
        with self.assertRaises(recovery._CardUidChanged):
            self.recover(unit, {0: {'A': None, 'B': KB}})
        self.assertFalse(any(call[0] == 'auth' for call in unit.calls))
        self.assertEqual(unit.scans, 1)

    def test_uid_change_during_independent_proof_stops(self):
        unit = FakeUnit({0: dict(A=KA, B=KB, readable_b=True)})
        unit.change_after = 1
        keys = {0: {'A': KA, 'B': None}}
        with self.assertRaises(recovery._CardUidChanged):
            self.recover(unit, keys)
        self.assertIsNone(keys[0]['B'])

    def test_invalid_inputs_make_no_device_calls(self):
        unit = FakeUnit({})
        for keys, kwargs in [({40: {}}, {}), ({0: {'A': b'x'}}, {}), ({}, {'attempts': 4})]:
            with self.subTest(keys=keys, kwargs=kwargs), self.assertRaises(ValueError):
                self.recover(unit, keys, **kwargs)
        self.assertEqual(unit.calls, [])


if __name__ == '__main__':
    unittest.main()
