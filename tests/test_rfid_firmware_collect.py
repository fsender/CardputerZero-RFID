"""Firmware wrapper tests: fake reader only; never open a physical device."""
import importlib.util
from pathlib import Path
import sys
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "main/tools/autopwn/script"
sys.path.insert(0, str(SCRIPT))
spec = importlib.util.spec_from_file_location("rfid_firmware_collect", SCRIPT / "rfid_firmware_collect.py")
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

UID = bytes.fromhex("11223344")
SEED = (4, "A", bytes.fromhex("FFFFFFFFFFFF"))


def record(number, first=None, second=None):
    return (bytes([number % 256 if first is None else first])
            + number.to_bytes(3, "big")
            + bytes([(number + 1) % 256 if second is None else second])
            + number.to_bytes(3, "big") + b"\x00")


def response(records, error=None, uid=UID, block=4, role=0):
    return uid, block, role, records, error


class FakeUnit:
    def __init__(self, batches, scans=None, verified=True):
        self.cmd = self
        self.batches = iter(batches)
        self.scans = iter(scans) if scans is not None else None
        self.verified = verified
        self.calls = []
        self.requests = []
        from types import SimpleNamespace
        self.device = SimpleNamespace(wait_response_map={})
        self._verify_recovery_candidate = None

    def reset_workmode(self):
        self.calls.append("reset")

    def hf_14a_scan(self):
        self.calls.append("scan")
        result = [{"uid": UID}] if self.scans is None else next(self.scans)
        if isinstance(result, Exception):
            raise result
        return result

    def _verify_key(self, uid, block, role, key):
        assert (uid, key) == (UID, SEED[2])
        assert block == 4
        self.calls.append("auth")
        assert int(role) == 0x60
        return self.verified

    def mf1_auth_one_key_block(self, block, role, key, uid):
        assert (uid, key) == (UID, SEED[2])
        self.calls.append("preflight")
        assert block % 4 == 3
        return False

    def mf1_hardnested_collect_killer(self, **kwargs):
        self.calls.append("firmware")
        self.requests.append(kwargs)
        batch = next(self.batches)
        if isinstance(batch, Exception):
            raise batch
        return batch

    def __getattr__(self, name):
        # Any accidental host/solver/fallback call fails the test immediately.
        raise AssertionError("unexpected API access: " + name)


class FirmwareCollectionTest(unittest.TestCase):
    def setUp(self):
        from unittest.mock import patch
        sleeper = patch.object(collector.time, "sleep")
        self.sleep = sleeper.start()
        self.addCleanup(sleeper.stop)

    def collect(self, unit, **kwargs):
        return collector.collect_firmware(unit, UID, SEED, 2, "B", **kwargs)

    def test_1499_partial_is_merged_and_topped_up(self):
        first = [record(i) for i in range(1499)]
        unit = FakeUnit([response(first, "timeout"), response([first[0], record(1499)])])
        result = self.collect(unit)
        self.assertTrue(result["complete"])
        self.assertEqual((result["pairs"], result["coverage"], result["attempts"]), (1500, 256, 2))
        self.assertEqual([r["nonce_count"] for r in unit.requests], [1501, 257])
        self.assertEqual(unit.calls, ["reset", "scan", "auth", "reset", "scan", "preflight", "firmware", "reset", "scan"] * 2)
        self.assertEqual(unit.requests[0]["target_block"], 11)
        self.assertEqual(int(unit.requests[0]["target_key_type"]), 0x61)
        self.assertTrue(callable(unit.requests[0]["progress_cb"]))

    def test_first_failure_retries_successfully(self):
        unit = FakeUnit([RuntimeError("transport timeout"), response([record(i) for i in range(1500)])])
        result = self.collect(unit)
        self.assertTrue(result["complete"])
        self.assertEqual(result["attempts"], 2)
        self.assertIn("transport timeout", result["errors"][0]["reason"])

    def test_fifth_firmware_attempt_recovers_after_four_failures(self):
        unit = FakeUnit([RuntimeError('firmware transient')] * 4 +
                        [response([record(i) for i in range(1500)])])
        result = self.collect(unit, attempts=5)
        self.assertTrue(result['complete'])
        self.assertEqual(result['attempts'], 5)
        self.assertEqual(len(unit.requests), 5)
        self.assertEqual(len(result['errors']), 4)

    def test_clean_complete_postcheck_failure_uses_remaining_attempts(self):
        unit = FakeUnit([
            response([record(i) for i in range(1500)]),
            response([record(i + 2000) for i in range(1500)])], scans=[
                [{'uid': UID}], [{'uid': UID}], [], [], [],
                [{'uid': UID}], [{'uid': UID}], [{'uid': UID}]])
        result = self.collect(unit, attempts=5)
        self.assertTrue(result['complete'])
        self.assertEqual(result['attempts'], 2)
        self.assertEqual(result['pairs'], 1500)
        self.assertEqual(result['records'][0], record(2000))
        self.assertEqual(len(unit.requests), 2)
        self.assertIn('selection failed after 3 resets', result['errors'][0]['reason'])

    def test_scan_transients_reset_and_restore_before_each_retry(self):
        unit = FakeUnit([], scans=[[], RuntimeError('reader busy'), [{'uid': UID}]])
        unit.device.send_cmd_sync = lambda *_: unit.calls.append('registers')
        collector._reset_and_select(unit, UID)
        self.assertEqual(unit.calls, ['reset', 'registers', 'scan'] * 3)
        self.assertEqual(self.sleep.call_count, 3)

    def test_scan_retries_are_bounded_at_three(self):
        unit = FakeUnit([], scans=[None, [], RuntimeError('reader busy'), [{'uid': UID}]])
        with self.assertRaisesRegex(ValueError, 'selection failed after 3 resets'):
            collector._reset_and_select(unit, UID)
        self.assertEqual(unit.calls, ['reset', 'scan'] * 3)

    def test_different_full_uid_stops_without_another_selection(self):
        unit = FakeUnit([], scans=[[{'uid': b'WRNG'}], [{'uid': UID}]])
        result = self.collect(unit, attempts=5)
        self.assertFalse(result['complete'])
        self.assertEqual(result['attempts'], 1)
        self.assertEqual(unit.calls, ['reset', 'scan'])
        self.assertEqual(unit.requests, [])
        self.assertEqual(result['reason'], 'card UID changed during firmware collection')

    def test_same_unit_switches_sectors_and_retries_later_target(self):
        class StatefulUnit(FakeUnit):
            def __init__(self):
                super().__init__([
                    response([record(i) for i in range(1500)]),
                    RuntimeError('later sector transient failure'),
                    response([record(i + 2000) for i in range(1500)]),
                    response([record(i + 4000) for i in range(1500)])])
                self.state = 'idle'
                self.target = None

            def reset_workmode(self):
                super().reset_workmode()
                self.state = 'reset'

            def hf_14a_scan(self):
                assert self.state == 'reset'
                tags = super().hf_14a_scan()
                self.state = 'selected'
                return tags

            def _verify_key(self, uid, block, role, key):
                assert self.state == 'selected'
                accepted = super()._verify_key(uid, block, role, key)
                self.state = 'seed-authenticated'
                return accepted

            def mf1_auth_one_key_block(self, block, role, key, uid):
                # A direct preflight requires a fresh reset/select after seed auth.
                assert self.state == 'selected'
                self.target = (block, int(role))
                self.state = 'preflight-rejected'
                return super().mf1_auth_one_key_block(block, role, key, uid)

            def mf1_hardnested_collect_killer(self, **kwargs):
                assert self.state in ('preflight-rejected', 'streaming')
                assert self.target == (kwargs['target_block'], int(kwargs['target_key_type']))
                self.state = 'streaming'
                return super().mf1_hardnested_collect_killer(**kwargs)

        unit = StatefulUnit()
        results = [collector.collect_firmware(unit, UID, SEED, sector, role, attempts=5)
                   for sector, role in ((0, 'A'), (14, 'A'), (14, 'B'))]
        self.assertTrue(all(result['complete'] for result in results))
        self.assertEqual([result['attempts'] for result in results], [1, 2, 1])
        self.assertIn('later sector transient', results[1]['errors'][0]['reason'])
        self.assertEqual([(request['target_block'], int(request['target_key_type']))
                          for request in unit.requests],
                         [(3, 0x60), (59, 0x60), (59, 0x60), (59, 0x61)])
        self.assertEqual(unit.state, 'selected')

    def test_wrong_selected_uid_cannot_commit_batch(self):
        unit = FakeUnit([response([record(i) for i in range(1500)])], scans=[
            [{"uid": UID}], [{"uid": UID}], [{"uid": b"WRNG"}]])
        result = self.collect(unit, attempts=1)
        self.assertFalse(result["complete"])
        self.assertEqual(result["pairs"], 0)
        self.assertIn("UID changed", result["reason"])

    def test_postcheck_rollback_does_not_skip_remaining_retries(self):
        batches = [response([record(i) for i in range(1500)], 'timeout'),
                   response([record(i+2000) for i in range(1500)])]
        unit = FakeUnit(batches, scans=[[{'uid': UID}], [{'uid': UID}], [], [], [],
                                      [{'uid': UID}], [{'uid': UID}], [{'uid': UID}]])
        result = self.collect(unit)
        self.assertTrue(result['complete'])
        self.assertEqual(result['attempts'], 2)
        self.assertEqual(result['pairs'], 1500)
        self.assertEqual(result['records'][0], record(2000))

    def test_wrong_uid_before_collection_never_calls_firmware(self):
        unit = FakeUnit([], scans=[[{"uid": b"WRNG"}]] * 6)
        result = self.collect(unit)
        self.assertEqual(result["pairs"], 0)
        self.assertEqual(unit.requests, [])

    def test_wrong_headers_are_rejected_without_mixing(self):
        for change in (dict(uid=b"WRNG"), dict(block=5), dict(role=1)):
            with self.subTest(change=change):
                unit = FakeUnit([response([record(9999)], **change),
                                 response([record(i) for i in range(1500)])])
                result = self.collect(unit)
                self.assertTrue(result["complete"])
                self.assertEqual(result["pairs"], 1500)
                self.assertNotIn(record(9999), result["records"])
                self.assertEqual(result["attempts"], 2)

    def test_progress_is_bounded_and_monotonic(self):
        events = []
        unit = FakeUnit([response([record(i) for i in range(1499)]), response([record(1499)])])
        self.collect(unit, progress=events.append)
        self.assertEqual(events[-1]["kind"], "result")
        self.assertEqual(events[-1]["reason"], "complete")
        self.assertEqual([e["pairs"] for e in events], sorted(e["pairs"] for e in events))
        for event in events:
            self.assertLessEqual(event["attempt"], event["max_attempts"])
            self.assertLessEqual(event["coverage"], 256)
            self.assertEqual(event["target_pairs"], 1500)
            self.assertLessEqual(event["pairs"], 1500)

    def test_vendor_progress_is_provisional_until_postcheck(self):
        events = []
        unit = FakeUnit([response([record(i) for i in range(1500)])])
        firmware = unit.mf1_hardnested_collect_killer

        def stream(**kwargs):
            for done in (1, 1499, 1500, 99999):
                kwargs["progress_cb"](done, 1501)
            return firmware(**kwargs)

        unit.mf1_hardnested_collect_killer = stream
        result = self.collect(unit, progress=events.append)
        pending = [event for event in events if event.get("stage") == "collecting"]
        self.assertEqual([e["pairs"] for e in pending], [1, 1499, 1499, 1499])
        self.assertTrue(all(e["verified_pairs"] == 0 for e in pending))
        self.assertEqual(events[-1]["verified_pairs"], 1500)
        self.assertTrue(result["complete"])
        import json
        json.dumps({key: value for key, value in result.items() if key != "records"})
        self.assertEqual(result["uid"], "11223344")

    def test_callback_exception_propagates_after_cleanup(self):
        unit = FakeUnit([])

        def stream(**kwargs):
            kwargs["progress_cb"](1, 1501)

        def progress(event):
            if event["provisional"]:
                raise RuntimeError("callback failed")

        unit.mf1_hardnested_collect_killer = stream
        with self.assertRaisesRegex(RuntimeError, "callback failed"):
            self.collect(unit, progress=progress)
        self.assertEqual(unit.calls[-2:], ["reset", "scan"])

    def test_three_failures_stop(self):
        unit = FakeUnit([RuntimeError("timeout")] * 3)
        result = self.collect(unit)
        self.assertFalse(result["complete"])
        self.assertEqual(result["attempts"], 3)
        self.assertEqual(len(unit.requests), 3)
        self.assertEqual(len(result["errors"]), 3)
        self.assertIn("attempt limit", result["reason"])

    def test_malformed_batch_is_atomic(self):
        for batch in (None, (), response(b"raw"), response([record(1), b"bad"]),
                      response(["123456789"])):
            with self.subTest(batch=batch):
                result = self.collect(FakeUnit([batch]), attempts=1)
                self.assertFalse(result["complete"])
                self.assertEqual(result["pairs"], 0)
                self.assertIn("format" if batch in (None, ()) else "record", result["reason"])

    def test_pair_count_alone_is_not_complete_and_coverage_topup_is_retained(self):
        pairs = [record(i, first=0, second=1) for i in range(1500)]
        unit = FakeUnit([response(pairs), response([record(i + 1500) for i in range(256)])])
        result = self.collect(unit)
        self.assertTrue(result["complete"])
        self.assertEqual(result["coverage"], 256)
        self.assertEqual(result["pairs"], 1756)
        self.assertEqual(unit.requests[1]["nonce_count"], 257)

    def test_duplicate_pairs_do_not_fake_completion(self):
        unit = FakeUnit([response([record(0)] * 1500)] * 3)
        result = self.collect(unit)
        self.assertFalse(result["complete"])
        self.assertEqual((result["pairs"], result["coverage"]), (1, 2))

    def test_bad_seed_auth_never_calls_firmware(self):
        unit = FakeUnit([], verified=False)
        result = self.collect(unit)
        self.assertFalse(result["complete"])
        self.assertEqual(unit.requests, [])
        self.assertIn("authentication failed", result["reason"])

    def test_invalid_inputs_fail_without_device_calls(self):
        unit = FakeUnit([])
        for changes in (dict(uid=b""), dict(seed=(4, "A", b"bad")), dict(sector=40),
                        dict(key_type="C"), dict(attempts=0), dict(pair_count=0)):
            args = dict(unit=unit, uid=UID, seed=SEED, sector=2, key_type="B")
            args.update(changes)
            with self.assertRaises(ValueError):
                collector.collect_firmware(**args)
        self.assertEqual(unit.calls, [])

    def test_real_unit_device_reset_and_seven_byte_uid(self):
        from types import SimpleNamespace
        long_uid = b"\x04\x05\x06" + UID
        calls = []

        def verify(uid, block, role, key):
            self.assertEqual((uid, key), (long_uid, SEED[2]))
            if block == 4:
                self.assertEqual(int(role), 0x61)
                calls.append("auth")
                return True
            self.fail('Target preflight must use the direct command API')

        def preflight(block, role, key, uid):
            self.assertEqual((block, int(role), key, uid), (159, 0x60, SEED[2], long_uid))
            calls.append("preflight")
            return False

        def firmware(**kwargs):
            self.assertEqual(kwargs["target_block"], 159)
            self.assertEqual(int(kwargs["known_key_type"]), 0x61)
            calls.append("firmware")
            return response([record(i) for i in range(1500)], role=1)

        unit = SimpleNamespace(
            device_com=SimpleNamespace(set_work_mode=lambda: calls.append("reset")),
            cmd=SimpleNamespace(hf_14a_scan=lambda: [{"uid": long_uid}],
                                mf1_auth_one_key_block=preflight,
                                mf1_hardnested_collect_killer=firmware),
            _verify_key=verify)
        result = collector.collect_firmware(unit, long_uid, (4, "B", SEED[2]), 33, "A")
        self.assertTrue(result["complete"])
        self.assertEqual(calls, ["reset", "auth", "reset", "preflight", "firmware", "reset"])

    def test_target_blocks_are_sector_trailers(self):
        for sector, trailer in ((0, 3), (14, 59), (31, 127), (32, 143), (39, 255)):
            with self.subTest(sector=sector):
                unit = FakeUnit([response([])])
                result = collector.collect_firmware(unit, UID, SEED, sector, "B", attempts=1)
                self.assertEqual(unit.requests[0]["target_block"], trailer)
                self.assertEqual(result["target_block"], trailer)

    def test_probe_request_cannot_overflow_vendor_limit(self):
        unit = FakeUnit([response([])])
        result = self.collect(unit, pair_count=100000, attempts=1)
        self.assertFalse(result["complete"])
        self.assertEqual(unit.requests[0]["nonce_count"], 32767)

    def test_stream_callback_removed_before_reset_on_success_and_exception(self):
        command = collector.Pn532KillerCommand.ReadUserDefData
        for batch in (response([record(i) for i in range(1500)]), RuntimeError("timeout")):
            with self.subTest(batch_type=type(batch).__name__):
                unit = FakeUnit([batch])
                original_firmware = unit.mf1_hardnested_collect_killer
                original_reset = unit.reset_workmode
                unrelated_callback = object()
                unit.device.wait_response_map[0x99] = unrelated_callback

                def firmware(**kwargs):
                    unit.device.wait_response_map[command] = {"callback": object()}
                    return original_firmware(**kwargs)

                def reset():
                    self.assertNotIn(command, unit.device.wait_response_map)
                    original_reset()

                unit.mf1_hardnested_collect_killer = firmware
                unit.reset_workmode = reset
                self.collect(unit, attempts=1)
                self.assertNotIn(command, unit.device.wait_response_map)
                self.assertIs(unit.device.wait_response_map[0x99], unrelated_callback)

    def test_real_transport_workers_stop_before_reopen_and_reset(self):
        from types import SimpleNamespace
        for stuck in (False, True):
            with self.subTest(stuck=stuck):
                order = []
                unit = FakeUnit([response([record(i) for i in range(1500)])])

                class Worker:
                    alive = True

                    def join(self, timeout):
                        order.append("join")
                        self.alive = stuck

                    def is_alive(self):
                        return self.alive

                worker = Worker()
                pending = {collector.Pn532KillerCommand.ReadUserDefData: object()}

                def close():
                    order.append("close")

                def reopen(port):
                    self.assertFalse(worker.is_alive())
                    self.assertEqual(port, "serial:/fake")
                    order.append("open")
                    pending.clear()

                unit.device = SimpleNamespace(close=close, open=reopen,
                                              port_string="serial:/fake", _workers=[worker],
                                              wait_response_map=pending)
                original_reset = unit.reset_workmode

                def reset():
                    order.append("reset")
                    original_reset()

                unit.reset_workmode = reset
                result = self.collect(unit)
                if stuck:
                    self.assertFalse(result["complete"])
                    self.assertTrue(result["fatal_transport"])
                    self.assertEqual(result["attempts"], 1)
                    self.assertEqual(order, ["reset", "reset", "close", "join"])
                    self.assertIn(collector.Pn532KillerCommand.ReadUserDefData, pending)
                else:
                    self.assertTrue(result["complete"])
                    self.assertEqual(order, ["reset", "reset", "close", "join", "open", "reset"])

    def test_reset_settles_and_seed_prefers_recovery_verifier(self):
        unit = FakeUnit([response([record(i) for i in range(1500)])], verified=False)
        verified = []

        def recovery_verify(*args):
            verified.append(args)
            return True

        unit._verify_recovery_candidate = recovery_verify
        result = self.collect(unit)
        self.assertTrue(result["complete"])
        self.assertEqual(len(verified), 1)
        self.assertEqual(self.sleep.call_count, 4)
        self.assertEqual(self.sleep.call_args_list[2].args, (0.02,))
        self.sleep.assert_called_with(0.5)

    def test_preflight_rejected_or_accepted_goes_directly_to_firmware(self):
        for accepted in (False, True):
            with self.subTest(accepted=accepted):
                unit = FakeUnit([response([record(i) for i in range(1500)])])
                original_preflight = unit.mf1_auth_one_key_block

                def preflight(block, role, key, uid):
                    original_preflight(block, role, key, uid)
                    return accepted

                unit.mf1_auth_one_key_block = preflight
                events = []
                result = self.collect(unit, progress=events.append)
                self.assertTrue(result["complete"])
                self.assertEqual(unit.calls, ["reset", "scan", "auth", "reset", "scan", "preflight", "firmware", "reset", "scan"])
                self.assertEqual(result["preflight_outcomes"], [{"attempt": 1, "accepted": accepted}])
                self.assertEqual([event["preflight_accepted"] for event in events
                                  if event.get("stage") == "preflight"], [accepted])

    def test_header_accepts_both_role_encodings(self):
        for role in (0, 0x60):
            with self.subTest(role=role):
                unit = FakeUnit([response([record(i) for i in range(1500)], role=role)])
                self.assertTrue(self.collect(unit)["complete"])

    def test_successful_partial_topup_keeps_same_session(self):
        unit = FakeUnit([response([record(i) for i in range(1486)]),
                         response([record(i) for i in range(1486, 1500)])])
        result = self.collect(unit)
        self.assertTrue(result["complete"])
        self.assertEqual(result["pairs"], 1500)
        self.assertEqual(unit.calls, ["reset", "scan", "auth", "reset", "scan", "preflight",
                                      "firmware", "firmware", "reset", "scan"])
        self.assertEqual(len(result["preflight_outcomes"]), 1)

    def test_changed_uid_after_continuous_topup_rolls_back_whole_session(self):
        unit = FakeUnit([response([record(i) for i in range(1486)]),
                         response([record(i) for i in range(1486, 1500)])],
                        scans=[[{"uid": UID}], [{"uid": UID}], [{"uid": b"WRNG"}]])
        result = self.collect(unit)
        self.assertFalse(result["complete"])
        self.assertEqual((result["pairs"], result["coverage"]), (0, 0))
        self.assertIn("UID changed", result["reason"])

    def test_reset_restores_normal_ciu_registers_before_scan(self):
        unit = FakeUnit([response([record(i) for i in range(1500)])])

        def send(command, payload):
            self.assertEqual(command, collector.Command.WriteRegister)
            self.assertEqual(payload.hex(), "630280630380630d00633d00631100")
            unit.calls.append("registers")

        unit.device.send_cmd_sync = send
        self.assertTrue(self.collect(unit)["complete"])
        self.assertEqual(unit.calls, ["reset", "registers", "scan", "auth", "reset", "registers", "scan", "preflight",
                                      "firmware", "reset", "registers", "scan"])

    def test_continuous_receive_deadline_retries_instead_of_callback_failure(self):
        from unittest.mock import patch
        unit = FakeUnit([response([record(i) for i in range(1500)])])
        original = unit.mf1_hardnested_collect_killer
        first = True

        def firmware(**kwargs):
            nonlocal first
            if first:
                first = False
                unit.calls.append("firmware")
                kwargs["progress_cb"](1, 1501)
            return original(**kwargs)

        unit.mf1_hardnested_collect_killer = firmware
        with patch.object(collector.time, "monotonic", side_effect=[0, 181, 182]):
            result = self.collect(unit)
        self.assertTrue(result["complete"])
        self.assertEqual(result["attempts"], 2)
        self.assertIn("180 second", result["errors"][0]["reason"])

    def test_no_header_firmware_error_keeps_actual_reason(self):
        result = self.collect(FakeUnit([response([], "firmware reported error", uid=None)]), attempts=1)
        self.assertIn("firmware reported error", result["reason"])
        self.assertNotIn("UID mismatch", result["reason"])

    def test_only_firmware_api_and_no_solver_or_host_access(self):
        unit = FakeUnit([response([record(i) for i in range(1500)])])
        result = self.collect(unit)
        self.assertTrue(result["complete"])
        self.assertEqual(set(unit.calls), {"reset", "scan", "auth", "reset", "scan", "preflight", "firmware"})
        self.assertEqual(result["source"], "firmware")


if __name__ == "__main__":
    unittest.main()
