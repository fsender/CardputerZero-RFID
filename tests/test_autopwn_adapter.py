"""Verify the UI adapter cannot label partial or mismatching reads complete."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("adapter", ROOT / "main/tools/autopwn/script/rfid_autopwn.py")
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class Exporter:
    @staticmethod
    def _dump_export_bytes(blocks, keys, count):
        # Match the engine's masked-key restoration contract for this fixture.
        out = bytearray()
        for i in range(count):
            data = bytearray(blocks.get(i) or bytes(16))
            if i % 4 == 3:
                if keys[i // 4].get("A") is not None:
                    data[:6] = keys[i // 4]["A"]
                if keys[i // 4].get("B") is not None:
                    data[10:16] = keys[i // 4]["B"]
            out += data
        return bytes(out)


class ResultTest(unittest.TestCase):
    def setUp(self):
        self.flow = adapter.Flow()
        self.blocks = {i: bytes([i] * 16) for i in range(64)}
        self.keys = {s: {"A": bytes.fromhex("A0A1A2A3A4A5"),
                         "B": bytes.fromhex("123456789ABC")} for s in range(16)}

    def read(self, blocks=None, missing=None):
        return 64, blocks if blocks is not None else self.blocks, missing or [], self.keys

    def result(self, reads):
        return adapter.make_result("11223344", reads, self.flow, Exporter)

    def test_complete_requires_two_matching_reads(self):
        self.assertFalse(self.result([self.read()])["complete"])
        result = self.result([self.read(), self.read()])
        self.assertTrue(result["complete"])
        self.assertEqual(len(result["blocks"]), 64)
        self.assertEqual(len(result["keys"]), 32)
        self.assertEqual(result["blocks"][3], "A0A1A2A3A4A5" + "03030303" + "123456789ABC")

    def test_readable_blocks_with_masked_unknown_key_are_partial(self):
        self.keys[0]['A'] = None
        result = self.result([self.read(), self.read()])
        self.assertTrue(result['verified'])
        self.assertFalse(result['complete'])
        self.assertEqual(result['missing_keys'], [{'sector': 0, 'key_b': False}])

    def test_mismatch_is_not_complete(self):
        other = dict(self.blocks)
        other[7] = bytes(16)
        self.assertFalse(self.result([self.read(), self.read(other)])["complete"])

    def test_missing_block_remains_empty(self):
        partial = dict(self.blocks)
        partial[4] = None
        result = self.result([self.read(partial, [4]), self.read(partial, [4])])
        self.assertFalse(result["complete"])
        self.assertEqual(result["blocks"][4], "")
        self.assertEqual(result["missing_blocks"], [4])

    def test_later_collection_failure_is_not_hidden_by_previous_success(self):
        self.keys[14]['A'] = None
        self.flow.firmware_collection = [dict(sector=0, complete=True),
                                         dict(sector=14, complete=False)]
        result = self.result([self.read(), self.read()])
        self.assertFalse(result['complete'])
        self.assertIn('firmware capture 1/2 targets complete', result['reason'])
        self.assertNotIn('RAM', result['reason'])
        self.assertFalse(result['firmware_collection'][1]['complete'])

    def test_progress_adapter_matches_real_dictionary_engine(self):
        import sys
        from unittest.mock import patch
        sys.path.insert(0, str(ROOT / 'main/tools/autopwn/script'))
        import pn532_cli_unit as cli
        class Command:
            device = object()
        with patch.object(cli, 'ProgressBar', adapter.Progress), \
             patch.object(cli, '_try_auth_read_trailer_with_uid', return_value=bytes(6) + bytes([255, 7, 128, 105]) + bytes([1] * 6)):
            keys = cli._discover_sector_keys(Command(), [bytes(6)], 0, 0,
                                             uid=bytes.fromhex('11223344'))
        self.assertEqual(keys[0]['A'], bytes(6))
        self.assertEqual(keys[0]['B'], bytes([1] * 6))

    def test_hardnested_has_no_host_collection_or_fallback(self):
        import argparse
        args = argparse.Namespace(hardnested_source='auto', skip_hardnested=False,
                                  nested_source='auto')
        adapter.configure_recovery(args)
        self.assertEqual(args.hardnested_source, 'native')
        self.assertFalse(args.skip_hardnested)
        self.assertEqual(args.rfid_firmware_attempts, 5)
        self.assertEqual(args.nested_source, 'auto')
        flow = adapter.Flow()
        flow.firmware_collection = [dict(complete=True), dict(complete=False)]
        flow.set('hardnested', 'PARTIAL', 'No solver')
        self.assertEqual(flow.states['hardnested']['reason'],
                         'Firmware capture: 1/2 targets complete; some key slots unresolved')
        self.assertNotIn('RAM', flow.states['hardnested']['reason'])

    def test_engine_collects_firmware_without_running_solver(self):
        import contextlib
        import io
        import sys
        from unittest.mock import Mock, patch
        sys.path.insert(0, str(ROOT / 'main/tools/autopwn/script'))
        import pn532_cli_unit as cli
        import autopwn_dump
        engine = cli.HfMfAutopwn()
        engine._device_com = Mock()
        engine._device_com.get_device_name.return_value = 'PN532Killer'
        engine._device_cmd = Mock()
        uid = bytes.fromhex('11223344')
        profile = dict(uid=uid, sector_count=5, block_count=20)
        keys = {s: {'A': bytes(6), 'B': None} for s in range(5)}
        args = adapter.configure_recovery(engine.args_parser().parse_args(
            ['--skip-nested', '--skip-darkside']))
        flow = adapter.Flow()
        collector = Mock(side_effect=lambda *a, **kw: dict(complete=True, pairs=1500,
            coverage=256, attempts=1, records=[bytes(9)], reason='Firmware complete'))
        native_solver = Mock(return_value=dict(candidates=[], reason='no key found',
            returncode=1, seconds=0, source='on-device', peak_rss_kib=1, parity_xor=0))
        reporter = adapter.UiReporter(io.StringIO())
        adapter.install_firmware_recovery(engine, flow, reporter, collector, native_solver)
        with contextlib.redirect_stdout(io.StringIO()), \
             patch.object(cli, '_build_key_pool', return_value=[bytes(6)]), \
             patch.object(cli, '_card_profile_from_scan', return_value=profile), \
             patch.object(cli, '_discover_sector_keys', return_value=keys), \
             patch.object(engine, '_verify_key', return_value=False), \
             patch.object(adapter, 'recover_opposite_keys', return_value={}), \
             patch.object(engine, '_recover_with_hardnested', wraps=engine._recover_with_hardnested) as recovery, \
             patch.object(cli, '_run_hardnested_solver') as solver, \
             patch.object(cli, '_dump_with_sector_keys', return_value=({i: bytes(16) for i in range(20)}, [])), \
             patch.object(cli, 'ProgressBar', adapter.Progress), \
             patch.object(autopwn_dump, 'render_dump'):
            engine._execute_flow(args, flow)
        recovery.assert_called_once()
        self.assertEqual(collector.call_count, 5)
        self.assertTrue(all(call.kwargs['attempts'] == 5 for call in collector.call_args_list))
        solver.assert_not_called()
        self.assertEqual(native_solver.call_count, 10)  # both parity conventions per slot
        callback = native_solver.call_args.kwargs['progress']
        callback(dict(phase='even filter', seconds=123, current=64, total=128, remaining_s=90))
        self.assertIn('even', reporter.state['detail'])
        self.assertEqual(reporter.state['current'], 64)
        self.assertEqual(reporter.state['total'], 128)
        self.assertEqual(reporter.state['remaining_s'], 90)
        self.assertIn('elapsed_s', reporter.state)
        callback(dict(phase='search', seconds=230, current=0, total=0, remaining_s=0))
        self.assertIn('search', reporter.state['detail'])
        self.assertEqual(reporter.state['total'], 0)
        self.assertEqual(reporter.state['remaining_s'], 0)
        self.assertEqual(flow.states['hardnested']['status'], 'PARTIAL')
        self.assertEqual(flow.states['hardnested']['reason'],
                         'Firmware capture: 5/5 targets complete; some key slots unresolved')

    def test_proven_opposite_key_skips_firmware_collection(self):
        import argparse
        import io
        from unittest.mock import Mock, patch
        from types import SimpleNamespace
        keys = {0: {'A': bytes([1] * 6), 'B': None}}
        key_b = bytes([2] * 6)
        def recover(*args):
            keys[0]['B'] = key_b
            return {(0, 'B'): key_b}
        engine = SimpleNamespace()
        flow = adapter.Flow()
        collector = Mock()
        adapter.install_firmware_recovery(engine, flow, adapter.UiReporter(io.StringIO()), collector)
        with patch.object(adapter, 'recover_opposite_keys', side_effect=recover):
            result = engine._recover_with_hardnested(argparse.Namespace(), bytes.fromhex('11223344'),
                        [(0, 'B')], None, keys)
        self.assertEqual(result, {(0, 'B'): key_b})
        collector.assert_not_called()

    def test_compact_output_hides_raw_keys_and_dump_rows(self):
        import io
        target = io.StringIO()
        sink = adapter.PlainOutput(target)
        sink.write('Sector 00 keys: A=123456789ABC B=123456789ABC\n')
        sink.write('00:' + 'FF' * 16 + '\n')
        sink.write('@LOG Dictionary: 29/32 keys\n')
        sink.write('@MFC {"stage":"verify"}\n')
        self.assertEqual(target.getvalue(), '@LOG Dictionary: 29/32 keys\n@MFC {"stage":"verify"}\n')

    def test_progress_is_throttled_and_log_lines_fit_small_screen(self):
        import io
        target = io.StringIO()
        reporter = adapter.UiReporter(target, clock=lambda: 1.0)
        for count in range(1500):
            reporter.update(stage='hardnested', current=count, total=1500)
        reporter.update(current=1500, force=True)
        reporter.log('X' * 80)
        reporter.log('X' * 80)
        lines = target.getvalue().splitlines()
        self.assertEqual(sum(line.startswith('@MFC ') for line in lines), 2)
        self.assertEqual([line for line in lines if line.startswith('@LOG ')], ['@LOG ' + 'X' * 38])

    def test_device_wrapper_passes_auth_metadata_through_dictionary(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        import pn532_cli_unit as cli
        key = bytes([255]) * 6
        auths = []
        def authenticate(block, role, candidate, uid):
            auths.append((role, candidate))
            return role == cli.MfcKeyType.B and candidate == key
        cmd = SimpleNamespace(hf_14a_scan=lambda: [{'uid': bytes(4)}],
            mf1_auth_one_key_block=authenticate,
            device=SimpleNamespace(send_cmd_sync=lambda *args: None, set_work_mode=Mock()))
        wrapped = adapter.reliable_auth_reader(cli._try_auth_read_trailer_with_uid)
        with patch.object(cli, '_try_auth_read_trailer_with_uid', wrapped), \
             patch.object(cli.time, 'sleep'), patch.object(adapter.time, 'sleep'):
            keys = cli._discover_sector_keys(cmd, [key, bytes([1]) * 6], 0, 0,
                                             uid=bytes(4), print_progress=False)
        self.assertEqual(keys[0]['B'], key)
        self.assertEqual([candidate for role, candidate in auths if role == cli.MfcKeyType.B], [key, key])

    def test_device_wrapper_retains_known_key_retry_and_metadata(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        key = bytes([255]) * 6
        calls = []
        def read(cmd, block, candidate, role, uid, *, auth_result):
            calls.append(candidate)
            auth_result['authenticated'] = len(calls) == 2
            return bytes(16) if len(calls) == 2 else None
        cmd = SimpleNamespace(device=SimpleNamespace(set_work_mode=Mock()))
        metadata = {}
        with patch.object(adapter.time, 'sleep'):
            data = adapter.reliable_auth_reader(read)(cmd, 3, key, 'B', bytes(4), auth_result=metadata)
        self.assertEqual(data, bytes(16))
        self.assertTrue(metadata['authenticated'])
        cmd.device.set_work_mode.assert_called_once()

    def test_hardnested_log_reports_transitions_and_throttled_heartbeat(self):
        import io
        target = io.StringIO()
        now = [0.0]
        reporter = adapter.UiReporter(target, clock=lambda: now[0])
        activity = adapter.HardnestedActivity(reporter, 'S14 A')
        activity.update('tables', seconds=0)
        now[0] = 2
        activity.update('tables', seconds=2)
        now[0] = 15
        activity.update('tables', seconds=15)
        now[0] = 16
        activity.update('even filter', current=64, total=128, seconds=100, remaining_s=90)
        lines = target.getvalue().splitlines()
        self.assertEqual(lines, ['@LOG S14 A load tables 0s', '@LOG S14 A load tables 15s',
                                 '@LOG S14 A even 64/128 ETA 1m30s'])
        self.assertTrue(all(len(line[5:]) <= 38 for line in lines))
        # Only predefined phase labels may enter the UI log.
        now[0] = 17
        activity.update('Key found: 0123456789AB', seconds=101)
        self.assertNotIn('0123456789AB', target.getvalue())

    def test_blocks_stream_before_the_next_read_and_restore_trailer_keys(self):
        import io
        from types import SimpleNamespace
        from unittest.mock import patch
        import pn532_cli_unit as cli
        output = io.StringIO()
        reporter = adapter.UiReporter(output)
        keys = {0: {'A': bytes([1]) * 6, 'B': bytes([2]) * 6}}
        raw = bytes(range(16))
        def read(cmd, block, key, role, uid):
            rows = output.getvalue().splitlines()
            self.assertEqual(len(rows), block, 'Rows were buffered until the read finished')
            return raw
        with patch.object(cli, '_try_auth_read_trailer_with_uid', side_effect=read):
            blocks, missing = cli._dump_with_sector_keys(
                SimpleNamespace(), bytes(4), 4, keys, [], verbose=False,
                block_cb=lambda block, data: adapter.report_dump_block(reporter, block, data, keys))
        self.assertFalse(missing)
        rows = output.getvalue().splitlines()
        self.assertEqual(rows[0], '@LOG 00:' + raw.hex().upper())
        expected = keys[0]['A'] + raw[6:10] + keys[0]['B']
        self.assertEqual(rows[3], '@LOG 03:' + expected.hex().upper())
        self.assertEqual(blocks[3], raw, 'Display restoration modified verification input')
        self.assertTrue(all(len(row[5:]) <= 38 for row in rows))

    def test_streamed_missing_block_remains_explicit(self):
        import io
        output = io.StringIO()
        adapter.report_dump_block(adapter.UiReporter(output), 255, None, {})
        self.assertEqual(output.getvalue(), '@LOG 255:<UNREADABLE>\n')

    def test_stage_failure_reason_is_preserved(self):
        self.flow.states["scan"] = {"status": "FAIL", "reason": "Card removed"}
        self.assertEqual(self.result([])["reason"], "Card removed")

    def test_progress_reports_key_slot_grid_and_method_detail(self):
        import io
        import json
        target = io.StringIO()
        reporter = adapter.UiReporter(target, clock=lambda: 0.0)
        adapter.REPORTER = reporter  # Progress reports through the module global.
        self.addCleanup(setattr, adapter, 'REPORTER', None)
        reporter.update(stage='scan', keys_total=32, keys=[0] * 32, force=True)
        bar = adapter.Progress(32, prefix='Dictionary')
        bar.set(1)
        bar.detail('sector 00 KeyA try 1/45 A0A1A2A3A4A5')
        reporter.update(force=True)
        emitted = [json.loads(line[5:]) for line in target.getvalue().splitlines() if line.startswith('@MFC ')]
        last = emitted[-1]
        self.assertEqual(last['stage'], 'dictionary')
        self.assertEqual(last['method'], 'Dictionary')
        self.assertEqual(last['sector'], 0)
        self.assertEqual(last['keys'][0], 2)      # sector 0 Key A in progress
        self.assertEqual(last['keys'][1], 0)      # sector 0 Key B still unknown
        self.assertEqual(last['candidate_key'], 'A0A1A2A3A4A5')
        bar.key_status({0: {'A': bytes(6), 'B': None}})
        self.assertEqual(reporter.state['keys'], (1, 0))
        bar.detail('sector 00 KeyB try 2/45 112233445566')
        self.assertEqual(reporter.state['keys'], (1, 2))
        reporter.update(stage='hardnested', force=True)
        self.assertEqual(reporter.state['candidate_key'], '')
        self.assertIn('remaining_s', last)

    def test_new_capture_resets_eta_from_previous_target(self):
        import io
        now = [0.0]
        reporter = adapter.UiReporter(io.StringIO(), clock=lambda: now[0])
        reporter.update(stage='hardnested', current=0, total=1500)
        now[0] = 10.0
        reporter.update(current=750, total=1500)
        self.assertEqual(reporter.state['remaining_s'], 10)
        reporter.update(current=0, total=0, remaining_s=0)
        now[0] = 1000.0
        reporter.update(current=0, total=1500)
        now[0] = 1010.0
        reporter.update(current=750, total=1500)
        self.assertEqual(reporter.state['remaining_s'], 10)
        reporter.update(current=1500, total=1500)
        self.assertEqual(reporter.state['remaining_s'], 0)

    def test_emit_key_status_paints_known_credentials(self):
        import io
        import json
        target = io.StringIO()
        reporter = adapter.UiReporter(target, clock=lambda: 0.0)
        adapter.REPORTER = reporter
        self.addCleanup(setattr, adapter, 'REPORTER', None)
        adapter.emit_key_status({0: {'A': bytes(6), 'B': None}, 1: {'A': None, 'B': bytes(6)}}, 2)
        reporter.update(stage='hardnested', force=True)
        lines = [json.loads(line[5:]) for line in target.getvalue().splitlines() if line.startswith('@MFC ')]
        keys = lines[-1]['keys']
        self.assertEqual(keys[0], 1)  # S0 A known
        self.assertEqual(keys[1], 0)  # S0 B unknown
        self.assertEqual(keys[2], 0)  # S1 A unknown
        self.assertEqual(keys[3], 1)  # S1 B known


if __name__ == "__main__":
    unittest.main()
