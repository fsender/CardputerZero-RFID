"""Small fake-process contract checks, never run a cryptographic solver."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'main/tools/autopwn/script/rfid_native_solver.py'
spec = importlib.util.spec_from_file_location('native_solver', SOURCE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class NativeSolverTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.executable = self.root / 'fake-solver'
        for name, value in (('_available_memory_kib', 128*1024), ('_process_rss_kib', 1000)):
            mocked = patch.object(module, name, return_value=value)
            mocked.start(); self.addCleanup(mocked.stop)
        limits = patch.object(module.resource, 'setrlimit')
        limits.start(); self.addCleanup(limits.stop)

    def solve(self, text, **kwargs):
        self.executable.write_text('#!/bin/sh\n' + text)
        self.executable.chmod(0o700)
        return module.solve_firmware_records(bytes.fromhex('11223344'), 3, 'A',
                [bytes(9)], self.executable, self.root, **kwargs)

    def assert_clean(self):
        self.assertEqual(list(self.root.glob('solve-*')), [])

    def test_candidate_is_returned_for_later_authentication_and_tempfiles_removed(self):
        result = self.solve("printf 'Key found: 0123456789ab\\n'\n")
        self.assertEqual(result['candidates'], ['0123456789AB'])
        self.assertEqual(result['source'], 'on-device')
        self.assertEqual(result['returncode'], 0)
        self.assert_clean()

    def test_child_receives_bounded_ram_and_writeback_settings(self):
        result = self.solve('''test "$RFID_HARDNESTED_RAM_MIB" = 72 || exit 21
 test "$RFID_HARDNESTED_RAM_TILES" = 1 || exit 22
 test "$RFID_HARDNESTED_WRITEBACK_MIB" = 32 || exit 23
 test "$RFID_HARDNESTED_THREADS" = 1 || exit 24
 printf 'Key found: 0123456789ab\\n'
''')
        self.assertEqual(result['returncode'], 0)
        self.assertEqual(result['candidates'], ['0123456789AB'])
        self.assert_clean()

    def test_non_key_hex_does_not_become_a_candidate(self):
        result = self.solve("printf 'input 0123456789ab\\nKey not found.\\n'\nexit 1\n")
        self.assertEqual(result['candidates'], [])
        self.assertIn('exited 1', result['reason'])
        self.assert_clean()

    def test_memory_pressure_stops_process(self):
        with patch.object(module, '_available_memory_kib', return_value=1024):
            result = self.solve('while :; do :; done\n')
        self.assertEqual(result['candidates'], [])
        self.assertIn('memory pressure', result['reason'])
        self.assertLess(result['returncode'], 0)
        self.assert_clean()

    def test_deadline_stops_process(self):
        result = self.solve('while :; do :; done\n', timeout=0)
        self.assertIn('deadline', result['reason'])
        self.assertLess(result['returncode'], 0)
        self.assert_clean()

    def test_callback_error_still_reaps_child_and_cleans_files(self):
        def fail(_event):
            raise RuntimeError('cancelled by caller')
        with self.assertRaisesRegex(RuntimeError, 'cancelled by caller'):
            self.solve('while :; do :; done\n', progress=fail)
        self.assert_clean()

    def test_phase_uses_latest_known_marker_without_leaking_raw_output(self):
        text = ('@SOLVER init bitflip tables\n'
                '@SOLVER loaded 2800 nonces; applying sum constraints\n'
                '@SOLVER tiled constraints even\nKey found: 0123456789AB\n')
        self.assertEqual(module._solver_phase(text), 'even filter')
        self.assertEqual(module._solver_phase(text + '@SOLVER tiled constraints odd\n'), 'odd filter')
        self.assertEqual(module._solver_phase('unrecognized output'), 'starting')

    def test_tile_counts_and_search_replace_stale_filter_status(self):
        text = '@SOLVER progress even 64/128\n'
        self.assertEqual(module._solver_status(text), dict(phase='even filter', current=64, total=128))
        self.assertEqual(module._solver_status(text + '@SOLVER progress odd 0/128\n'),
                         dict(phase='odd filter', current=0, total=128))
        for marker in ('@SOLVER phase search\n', '[=] 679 | 3111 | Offline capture reduced | 66120600 | 6s\n'):
            self.assertEqual(module._solver_status(text + marker), dict(phase='search', current=0, total=0))
        self.assertEqual(module._solver_status(text + '@SOLVER progress even 999/128\n')['current'], 64)

    def test_phase_eta_uses_only_measured_tiles_and_resets_for_next_phase(self):
        estimate = module._PhaseEstimate()
        def status(phase, current):
            return dict(phase=phase, current=current, total=128)
        self.assertEqual(estimate.update(status('even filter', 0), 40), 0)
        self.assertEqual(estimate.update(status('even filter', 32), 100), 180)
        self.assertEqual(estimate.update(status('even filter', 64), 160), 120)
        self.assertEqual(estimate.update(status('odd filter', 0), 300), 0)
        self.assertEqual(estimate.update(status('odd filter', 64), 330), 30)
        self.assertEqual(estimate.update(dict(phase='search', current=0, total=0), 360), 0)

    def test_partial_firmware_record_is_rejected(self):
        with self.assertRaises(ValueError):
            module.solve_firmware_records(bytes(4), 3, 'A', [bytes(8)], self.executable, self.root)
        self.assert_clean()


if __name__ == '__main__':
    unittest.main()
