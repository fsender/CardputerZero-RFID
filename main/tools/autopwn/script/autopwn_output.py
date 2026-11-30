"""Compact console view with an unchanged detailed transcript on disk."""
import re
import shutil
import time


class CompactOutput:
    autopwn_compact = True

    def __init__(self, console, transcript):
        self.console = console
        self.transcript = transcript
        self.pending = ''
        self.last_progress = 0.
        self.progress_active = False

    @staticmethod
    def _is_progress(plain):
        return bool(re.search(r'\d+/\d+.*(?:%|rec/s|ETA|eta=)', plain))

    def end_progress(self):
        """Close the live row before a stage writes directly to the console."""
        if self.pending and self._is_progress(self.pending):
            self._line(self.pending, force=True)
            self.pending = ''
        if self.progress_active:
            self.console.write('\n')
            self.console.flush()
            self.progress_active = False

    def _line(self, line, force=False):
        plain = re.sub(r'\x1b\[[0-9;]*m', '', line).strip()
        if not plain:
            return
        if self._is_progress(plain):
            now = time.monotonic()
            if force or now - self.last_progress >= 0.1:
                # Leave one column free so the terminal never wraps the live row.
                width = max(1, shutil.get_terminal_size((120, 24)).columns - 1)
                self.console.write('\r\x1b[2K' + ('  ' + plain)[:width])
                self.last_progress = now
                self.progress_active = True
        elif (plain.startswith(('UID:', 'Export:', 'Verification:'))
              or 'Hardnested: sector ' in plain
              or 'did not authenticate; trying next collector' in plain):
            self.end_progress()
            self.console.write(line + '\n')
        elif 'Host-side PN532 collection for' in plain:
            self.end_progress()
            self.console.write('  Fallback: host-side Hardnested collection\n')
        self.console.flush()

    def write(self, text):
        self.transcript.write(text)
        self.pending += text
        while '\n' in self.pending or '\r' in self.pending:
            match = re.search(r'[\r\n]', self.pending)
            line, self.pending = self.pending[:match.start()], self.pending[match.end():]
            self._line(line, force=match.group() == '\n')
            if match.group() == '\n' and self._is_progress(line):
                # Only the terminating newline closes a progress row, not each CR.
                if self.progress_active:
                    self.console.write('\n')
                    self.progress_active = False
        return len(text)

    def flush(self):
        if self.pending and self._is_progress(self.pending):
            self._line(self.pending)
            self.pending = ''
        self.transcript.flush()
        self.console.flush()

    def isatty(self):
        return self.console.isatty()
