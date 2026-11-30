"""Terminal flow display. Does not perform device operations."""

import time


class AutopwnFlow:
    STEPS = (
        ("prepare", "Prepare keys"), ("scan", "Identify card"),
        ("dictionary", "Dictionary auth"), ("darkside", "Darkside"),
        ("staticnested", "Static nested"), ("nested", "Nested"),
        ("hardnested", "Hardnested"), ("dump", "Read blocks"),
        ("verify", "Verify read"), ("export", "Export dump"),
    )
    LABELS = {"RUN": "RUN", "PASS": "PASS", "PARTIAL": "PARTIAL",
              "SKIP": "SKIP", "FAIL": "FAIL", "BLOCKED": "BLOCKED"}

    def __init__(self, compact=False, stream=None):
        import sys
        self.transcript = None
        self.progress_output = None
        self.compact = compact
        self.stream = stream or sys.stdout
        self.started_at = time.perf_counter()
        self.step_started_at = {}
        self.durations = {}
        self.states = {}
        self.active = None
        self.step_index = {step: index for index, (step, _name) in enumerate(self.STEPS)}
        print("\n\033[1;36mAutoPwn\033[0m", file=self.stream)

    def set(self, step, status, reason):
        if self.progress_output is not None:
            self.progress_output.end_progress()
        now = time.perf_counter()
        if status == "RUN":
            self.step_started_at.setdefault(step, now)
        elif step in self.step_started_at:
            self.durations[step] = now - self.step_started_at.pop(step)
        self.states[step] = (status, reason)
        self.active = step if status == "RUN" else None
        name = dict(self.STEPS)[step]
        index = self.step_index.get(step, 0) + 1
        percent = index * 100 // len(self.STEPS)
        if self.transcript is not None:
            self.transcript.write(f"[{status}] {name}: {reason}\n")
            self.transcript.flush()
        if self.compact:
            detail = reason.split('; raw=')[0]
            if 'Native Nested UID/type mismatch' in detail:
                detail = 'Native response UID/type mismatch; see details log'
            if 'raw=' in detail:
                detail = detail.split('raw=')[0].rstrip('; ')
            color = {"RUN": "36", "PASS": "92", "PARTIAL": "93", "SKIP": "90", "FAIL": "91", "BLOCKED": "91"}.get(status, "37")
            print(f"\033[{color}m  [{status}] {name}: {detail}"
                  + (f" ({self.durations[step]:.1f}s)" if step in self.durations else "") + "\033[0m",
                  file=self.stream, flush=True)
            return
        print(
            f"  [{self.LABELS[status]}] ({index:02d}/{len(self.STEPS)}) "
            f"{name}: {reason}"
            + (f" [elapsed: {self.durations[step]:.3f}s]" if step in self.durations else ""),
            file=self.stream, flush=True,
        )

    def fail_active(self, reason):
        if self.active is not None:
            self.set(self.active, "FAIL", reason)

    def finish(self):
        if self.progress_output is not None:
            self.progress_output.end_progress()
        total = time.perf_counter() - self.started_at
        if self.compact:
            route = ' → '.join(f"{name} [{self.states.get(step, ('BLOCKED', ''))[0]}]"
                                for step,name in self.STEPS if step in ('dictionary','darkside','staticnested','nested','hardnested'))
            print(f"\n{route}\nTotal: {total:.1f}s", file=self.stream)
            return
        print("\n┌─ Autopwn flow result")
        for index, (step, name) in enumerate(self.STEPS):
            status, reason = self.states.get(
                step, ("BLOCKED", "previous stage stopped before this step")
            )
            elapsed = self.durations.get(step)
            if elapsed is None and step in self.step_started_at:
                elapsed = self.started_at + total - self.step_started_at[step]
            duration = f"{elapsed:.3f}s" if elapsed is not None else "—"
            print(f"│ {index + 1:02d}. [{self.LABELS[status]}] {name}: {reason} [elapsed: {duration}]")
            if index < len(self.STEPS) - 1:
                print("│       ↓")
        print(f"│ Total elapsed: {total:.3f}s")
        print("└─ Flow finished (completed / partial / skipped are independent)")
