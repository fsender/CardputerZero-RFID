"""Locate source-tree and PyInstaller resources without depending on cwd."""
import os
import sys
from pathlib import Path


def resource_root():
    bundle = getattr(sys, '_MEIPASS', None)
    return Path(bundle) if bundle else Path(__file__).resolve().parent.parent


def hardnested_collector_command():
    if getattr(sys, 'frozen', False):
        suffix = '.exe' if os.name == 'nt' else ''
        return [str(Path(sys.executable).with_name('hardnested_collect' + suffix))]
    return [sys.executable or 'python3', str(Path(__file__).resolve().parent / 'hardnested_collect.py')]
