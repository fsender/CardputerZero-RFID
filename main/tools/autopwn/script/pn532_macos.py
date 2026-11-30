"""Prevent future GroveNFC MSC mounts on macOS; already mounted disks need a cold replug.

Importing this module never loads frameworks or touches devices. Only the exact
USB identity 2e8a:000a / GroveNFC MSC is denied; no disk is unmounted or written.
"""
import atexit
import ctypes as C
import sys
import threading

_CALLBACK = C.CFUNCTYPE(C.c_void_p, C.c_void_p, C.c_void_p)
_START_TIMEOUT = 3.0
_STOP_TIMEOUT = 1.0
_lock = threading.Lock()
_guard = None


class _Backend:
    def __init__(self):
        self.refs = []
        self.session = self.loop = self.callback = None
        self.registered = self.scheduled = False

    def open(self):
        p = C.c_void_p
        for attr, framework in (("cf", "CoreFoundation"), ("da", "DiskArbitration"), ("io", "IOKit")):
            setattr(self, attr, C.CDLL('/System/Library/Frameworks/{0}.framework/{0}'.format(framework)))
        signatures = (
            (self.cf, 'CFStringCreateWithCString', [p, C.c_char_p, C.c_uint32], p),
            (self.cf, 'CFStringGetCString', [p, p, C.c_long, C.c_uint32], C.c_bool),
            (self.cf, 'CFGetTypeID', [p], C.c_ulong),
            (self.cf, 'CFNumberGetTypeID', [], C.c_ulong),
            (self.cf, 'CFStringGetTypeID', [], C.c_ulong),
            (self.cf, 'CFNumberGetValue', [p, C.c_int, p], C.c_bool),
            (self.cf, 'CFRelease', [p], None),
            (self.cf, 'CFRunLoopGetCurrent', [], p),
            (self.cf, 'CFRunLoopRunInMode', [p, C.c_double, C.c_bool], C.c_int32),
            (self.da, 'DASessionCreate', [p], p),
            (self.da, 'DASessionScheduleWithRunLoop', [p, p, p], None),
            (self.da, 'DASessionUnscheduleFromRunLoop', [p, p, p], None),
            (self.da, 'DADiskCopyIOMedia', [p], C.c_uint),
            (self.da, 'DADissenterCreate', [p, C.c_int32, p], p),
            (self.da, 'DARegisterDiskMountApprovalCallback', [p, p, _CALLBACK, p], None),
            (self.da, 'DAUnregisterCallback', [p, _CALLBACK, p], None),
            (self.io, 'IORegistryEntrySearchCFProperty', [C.c_uint, C.c_char_p, p, p, C.c_uint], p),
            (self.io, 'IOObjectRelease', [C.c_uint], C.c_int),
        )
        for lib, name, args, result in signatures:
            function = getattr(lib, name)
            function.argtypes, function.restype = args, result
        self.mode = p.in_dll(self.cf, 'kCFRunLoopDefaultMode')
        self.keys = {}
        for text in ('idVendor', 'idProduct', 'kUSBString', 'GroveNFC: prevent MSC flash writes'):
            ref = self.cf.CFStringCreateWithCString(None, text.encode(), 0x08000100)
            if not ref:
                raise RuntimeError('CFStringCreateWithCString failed')
            self.refs.append(ref)
            self.keys[text] = ref
        self.session = self.da.DASessionCreate(None)
        if not self.session:
            raise RuntimeError('DASessionCreate failed')
        self.refs.append(self.session)
        # This must be obtained on the worker, which owns registration/cleanup.
        self.loop = self.cf.CFRunLoopGetCurrent()
        if not self.loop:
            raise RuntimeError('CFRunLoopGetCurrent failed')
        self.callback = _CALLBACK(self.approve)  # Strong reference until unregister.
        self.da.DARegisterDiskMountApprovalCallback(self.session, None, self.callback, None)
        self.registered = True
        self.da.DASessionScheduleWithRunLoop(self.session, self.loop, self.mode)
        self.scheduled = True

    def property(self, media, key):
        # kIORegistryIterateRecursively | kIORegistryIterateParents = 3.
        ref = self.io.IORegistryEntrySearchCFProperty(media, b'IOService', self.keys[key], None, 3)
        if not ref:
            return None
        try:
            kind = self.cf.CFGetTypeID(ref)
            if key != 'kUSBString' and kind == self.cf.CFNumberGetTypeID():
                value = C.c_int64()
                return value.value if self.cf.CFNumberGetValue(ref, 4, C.byref(value)) else None
            if key == 'kUSBString' and kind == self.cf.CFStringGetTypeID():
                value = C.create_string_buffer(256)
                if self.cf.CFStringGetCString(ref, value, len(value), 0x08000100):
                    return value.value.decode('utf-8')
            return None
        finally:
            self.cf.CFRelease(ref)

    def matches(self, media):
        return (self.property(media, 'idVendor') == 0x2E8A
                and self.property(media, 'idProduct') == 0x000A
                and self.property(media, 'kUSBString') == 'GroveNFC MSC')

    def approve(self, disk, context):
        media = 0
        try:
            media = self.da.DADiskCopyIOMedia(disk)
            if media and self.matches(media):
                dissenter = self.da.DADissenterCreate(None, C.c_int32(0xF8DA0008).value,
                                                     self.keys['GroveNFC: prevent MSC flash writes'])
                if not dissenter:
                    raise RuntimeError('DADissenterCreate failed')
                return dissenter
        except Exception as exc:
            # Never let a Python exception escape a ctypes callback.
            if _guard is not None:
                _guard.error = 'GroveNFC mount callback failed: {}'.format(exc)
        finally:
            if media:
                self.io.IOObjectRelease(media)
        return None

    def run_once(self):
        # Bounded slices also avoid the stop-before-CFRunLoopRun race.
        self.cf.CFRunLoopRunInMode(self.mode, 0.1, False)

    def close(self):
        try:
            if self.registered:
                self.da.DAUnregisterCallback(self.session, self.callback, None)
            if self.scheduled:
                self.da.DASessionUnscheduleFromRunLoop(self.session, self.loop, self.mode)
        finally:
            for ref in reversed(self.refs):
                self.cf.CFRelease(ref)
            self.refs.clear()
            self.callback = None


class _Guard:
    def __init__(self):
        self.ready = threading.Event()
        self.stopping = threading.Event()
        self.running = False
        self.error = ''
        self.thread = threading.Thread(target=self.run, name='GroveNFC-mount-guard', daemon=True)

    def run(self):
        backend = _Backend()
        try:
            backend.open()
            if not self.stopping.is_set():
                self.running = True
            self.ready.set()
            while not self.stopping.is_set():
                backend.run_once()
        except Exception as exc:
            self.error = 'GroveNFC mount guard failed: {}'.format(exc)
        finally:
            self.running = False
            try:
                backend.close()
            except Exception as exc:
                self.error = 'GroveNFC mount guard cleanup failed: {}'.format(exc)
            self.ready.set()


def ensure_grovenfc_mount_guard() -> bool:
    """Start once per process. False means caller should warn using the error API."""
    global _guard
    if sys.platform != 'darwin':
        return True
    with _lock:
        if _guard is None:
            _guard = _Guard()
            try:
                _guard.thread.start()
            except Exception as exc:
                _guard.error = 'GroveNFC mount guard thread failed: {}'.format(exc)
                _guard.ready.set()
        guard = _guard
    if not guard.ready.wait(_START_TIMEOUT):
        guard.error = 'GroveNFC mount guard initialization timed out'
        guard.stopping.set()
        return False
    return guard.running and not guard.stopping.is_set()


def get_mount_guard_error() -> str:
    """Return the retained initialization, callback, or cleanup failure, if any."""
    return _guard.error if _guard is not None else ''


def stop_grovenfc_mount_guard():
    """Stop cooperatively; all native cleanup remains on the owning worker."""
    with _lock:
        guard = _guard
        if guard is not None:
            guard.stopping.set()
    if guard is not None and guard.thread.ident is not None and guard.thread is not threading.current_thread():
        guard.thread.join(_STOP_TIMEOUT)


atexit.register(stop_grovenfc_mount_guard)
