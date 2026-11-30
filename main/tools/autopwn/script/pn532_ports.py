"""Serial port candidates, independent of the reader's negotiated firmware.

USB IDs and descriptions identify ports worth considering; they do not prove
that a device speaks PN532 or PN532Killer. Callers must validate the protocol
before using a candidate. These helpers never open a serial port.
"""

from serial.tools import list_ports


RP2040_READER_USB_ID = (0x2E8A, 0x000A)
CH34X_VID = 0x1A86


def is_rp2040_port(port):
    """Return whether metadata matches the supported Pico CDC candidate ID.

    This is a transport hint, not a firmware or capability check.
    """
    return (getattr(port, "vid", None), getattr(port, "pid", None)) == RP2040_READER_USB_ID


def is_reader_port(port):
    """Return whether a port is a candidate for a protocol handshake."""
    return (
        getattr(port, "vid", None) == CH34X_VID
        or is_rp2040_port(port)
        or "PN532Killer" in (getattr(port, "description", None) or "")
    )


def reader_ports(ports=None):
    """Return candidate port-info objects in enumeration order.

    An explicit iterable allows offline callers and tests to supply metadata.
    Without it, enumerate serial metadata only; no port is opened.
    """
    if ports is None:
        ports = list_ports.comports()
    return [port for port in ports if is_reader_port(port)]


def find_port(address, ports=None):
    """Find exact serial-address metadata, or return None when unavailable.

    Search all enumerated ports, including ports outside the candidate filter,
    so explicitly supplied addresses can still be identified by the caller.
    """
    if ports is None:
        ports = list_ports.comports()
    return next((port for port in ports if getattr(port, "device", None) == address), None)
