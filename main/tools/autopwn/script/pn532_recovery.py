"""Recovery capabilities and host collection shared by recovery commands."""


def _supports_native(device, capability):
    # Unconfigured Mock attributes and other truthy objects are not declarations.
    capabilities = getattr(device, "native_recovery_capabilities", None)
    if type(capabilities) in (set, frozenset) and capability in capabilities:
        return True
    get_name = getattr(device, "get_device_name", None)
    if not callable(get_name):
        return False
    name = get_name()
    return isinstance(name, str) and name == "PN532Killer"


def supports_native_staticnested(device):
    """Whether the device explicitly supports firmware staticnested collection."""
    return _supports_native(device, "staticnested")


def supports_native_hardnested(device):
    """Whether the device explicitly supports firmware hardnested collection."""
    return _supports_native(device, "hardnested")


def _valid_uid(value):
    if isinstance(value, (bytes, bytearray)) and len(value) in (4, 7, 10):
        return bytes(value)
    return None


def _valid_sample(sample):
    if not isinstance(sample, (tuple, list)) or len(sample) != 3:
        return False
    initial, encrypted, parity = sample
    if any(type(word) is not int or not 0 <= word <= 0xFFFFFFFF
           for word in (initial, encrypted)):
        return False
    return (isinstance(parity, (tuple, list)) and len(parity) == 4
            and all(type(bit) is int and bit in (0, 1) for bit in parity))


def host_staticnested_session(cmd, known_key, known_block, known_key_type,
                              target_block, target_key_type, expected_uid=None):
    """Collect two genuine static nested samples, or return no session.

    The initial authentication nonce is available only with include_initial=True;
    the probe's purported plaintext nonce must not be substituted for it.
    Identical encrypted responses are valid and are preserved verbatim.
    """
    from pn532_mfoc import acquire_staticnested_nonces

    uid = _valid_uid(expected_uid)
    if expected_uid is not None and uid is None:
        return None
    if uid is None:
        try:
            tags = cmd.hf_14a_scan()
        except Exception:
            return None
        if not isinstance(tags, (list, tuple)) or len(tags) != 1:
            return None
        tag = tags[0]
        if not isinstance(tag, dict):
            return None
        uid = _valid_uid(tag.get("uid"))
        if uid is None:
            return None

    samples = acquire_staticnested_nonces(
        cmd.device, known_key.hex(), known_block, int(known_key_type),
        target_block, int(target_key_type), expected_uid=uid,
    )
    if (not isinstance(samples, (tuple, list)) or len(samples) != 2
            or not all(_valid_sample(sample) for sample in samples)):
        return None
    first, second = samples
    if first[0] != second[0]:
        return None
    return {
        "uid": int.from_bytes(uid[-4:], "big"),
        "identity_present": True,
        "key_type": int(target_key_type),
        "nt0": first[0],
        "nte0": first[1],
        "nt1": second[0],
        "nte1": second[1],
        "header_prefix": "host",
        "collector": "host",
    }
