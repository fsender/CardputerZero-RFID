# CardputerZero RFID

RFID standalone app for CardputerZero — read, write, dump, emulate, sniff and crack
NFC tags across multiple hardware devices.

---

## Hardware and release scope

- **M5 NFC CAP (SPI):** authenticated MIFARE Classic Mini/1K/4K Dump using the shared NFC Unit Crypto1 engine, plus Gen1A, Type 2 (NTAG/Ultralight) and ISO15693 read paths. Ordinary MFC uses enabled user/key-file entries, cached keys and built-in defaults; unknown keys or denied blocks leave explicit partial results and do not enable complete-dump Save. Masked trailer keys are restored only when that exact key authenticated; a full readable-memory Dump does not prove both A/B keys are known. Saved writes retain the Gen1A ACK-only path. NTAG JSON emulation and MFKey32 capture are supported. Encrypted MFC 1K emulation is experimental and disabled by default.
- **M5 NFC Unit / GroveNFC (IIC):** reader, dump, writer and listener support depends on the detected chip and card protocol.
- **M5Stack RFID2 Unit / WS1850S (IIC 0x28):** reader-only frontend (MFRC522-compatible). ISO14443A scan, MIFARE Classic Mini/1K/4K dump and block write with hardware Crypto1 authentication (built-in defaults plus enabled key-dictionary entries), NTAG/Ultralight GET_VERSION detection, page dump and page write, plus ISO14443B detection (WUPB/REQB, PUPI). No card emulation, sniffing or magic-card UID change.
- **PN532 / PN532Killer (USB/UART):** authenticated reads and protocol tools; Killer adds firmware-backed slots and capture capabilities.
- **UHF reader (USB):** inventory and bank capture with explicit partial/error status.

See [FEATURE_MATRIX.md](FEATURE_MATRIX.md) for per-device details. A visible UID does not establish successful encrypted MFC authentication. Experimental SPI MFC support is not part of the stable release claim.

## UI — 4-Tab Workflow

### Read Tab
- **Scan tags** — detect ISO14443A (MFC/NTAG/MFU), ISO15693, UHF in field
- **Dump** — read all memory blocks (sector-level for MFC with key auth). With USB/UART PN532Killer and a normal MFC card, the menu runs the bundled pn532-python AutoPwn engine: enabled/saved/default keys, Darkside seed recovery when needed, Staticnested and bounded ordinary Nested, block reads, then an independent full reread. Recovered keys are restored in trailers. Only matching, complete reads show **Dump ready** and enable Save; partial results retain explicit unreadable blocks and diagnostics. Gen1A keeps the existing backdoor reader.
- **Opposite-key trailer recovery** — before firmware acquisition and block reads, known A/B keys are used to try the other trailer field with reset/selection retries. Candidates need authentication plus a readable trailer. When access conditions make B readable data, two independent A-authenticated reads must agree; B is then retained as data without claiming it can authenticate. Newly learned keys are reused across unresolved sectors. Existing CLI-recovered keys can be added to the device key library; they are never embedded in the app package.
- **Small-screen AutoPwn progress** — a fixed stage/target/count card and progress bar replace terminal chatter. The five-row log keeps short stage results, collection retries and errors; raw keys and 64 block hex rows do not scroll through the Read view.
- **Hardnested on CardputerZero** — the upstream solver needs more than 1 GiB RAM; this board has about 352 MiB. The menu performs **firmware-only nonce collection**, retries failed/short captures up to five calls per target, merges validated partial records, and requires at least 1500 unique pairs plus 256/256 first-byte coverage. Host collection and host fallback are disabled. The UI reports each target and a final **FW capture: N/M targets complete** summary. A failed post-capture identity check uses the remaining retry budget. This collection-only path never starts a solver or displays a solver RAM error; missing keys still keep the dump partial.
- **Live CAP/NFC Unit MFC Dump** — publish each block as it is read. Authentication and retry details stay in Ctrl+L; the data view contains consecutive block rows and a final result. A new Dump replaces the previous output. Failed reads retry internally; incomplete data remains explicitly failed.
- **Save** — persist scanned dump to local storage
- **Hex log** — Ctrl+L toggles full TX/RX frame log overlay
- **Auto-detect** card type and display ATQA/SAK/UID
- **UHF inventory** — F/X selects a tag and pauses inventory; Ctrl+S immediately
  adds it to Saved, then reads its memory banks in the background. Each bank
  records its hex data, completeness, and error/status. Protected or truncated
  banks are explicitly marked partial.

### Saved Tab
- Browse saved dumps, rename, edit raw hex
- Upload dump to emulator slot (PN532Killer HW slots 0-7)
- Export / delete records
- UHF records show a read-only bank viewer (Tab changes bank, Up/Down scrolls)

### Emulator Tab
- **PN532Killer HW Emulation** — up to 8 slots, ISO14443A / ISO15693 / MIFARE Classic
- **GroveNFC Tag Emulation** — NTAG213/215/216, MFC1K, China2, ISO15693 via I²C register protocol
- **NFC Unit (ST25R3916B) Emulation** — NFC-A / NTAG listener emulation (ISO15693 tag emulation requires GroveNFC)
- **M5 NFC CAP (ST25R3916) Emulation** — ISO14443A listener (REQA → anticollision → UID response)
- **NDEF URL Emulation** — PN532-only: broadcast a custom NDEF URI/URL
- **UID Changer** — rewrite block 0 of Gen1A / Gen2 (CUID) / Gen3 / Gen4 magic cards
- **Dump from emulator** — read back emulated slot content as hex lines
- **Profile switcher** — toggle protocol/slot and auto-reprobe

With GroveNFC selected on I²C, enter **EMU** to start the active profile. Press
**Tab** in EMU to cycle MFC 1K → NTAG213 → ISO15693. Each switch stops the
previous profile before loading the next image. **Space** pauses or resumes.

To scan the MFC or NTAG profile on the USB PN532 test bench:

```sh
PN532_PORT=/dev/cu.wchusbserial14410 python3 /Users/wilson/Github/pn532-python/script/test_usb.py -p /dev/cu.wchusbserial14410
```

The script uses `PN532_PORT` to pin the reader. Use a separate ISO15693 reader
to verify the ISO15693 profile.

### Tools Tab
| Tool | Description |
|------|-------------|
| **MIFARE Keys** | Manage key dictionary: add/edit/disable default keys, import `.dic` files, load `.mfd` keys from dumps |
| **UID Changer** | Change UID on magic cards: detect Gen1A/Gen2(CUID)/Gen3/Gen4, write block 0 with custom UID |
| **MFKey32v2** | Sniff MIFARE Classic authentication + crack keys via PN532Killer (no tag required) |
| **MFKey64** | Sniff MIFARE Classic authentication + crack keys via PN532Killer (tag required for non-UID) |
| **Staticnested** | PN532Killer: authenticate sectors A/B using built-in defaults plus enabled MIFARE Keys, then recover unknown static-nonce keys from a known seed and verify candidates |

## Attack / Cracking Methods

| Method | Description | Supported On |
|--------|-------------|--------------|
| **Default Keys** | Try known default keys from key dictionary to authenticate sectors | PN532, PN532Killer, NFC Unit, GroveNFC, NFC CAP |
| **Basic Auth Read** | Least-privilege: try keys only from selected dumps | PN532, PN532Killer |
| **Darkside** | MFC authentication attack (for unknown keys) | PN532Killer |
| **Hardnested** | Brute-force nested authentication attack | PN532Killer |
| **MFKey32v2** | Offline key recovery from sniffed nonces | PN532Killer + crapto1 |
| **MFKey64** | Offline key recovery from sniffed nonces (tag present) | PN532Killer + crapto1 |
| **UHF Continuous Scan** | Poll UHF tags at interval, table view with RSSI/count/antenna | UHF Reader |

---

## Data Storage

| Path | Contents |
|------|----------|
| `~/rfid/dumps/` | Saved tag dumps (JSON, raw hex blocks) |
| `~/rfid/mifare_keys.json` | MIFARE key dictionary (A/B keys per sector) |
| `~/rfid/emulator_config.json` | Emulator slot config (data per slot) |
| `~/rfid/uart_config.json` | UART port settings (device path, baud) |
| `~/rfid/last_transport.json` | Last connected endpoint (reconnect on restart) |
| `~/rfid/nfc_data/logs/` | Daily hex TX/RX log files |
| Override via env: `M5CZ_NFC_ROOT_DIR`, `M5CZ_NFC_RECORDS_DIR` | Custom storage paths |

---

## Project Layout

| Directory | Purpose |
|---|---|
| `main/src/` | Application entry, LVGL and keyboard setup |
| `main/nfc/` | Device drivers, transport, protocol, service and storage |
| `main/ui/` | LVGL screens and input handling |
| `main/hal/` | Board paths, settings, screenshot and panel recovery |
| `main/tools/mfkey/` | MFKey32v2, MFKey64, Staticnested and Crypto1 sources |
| `tests/` | Protocol regression tests and optional hardware test scripts |
| `tools/` | Packaging, regression runner and development utilities |
| `tools/rfid_mfc_tx/` | Experimental kernel helper, excluded from the package |
| `config/` | Bundled emulator defaults and key dictionary |
| `applications/`, `share/`, `screenshots/` | Launcher and store assets |

Local captures in `tests/results/` and generated build output are excluded from Git.
Panel recovery reads the inversion mode from the board firmware and restores it
at startup, after CAP operations, and on clean exit. CAP initialization keeps
GPIO26 POWER_EN high, uses GPIO routing for NFC and the system EXT5V LED
interface, and leaves GPIO22 to the kernel on `/dev/spidev0.2`. Once CAP setup
starts, its shared SPI supply is retained through disconnect, page changes and
exit; the launcher's original GPIO/USB route is restored on clean exit. The LCD's
`/dev/spidev0.0` is excluded from NFC discovery and rejected by the NFC driver.
These changes remove known supply/CS hazards. The reported physical colour
inversion still requires a device retest; panel recovery alone does not establish
its cause.

## Build

```bash
cd projects/RFID
CardputerZero=y scons -j4
bash tools/build_autopwn.sh
```

Output:

- `dist/M5CardputerZero-RFID` — main app binary
- `dist_mfkey/mfkey32v2`, `dist_mfkey/mfkey64`, `dist_mfkey/staticnested` — helper tools
- `dist_autopwn/` — self-contained MFC recovery engine, pure Python dependencies, ARM64 solvers and resources; installed under the app's `autopwn/` directory. Requires system Python 3.9 or newer; no pip setup is needed.

## Package as .deb

```bash
cd projects/RFID
python3 tools/package_deb.py --maintainer "yourname <you@example.com>"
```

Output: `build/rfid_1.0.5-m5stack1_arm64.deb` (version from `app-builder.json`).

Install through apt so missing runtime dependencies are downloaded:

```bash
scp build/rfid_1.0.5-m5stack1_arm64.deb <user>@<device-ip>:/tmp/
ssh <user>@<device-ip> "sudo apt-get update && sudo apt-get install -y /tmp/rfid_1.0.5-m5stack1_arm64.deb"
```

The package declares Python 3.9+, `libinput10`, `libxkbcommon0`, `libudev1`,
`libgcc-s1`, `libstdc++6` (>= 12) and `libc6` (>= 2.38). The current ARM64
binaries require `GLIBC_2.38` and `GLIBCXX_3.4.30`; use a compatible system
such as Debian Trixie. apt also resolves these libraries' own dependencies.
CardputerZeroOS Store uses apt and honors the same `Depends` field. Internet
access and working apt sources are required if dependencies are missing.
`dpkg -i` alone does not download them; after a dependency failure, use
`sudo apt-get --fix-broken install` to finish installation.

If RFID exits immediately, run the executable from a terminal and check for
missing shared libraries:

```bash
ldd /usr/share/APPLaunch/apps/rfid/M5CardputerZero-RFID
/usr/share/APPLaunch/apps/rfid/M5CardputerZero-RFID
```

A previous package omitted `libinput10`, producing `libinput.so.10: cannot
open shared object file`. On an existing installation, repair with
`sudo apt-get install libinput10`. New packages include the dependency;
the corrected package must be published before Store users receive this fix.

## APPLaunch Integration

- Desktop entry: `applications/rfid.desktop`
- Binary: `/usr/share/APPLaunch/apps/rfid/M5CardputerZero-RFID`
- Helper tools: `/usr/share/APPLaunch/apps/rfid/bin/`

## Notes

- NFC storage and key files are persisted under `~/rfid/` (or `hal_path_data_dir()`).
- For deployment from APPLaunch, package the binary and helpers with `./build_package.sh --skip-build`.
- Hex logging auto-rotates daily under `~/rfid/nfc_data/logs/`.

## Regression and release

```bash
SSHPASS='<device password>' python3 tools/run_tests.py --device pi@192.168.0.120
./build_package.sh
```

The regression runner uses fake transports and temporary files, without tag writes.
Physical antenna tests are separate; see [tests/README.md](tests/README.md).
Store submission records and remaining limitations are in [PUBLISH.md](PUBLISH.md).
