CAP shared-supply and panel-mode regression

Host-only tests (no hardware access):

```
clang++ -std=c++17 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined \
  tests/cap_power_test.cpp -o /tmp/rfid-cap-power-test
/tmp/rfid-cap-power-test
clang++ -std=c++17 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined \
  tests/panel_mode_test.cpp -o /tmp/rfid-panel-mode-test
/tmp/rfid-panel-mode-test
```

The supply test covers GPIO route / POWER_EN-high / EXT5V ordering, repeated
setup, every failure stage, retries and supply retention after partial setup.
The panel test checks firmware-derived 0x20/0x21 restoration. Both are included
in `tools/run_tests.py` for cross-compilation and execution on a Linux device.
They do not establish physical GPIO levels or LCD colours.

On the device, start with a cold boot and compare CAP absent/present, connection,
failed probe, READ/SAVED/EMU transitions, listener recovery, exit and relaunch.
Confirm NFC uses `/dev/spidev0.2` with kernel CS, GPIO26 stays high, EXT5V stays
on after CAP use, and GPIO/USB routing returns to its pre-launch value on exit.
Record a physical photo/video of LCD and launcher colours; framebuffer captures
cannot reveal controller inversion or a frozen physical panel. Compare with the
built-in NFC app and record full OS/app versions and launch logs. The comment
reported at https://github.com/CardputerZero/cardputerzero.github.io/discussions/70#discussioncomment-20016682
has not yet been reproduced with this patch.

ST25R authenticated MFC Dump regression

```
clang++ -std=c++17 -O1 -g -pthread -Imain -Imain/nfc \
  -I../CardputerZero-Emulator/vendor -fsanitize=address,undefined \
  tests/st25r_mfc_dump_test.cpp main/hal/hal_paths_rfid.c -o /tmp/st25r-mfc-dump-test
/tmp/st25r-mfc-dump-test
```

This fake-card test covers Mini/1K/4K geometry (including 4K large sectors and
three-digit block prefixes), A/B permission fallback, read-failure reauthentication,
unknown sector/block preservation, UID/type changes, 7-byte UIDs, masked trailer
keys and the Gen1A path. It exercises the shared NFC Unit/CAP dump engine using
protocol hooks; real SPI adapters bind register/FIFO/selection callbacks and use
the actual software Crypto1/parity implementation. The test also checks that each block callback occurs before the next hardware
read, with no sector/auth/retry messages between data rows. Detailed diagnostics
remain in Ctrl+L; the UI starts a fresh stream for every Dump instead of appending
a second block set to old output. Mock success does not prove
radio authentication. Validate that separately by reading an authorized ordinary
MFC card twice on CAP and comparing complete results. Never mark partial output
as Dump ready or allow complete-dump Save. A full readable block set can still
contain masked unknown A/B key fields; those zero fields are not recovered keys.

MFC AutoPwn menu validation

Build the app and bundled recovery engine with `CardputerZero=y scons -j4` and
`bash tools/build_autopwn.sh`, then package with `./build_package.sh --skip-build`.
The Python adapter result tests run on the host:

```
python3 -m unittest discover -s tests -p test_autopwn_adapter.py -v
```

Firmware-only capture and compact output tests:

```
python3 -m unittest discover -s tests -p test_rfid_firmware_collect.py -v
python3 -m unittest discover -s tests -p test_rfid_key_recovery.py -v
python3 -m unittest discover -s tests -p test_autopwn_adapter.py -v
```

The regression runner includes the AutoPwn process runner test (fake Python
helper, no tag access), covering full/partial results, invalid output and UID,
startup failures, timeout/cancel and recursive temporary-file cleanup.

With RFID open on the device and an authorized MFC card on PN532Killer:

```
python3 tests/mfc_autopwn_menu_test.py --device pi@192.168.0.123
```

Use `--control-path <ssh socket>` for an already authenticated SSH connection.
This exercises the real UI's USB_CONNECT, SCAN, DUMP, READ_RESULT and SAVE
commands. Add `--expect-partial` for a protected card whose missing keys cannot
be recovered within the supported stages; this checks the collection-only reason,
absence of misleading RAM errors, and that Save is rejected without modifying records.
The test does not write the card; a successful full-dump SAVE creates a record in
the device's RFID dumps directory. Logs include card data and are stored only in ignored
`tests/results/`. A complete dump requires every block in the second read to
match, and all A/B key slots must be known. Hardnested collection is firmware-native
only, with host collection/fallback disabled, at most five calls per target and
partial-record top-ups. Its solver is skipped on this board because it needs more
than 1 GiB RAM. Dictionary, Staticnested, ordinary Nested and Darkside remain available.
Add `--expect-firmware` with `--expect-partial` to require a completed 1500-pair
firmware capture, a five-row log viewport, bounded log history and no raw dump-row flooding. Successful reading of a default-key card does not
validate unknown-key attacks on physical cards.

MFC Saved write validation

NFC CAP hardware discovery can be checked from the host with a PN532 placed
beside its antenna. Start MFKey32 → 2 Log with UID `11223344`, then run:

```
python3 tests/nfc_cap_discovery_test.py \
  --pn532-repo /Users/wilson/Github/pn532-python \
  --port /dev/cu.usbserial-14430 --attempts 10
```

Each attempt cycles the reader RF field and requires UID `11223344`, ATQA
`0004`, SAK `08`. The reader field is turned off on exit. This checks discovery
only; it does not validate encrypted authentication or MFKey32 recovery.
The CAP reset sequence includes the Set Default/overheat-protection erratum
used by the board reference driver (`FC 04 10` immediately after `C1`):
https://github.com/CardputerZero/Cap-CC1101-NFC/blob/main/src/nfc/st25r3916_driver.cpp

Cross-compile the fake ST25R backend test and run it on the Linux device:

```
aarch64-linux-gnu-g++ -std=c++17 -O2 -pthread -Imain \
  -I../CardputerZero-Emulator/vendor tests/mfc_saved_write_test.cpp \
  main/hal/hal_paths_rfid.c -o /tmp/mfc-saved-write-test
```

The test covers Gen1A/Gen4 full dumps, malformed/incomplete blocks, invalid
access-bit complements, capacity mismatch, rejected writes and read-back mismatch.
It does not replace hardware tests of encrypted MFC parity/authentication.

On M5 NFC CAP: connect on Read, open Saved, select an MFC record, Enter →
Write to Tag. Choose Gen1A, Normal / Gen2, Gen3 or Gen4 with F/X (no Fn).
Normal/Gen2 writes data blocks only (47 for 1K), preserving manufacturer block,
keys and access bits. Gen3 adds the proprietary manufacturer-block write; it
also preserves sector trailers. Gen1A/Gen4 write all blocks, trailers last and
block 0 last. Gen1A reuses one backdoor session, checks both WRITE ACKs per block,
and finishes without read-back verification. Gen4 retains a separate verification
pass after all writes. Full UID writes currently require 4-byte UID cards and matching
Mini/1K/4K capacity. Selecting Gen4 opens a password dialog prefilled with
00000000; Enter confirms the password and starts writing.

Except for Gen1A, writes complete in one pass followed by a separate read-back
verification pass. These modes require every written block to match. Failure reports its phase and block
index; there is no rollback of blocks already written.
Proprietary command values were cross-checked against Proxmark3:
https://github.com/RfidResearchGroup/proxmark3/blob/master/client/src/mifare/gen4.h
https://github.com/RfidResearchGroup/proxmark3/blob/master/armsrc/mifarecmd.c

App automation (device-local /tmp/applaunch_nfc_automation.cmd): SAVE,
WRITE_SAVED <saved UID> <mode 0..4>, WRITE_RESULT. These commands write physical
cards; use a backed-up, authorized test card. READ_RESULT provides a full dump
for an independent post-write byte comparison.

For NFC CAP, the app loads the device's existing
`spi0-spidev2-gpio22-overlay.dtbo` at startup if needed and prefers
`/dev/spidev0.2` (kernel GPIO22 CS). The overlay is runtime-only; no boot
configuration is edited. A missing/failed overlay leaves other transports
available. Software CS through `/dev/spidev0.1` is not a validated listener path.

NFC CAP MFKey32 capture was validated with the host PN532 authentication script:

```
python3 /Users/wilson/Github/pn532-python/script/test_usb_mf1_auth.py \
  --sector 0 --key FFFFFFFFFFFF --uid 11223344 --repeat 4
python3 /Users/wilson/Github/pn532-python/script/test_usb_mf1_auth.py \
  --sector 5 --key-type B --key 123456789ABC --uid 11223344 --repeat 4
```

Start a fresh `MFKEY_START 11223344` capture before each group. Run
`MFKEY_CALCULATE`, then query `MFKEY_RESULTS` until calculation completes.
Both groups captured four complete NT/NR/AR exchanges and recovered the exact
supplied keys on 2026-10-21. PN532 AUTH status `14` is expected: this listener
collects authentication attempts and does not implement successful encrypted
MFC access. Logs are in `tests/results/nfc-cap-mfkey-*-2026-10-21.log`.

The SPI listener disables CRC/parity processing for encrypted NR/AR, receives
72 bits, removes the eight encrypted parity bits, and preserves RX events
coalesced with TX completion. File IO for raw SPI transfers is suppressed while
listening; protocol frame/capture logs remain available as `MFKEY-SPI`.
