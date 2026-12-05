#pragma once

// ─────────────────────────────────────────────────────────────────────────────
// MFRC522 / WS1850S I²C driver for the M5Stack RFID2 Unit (SKU U031-B).
//
// The RFID2 Unit carries a WS1850S (MFRC522-compatible) reader IC on the
// Grove/I²C bus at address 0x28.  Register access follows NXP MFRC522
// datasheet Rev. 3.9 §8.1.4.6/§8.1.4.7:
//   write : S | addr+W | A | (reg<<1) | A | data… | P
//   read  : S | addr+W | A | (reg<<1) | A | Sr | addr+R | A | data… | P
// Register map = MFRC522 Table 20 (00h reserved, 01h CommandReg, … 37h
// VersionReg).  All protocol work (ISO14443A select, MIFARE Classic hardware
// Crypto1 authentication, MIFARE/Ultralight/NTAG read & write) is implemented
// on top of the MFRC522 command set.  No card emulation: the MFRC522 is a
// reader-only frontend.
// ─────────────────────────────────────────────────────────────────────────────

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "nfc_models.hpp"

#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#ifdef __linux__
#include <linux/i2c-dev.h>
#include <linux/i2c.h>
#endif
#ifndef I2C_SLAVE
#define I2C_SLAVE 0x0703
#endif
#ifndef I2C_RDWR
#define I2C_RDWR  0x0707
#endif
#ifndef I2C_M_RD
#define I2C_M_RD  0x0001
#endif
#ifndef __linux__
typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
struct i2c_msg {
    __u16 addr;
    __u16 flags;
    __u16 len;
    __u8 *buf;
};
struct i2c_rdwr_ioctl_data {
    struct i2c_msg *msgs;
    __u32 nmsgs;
};
#endif

namespace nfc_app {

// MFRC522 register map (NXP MFRC522 datasheet Table 20; WS1850S compatible)
namespace rc522_reg {
    constexpr uint8_t CommandReg     = 0x01;
    constexpr uint8_t ComIEnReg      = 0x02;
    constexpr uint8_t DivIEnReg      = 0x03;
    constexpr uint8_t ComIrqReg      = 0x04;
    constexpr uint8_t DivIrqReg      = 0x05;
    constexpr uint8_t ErrorReg       = 0x06;
    constexpr uint8_t Status1Reg     = 0x07;
    constexpr uint8_t Status2Reg     = 0x08;
    constexpr uint8_t FIFODataReg    = 0x09;
    constexpr uint8_t FIFOLevelReg   = 0x0A;
    constexpr uint8_t WaterLevelReg  = 0x0B;
    constexpr uint8_t ControlReg     = 0x0C;
    constexpr uint8_t BitFramingReg  = 0x0D;
    constexpr uint8_t CollReg        = 0x0E;
    constexpr uint8_t ModeReg        = 0x11;
    constexpr uint8_t TxModeReg      = 0x12;
    constexpr uint8_t RxModeReg      = 0x13;
    constexpr uint8_t TxControlReg   = 0x14;
    constexpr uint8_t TxASKReg       = 0x15;
    constexpr uint8_t TxSelReg       = 0x16;
    constexpr uint8_t RxSelReg       = 0x17;
    constexpr uint8_t RxThresholdReg = 0x18;
    constexpr uint8_t DemodReg       = 0x19;
    constexpr uint8_t MfTxReg        = 0x1C;
    constexpr uint8_t MfRxReg        = 0x1D;
    constexpr uint8_t TypeBReg       = 0x1E;
    constexpr uint8_t CRCResultRegH  = 0x21;
    constexpr uint8_t CRCResultRegL  = 0x22;
    constexpr uint8_t ModWidthReg    = 0x24;
    constexpr uint8_t RFCfgReg       = 0x26;
    constexpr uint8_t GsNReg         = 0x27;
    constexpr uint8_t CWGsPReg       = 0x28;
    constexpr uint8_t ModGsPReg      = 0x29;
    constexpr uint8_t TModeReg       = 0x2A;
    constexpr uint8_t TPrescalerReg  = 0x2B;
    constexpr uint8_t TReloadRegH    = 0x2C;
    constexpr uint8_t TReloadRegL    = 0x2D;
    constexpr uint8_t AutoTestReg    = 0x36;
    constexpr uint8_t VersionReg     = 0x37;
}

// CommandReg commands
namespace rc522_cmd {
    constexpr uint8_t Idle        = 0x00;
    constexpr uint8_t Mem         = 0x01;
    constexpr uint8_t CalcCRC     = 0x03;
    constexpr uint8_t Transmit    = 0x04;
    constexpr uint8_t Receive     = 0x06;
    constexpr uint8_t Transceive  = 0x07;
    constexpr uint8_t MFAuthent   = 0x0E;
    constexpr uint8_t SoftReset   = 0x0F;
}

// ComIrqReg bits
constexpr uint8_t RC522_IRQ_TX     = 0x40;
constexpr uint8_t RC522_IRQ_RX     = 0x20;
constexpr uint8_t RC522_IRQ_IDLE   = 0x10;
constexpr uint8_t RC522_IRQ_ERR    = 0x02;
constexpr uint8_t RC522_IRQ_TIMER  = 0x01;

// ErrorReg bits
constexpr uint8_t RC522_ERR_OVERFLOW   = 0x10;
constexpr uint8_t RC522_ERR_COLLISION  = 0x08;
constexpr uint8_t RC522_ERR_CRC        = 0x04;
constexpr uint8_t RC522_ERR_PARITY     = 0x02;
constexpr uint8_t RC522_ERR_PROTOCOL   = 0x01;

// Status2Reg bit: MIFARE Crypto1 unit is active
constexpr uint8_t RC522_STATUS2_CRYPTO1 = 0x08;

// ─────────────────────────────────────────────────────────────────────────────
// Rc522Device — MFRC522/WS1850S over I²C
// ─────────────────────────────────────────────────────────────────────────────
class Rc522Device {
public:
    Rc522Device() = default;
    ~Rc522Device() { close(); }

    // ── transport ────────────────────────────────────────────────────────────

    bool open(const std::string &bus_path, uint8_t addr, std::string *error = nullptr)
    {
        close();
        bus_path_ = bus_path;
        addr_ = addr;
        fd_ = ::open(bus_path.c_str(), O_RDWR);
        if (fd_ < 0) {
            if (error) *error = std::string("open ") + bus_path + ": " + std::strerror(errno);
            return false;
        }

        // Register-address byte format detection.  Bruce — field-proven on
        // the very same module — sends the raw register number; the MFRC522
        // datasheet variant ((reg<<1) in bits[6:1]) remains the fallback.
        // Probe both encodings against VersionReg and verify with a
        // write/read-back of TxASKReg before accepting one.
        fmt_shift1_ = false;
        if (!detect_register_format()) {
            ::close(fd_);
            fd_ = -1;
            if (error) *error = "WS1850S/MFRC522 not responding at 0x" + hex8(addr);
            return false;
        }

        if (!init_reader()) {
            ::close(fd_);
            fd_ = -1;
            if (error) *error = "WS1850S init failed";
            return false;
        }
        if (error) error->clear();
        return true;
    }

    void close()
    {
        if (fd_ >= 0) {
            stop_crypto();
            antenna_off();
            ::close(fd_);
            fd_ = -1;
        }
    }

    bool is_open() const { return fd_ >= 0; }
    uint8_t version() const { return version_; }

    // ── Low-level register I/O (public for diagnostics) ──────────────────────

    // CRC_A via the chip's CRC engine (public for diagnostics/self-test).
    bool calc_crc(const uint8_t *data, size_t len, uint8_t out[2])
    {
        if (!reg_write(rc522_reg::CommandReg, rc522_cmd::Idle)) return false;
        if (!reg_write(rc522_reg::DivIrqReg, 0x04)) return false;   // clear CRCIRq
        if (!reg_write(rc522_reg::FIFOLevelReg, 0x80)) return false; // flush FIFO
        if (!fifo_write(data, len)) return false;
        if (!reg_write(rc522_reg::CommandReg, rc522_cmd::CalcCRC)) return false;
        for (int i = 0; i < 60; ++i) {
            uint8_t irq = 0;
            if (!reg_read(rc522_reg::DivIrqReg, irq)) return false;
            if (irq & 0x04) {   // CRCIRq
                return reg_read(rc522_reg::CRCResultRegH, out[1]) &&
                       reg_read(rc522_reg::CRCResultRegL, out[0]);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return false;
    }

    bool reg_write(uint8_t reg, uint8_t val)
    {
        uint8_t buf[2] = {reg_addr_byte(reg), val};
        return i2c_xfer(buf, 2, nullptr, 0);
    }

    bool reg_read(uint8_t reg, uint8_t &val)
    {
        uint8_t a = reg_addr_byte(reg);
        return i2c_xfer(&a, 1, &val, 1);
    }

    // ── card scanning ────────────────────────────────────────────────────────

    // Detect and select one ISO14443A card; fills protocol/uid/atqa/sak.
    bool read_card(I2cCardInfo &card)
    {
        card.valid = false;
        card.protocol = "None";
        card.uid.clear();
        card.detail.clear();
        card.atqa_hex.clear();
        card.sak_hex.clear();
        card.magic_type.clear();
        if (fd_ < 0) return false;

        // The WS1850S re-latches its host-interface configuration on every
        // hard reset and was observed on hardware to drift between the two
        // I2C register-address encodings across power events.  With a stale
        // encoding every transaction hits nonsense registers (ack'd
        // garbage, dead scans).  Verify the version register each scan and
        // re-detect + re-init whenever it stopped reading sanely.
        {
            uint8_t ver = 0;
            const bool ok = reg_read(rc522_reg::VersionReg, ver);
            if (!ok || ver == 0x00 || ver == 0xFF || ver != version_) {
                if (!detect_register_format() || !init_reader()) {
                    return false;
                }
            }
        }

        stop_crypto();
        uint16_t atqa = 0;
        if (!picc_request_a(atqa)) {
            // Nothing on NFC-A polling — try ISO14443B before concluding
            // "no card" (some ID/bank cards are Type B only).
            return picc_request_b(card);
        }

        std::vector<uint8_t> uid;
        uint8_t sak = 0;
        if (!picc_select(uid, sak)) {
            card.protocol = "ISO14443A";
            card.detail = "anticollision failed";
            return true;   // a card is present but not selectable
        }

        card.valid = true;
        card.uid = uid_colon_hex(uid);
        card.atqa_hex = hex8(static_cast<uint8_t>(atqa & 0xFF)) +
                        hex8(static_cast<uint8_t>((atqa >> 8) & 0xFF));
        card.sak_hex = hex8(sak);
        classify(uid, atqa, sak, card);
        return true;
    }

    // ── dump ─────────────────────────────────────────────────────────────────

    bool dump_card(ProtocolKind protocol,
                   const std::string &uid_hint,
                   const std::string &tag_type,
                   const std::vector<std::string> *mfc_key_hex,
                   std::vector<std::string> &out_lines,
                   const std::function<void(const std::string &)> *progress,
                   std::string *error)
    {
        out_lines.clear();
        if (fd_ < 0) {
            if (error) *error = "I2C device not open";
            return false;
        }

        I2cCardInfo card;
        if (!read_card(card) || !card.valid) {
            if (error) *error = "no card";
            return false;
        }
        const std::string expect_uid = normalize_uid(uid_hint);
        if (!expect_uid.empty() && expect_uid != normalize_uid(card.uid)) {
            if (error) *error = "Card UID changed, rescan card";
            return false;
        }

        const bool mfc_like =
            card.protocol.rfind("MFC", 0) == 0 || protocol == ProtocolKind::MifareClassic;
        if (mfc_like) {
            return dump_mfc(card, tag_type, mfc_key_hex, out_lines, progress, error);
        }
        return dump_ntag(card, out_lines, progress, error);
    }

    // ── write ────────────────────────────────────────────────────────────────

    bool write_card(ProtocolKind protocol,
                    const std::string &tag_type,
                    const std::vector<std::string> &lines,
                    const std::vector<std::string> *mfc_key_hex,
                    const std::function<void(const std::string &)> *progress,
                    std::string *error)
    {
        if (fd_ < 0) {
            if (error) *error = "I2C device not open";
            return false;
        }
        I2cCardInfo card;
        if (!read_card(card) || !card.valid) {
            if (error) *error = "no card";
            return false;
        }
        const bool mfc_like =
            card.protocol.rfind("MFC", 0) == 0 || protocol == ProtocolKind::MifareClassic;
        if (mfc_like) return write_mfc(card, lines, mfc_key_hex, progress, error);
        return write_ntag(card, lines, progress, error);
    }

private:
    // ── low-level I²C register access ────────────────────────────────────────

    bool i2c_xfer(const uint8_t *wbuf, size_t wlen, uint8_t *rbuf, size_t rlen)
    {
        if (fd_ < 0) return false;
        struct i2c_msg msgs[2];
        int n = 0;
        if (wlen) {
            msgs[n].addr  = addr_;
            msgs[n].flags = 0;
            msgs[n].len   = static_cast<__u16>(wlen);
            msgs[n].buf   = const_cast<__u8 *>(wbuf);
            ++n;
        }
        if (rlen) {
            msgs[n].addr  = addr_;
            msgs[n].flags = I2C_M_RD;
            msgs[n].len   = static_cast<__u16>(rlen);
            msgs[n].buf   = rbuf;
            ++n;
        }
        if (!n) return false;
        struct i2c_rdwr_ioctl_data rd = {msgs, static_cast<__u32>(n)};
        return ::ioctl(fd_, I2C_RDWR, &rd) >= 0;
    }

    uint8_t reg_addr_byte(uint8_t reg) const
    {
        return fmt_shift1_ ? static_cast<uint8_t>((reg & 0x3F) << 1) : reg;
    }

    bool fifo_write(const uint8_t *data, size_t len)
    {
        uint8_t buf[66];
        if (len > 64) return false;
        buf[0] = reg_addr_byte(rc522_reg::FIFODataReg);
        std::memcpy(buf + 1, data, len);
        return i2c_xfer(buf, len + 1, nullptr, 0);
    }

    bool fifo_read(uint8_t *data, size_t len)
    {
        uint8_t a = reg_addr_byte(rc522_reg::FIFODataReg);
        return i2c_xfer(&a, 1, data, len);
    }

    bool detect_register_format()
    {
        for (int attempt = 0; attempt < 2; ++attempt) {
            fmt_shift1_ = (attempt == 0);
            uint8_t v = 0;
            if (!reg_read(rc522_reg::VersionReg, v)) continue;
            if (v == 0x00 || v == 0xFF) continue;
            // Verify addressing by writing/reading back a scratch-safe register.
            uint8_t saved = 0x00;
            (void)reg_read(rc522_reg::TxASKReg, saved);
            if (!reg_write(rc522_reg::TxASKReg, 0x40)) continue;
            uint8_t check = 0;
            if (!reg_read(rc522_reg::TxASKReg, check) || check != 0x40) continue;
            (void)reg_write(rc522_reg::TxASKReg, saved);
            version_ = v;
            return true;
        }
        fmt_shift1_ = true;
        return false;
    }

    // ── MFRC522 command helpers ──────────────────────────────────────────────

    bool init_reader()
    {
        // Soft reset and wait for startup — MFRC522v2 PCD_Reset(): fixed
        // 50 ms stall first, then poll the PowerDown bit (up to 3 × 50 ms).
        if (!reg_write(rc522_reg::CommandReg, rc522_cmd::SoftReset)) return false;
        for (int attempt = 0; attempt < 3; ++attempt) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            uint8_t v = 0;
            if (reg_read(rc522_reg::CommandReg, v) && !(v & 0x10)) break;
        }

        // Register recipe mirrors the field-proven Bruce firmware init
        // (RFID2.cpp + Arduino_MFRC522v2 PCD_Init()).  WS1850S clone silicon
        // cannot be trusted to come out of reset with the datasheet defaults,
        // so every REQA-relevant register is forced rather than inherited.
        // Reset baud rates and framing:
        if (!reg_write(rc522_reg::TxModeReg, 0x00)) return false;   // ISO14443A @ 106 kBd, CRC on
        if (!reg_write(rc522_reg::RxModeReg, 0x00)) return false;   // 106 kBd receiver, rx-multiple off
        if (!reg_write(rc522_reg::ModWidthReg, 0x26)) return false; // standard modulation width
        // Timer: TAuto=1, prescaler 0x0A9 → ~40 kHz, reload 1000 → ~25 ms.
        if (!reg_write(rc522_reg::TModeReg, 0x80)) return false;
        if (!reg_write(rc522_reg::TPrescalerReg, 0xA9)) return false;
        if (!reg_write(rc522_reg::TReloadRegH, 0x03)) return false;
        if (!reg_write(rc522_reg::TReloadRegL, 0xE8)) return false;
        // 100% ASK modulation, CRC preset 0x6363.
        if (!reg_write(rc522_reg::TxASKReg, 0x40)) return false;
        if (!reg_write(rc522_reg::ModeReg, 0x3D)) return false;
        if (!antenna_on()) return false;
        // Bruce RFID2::begin(): I²C units explicitly force maximum receiver
        // gain — RxGain[2:0]=111b in RFCfgReg bits[6:4].  Relying on the
        // reset default left this to chance on clone silicon.
        set_antenna_gain_max();
        // MFRC522v2 PCD_Init(): "some boards need more time after init" —
        // 4 ms settle before the first transceive.
        std::this_thread::sleep_for(std::chrono::milliseconds(4));
        return true;
    }

    bool antenna_on()
    {
        uint8_t v = 0;
        if (!reg_read(rc522_reg::TxControlReg, v)) return false;
        if (v & 0x03) return true;
        return reg_write(rc522_reg::TxControlReg, static_cast<uint8_t>(v | 0x03));
    }

    bool antenna_off()
    {
        uint8_t v = 0;
        if (!reg_read(rc522_reg::TxControlReg, v)) return false;
        return reg_write(rc522_reg::TxControlReg, static_cast<uint8_t>(v & ~0x03));
    }

    // Force maximum receiver gain — RFCfgReg RxGain[2:0] lives in bits[6:4]
    // (MFRC522 table 98; same field layout in Bruce/MFRC522v2 and
    // M5Unit-RFID, both field-proven with this module).
    void set_antenna_gain_max()
    {
        uint8_t v = 0;
        if (!reg_read(rc522_reg::RFCfgReg, v)) return;
        (void)reg_write(rc522_reg::RFCfgReg,
                        static_cast<uint8_t>((v & ~0x70) | (0x07 << 4)));
    }

    void stop_crypto()
    {
        uint8_t v = 0;
        if (reg_read(rc522_reg::Status2Reg, v))
            (void)reg_write(rc522_reg::Status2Reg, static_cast<uint8_t>(v & ~RC522_STATUS2_CRYPTO1));
    }

    // Transceive one frame.  `tx_last_bits` = valid bits in the last TX byte.
    // When `append_crc` is set, CRC_A is appended automatically.  Received
    // bytes land in `rx` (up to rx_cap), rx_len receives the byte count.
    bool transceive(const uint8_t *tx, size_t tx_len, uint8_t tx_last_bits,
                    bool append_crc, bool check_rx_crc,
                    uint8_t *rx, size_t rx_cap, size_t &rx_len,
                    uint8_t *rx_last_bits = nullptr)
    {
        rx_len = 0;
        if (tx_len + 2 > 64) return false;

        uint8_t frame[66];
        std::memcpy(frame, tx, tx_len);
        size_t frame_len = tx_len;
        if (append_crc) {
            uint8_t crc[2];
            if (!calc_crc(tx, tx_len, crc)) return false;
            frame[frame_len++] = crc[0];
            frame[frame_len++] = crc[1];
        }

        if (!reg_write(rc522_reg::CommandReg, rc522_cmd::Idle)) return false;
        if (!reg_write(rc522_reg::ComIrqReg, 0x7F)) return false;      // clear IRQs
        if (!reg_write(rc522_reg::FIFOLevelReg, 0x80)) return false;   // flush FIFO
        if (!reg_write(rc522_reg::ControlReg, 0x00)) return false;
        if (!fifo_write(frame, frame_len)) return false;
        if (!reg_write(rc522_reg::BitFramingReg,
                       static_cast<uint8_t>(tx_last_bits & 0x07))) return false;
        if (!reg_write(rc522_reg::CommandReg, rc522_cmd::Transceive)) return false;
        // StartSend
        if (!reg_write(rc522_reg::BitFramingReg,
                       static_cast<uint8_t>(0x80 | (tx_last_bits & 0x07)))) return false;

        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(40);
        uint8_t irq = 0;
        while (true) {
            if (!reg_read(rc522_reg::ComIrqReg, irq)) return false;
            if (irq & (RC522_IRQ_RX | RC522_IRQ_TIMER | RC522_IRQ_ERR)) break;
            if (std::chrono::steady_clock::now() >= deadline) return false;
            std::this_thread::sleep_for(std::chrono::microseconds(300));
        }
        if (!(irq & RC522_IRQ_RX)) return false;   // timeout or error

        uint8_t err = 0;
        (void)reg_read(rc522_reg::ErrorReg, err);
        if (err & (RC522_ERR_OVERFLOW | RC522_ERR_CRC | RC522_ERR_PARITY | RC522_ERR_PROTOCOL))
            return false;

        uint8_t level = 0;
        if (!reg_read(rc522_reg::FIFOLevelReg, level)) return false;
        size_t n = level;
        if (n > rx_cap) n = rx_cap;
        if (n && !fifo_read(rx, n)) return false;
        rx_len = n;

        if (rx_last_bits) {
            uint8_t ctrl = 0;
            if (reg_read(rc522_reg::ControlReg, ctrl)) *rx_last_bits = ctrl & 0x07;
        }
        if (check_rx_crc && rx_len >= 3) {
            // Last two bytes are CRC_A over the payload.
            uint8_t crc[2];
            if (!calc_crc(rx, rx_len - 2, crc)) return false;
            if (crc[0] != rx[rx_len - 2] || crc[1] != rx[rx_len - 1]) return false;
            rx_len -= 2;
        }
        return true;
    }

    // ── ISO14443A layer ──────────────────────────────────────────────────────

    bool picc_request_a(uint16_t &atqa)
    {
        uint8_t rx[5];
        size_t rx_len = 0;
        // MFRC522v2 PICC_REQA_or_WUPA clears CollReg ValuesAfterColl before
        // every short frame.
        auto clear_coll_valid = [this]() {
            uint8_t coll = 0;
            if (reg_read(rc522_reg::CollReg, coll))
                (void)reg_write(rc522_reg::CollReg, static_cast<uint8_t>(coll & ~0x80));
        };
        clear_coll_valid();
        // REQA = 7-bit short frame, no CRC.
        static const uint8_t reqa = 0x26;
        if (!transceive(&reqa, 1, 7, false, false, rx, sizeof(rx), rx_len)) {
            // Try WUPA as well (covers halted cards).
            clear_coll_valid();
            static const uint8_t wupa = 0x52;
            if (!transceive(&wupa, 1, 7, false, false, rx, sizeof(rx), rx_len)) return false;
        }
        if (rx_len < 2) return false;
        atqa = static_cast<uint16_t>(rx[0] | (rx[1] << 8));
        return true;
    }

    // ── ISO14443B (detection only) ──────────────────────────────────────────
    // Register recipe mirrors the M5Unit-RFID WS1850S NFC-B configuration:
    // CRC preset 0xFFFF (CRC_B), Tx/Rx framing 0b11, TypeBReg 0x10 (lenient
    // SOF/EOF), 8-30% ASK modulation instead of 100%.

    bool configure_nfcb()
    {
        antenna_off();
        stop_crypto();
        uint8_t mode = 0;
        if (!reg_read(rc522_reg::ModeReg, mode)) return false;
        if (!reg_write(rc522_reg::ModeReg,
                       static_cast<uint8_t>((mode & 0xFC) | 0x03))) return false;
        if (!reg_write(rc522_reg::TxModeReg, 0x03)) return false;
        if (!reg_write(rc522_reg::RxModeReg, 0x03)) return false;
        if (!reg_write(rc522_reg::TypeBReg, 0x10)) return false;
        if (!reg_write(rc522_reg::TxASKReg, 0x00)) return false;
        if (!reg_write(rc522_reg::CWGsPReg, 0x3F)) return false;
        if (!reg_write(rc522_reg::ModGsPReg, 0x20)) return false;
        return antenna_on();
    }

    bool configure_nfca()
    {
        antenna_off();
        stop_crypto();
        if (!reg_write(rc522_reg::ModeReg, 0x3D)) return false;   // CRC_A preset
        if (!reg_write(rc522_reg::TxModeReg, 0x00)) return false;
        if (!reg_write(rc522_reg::RxModeReg, 0x00)) return false;
        if (!reg_write(rc522_reg::TypeBReg, 0x00)) return false;
        if (!reg_write(rc522_reg::TxASKReg, 0x40)) return false;
        return antenna_on();
    }

    // WUPB/REQB → ATQB.  Returns true and fills the card (PUPI as UID) when a
    // Type B card answers.  Always restores the NFC-A configuration.
    bool picc_request_b(I2cCardInfo &card)
    {
        if (!configure_nfcb()) return false;
        bool found = false;
        for (uint8_t param : {static_cast<uint8_t>(0x08), static_cast<uint8_t>(0x00)}) {
            // WUPB (param bit3 set) first, then REQB.
            const uint8_t cmd[3] = {0x05, 0x00, param};
            uint8_t rx[16];
            size_t rx_len = 0;
            if (transceive(cmd, 3, 0, true, false, rx, sizeof(rx), rx_len) &&
                rx_len >= 12 && rx[0] == 0x50) {
                std::vector<uint8_t> pupi(rx + 1, rx + 5);
                card.valid = true;
                card.protocol = "ISO14443B";
                card.uid = uid_colon_hex(pupi);
                card.atqa_hex.clear();
                card.sak_hex.clear();
                char detail[96];
                std::snprintf(detail, sizeof(detail), "PUPI=%s (ISO14443B ATQB)",
                              card.uid.c_str());
                card.detail = detail;
                found = true;
                break;
            }
        }
        configure_nfca();
        return found;
    }

    // Full cascade anticollision + select.  Returns UID bytes and final SAK.
    bool picc_select(std::vector<uint8_t> &uid, uint8_t &sak)
    {
        uid.clear();
        sak = 0;
        uint8_t sel_code = 0x93;   // CL1
        for (int level = 0; level < 3; ++level) {
            uint8_t anticol[2] = {sel_code, 0x20};
            uint8_t rx[5];
            size_t rx_len = 0;
            if (!transceive(anticol, 2, 0, false, false, rx, sizeof(rx), rx_len) || rx_len < 5)
                return false;

            // Verify BCC.
            uint8_t bcc = rx[0] ^ rx[1] ^ rx[2] ^ rx[3];
            if (bcc != rx[4]) return false;

            const bool cascade = (rx[0] == 0x88);
            for (int i = 1; i <= 4; ++i) {
                if (cascade && i == 1) continue;   // 0x88 = CT, not part of UID
                uid.push_back(rx[i - (cascade ? 1 : 0)]);
            }

            uint8_t sel[9] = {sel_code, 0x70, rx[0], rx[1], rx[2], rx[3], rx[4], 0, 0};
            uint8_t srx[3];
            size_t srx_len = 0;
            if (!transceive(sel, 7, 0, true, false, srx, sizeof(srx), srx_len) || srx_len < 1)
                return false;
            sak = srx[0];

            if (!(sak & 0x04)) return true;   // final cascade level
            sel_code = (level == 0) ? 0x95 : 0x97;
        }
        return true;
    }

    // HALT (best effort) — used before WUPA-based reselect.
    void picc_halt()
    {
        static const uint8_t halt[2] = {0x50, 0x00};
        uint8_t rx[4];
        size_t rx_len = 0;
        (void)transceive(halt, 2, 0, true, false, rx, sizeof(rx), rx_len);
    }

    // Reselect the same card after HALT / auth failure.
    bool reselect(std::vector<uint8_t> &uid, uint8_t &sak)
    {
        stop_crypto();
        uint16_t atqa = 0;
        if (!picc_request_a(atqa)) return false;   // falls back to WUPA internally
        return picc_select(uid, sak);
    }

    void classify(const std::vector<uint8_t> &uid, uint16_t atqa, uint8_t sak,
                  I2cCardInfo &card)
    {
        char detail[96];
        std::snprintf(detail, sizeof(detail), "ATQA=%s SAK=%s UID=%s",
                      card.atqa_hex.c_str(), card.sak_hex.c_str(), card.uid.c_str());
        card.detail = detail;

        if ((sak & 0x20) && (atqa & 0x00FF) == 0x44) {
            card.protocol = "DESFire";
            return;
        }
        switch (sak & ~0x04u) {
        case 0x08:
        case 0x09:
            card.protocol = "MFC1K";
            return;
        case 0x18:
            card.protocol = "MFC4K";
            return;
        case 0x10:
        case 0x11:
            card.protocol = "MFCPlus";
            return;
        case 0x00:
            // Ultralight / NTAG family — try GET_VERSION to name the product.
            card.protocol = detect_ultralight_product();
            return;
        default:
            card.protocol = "ISO14443A";
            return;
        }
    }

    // NTAG21x / Ultralight EV1 advertise themselves with GET_VERSION (0x60).
    std::string detect_ultralight_product()
    {
        static const uint8_t get_version = 0x60;
        uint8_t rx[10];
        size_t rx_len = 0;
        if (!transceive(&get_version, 1, 0, true, true, rx, sizeof(rx), rx_len) || rx_len < 8)
            return "MFUL";
        // rx: [0]=0x00 [1]=0x04(NXP) [2]=0x04(product) [3]=0x02 [4]=0x01
        //     [5]=0x00 [6]=storage size code [7]=0x0F/0x3F/0x0F...
        switch (rx[6]) {
        case 0x0F: return "NTAG213";
        case 0x11: return "NTAG215";
        case 0x13: return "NTAG216";
        default:   return "MFUL";
        }
    }

    // ── MIFARE Classic (hardware Crypto1) ────────────────────────────────────

    // Authenticate a sector.  Uses the last 4 UID bytes as nUID.
    bool mifare_authenticate(uint8_t block, bool key_b,
                             const std::array<uint8_t, 6> &key,
                             const std::vector<uint8_t> &uid)
    {
        if (uid.size() < 4) return false;
        stop_crypto();
        uint8_t cmd = key_b ? 0x61 : 0x60;
        uint8_t frame[12];
        frame[0] = cmd;
        frame[1] = block;
        std::memcpy(frame + 2, key.data(), 6);
        const size_t n = uid.size();
        for (int i = 0; i < 4; ++i) frame[8 + i] = uid[n - 4 + i];

        if (!reg_write(rc522_reg::CommandReg, rc522_cmd::Idle)) return false;
        if (!reg_write(rc522_reg::ComIrqReg, 0x7F)) return false;
        if (!reg_write(rc522_reg::FIFOLevelReg, 0x80)) return false;
        if (!fifo_write(frame, sizeof(frame))) return false;
        if (!reg_write(rc522_reg::CommandReg, rc522_cmd::MFAuthent)) return false;

        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(40);
        while (true) {
            uint8_t irq = 0;
            if (!reg_read(rc522_reg::ComIrqReg, irq)) return false;
            if (irq & (RC522_IRQ_IDLE | RC522_IRQ_TIMER | RC522_IRQ_ERR)) break;
            if (std::chrono::steady_clock::now() >= deadline) return false;
            std::this_thread::sleep_for(std::chrono::microseconds(300));
        }
        uint8_t status2 = 0;
        if (!reg_read(rc522_reg::Status2Reg, status2)) return false;
        return (status2 & RC522_STATUS2_CRYPTO1) != 0;
    }

    bool mifare_read_block(uint8_t block, uint8_t out[16])
    {
        uint8_t cmd[2] = {0x30, block};
        uint8_t rx[18];
        size_t rx_len = 0;
        if (!transceive(cmd, 2, 0, true, true, rx, sizeof(rx), rx_len)) return false;
        if (rx_len < 16) return false;
        std::memcpy(out, rx, 16);
        return true;
    }

    bool mifare_write_block(uint8_t block, const uint8_t in[16])
    {
        // Step 1: WRITE command → 4-bit ACK.
        uint8_t cmd[2] = {0xA0, block};
        if (!write_step_ack(cmd, 2)) return false;
        // Step 2: 16 data bytes → 4-bit ACK.
        return write_step_ack(in, 16);
    }

    bool ntag_write_page(uint8_t page, const uint8_t in[4])
    {
        uint8_t cmd[2] = {0xA2, page};
        if (!write_step_ack(cmd, 2)) return false;
        return write_step_ack(in, 4);
    }

    bool write_step_ack(const uint8_t *data, size_t len)
    {
        uint8_t rx[2];
        size_t rx_len = 0;
        uint8_t last_bits = 0;
        if (!transceive(data, len, 0, true, false, rx, sizeof(rx), rx_len, &last_bits))
            return false;
        if (rx_len < 1) return false;
        // ACK is a 4-bit frame 0x0A.
        const uint8_t v = (last_bits == 4) ? (rx[0] & 0x0F) : rx[0];
        return v == 0x0A;
    }

    // ── dump implementations ─────────────────────────────────────────────────

    static int mfc_sector_count_for(const std::string &proto, const std::string &tag_type)
    {
        if (proto == "MFC4K" || tag_type.find("4K") != std::string::npos) return 40;
        if (proto == "MFCMini" || tag_type.find("Mini") != std::string::npos) return 5;
        return 16;
    }

    static int mfc_sector_first_block(int sector)
    {
        return sector < 32 ? sector * 4 : 128 + (sector - 32) * 16;
    }

    static int mfc_sector_block_count(int sector)
    {
        return sector < 32 ? 4 : 16;
    }

    static int mfc_sector_trailer_block(int sector)
    {
        return mfc_sector_first_block(sector) + mfc_sector_block_count(sector) - 1;
    }

    static std::array<std::array<uint8_t, 6>, 6> default_keys()
    {
        return {{
            {{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
            {{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5}},
            {{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
            {{0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7}},
            {{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}},
            {{0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5}},
        }};
    }

    static bool parse_key12(const std::string &raw, std::array<uint8_t, 6> &out)
    {
        std::string hex;
        for (char ch : raw)
            if (std::isxdigit(static_cast<unsigned char>(ch))) hex.push_back(ch);
        if (hex.size() != 12) return false;
        for (int i = 0; i < 6; ++i) {
            out[i] = static_cast<uint8_t>(
                std::strtoul(hex.substr(static_cast<size_t>(i) * 2, 2).c_str(), nullptr, 16));
        }
        return true;
    }

    static std::string normalize_uid(const std::string &raw)
    {
        std::string out;
        for (char ch : raw)
            if (std::isxdigit(static_cast<unsigned char>(ch)))
                out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(ch))));
        return out;
    }

    static std::string hex8(uint8_t v)
    {
        char buf[3];
        std::snprintf(buf, sizeof(buf), "%02X", v);
        return buf;
    }

    static std::string hex_compact(const uint8_t *data, size_t len)
    {
        std::string out;
        out.reserve(len * 2);
        for (size_t i = 0; i < len; ++i) out += hex8(data[i]);
        return out;
    }

    static std::string uid_colon_hex(const std::vector<uint8_t> &uid)
    {
        std::string out;
        for (size_t i = 0; i < uid.size(); ++i) {
            if (i) out += ":";
            out += hex8(uid[i]);
        }
        return out;
    }

    bool dump_mfc(const I2cCardInfo &card,
                  const std::string &tag_type,
                  const std::vector<std::string> *mfc_key_hex,
                  std::vector<std::string> &out_lines,
                  const std::function<void(const std::string &)> *progress,
                  std::string *error)
    {
        const int sector_count = mfc_sector_count_for(card.protocol, tag_type);
        const int block_count = (sector_count == 40) ? 256 : ((sector_count == 5) ? 20 : 64);

        std::vector<std::array<uint8_t, 6>> keys;
        const auto defaults = default_keys();
        keys.assign(defaults.begin(), defaults.end());
        if (mfc_key_hex) {
            for (const auto &line : *mfc_key_hex) {
                std::array<uint8_t, 6> k{};
                if (parse_key12(line, k)) keys.push_back(k);
            }
        }

        std::vector<uint8_t> uid;
        uint8_t sak = 0;
        if (!reselect(uid, sak)) {
            if (error) *error = "card lost before dump";
            return false;
        }

        out_lines.assign(static_cast<size_t>(block_count), std::string());
        bool any_ok = false;
        int first_failed_sector = -1;

        for (int sector = 0; sector < sector_count; ++sector) {
            const int trailer = mfc_sector_trailer_block(sector);
            const int first = mfc_sector_first_block(sector);
            const int count = mfc_sector_block_count(sector);

            bool authed = false;
            for (const auto &key : keys) {
                for (bool key_b : {false, true}) {
                    if (mifare_authenticate(static_cast<uint8_t>(trailer), key_b, key, uid)) {
                        authed = true;
                        break;
                    }
                    // Auth failure can leave the card in an odd state — reselect.
                    std::vector<uint8_t> fresh_uid;
                    uint8_t fresh_sak = 0;
                    if (!reselect(fresh_uid, fresh_sak)) {
                        if (error) *error = "Card UID changed, rescan card";
                        return false;
                    }
                    uid = fresh_uid;
                }
                if (authed) break;
            }

            if (!authed) {
                if (first_failed_sector < 0) first_failed_sector = sector;
                if (progress && *progress) {
                    char buf[64];
                    std::snprintf(buf, sizeof(buf), "sector %02d auth failed", sector);
                    (*progress)(buf);
                }
                continue;
            }

            for (int b = 0; b < count; ++b) {
                const int block = first + b;
                uint8_t data[16];
                if (mifare_read_block(static_cast<uint8_t>(block), data)) {
                    char prefix[8];
                    std::snprintf(prefix, sizeof(prefix), "%02d:", block);
                    out_lines[static_cast<size_t>(block)] =
                        std::string(prefix) + hex_compact(data, 16);
                    any_ok = true;
                } else if (first_failed_sector < 0) {
                    first_failed_sector = sector;
                }
            }
        }

        if (!any_ok) {
            if (error) *error = "MFC dump failed (no block read)";
            return false;
        }
        if (first_failed_sector >= 0) {
            char buf[80];
            std::snprintf(buf, sizeof(buf), "partial dump (sector %02d unread)", first_failed_sector);
            if (error) *error = buf;
            return false;
        }
        if (error) error->clear();
        return true;
    }

    bool dump_ntag(const I2cCardInfo &card,
                   std::vector<std::string> &out_lines,
                   const std::function<void(const std::string &)> *progress,
                   std::string *error)
    {
        // Read 4 pages (16 bytes) at a time, up to the family's capacity.
        int pages = 20;   // MFUL
        if (card.protocol == "NTAG213") pages = 45;
        else if (card.protocol == "NTAG215") pages = 135;
        else if (card.protocol == "NTAG216") pages = 231;

        out_lines.assign(static_cast<size_t>(pages), std::string());
        bool any_ok = false;
        int first_failed = -1;
        for (int page = 0; page < pages; page += 4) {
            uint8_t cmd[2] = {0x30, static_cast<uint8_t>(page)};
            uint8_t rx[18];
            size_t rx_len = 0;
            if (!transceive(cmd, 2, 0, true, true, rx, sizeof(rx), rx_len) || rx_len < 16) {
                if (first_failed < 0) first_failed = page;
                continue;
            }
            for (int i = 0; i < 4 && page + i < pages; ++i) {
                char prefix[8];
                std::snprintf(prefix, sizeof(prefix), "%02d:", page + i);
                out_lines[static_cast<size_t>(page + i)] =
                    std::string(prefix) + hex_compact(rx + static_cast<size_t>(i) * 4, 4);
                any_ok = true;
            }
            if (progress && *progress) {
                char buf[48];
                std::snprintf(buf, sizeof(buf), "page %03d ok", page);
                (*progress)(buf);
            }
        }
        if (!any_ok) {
            if (error) *error = "NTAG/Ultralight dump failed";
            return false;
        }
        if (first_failed >= 0) {
            if (error) *error = "partial dump (read failed)";
            return false;
        }
        if (error) error->clear();
        return true;
    }

    // ── write implementations ────────────────────────────────────────────────

    static std::vector<std::pair<int, std::array<uint8_t, 16>>>
    parse_mfc_block_lines(const std::vector<std::string> &lines)
    {
        std::vector<std::pair<int, std::array<uint8_t, 16>>> out;
        for (const auto &line : lines) {
            const auto colon = line.find(':');
            if (colon == std::string::npos) continue;
            int index = -1;
            try {
                index = std::stoi(line.substr(0, colon));
            } catch (...) {
                continue;
            }
            std::string hex;
            for (size_t i = colon + 1; i < line.size(); ++i)
                if (std::isxdigit(static_cast<unsigned char>(line[i]))) hex.push_back(line[i]);
            if (hex.size() < 32) continue;
            std::array<uint8_t, 16> data{};
            for (int i = 0; i < 16; ++i)
                data[static_cast<size_t>(i)] = static_cast<uint8_t>(
                    std::strtoul(hex.substr(static_cast<size_t>(i) * 2, 2).c_str(), nullptr, 16));
            out.emplace_back(index, data);
        }
        return out;
    }

    bool write_mfc(const I2cCardInfo &card,
                   const std::vector<std::string> &lines,
                   const std::vector<std::string> *mfc_key_hex,
                   const std::function<void(const std::string &)> *progress,
                   std::string *error)
    {
        const auto blocks = parse_mfc_block_lines(lines);
        if (blocks.empty()) {
            if (error) *error = "no block data";
            return false;
        }

        std::vector<std::array<uint8_t, 6>> keys;
        const auto defaults = default_keys();
        keys.assign(defaults.begin(), defaults.end());
        if (mfc_key_hex) {
            for (const auto &line : *mfc_key_hex) {
                std::array<uint8_t, 6> k{};
                if (parse_key12(line, k)) keys.push_back(k);
            }
        }

        std::vector<uint8_t> uid;
        uint8_t sak = 0;
        if (!reselect(uid, sak)) {
            if (error) *error = "card lost before write";
            return false;
        }

        int written = 0;
        for (const auto &entry : blocks) {
            const int block = entry.first;
            if (block < 0 || block > 255) continue;

            bool authed = false;
            for (const auto &key : keys) {
                for (bool key_b : {false, true}) {
                    if (mifare_authenticate(static_cast<uint8_t>(block), key_b, key, uid)) {
                        authed = true;
                        break;
                    }
                    std::vector<uint8_t> fresh_uid;
                    uint8_t fresh_sak = 0;
                    if (!reselect(fresh_uid, fresh_sak)) {
                        if (error) *error = "Card UID changed, rescan card";
                        return false;
                    }
                    uid = fresh_uid;
                }
                if (authed) break;
            }
            if (!authed) {
                if (error) *error = "write auth failed";
                return false;
            }

            if (!mifare_write_block(static_cast<uint8_t>(block), entry.second.data())) {
                if (error) *error = "block write failed";
                return false;
            }
            ++written;
            if (progress && *progress) {
                char buf[48];
                std::snprintf(buf, sizeof(buf), "block %02d written", block);
                (*progress)(buf);
            }
        }
        (void)card;
        if (error) error->clear();
        return written == static_cast<int>(blocks.size());
    }

    bool write_ntag(const I2cCardInfo &card,
                    const std::vector<std::string> &lines,
                    const std::function<void(const std::string &)> *progress,
                    std::string *error)
    {
        const auto blocks = parse_mfc_block_lines(lines);
        if (blocks.empty()) {
            if (error) *error = "no page data";
            return false;
        }
        for (const auto &entry : blocks) {
            const int page = entry.first;
            if (page < 0 || page > 255) continue;
            if (!ntag_write_page(static_cast<uint8_t>(page), entry.second.data())) {
                if (error) *error = "page write failed";
                return false;
            }
            if (progress && *progress) {
                char buf[48];
                std::snprintf(buf, sizeof(buf), "page %03d written", page);
                (*progress)(buf);
            }
        }
        (void)card;
        if (error) error->clear();
        return true;
    }

    int      fd_ = -1;
    uint8_t  addr_ = 0;
    bool     fmt_shift1_ = true;
    uint8_t  version_ = 0;
    std::string bus_path_;
};

}  // namespace nfc_app
