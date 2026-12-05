#pragma once

#include "nfc_hex_logger.hpp"
#include "nfc_i2c_device.hpp"
#include "nfc_spi_device.hpp"
#include "nfc_mfc_emulator.hpp"
#include "nfc_protocol.hpp"
#include "nfc_mfc_autopwn.hpp"
#include "nfc_storage.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <sstream>
#include <set>
#include <thread>
#include <tuple>
#include <unordered_map>
#if defined(__linux__)
#include <pthread.h>
#include <sched.h>
#endif

namespace nfc_app {

// Declared here to keep nfc_device_service.hpp independent of helper definition order.
ProtocolKind i2c_protocol_to_kind(const std::string &proto);
std::string i2c_protocol_to_tag_type(const std::string &proto);

struct ConnectionState {
    bool connected = false;
    TransportEndpoint endpoint;
    std::string status = "Disconnected";
    std::string detail = "Select endpoint";
    bool pn532_ready = false;
    DeviceKind device_kind = DeviceKind::Unknown;
};

struct MfcDumpProgress {
    bool visible = false;
    std::string stage;
    std::string detail;
    int current = 0;
    int total = 0;
    int keys_found = 0;
    int keys_total = 0;
    int firmware_complete = 0;
    int firmware_total = 0;
    std::string method;
    std::string candidate_key;
    int sector = -1;
    int block = -1;
    int remaining_s = 0;
    int elapsed_s = 0;
    // Per key-slot state, index = sector*2 + (0=Key A, 1=Key B):
    // 0 = unknown (grey), 1 = known (green), 2 = in progress (orange blink).
    std::array<uint8_t, 80> keys{};
};

struct ScanState {
    bool running = false;
    bool has_result = false;
    SavedRecord last_record;
    std::string status = "Idle";
    std::string error;
    MfcDumpProgress mfc_progress;
};

struct Pn532NdefState {
    bool running = false;
    std::string uri = "https://m5stack.com";
    std::string status = "Idle";
    std::string error;
};

enum class UidMagicGeneration {
    Gen1A = 0,
    Gen2,
    Gen3,
    Gen4,
};

class NfcDeviceService {
    struct UhfTagSnapshot;
public:
    enum class UhfMemoryBank {
        Epc = 0,
        Tid,
        User,
    };

    struct UhfTableRow {
        std::string epc;
        std::string rssi;
        std::string antenna;
        int read_count = 0;
        std::string first_seen;
        std::string last_seen;
    };

    struct NfcUnitEmuStartState {
        bool running = false;
        bool has_result = false;
        bool ok = false;
        std::string status;
        std::string error;
        std::string profile;
    };

    NfcDeviceService()
    {
        // Ensure emulator default JSON files exist at app startup
        // (copies from app-bundled config/defaults/ if needed)
        storage_.ensure_emulator_jsons();

        refresh_endpoints();
        emulator_slots_by_protocol_ = storage_.load_emulator_slots_by_protocol();
        uart_config_ = storage_.load_uart_config();
        // Apply saved baud rate to any already-enumerated UART endpoint
        for (auto &ep : endpoints_) {
            if (ep.kind == TransportKind::UartSerial &&
                ep.path == uart_config_.device_path) {
                ep.baud_rate = uart_config_.baud_rate;
            }
        }
        // Restore last-used transport kind + path so the UI starts on the right mode
        const TransportKind saved_kind = storage_.load_last_transport_kind();
        std::string saved_path = storage_.load_last_endpoint_path();
#if defined(__linux__)
        // Migrate the earlier CAP software-CS selection to its dedicated node.
        if (saved_kind == TransportKind::SpiBus && saved_path == "/dev/spidev0.1" &&
            ::access("/dev/spidev0.2", F_OK) == 0) saved_path = "/dev/spidev0.2";
#endif
        if (saved_kind != TransportKind::Mock) {
            intended_kind_ = saved_kind;
            bool restored = false;

            // First priority: restore exact endpoint path for all transport kinds.
            if (!saved_path.empty()) {
                for (int i = 0; i < static_cast<int>(endpoints_.size()); ++i) {
                    if (endpoints_[i].kind == saved_kind && endpoints_[i].path == saved_path) {
                        selected_endpoint_ = i;
                        restored = true;
                        break;
                    }
                }
            }

            // SPI/I2C endpoints are often on-demand; synthesize when not enumerated.
            if (!restored &&
                (saved_kind == TransportKind::SpiBus || saved_kind == TransportKind::I2cBus) &&
                !saved_path.empty()) {
                TransportEndpoint ep;
                ep.kind  = saved_kind;
                ep.path  = saved_path;
                ep.label = (saved_kind == TransportKind::SpiBus ? "SPI " : "I2C ") + saved_path;
                endpoints_.push_back(ep);
                selected_endpoint_ = static_cast<int>(endpoints_.size()) - 1;
                restored = true;
            }

            // Fallback: first endpoint by kind (UART prefers configured path).
            if (!restored) {
                const std::string uart_prefer_path = !saved_path.empty() ? saved_path : uart_config_.device_path;
                for (int i = 0; i < static_cast<int>(endpoints_.size()); ++i) {
                    if (endpoints_[i].kind != saved_kind) continue;
                    if (saved_kind == TransportKind::UartSerial &&
                        !uart_prefer_path.empty() &&
                        endpoints_[i].path != uart_prefer_path) {
                        continue;
                    }
                    selected_endpoint_ = i;
                    restored = true;
                    break;
                }
            }
        }
    }

    ~NfcDeviceService()
    {
        stop_uhf_continuous_scan();
        cancel_hw_upload_.store(true);
        cancel_hw_mfkey_.store(true);
        cancel_mfc_autopwn_.store(true);
        if (staticnested_thread_.joinable()) staticnested_thread_.join();
        if (nfc_unit_emu_start_thread_.joinable()) nfc_unit_emu_start_thread_.join();
        stop_nfcunit_emulation_worker(false);
        stop_spi_emulation_worker(false);
        stop_pn532_ndef_emulation();
        if (uart_test_thread_.joinable()) uart_test_thread_.join();
        if (hw_upload_thread_.joinable()) hw_upload_thread_.join();
        if (scan_thread_.joinable()) scan_thread_.join();
        if (probe_thread_.joinable()) probe_thread_.join();
        if (emu_probe_thread_.joinable()) emu_probe_thread_.join();
        disconnect();
    }

    // ── Hardware EMU slot probe (PN532Killer) ────────────────────────────────
    struct EmuSlotInfo {
        bool probed      = false;
        std::string uid;           // empty if not available
        std::string block0_hex;    // hex string of first block/page, empty if n/a
        // Full dump — populated only when user triggers "Download Data"
        std::vector<std::string> dump_lines;  // formatted hex lines (e.g. "00: 34 5D 80 C4 ...")
        bool dump_loaded = false;
    };

    EmuSlotInfo emu_slot_info(ProtocolKind protocol, int slot) const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        auto it = emu_slot_cache_.find({protocol, slot});
        return (it != emu_slot_cache_.end()) ? it->second : EmuSlotInfo{};
    }

    bool emu_probe_running() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return emu_probe_running_;
    }

    std::string emu_probe_error() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return emu_probe_error_;
    }

    // Switch hardware emulator slot + probe block0 in background thread.
    // Cancels any in-progress probe so the new switch is never silently dropped.
    bool hw_switch_emu_slot_and_probe(ProtocolKind protocol, int slot)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (scan_.running) return false;
        }
        // Signal any running probe to stop, then join it.
        cancel_emu_probe_.store(true);
        if (emu_probe_thread_.joinable()) emu_probe_thread_.join();
        cancel_emu_probe_.store(false);

        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            emu_probe_running_ = true;
            emu_probe_error_.clear();
        }
        emu_probe_thread_ = std::thread([this, protocol, slot]() {
            perform_emu_slot_probe(protocol, slot);
        });
        return true;
    }

    static uint8_t emu_type_byte(ProtocolKind p)
    {
        switch (p) {
        case ProtocolKind::MifareClassic: return 0x01;
        case ProtocolKind::Iso15693:      return 0x03;
        default:                          return 0x02;  // NTAG / Iso14443A
        }
    }

    // Cycle HW EMU protocol: MFC → NTAG(Iso14443A) → ISO15693 → MFC
    void cycle_hw_emu_protocol()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (selected_emulator_protocol_ == ProtocolKind::MifareClassic)
            selected_emulator_protocol_ = ProtocolKind::Iso14443A;
        else if (selected_emulator_protocol_ == ProtocolKind::Iso14443A)
            selected_emulator_protocol_ = ProtocolKind::Iso15693;
        else
            selected_emulator_protocol_ = ProtocolKind::MifareClassic;
    }

    // Start async full dump download from HW EMU slot. Results stored in EmuSlotInfo::dump_lines.
    bool hw_start_emu_dump_async(ProtocolKind protocol, int slot)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (scan_.running) return false;
        }
        cancel_emu_dump_.store(true);
        if (emu_dump_thread_.joinable()) emu_dump_thread_.join();
        cancel_emu_dump_.store(false);

        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            emu_dump_running_ = true;
        }
        emu_dump_thread_ = std::thread([this, protocol, slot]() {
            perform_emu_slot_dump(protocol, slot);
        });
        return true;
    }

    bool emu_dump_running() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return emu_dump_running_;
    }

    // Start asynchronous upload of a saved MFC record to the given HW EMU slot (0-based).
    // Returns false if already running or scan is running.
    bool hw_start_upload_async(int slot, const SavedRecord &record)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (scan_.running) return false;
            if (record.tag.raw_data.size() != 64) return false;
        }
        cancel_hw_upload_.store(true);
        if (hw_upload_thread_.joinable()) hw_upload_thread_.join();
        cancel_hw_upload_.store(false);
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            hw_upload_running_  = true;
            hw_upload_progress_ = 0;
            hw_upload_ok_       = false;
        }
        hw_upload_thread_ = std::thread([this, slot, record]() {
            perform_hw_upload(slot, record);
        });
        return true;
    }

    bool hw_upload_running() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return hw_upload_running_;
    }

    int hw_upload_progress() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return hw_upload_progress_;
    }

    bool hw_upload_ok() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return hw_upload_ok_;
    }

    void refresh_endpoints()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::string previous_path;
        TransportKind previous_kind = intended_kind_;
        if (!endpoints_.empty() && selected_endpoint_ < static_cast<int>(endpoints_.size())) {
            previous_path = endpoints_[selected_endpoint_].path;
            previous_kind = endpoints_[selected_endpoint_].kind;
        }

        endpoints_ = NfcTransportFactory::enumerate_endpoints();
        if (selected_endpoint_ >= static_cast<int>(endpoints_.size())) selected_endpoint_ = 0;
        if (endpoints_.empty()) return;

        // Keep previous concrete endpoint selection whenever possible.
        if (!previous_path.empty()) {
            for (int i = 0; i < static_cast<int>(endpoints_.size()); ++i) {
                if (endpoints_[i].kind == previous_kind && endpoints_[i].path == previous_path) {
                    selected_endpoint_ = i;
                    return;
                }
            }
        }

        // Auto-select the first USB endpoint when the intended mode is USB (default at startup).
        if (intended_kind_ == TransportKind::UsbSerial) {
            for (int i = 0; i < static_cast<int>(endpoints_.size()); ++i) {
                if (endpoints_[i].kind == TransportKind::UsbSerial) {
                    selected_endpoint_ = i;
                    break;
                }
            }
        }
    }

    bool recover_usb_endpoints(std::string *status = nullptr)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (transport_) transport_->close();
            transport_.reset();
            connection_ = ConnectionState{};
            scan_.mfc_progress = MfcDumpProgress{};
        }

        const bool recovered = NfcTransportFactory::recover_ext_usb(status);
        refresh_endpoints();
        const bool available = !usb_endpoints().empty();
        if (recovered && !available && status) *status = "USB device disappeared";
        return recovered && available;
    }

    // ── Device probe ─────────────────────────────────────────────────────────

    // Start background probe of all non-mock endpoints.
    // Results become available via probe_results().
    void start_probe_all()
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (probe_running_) return;
            probe_running_ = true;
            // Initialise result list with "probing" placeholders
            probe_results_.clear();
            for (const auto &ep : endpoints_) {
                if (ep.kind == TransportKind::I2cBus) continue;
                DeviceProbeResult r;
                r.path      = ep.path;
                r.transport = ep.kind;
                r.probing   = true;
                probe_results_.push_back(r);
            }
            if (probe_results_.empty()) {
                probe_running_ = false;
                return;
            }
        }
        if (probe_thread_.joinable()) probe_thread_.join();
        probe_thread_ = std::thread([this]() { perform_probe_all(); });
    }

    bool probe_running() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return probe_running_;
    }

    std::vector<DeviceProbeResult> probe_results() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return probe_results_;
    }

    // ── UART configuration ───────────────────────────────────────────────────

    UartConfig uart_config() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return uart_config_;
    }

    void set_uart_config(const UartConfig &cfg)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        uart_config_ = cfg;
        // Update any matching UART endpoint's baud rate
        for (auto &ep : endpoints_) {
            if (ep.kind == TransportKind::UartSerial && ep.path == cfg.device_path) {
                ep.baud_rate = cfg.baud_rate;
            }
        }
        storage_.save_uart_config(cfg);

        // Apply TX/RX GPIO pinmux via pinctrl if pins are specified.
        // This allows dynamic switching e.g. between different GPIO pairs.
        apply_uart_pins(cfg.tx_pin, cfg.rx_pin);
    }

    static void apply_uart_pins(int tx_pin, int rx_pin)
    {
        // Only act if at least one pin is explicitly configured.
        if (tx_pin < 0 && rx_pin < 0) return;

        // Use pinctrl (RPi utility) to set ALT5 for UART1 TXD1/RXD1.
        auto set_pin = [](int pin) {
            if (pin < 0) return std::string{};
            char buf[128];
            std::snprintf(buf, sizeof(buf), "pinctrl set %d a5", pin);  // ALT5 = TXD1/RXD1
            return std::string{buf};
        };
        std::string tx_cmd = set_pin(tx_pin);
        std::string rx_cmd = set_pin(rx_pin);

        if (!tx_cmd.empty() || !rx_cmd.empty()) {
            std::string combined;
            combined += "( ";
            if (!tx_cmd.empty()) combined += tx_cmd + " ; ";
            if (!rx_cmd.empty()) combined += rx_cmd + " ; ";
            combined += ") 2>/dev/null &";  // fire-and-forget in background
            std::system(combined.c_str());
        }
    }

    // Returns UART endpoints only (no mock, no USB)
    std::vector<TransportEndpoint> uart_endpoints() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<TransportEndpoint> out;
        for (const auto &ep : endpoints_) {
            if (ep.kind == TransportKind::UartSerial) out.push_back(ep);
        }
        return out;
    }

    // ── Async UART connection test ───────────────────────────────────────────
    // Launches a background thread that:
    //   1. Opens the UART port and sends wakeup + SAMConfig + FWVersion frames
    //   2. Logs every TX/RX byte (hex) to both a file and uart_test_log_lines_
    //   3. Sets uart_test_result_ when done.
    // Call uart_test_running() to poll; drain_uart_test_logs() to collect lines.
    void start_uart_test()
    {
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            if (uart_test_running_) return; // already running
            uart_test_running_ = true;
            uart_test_log_lines_.clear();
            uart_test_result_.clear();
            NfcHexLog::get().clear();
        }
        if (uart_test_thread_.joinable()) uart_test_thread_.join();
        uart_test_thread_ = std::thread([this]() {
            // Resolve config
            UartConfig cfg;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                cfg = uart_config_;
                if (cfg.device_path.empty()) {
                    for (const auto &ep : endpoints_) {
                        if (ep.kind == TransportKind::UartSerial) {
                            cfg.device_path = ep.path;
                            if (cfg.baud_rate <= 0) cfg.baud_rate = ep.baud_rate;
                            break;
                        }
                    }
                }
            }
            if (cfg.device_path.empty()) {
                finish_uart_test("No UART port found (/dev/ttyAMA*)");
                return;
            }
            const int baud = 115200; // fixed baud rate

            // Open log file — use date-based naming like USB PN532Killer logs
            const std::string log_dir = storage_.root_dir() + "/logs";
            ::mkdir(log_dir.c_str(), 0755);
            time_t t = time(nullptr);
            struct tm tm_info;
            localtime_r(&t, &tm_info);
            char date_buf[20];
            std::snprintf(date_buf, sizeof(date_buf), "%04d-%02d-%02d",
                          tm_info.tm_year + 1900, tm_info.tm_mon + 1, tm_info.tm_mday);
            const std::string log_path = log_dir + "/uart-" + date_buf + ".txt";
            // NfcHexLog mode is already set by connect_async; no need to set again here
            FILE *fp = fopen(log_path.c_str(), "a");
            auto log_line = [&](const std::string &s) {
                {
                    std::lock_guard<std::mutex> lk(pending_log_mutex_);
                    uart_test_log_lines_.push_back(s);
                }
                if (fp) { fputs(s.c_str(), fp); fputc('\n', fp); fflush(fp); }
            };

            log_line("=== UART test " + cfg.device_path + " @" + std::to_string(baud) + " baud ===");

            // Build endpoint and open transport
            TransportEndpoint ep;
            ep.kind      = TransportKind::UartSerial;
            ep.path      = cfg.device_path;
            ep.baud_rate = baud;

            SerialTransport raw_transport;
            std::string open_error;
            if (!raw_transport.open(ep, &open_error)) {
                log_line("Open failed: " + open_error);
                if (fp) fclose(fp);
                finish_uart_test("Open failed: " + open_error);
                return;
            }

            // Wrap with a logging shim
            class LogTransport : public INfcTransport {
            public:
                INfcTransport *inner;
                std::function<void(const std::string&)> log;
               ssize_t write_bytes(const uint8_t *b, size_t n, std::string *err) override {
                    std::string hex;
                    // Strip HSU frame headers: preamble(3) + len(1) + lcs(1) + tfi(1)
                    if (n >= 6 && b[0] == 0x00 && b[1] == 0x00 && b[2] == 0xFF && b[3] > 0) {
                        const size_t data_start = 6;
                        const size_t data_end = data_start + (size_t)(b[3] - 1);
                        const size_t show_end = std::min(data_end, n);
                        for (size_t i = data_start; i < show_end; ++i) {
                            char buf[3]; std::snprintf(buf, sizeof(buf), "%02X", b[i]);
                            hex += buf;
                        }
                    } else {
                        for (size_t i = 0; i < n && i < 64; ++i) {
                            char buf[3]; std::snprintf(buf, sizeof(buf), "%02X", b[i]);
                            hex += buf;
                        }
                    }
                  if (!hex.empty()) log("NFC => " + hex);
                  return inner->write_bytes(b, n, err);
              }
              ssize_t read_bytes(uint8_t *b, size_t n, int timeout_ms, std::string *err) override {
                  ssize_t got = inner->read_bytes(b, n, timeout_ms, err);
                  if (got <= 0) return got;
                  // Drain immediately available continuation bytes (complete response frame)
                  {
                      const size_t max_drain = std::min(n, (size_t)40);
                      while ((size_t)got < max_drain) {
                          ssize_t more = inner->read_bytes(b + got, max_drain - (size_t)got, 10, nullptr);
                          if (more <= 0) break;
                          got += more;
                      }
                  }
                  std::string hex;
                   // Find the first HSU frame in received bytes and log just its payload
                   bool found_frame = false;
                   for (ssize_t off = 0; off <= got - 6; ++off) {
                       if (b[off] == 0x00 && b[off+1] == 0x00 && b[off+2] == 0xFF && b[off+3] >= 2) {
                           const uint8_t len = b[off + 3];
                           const size_t data_start = (size_t)off + 6;
                           const size_t data_end = data_start + (len > 0 ? (size_t)(len - 1) : 0);
                           if (data_end <= (size_t)got) {
                               for (size_t i = data_start; i < data_end; ++i) {
                                   char buf[3]; std::snprintf(buf, sizeof(buf), "%02X", b[i]);
                                   hex += buf;
                               }
                               found_frame = true;
                               break;
                           }
                       }
                   }
                   if (!found_frame) {
                       // No valid HSU frame found — log raw bytes
                       for (ssize_t ri = 0; ri < got && ri < 64; ++ri) { char buf[3]; std::snprintf(buf, sizeof(buf), "%02X", b[ri]); hex += buf; }
                   }
                  if (got > 64) hex += "...";
                  if (!hex.empty()) log("NFC <= " + hex);
                  return got;
              }
              bool is_open() const override { return inner->is_open(); }
               void close() override { inner->close(); }
                bool open(const TransportEndpoint &ep, std::string *err) override { return inner->open(ep, err); }
                TransportEndpoint endpoint() const override { return inner->endpoint(); }
            };
            LogTransport logging_transport;
            logging_transport.inner = &raw_transport;
            logging_transport.log   = log_line;

            Pn532KillerClient client(&logging_transport);
            std::string probe_error, firmware;
          log_line("Check PN532/PN532Killer@115200");
           const DeviceKind kind = client.detect_device(&firmware, &probe_error);
           raw_transport.close();

            std::string result;
            if (kind == DeviceKind::PN532Killer || kind == DeviceKind::PN532) {
                result = std::string("OK: ");
                result += firmware.empty() ? to_string(kind) : firmware;
                log_line("Check PN532/PN532Killer@115200 [OK]");
            } else {
                log_line("Check PN532/PN532Killer@115200 [FAIL]");
                log_line("Check UHF@115200");
                std::string io_err;
                TransportEndpoint uhf_ep;
                uhf_ep.baud_rate = ep.baud_rate;
                uhf_ep.path = ep.path;
                if (raw_transport.open(uhf_ep, &io_err)) {
                    std::vector<uint8_t> uhf_cmd = build_uhf_a0_frame(0x72, {});
                    if (raw_transport.write_bytes(uhf_cmd.data(), uhf_cmd.size(), &io_err)) {
                        uint8_t buf[256];
                        std::vector<uint8_t> rx_buf;
                        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
                        while (std::chrono::steady_clock::now() < deadline) {
                            std::string read_err;
                            ssize_t got = raw_transport.read_bytes(buf, sizeof(buf), 50, &read_err);
                            if (got > 0) { rx_buf.insert(rx_buf.end(), buf, buf + got); continue; }
                            break;
                        }
                        if (!rx_buf.empty()) {
                            if (rx_buf.size() >= 6 && rx_buf[0] == 0xA0 && rx_buf[3] == 0x72) {
                                std::string ver;
                                if (rx_buf.size() >= 8)
                                    ver = std::to_string((int)rx_buf[4]) + "." +
                                          std::to_string((int)rx_buf[5]) + "." +
                                          std::to_string((int)rx_buf[6]);
                                result = ver.empty() ? "UHF Reader" : ("UHF Reader v" + ver);
                                log_line("Check UHF@115200 [OK]");
                            }
                        }
                    }
                    raw_transport.close();
                }
                if (result.empty()) {
                    log_line("Check UHF@115200 [FAIL]");
                    result = "No Device Found";
                }
            }
            log_line("=== Result: " + result + " ===");
            if (fp) fclose(fp);
            finish_uart_test(result);
        });
    }

    bool uart_test_running() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return uart_test_running_;
    }

    // Drain pending log lines into out (appends). Returns true if test finished.
    bool drain_uart_test_logs(std::vector<std::string> &out, std::string &result_out)
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        out.insert(out.end(), uart_test_log_lines_.begin(), uart_test_log_lines_.end());
        uart_test_log_lines_.clear();
        if (!uart_test_running_ && !uart_test_result_.empty()) {
            result_out = uart_test_result_;
            return true; // finished
        }
        return false;
    }

    // Returns USB serial endpoints only (no mock, no UART)
    std::vector<TransportEndpoint> usb_endpoints() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<TransportEndpoint> out;
        for (const auto &ep : endpoints_) {
            if (ep.kind == TransportKind::UsbSerial) out.push_back(ep);
        }
        return out;
    }

    // Select a USB endpoint by path and reset connection state.
    // Returns true if found and selected.
    bool select_usb_endpoint_by_path(const std::string &path)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (int i = 0; i < static_cast<int>(endpoints_.size()); ++i) {
            if (endpoints_[i].path == path) {
                if (transport_) { transport_->close(); transport_.reset(); }
                connection_ = ConnectionState{};
                scan_.mfc_progress = MfcDumpProgress{};
                intended_kind_ = endpoints_[i].kind;
                selected_endpoint_ = i;
                storage_.save_last_endpoint(intended_kind_, endpoints_[i].path);
                return true;
            }
        }
        return false;
    }

    // Probe I2C buses on-demand. Returns only devices that responded to the probe.
    std::vector<TransportEndpoint> scan_i2c_devices()
    {
        return NfcTransportFactory::probe_i2c_devices();
    }

    // Enumerate SPI spidev* devices for the SpiSelect modal.
    std::vector<TransportEndpoint> enumerate_spi_devices()
    {
        return NfcTransportFactory::enumerate_spi_devices();
    }

    // Select a specific SPI endpoint for connection.
    void select_spi_endpoint(const TransportEndpoint &ep)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (transport_) { transport_->close(); transport_.reset(); }
        connection_ = ConnectionState{};
        scan_.mfc_progress = MfcDumpProgress{};
        intended_kind_ = TransportKind::SpiBus;
        storage_.save_last_endpoint(intended_kind_, ep.path);
        for (int i = 0; i < static_cast<int>(endpoints_.size()); ++i) {
            if (endpoints_[i].kind == TransportKind::SpiBus &&
                endpoints_[i].path == ep.path) {
                selected_endpoint_ = i;
                return;
            }
        }
        endpoints_.push_back(ep);
        selected_endpoint_ = static_cast<int>(endpoints_.size()) - 1;
    }

    // Select a specific I2C endpoint for connection. If the endpoint is not
    // already in the cached list (e.g. from an on-demand scan), it is appended.
    void select_i2c_endpoint(const TransportEndpoint &ep)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        // Disconnect current transport first
        if (transport_) { transport_->close(); transport_.reset(); }
        connection_ = ConnectionState{};
        scan_.mfc_progress = MfcDumpProgress{};
        intended_kind_ = TransportKind::I2cBus;
        storage_.save_last_endpoint(intended_kind_, ep.path);
        // Reuse existing slot if the path is already known
        for (int i = 0; i < static_cast<int>(endpoints_.size()); ++i) {
            if (endpoints_[i].kind == TransportKind::I2cBus &&
                endpoints_[i].path == ep.path) {
                selected_endpoint_ = i;
                return;
            }
        }
        // Not yet in list — append it
        endpoints_.push_back(ep);
        selected_endpoint_ = static_cast<int>(endpoints_.size()) - 1;
    }

    // Pin reference table for common M5CardputerZero UART ports
    // Returns {tx_pin, rx_pin} or {-1,-1} if unknown
    static std::pair<int,int> uart_pin_hint(const std::string &dev_path)
    {
        // AX620Q / CardputerZero UART mappings (from device tree reference)
        if (dev_path.find("ttyTHS0") != std::string::npos) return {14, 15};
        if (dev_path.find("ttyTHS1") != std::string::npos) return {16, 17};
        if (dev_path.find("ttyTHS2") != std::string::npos) return {18, 19};
        if (dev_path.find("ttyS0") != std::string::npos)   return {14, 15};
        if (dev_path.find("ttyAMA0") != std::string::npos) return {8, 9};   // RPi-style
        if (dev_path.find("ttyAMA1") != std::string::npos) return {0, 1};
        return {-1, -1};
    }

    std::vector<TransportEndpoint> endpoints() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return endpoints_;
    }

    TransportEndpoint current_endpoint() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!endpoints_.empty() && selected_endpoint_ < static_cast<int>(endpoints_.size())) {
            if (endpoints_[selected_endpoint_].kind == intended_kind_)
                return endpoints_[selected_endpoint_];
        }
        // No real endpoint for intended kind: return a synthetic one so UI can display the mode
        TransportEndpoint syn;
        syn.kind = intended_kind_;
        syn.path = "";
        syn.label = std::string(to_string(intended_kind_)) + " (no device)";
        syn.baud_rate = 0;
        return syn;
    }

    void cycle_endpoint(int delta)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (endpoints_.empty()) return;
        const int count = static_cast<int>(endpoints_.size());
        selected_endpoint_ = (selected_endpoint_ + delta + count) % count;
    }

    // Cycle through MOCK → USB → UART → MOCK, always including all three kinds.
    // Does NOT auto-connect; just selects the endpoint and returns.
    bool cycle_device_mode(std::string *status = nullptr)
    {
        // Save current path so we can restore stable selection after re-enumeration
        std::string current_path;
        TransportKind current_kind = TransportKind::UsbSerial;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            // Use intended_kind_ as the authoritative "current" so that if the
            // last cycle landed on an empty slot we still advance from there.
            current_kind = intended_kind_;
            if (!endpoints_.empty() && selected_endpoint_ < static_cast<int>(endpoints_.size())) {
                current_path = endpoints_[selected_endpoint_].path;
            }
        }

        refresh_endpoints();
        std::lock_guard<std::mutex> lock(mutex_);

        // Restore selected_endpoint_ by path after re-enumeration to avoid stale index
        if (!current_path.empty()) {
            for (int i = 0; i < static_cast<int>(endpoints_.size()); ++i) {
                if (endpoints_[i].path == current_path) {
                    selected_endpoint_ = i;
                    break;
                }
            }
        }

        // Build cycle: USB → UART → I2C → SPI (always; Mock removed).
        std::vector<TransportKind> cycle;
        cycle.push_back(TransportKind::UsbSerial);
        cycle.push_back(TransportKind::UartSerial);
        cycle.push_back(TransportKind::I2cBus);
        cycle.push_back(TransportKind::SpiBus);

        // current_kind already determined above (stable after refresh)

        // Find next kind in cycle
        TransportKind target_kind = cycle[0];
        for (size_t i = 0; i < cycle.size(); ++i) {
            if (cycle[i] == current_kind) {
                target_kind = cycle[(i + 1) % cycle.size()];
                break;
            }
        }

        // Select first endpoint matching target kind (prefer configured UART path)
        int target_index = -1;
        if (target_kind == TransportKind::UartSerial && !uart_config_.device_path.empty()) {
            for (int i = 0; i < static_cast<int>(endpoints_.size()); ++i) {
                if (endpoints_[i].kind == target_kind && endpoints_[i].path == uart_config_.device_path) {
                    target_index = i;
                    break;
                }
            }
        }
        if (target_index < 0) {
            for (int i = 0; i < static_cast<int>(endpoints_.size()); ++i) {
                if (endpoints_[i].kind == target_kind) {
                    target_index = i;
                    break;
                }
            }
        }
        // Disconnect old transport regardless of whether we found an endpoint
        if (transport_) { transport_->close(); transport_.reset(); }
        connection_ = ConnectionState{};
        scan_.mfc_progress = MfcDumpProgress{};
        intended_kind_ = target_kind;
        if (target_index >= 0 && target_index < static_cast<int>(endpoints_.size())) {
            storage_.save_last_endpoint(target_kind, endpoints_[target_index].path);
        } else {
            storage_.save_last_endpoint(target_kind, "");
        }

        if (target_index < 0) {
            // No physical device for this kind – stay in the slot, report it
            if (status) *status = std::string(to_string(target_kind)) + ": no device";
            return false;
        }

        selected_endpoint_ = target_index;
        if (status) *status = std::string("Mode: ") + to_string(target_kind);
        return true;
    }

    // Toggle between USB and UART endpoint groups, prefer configured UART path,
    // then auto-connect and probe the selected device.
    bool cycle_transport_mode(std::string *status = nullptr)
    {
        refresh_endpoints();

        TransportEndpoint selected;
        bool selected_ok = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            std::vector<TransportKind> available;
            bool has_usb = false;
            bool has_uart = false;
            for (const auto &ep : endpoints_) {
                if (ep.kind == TransportKind::UsbSerial) has_usb = true;
                if (ep.kind == TransportKind::UartSerial) has_uart = true;
            }
            if (has_usb) available.push_back(TransportKind::UsbSerial);
            if (has_uart) available.push_back(TransportKind::UartSerial);
            if (available.empty()) {
                if (status) *status = "No USB/UART device found";
                return false;
            }

            TransportKind current_kind = TransportKind::UsbSerial;
            if (!endpoints_.empty() && selected_endpoint_ < static_cast<int>(endpoints_.size())) {
                current_kind = endpoints_[selected_endpoint_].kind;
            }

            size_t next_kind_idx = 0;
            for (size_t i = 0; i < available.size(); ++i) {
                if (available[i] == current_kind) {
                    next_kind_idx = (i + 1) % available.size();
                    break;
                }
            }
            const TransportKind target_kind = available[next_kind_idx];

            int target_index = -1;
            if (target_kind == TransportKind::UartSerial && !uart_config_.device_path.empty()) {
                for (size_t i = 0; i < endpoints_.size(); ++i) {
                    if (endpoints_[i].kind == target_kind && endpoints_[i].path == uart_config_.device_path) {
                        target_index = static_cast<int>(i);
                        break;
                    }
                }
            }
            if (target_index < 0) {
                for (size_t i = 0; i < endpoints_.size(); ++i) {
                    if (endpoints_[i].kind == target_kind) {
                        target_index = static_cast<int>(i);
                        break;
                    }
                }
            }
            if (target_index < 0) {
                if (status) *status = "No endpoint for selected transport";
                return false;
            }

            if (transport_) transport_->close();
            transport_.reset();
            connection_ = ConnectionState{};
            scan_.mfc_progress = MfcDumpProgress{};
            selected_endpoint_ = target_index;
            selected = endpoints_[selected_endpoint_];
            selected_ok = true;
        }

        if (!selected_ok) return false;

        if (!connect_current()) {
            if (status) *status = std::string(to_string(selected.kind)) + " selected, connect failed";
            return false;
        }

        const auto state = connection_state();
        if (status) {
            *status = std::string(to_string(selected.kind)) + " -> " +
                      (state.pn532_ready ? state.detail : state.status);
        }
        return true;
    }

    bool connect_current(const std::function<void(const std::string &)> &probe_progress = {})
    {
        std::lock_guard<std::mutex> lock(mutex_);
        scan_.mfc_progress = MfcDumpProgress{};
        if (endpoints_.empty()) return false;

        TransportEndpoint open_endpoint = endpoints_[selected_endpoint_];
        std::string error;
        if (!open_transport_locked(open_endpoint, &error)) {
            connection_.connected = false;
            connection_.endpoint = open_endpoint;
            connection_.status = "Connect failed";
            connection_.detail = error;
            connection_.pn532_ready = false;
            connection_.device_kind = DeviceKind::NotConnected;
            transport_.reset();
            return false;
        }

        connection_.connected = true;
        connection_.endpoint = endpoints_[selected_endpoint_];
        connection_.status = std::string("Connected ") + to_string(connection_.endpoint.kind);
        connection_.detail = connection_.endpoint.path;
        connection_.pn532_ready = false;
        connection_.device_kind = DeviceKind::Unknown;
        storage_.save_last_endpoint(connection_.endpoint.kind, connection_.endpoint.path);

        // Set log file mode prefix based on transport type.
        if (connection_.endpoint.kind == TransportKind::I2cBus) {
            NfcHexLog::get().set_mode("iic");
        } else if (connection_.endpoint.kind == TransportKind::SpiBus) {
            NfcHexLog::get().set_mode("spi");
        } else {
            NfcHexLog::get().set_mode("uart");
        }

        const auto paced_log = [this](const std::string &line) {
            push_log(line);
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
        };
        const auto report_probe = [&](const std::string &name, int baud, bool done, bool ok) {
            if (!probe_progress) return;
            std::string line = "Checking " + name + " @" + std::to_string(baud) + " ...";
            if (done) line += ok ? " [OK]" : " [FAIL]";
            probe_progress(line);
        };
        const auto open_at_baud = [this](int baud, std::string *open_error) -> bool {
            if (connection_.endpoint.baud_rate == baud) return true;
            TransportEndpoint ep = connection_.endpoint;
            ep.baud_rate = baud;
            if (!open_transport_locked(ep, open_error)) return false;
            connection_.endpoint = ep;
            return true;
        };
        const auto reopen_at_baud = [this](int baud, std::string *open_error) -> bool {
            TransportEndpoint ep = connection_.endpoint;
            ep.baud_rate = baud;
            if (!open_transport_locked(ep, open_error)) return false;
            connection_.endpoint = ep;
            return true;
        };

        // ====================================================================
        // Shared USB/UART probing order. USB product-name hints take priority:
        //   CZUHF/FZUHF -> UHF @115200/@9600 first
        //   PN532Killer -> Killer-only command first
        // Unknown names retain the generic PN532 -> UHF fallback order.
        // Log each step immediately (paced 300ms) instead of flushing at end.
        // ====================================================================
        if (connection_.endpoint.kind == TransportKind::UartSerial ||
            connection_.endpoint.kind == TransportKind::UsbSerial) {
            const char *transport_name =
                (connection_.endpoint.kind == TransportKind::UsbSerial) ? "USB" : "UART";
            const std::string endpoint_path = connection_.endpoint.path;
            std::string endpoint_label_upper = connection_.endpoint.label;
            std::transform(endpoint_label_upper.begin(), endpoint_label_upper.end(),
                           endpoint_label_upper.begin(), [](unsigned char ch) {
                               return static_cast<char>(std::toupper(ch));
                           });
            const bool endpoint_is_named_uhf =
                connection_.endpoint.kind == TransportKind::UsbSerial &&
                (endpoint_label_upper.find("CZUHF") != std::string::npos ||
                 endpoint_label_upper.find("FZUHF") != std::string::npos);
            const bool endpoint_is_known_uhf = endpoint_is_named_uhf ||
                (connection_.endpoint.kind == TransportKind::UsbSerial &&
                 endpoint_label_upper.find("PN532") == std::string::npos &&
                 connection_.endpoint.usb_vid == 0x1A86 &&
                 (connection_.endpoint.usb_pid == 0x55D3 ||
                  connection_.endpoint.usb_pid == 0xFE1C));
            const bool endpoint_is_named_killer =
                connection_.endpoint.kind == TransportKind::UsbSerial &&
                endpoint_label_upper.find("PN532KILLER") != std::string::npos;

            std::string open_error;
            if (!open_at_baud(115200, &open_error)) {
                connection_.connected = false;
                connection_.status = "Connect failed";
                connection_.detail = std::string(transport_name) + " open@115200 failed: " + open_error;
                connection_.device_kind = DeviceKind::NotConnected;
                paced_log(std::string(transport_name) + " open@115200 failed: " + open_error);
                return false;
            }

            auto try_uhf = [&](int baud) -> bool {
                std::string baud_open_error;
                report_probe("UHF Reader", baud, false, false);
                paced_log(std::string("Probe UHF Reader @") + std::to_string(baud) +
                          " (" + transport_name + ")");
                // Start every protocol probe from a clean serial session.  A
                // failed PN532 probe can otherwise leave delayed D5 frames for
                // UHF, and a failed UHF A0/BB probe can hide a plain PN532 on a
                // CH340 adapter.
                if (!reopen_at_baud(baud, &baud_open_error)) {
                    paced_log(std::string("Probe UHF Reader @") + std::to_string(baud) +
                              " -> open failed: " + baud_open_error);
                    report_probe("UHF Reader", baud, true, false);
                    return false;
                }
                std::string uhf_detail;
                bool uhf_responded = false;
                // The reader MCU can need a few hundred milliseconds after USB
                // enumeration. Require a real firmware reply; VID/PID alone only
                // proves that the bridge enumerated.
                const int attempts = endpoint_is_known_uhf ? 5 : 1;
                for (int attempt = 0; attempt < attempts && !uhf_responded; ++attempt) {
                    uhf_responded = uhf_detect_on_open_transport_locked(
                        transport_.get(), &uhf_detail);
                    if (!uhf_responded && attempt + 1 < attempts) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(120));
                    }
                }
                if (!uhf_responded) {
                    paced_log(std::string("Probe UHF Reader @") + std::to_string(baud) + " -> FAIL");
                    report_probe("UHF Reader", baud, true, false);
                    return false;
                }
                connection_.device_kind = DeviceKind::UHFReader;
                connection_.pn532_ready = false;
                connection_.status = "Connected UHF Reader";
                connection_.detail = (uhf_detail.empty()
                    ? (std::string("UHFReader @ ") + endpoint_path)
                    : uhf_detail) + " @" + std::to_string(baud);
                paced_log(std::string("Probe UHF Reader @") + std::to_string(baud) + " -> OK");
                report_probe("UHF Reader", baud, true, true);
                return true;
            };

            // A descriptive USB product name is a stronger routing signal than
            // the generic serial-port probe order. Confirm the hinted protocol
            // first so known devices never begin with a PN532 check.
            if (endpoint_is_known_uhf) {
                if (try_uhf(115200)) return true;
                if (try_uhf(9600)) return true;
                paced_log("Named UHF probe failed; trying generic detection");
            }

            if (endpoint_is_named_killer) {
                report_probe("PN532Killer", 115200, false, false);
                paced_log(std::string("Probe PN532Killer @115200") + " (" + transport_name + ")");
                if (!reopen_at_baud(115200, &open_error)) {
                    connection_.connected = false;
                    connection_.status = "Connect failed";
                    connection_.detail = std::string(transport_name) +
                                         " reopen@115200 failed: " + open_error;
                    connection_.device_kind = DeviceKind::NotConnected;
                    paced_log(connection_.detail);
                    return false;
                }
                std::string killer_error;
                std::string killer_firmware;
                Pn532KillerClient killer_client(transport_.get());
                if (killer_client.detect_pn532killer(&killer_firmware, &killer_error) ==
                    DeviceKind::PN532Killer) {
                    connection_.device_kind = DeviceKind::PN532Killer;
                    connection_.pn532_ready = true;
                    connection_.status = "Connected PN532Killer";
                    connection_.detail = (killer_firmware.empty() ? "PN532Killer" : killer_firmware) +
                                         " @ " + endpoint_path + " @115200";
                    paced_log("Probe PN532Killer @115200 -> OK");
                    report_probe("PN532Killer", 115200, true, true);
                    return true;
                }
                paced_log("Probe PN532Killer @115200 -> FAIL");
                report_probe("PN532Killer", 115200, true, false);
                if (!killer_error.empty()) {
                    paced_log(std::string("Probe PN532Killer @115200 detail: ") + killer_error);
                }
                paced_log("Named PN532Killer probe failed; trying generic detection");
            }

            report_probe("PN532", 115200, false, false);
            paced_log(std::string("Probe PN532 @115200") + " (" + transport_name + ")");
            std::string probe_error;
            std::string firmware;
            if (!reopen_at_baud(115200, &open_error)) {
                connection_.connected = false;
                connection_.status = "Connect failed";
                connection_.detail = std::string(transport_name) +
                                     " reopen@115200 failed: " + open_error;
                connection_.device_kind = DeviceKind::NotConnected;
                paced_log(connection_.detail);
                return false;
            }
            Pn532KillerClient client(transport_.get());
            const auto kind = client.detect_device(&firmware, &probe_error);

            if (kind == DeviceKind::PN532 || kind == DeviceKind::PN532Killer) {
                paced_log("Probe PN532 @115200 -> OK");
                report_probe("PN532", 115200, true, true);
            } else {
                paced_log("Probe PN532 @115200 -> FAIL");
                report_probe("PN532", 115200, true, false);
            }

            if (kind == DeviceKind::PN532) {
                const std::string fw_label = firmware.empty() ? "PN532" : firmware;
                connection_.device_kind = DeviceKind::PN532;
                connection_.pn532_ready = true;
                connection_.status = "Connected PN532";
                connection_.detail = fw_label + " @ " + endpoint_path + " @115200";
                return true;
            }

            if (kind == DeviceKind::PN532Killer) {
                report_probe("PN532Killer", 115200, false, false);
                paced_log(std::string("Probe PN532Killer @115200") + " (" + transport_name + ")");
                const std::string fw_label = firmware.empty() ? "PN532Killer" : firmware;
                connection_.device_kind = DeviceKind::PN532Killer;
                connection_.pn532_ready = true;
                connection_.status = "Connected PN532Killer";
                connection_.detail = fw_label + " @ " + endpoint_path + " @115200";
                paced_log("Probe PN532Killer @115200 -> OK");
                report_probe("PN532Killer", 115200, true, true);
                return true;
            }

            if (!probe_error.empty()) {
                paced_log(std::string("Probe PN532 @115200 detail: ") + probe_error);
            }
            if (!endpoint_is_known_uhf) {
                if (try_uhf(115200)) return true;
                if (try_uhf(9600)) return true;
            }

            // Opening a USB/UART port is not a successful reader connection.
            // Release it so a failed probe can be retried cleanly.
            if (transport_) { transport_->close(); transport_.reset(); }
            connection_.connected = false;
            connection_.device_kind = DeviceKind::NotConnected;
            connection_.pn532_ready = false;
            connection_.status = "Connect failed";
            connection_.detail = std::string("No known device on ") + transport_name +
                                 " (tested PN532/PN532Killer/UHF @9600/@115200)";
            return false;
        } else if (connection_.endpoint.kind == TransportKind::I2cBus) {
            // Parse "/dev/i2c-1:0x48" → bus + addr
            const std::string &path = connection_.endpoint.path;
            const auto colon_pos = path.rfind(':');
            if (colon_pos == std::string::npos) {
                connection_.detail = "I2C: invalid endpoint path (missing ':' separator)";
            } else {
                const std::string bus = path.substr(0, colon_pos);
                uint8_t addr = 0;
                try {
                    addr = static_cast<uint8_t>(std::stoul(path.substr(colon_pos + 1), nullptr, 16));
                } catch (...) {
                    connection_.connected = false;
                    connection_.device_kind = DeviceKind::NotConnected;
                    connection_.detail = "I2C: invalid address in endpoint";
                    return false;
                }

                // First I2C connect: force a short Grove power-cycle to recover
                // from stale peripheral state after previous EMU/reader mode.
                // Isolate the Grove pins first: an unpowered module back-loads
                // SDA/SCL and stalls I2C1, which would make the rail-enable
                // write fail and leave the module unpowered forever.
                NfcTransportFactory::grove_gpio_enable_bcm(4, false);
                NfcTransportFactory::set_grove_5v(false);
                std::this_thread::sleep_for(std::chrono::milliseconds(150));
                NfcTransportFactory::set_grove_5v(true);
                std::this_thread::sleep_for(std::chrono::milliseconds(350));
                NfcTransportFactory::grove_gpio_enable_bcm(4, true);
                std::this_thread::sleep_for(std::chrono::milliseconds(500));

                i2c_device_ = std::make_unique<I2cGroveNfcDevice>();
                std::string i2c_error;
                bool i2c_open_ok = i2c_device_->open(bus, addr, &i2c_error);
                if (!i2c_open_ok) {
                    // The bus may be wedged by a confused/unpowered module
                    // (SDA clamp): physical isolation + rail power-cycle
                    // on the hardware-verified long schedule, then one
                    // retry (see nfcunit_reopen_i2c_for_worker).
                    i2c_device_.reset();
                    NfcTransportFactory::grove_gpio_enable_bcm(4, false);
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    NfcTransportFactory::set_grove_5v(false);
                    std::this_thread::sleep_for(std::chrono::milliseconds(4000));
                    NfcTransportFactory::set_grove_5v(true);
                    std::this_thread::sleep_for(std::chrono::milliseconds(2000));
                    NfcTransportFactory::grove_gpio_enable_bcm(4, true);
                    std::this_thread::sleep_for(std::chrono::milliseconds(500));
                    i2c_device_ = std::make_unique<I2cGroveNfcDevice>();
                    i2c_open_ok = i2c_device_->open(bus, addr, &i2c_error);
                    if (!i2c_open_ok) i2c_device_.reset();
                }
                if (!i2c_open_ok) {
                    connection_.connected = false;
                    connection_.device_kind = DeviceKind::NotConnected;
                    connection_.detail = "I2C open failed: " + i2c_error;
                } else {
                    connection_.device_kind = i2c_device_->device_kind();
                    connection_.pn532_ready = true;
                    connection_.status = std::string("Connected ") + to_string(connection_.device_kind);
                    char ver[128];
                    std::snprintf(ver, sizeof(ver), "%s @%s",
                        to_string(connection_.device_kind), path.c_str());
                    connection_.detail = ver;
                    if (connection_.device_kind == DeviceKind::NFCUnit) {
                        nfc_unit_emu_profile_ = 0;
                        selected_emulator_protocol_ = ProtocolKind::Iso14443A;
                    }
                    if (connection_.device_kind == DeviceKind::GroveNFC ||
                        connection_.device_kind == DeviceKind::NFCUnit) {
                        // Ensure emulator defaults directory and dump files exist on first connect
                        storage_.ensure_emulator_defaults();
                        storage_.ensure_emulator_jsons();
                    }
                }
            }
        } else if (connection_.endpoint.kind == TransportKind::SpiBus) {
            spi_device_ = std::make_unique<NfcSpiDevice>();
            std::string spi_error;
            if (!spi_device_->open(connection_.endpoint.path, &spi_error)) {
                connection_.connected = false;
                connection_.device_kind = DeviceKind::NotConnected;
                connection_.detail = "SPI open failed: " + spi_error;
                std::fprintf(stderr,
                    "[NFC][ST25R3916] SPI open failed on %s: %s\n",
                    connection_.endpoint.path.c_str(),
                    spi_error.c_str());
                spi_device_.reset();
            } else {
                connection_.device_kind = spi_device_->device_kind();
                connection_.pn532_ready = true;
                connection_.status = std::string("Connected ") + to_string(connection_.device_kind);
                char ver[128];
                std::snprintf(ver, sizeof(ver), "%s @%s",
                    to_string(connection_.device_kind),
                    connection_.endpoint.path.c_str());
                connection_.detail = ver;
                if (spi_device_->accepted_nonstandard_ic()) {
                    std::fprintf(stderr,
                        "[NFC][ST25R3916] SPI connected via debug fallback (non-standard IC_ID): %s",
                        connection_.detail.c_str());
                } else {
                    std::fprintf(stderr,
                        "[NFC][ST25R3916] SPI connected: %s",
                        connection_.detail.c_str());
                }
                if (spi_device_->has_probe_7f00()) {
                    std::fprintf(stderr,
                        " probe7f00=[%02X %02X] probe_ok=%u\n",
                        static_cast<unsigned>(spi_device_->probe_7f00_rx0()),
                        static_cast<unsigned>(spi_device_->probe_7f00_rx1()),
                        spi_device_->probe_7f00_ok() ? 1u : 0u);
                } else {
                    std::fprintf(stderr, " probe7f00=[NA] probe_ok=0\n");
                }
            }
        }
        return true;
    }

    void disconnect()
    {
        cancel_mfc_autopwn_.store(true);
        if (mfc_autopwn_active_.load() && scan_thread_.joinable()) scan_thread_.join();
        stop_nfcunit_emulation_worker(false);
        stop_spi_emulation_worker(true);
        stop_nfcunit_mfkey_sniffer(false);
        std::lock_guard<std::mutex> lock(mutex_);
        if (transport_) transport_->close();
        transport_.reset();
        if (grove_emu_running_ && i2c_device_) i2c_device_->stopEmulation();
        grove_emu_running_ = false;
        i2c_device_.reset();
        spi_device_.reset();
        connection_ = ConnectionState{};
        scan_.mfc_progress = MfcDumpProgress{};
    }

    ConnectionState connection_state() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return connection_;
    }

    ScanState scan_state() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return scan_;
    }

    Pn532NdefState pn532_ndef_state() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return pn532_ndef_;
    }

    bool nfcunit_emulation_running() const
    {
        return nfc_unit_emu_running_.load();
    }

    bool is_current_device_uhf() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return connection_.connected && connection_.device_kind == DeviceKind::UHFReader;
    }

    bool uhf_continuous_scan_running() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return scan_.running && uhf_continuous_mode_;
    }

    bool uhf_tag_present() const
    {
        return uhf_tag_present_.load(std::memory_order_relaxed);
    }

    std::vector<UhfTableRow> uhf_table_rows() const
    {
        std::vector<UhfTableRow> rows;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            rows.reserve(uhf_tags_.size());
            for (const auto &kv : uhf_tags_) {
                UhfTableRow row;
                row.epc = kv.second.epc;
                row.rssi = kv.second.rssi;
                row.antenna = kv.second.antenna;
                row.read_count = kv.second.read_count;
                row.first_seen = kv.second.first_seen;
                row.last_seen = kv.second.last_seen;
                rows.push_back(std::move(row));
            }
        }

        std::sort(rows.begin(), rows.end(), [](const UhfTableRow &a, const UhfTableRow &b) {
            if (a.read_count != b.read_count) return a.read_count > b.read_count;
            return a.epc < b.epc;
        });
        return rows;
    }

    bool start_uhf_scan_once(std::string *error = nullptr)
    {
        stop_pn532_ndef_emulation();
        if (scan_thread_.joinable()) scan_thread_.join();
        cancel_uhf_scan_.store(false);
        uhf_tag_present_.store(false, std::memory_order_relaxed);

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!transport_ || !transport_->is_open()) {
                if (error) *error = "Connect UHF reader first";
                return false;
            }
            if (connection_.device_kind != DeviceKind::UHFReader) {
                if (error) *error = "Connected device is not UHF reader";
                return false;
            }
            if (scan_.running) {
                if (error) *error = "Operation already running";
                return false;
            }
            scan_.running = true;
            scan_.mfc_progress = MfcDumpProgress{};
            scan_.has_result = false;
            scan_.status = "UHF scan";
            scan_.error.clear();
            uhf_continuous_mode_ = false;
        }
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            pending_log_lines_.clear();
        }
        scan_thread_ = std::thread([this]() { perform_uhf_scan_worker(false); });
        if (error) error->clear();
        return true;
    }

    bool start_uhf_continuous_scan(std::string *error = nullptr)
    {
        stop_pn532_ndef_emulation();
        if (scan_thread_.joinable()) scan_thread_.join();
        cancel_uhf_scan_.store(false);
        uhf_tag_present_.store(false, std::memory_order_relaxed);

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!transport_ || !transport_->is_open()) {
                if (error) *error = "Connect UHF reader first";
                return false;
            }
            if (connection_.device_kind != DeviceKind::UHFReader) {
                if (error) *error = "Connected device is not UHF reader";
                return false;
            }
            if (scan_.running) {
                if (error) *error = "Operation already running";
                return false;
            }
            scan_.running = true;
            scan_.mfc_progress = MfcDumpProgress{};
            scan_.has_result = false;
            scan_.status = "UHF continuous";
            scan_.error.clear();
            uhf_continuous_mode_ = true;
        }
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            pending_log_lines_.clear();
        }
        scan_thread_ = std::thread([this]() { perform_uhf_scan_worker(true); });
        if (error) error->clear();
        return true;
    }

    bool stop_uhf_continuous_scan(std::string *error = nullptr)
    {
        bool running = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            running = scan_.running && uhf_continuous_mode_;
        }
        if (!running) {
            if (error) *error = "UHF continuous scan not running";
            return false;
        }

        cancel_uhf_scan_.store(true);
        {
            std::lock_guard<std::mutex> op_lock(transport_op_mutex_);
            INfcTransport *transport_raw = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                transport_raw = transport_.get();
            }
            if (transport_raw && transport_raw->is_open()) {
                std::string ignore;
                uhf_exchange_command_locked(transport_raw, 0x8C, {}, 80, nullptr, &ignore);
            }
        }
        if (scan_thread_.joinable()) scan_thread_.join();
        if (error) error->clear();
        return true;
    }

    bool read_uhf_tag_bank(const std::string &selected_epc,
                           UhfMemoryBank bank,
                           std::string *value_hex,
                           std::string *error = nullptr)
    {
        if (value_hex) value_hex->clear();
        if (bank == UhfMemoryBank::Epc) {
            const std::string epc = keep_hex_chars_upper(selected_epc);
            if (!is_accepted_uhf_inventory_epc(epc)) {
                if (error) *error = "Invalid selected EPC";
                return false;
            }
            if (value_hex) *value_hex = epc;
            if (error) error->clear();
            return true;
        }

        std::vector<uint8_t> epc_bytes;
        if (!parse_hex_bytes(selected_epc, &epc_bytes) || epc_bytes.empty() || epc_bytes.size() > 48) {
            if (error) *error = "Invalid selected EPC";
            return false;
        }

        INfcTransport *transport_raw = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!transport_ || !transport_->is_open() ||
                connection_.device_kind != DeviceKind::UHFReader) {
                if (error) *error = "Connect UHF reader first";
                return false;
            }
            if (scan_.running) {
                if (error) *error = "Stop inventory before tag access";
                return false;
            }
            transport_raw = transport_.get();
        }

        std::lock_guard<std::mutex> op_lock(transport_op_mutex_);
        std::vector<uint8_t> filter_payload;
        filter_payload.reserve(epc_bytes.size() + 2);
        filter_payload.push_back(0x00);
        filter_payload.push_back(static_cast<uint8_t>(epc_bytes.size()));
        filter_payload.insert(filter_payload.end(), epc_bytes.begin(), epc_bytes.end());

        std::vector<uint8_t> reply;
        if (!uhf_tag_command_locked(transport_raw, 0x85, filter_payload, 1200, &reply, error) ||
            reply.size() != 1 || reply[0] != 0x10) {
            if (error && error->empty()) *error = "EPC filter failed";
            return false;
        }

        const uint8_t memory_bank = bank == UhfMemoryBank::Tid ? 0x02 : 0x03;
        const uint8_t word_count = bank == UhfMemoryBank::Tid ? 6 : 16;
        std::vector<uint8_t> read_payload = {
            memory_bank,
            0x00, 0x00, 0x00, 0x00,
            0x00, word_count,
            0x00, 0x00, 0x00, 0x00,
        };

        const bool read_ok = uhf_tag_command_locked(
            transport_raw, 0x81, read_payload, 2500, &reply, error);
        const uint8_t clear_mode = 0x01;
        std::vector<uint8_t> ignored;
        std::string ignored_error;
        (void)uhf_tag_command_locked(
            transport_raw, 0x85, {clear_mode}, 600, &ignored, &ignored_error);
        if (!read_ok) return false;

        std::string parsed;
        if (!parse_uhf_tag_read_reply(reply, &parsed, error)) return false;
        if (value_hex) *value_hex = parsed;
        if (error) error->clear();
        return true;
    }

    bool save_uhf_tag_snapshot(const std::string &selected_epc,
                               std::string *record_id,
                               std::string *error = nullptr)
    {
        UhfTagSnapshot snapshot;
        TransportEndpoint endpoint;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto found = uhf_tags_.find(selected_epc);
            if (found == uhf_tags_.end()) {
                if (error) *error = "Selected UHF tag not in inventory";
                return false;
            }
            snapshot = found->second;
            endpoint = connection_.endpoint;
        }
        SavedRecord record = make_record_from_tag(
            uhf_snapshot_to_tag_info(snapshot), endpoint, false, "uhf_memory");
        record.meta.schema_version = 2;
        record.meta.schema_name = "m5cz.uhf.record";
        record.meta.display_name = "UHF_" + selected_epc;
        record.meta.record_id += "_" + std::to_string(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
        record.meta.notes = "UHF memory read pending";
        record.tag.raw_data.clear();
        UhfMemoryDump memory;
        memory.epc = selected_epc;
        const char *names[] = {"Reserved", "EPC", "TID", "User"};
        for (int bank = 0; bank < 4; ++bank) {
            memory.banks.push_back({bank, names[bank], "", false, "Reading..."});
        }
        record.uhf_memory = std::move(memory);
        if (!storage_.save_record(record, error)) return false;
        SavedRecord verified;
        if (!storage_.load_record_by_id(record.meta.record_id, &verified)) {
            if (error) *error = "Saved UHF record could not be reopened";
            return false;
        }
        if (record_id) *record_id = record.meta.record_id;
        if (error) error->clear();
        return true;
    }

    bool save_uhf_tag_memory(const std::string &selected_epc,
                             const std::string &record_id,
                             bool *complete = nullptr,
                             std::string *error = nullptr)
    {
        if (complete) *complete = false;
        std::vector<uint8_t> epc_bytes;
        if (!parse_hex_bytes(selected_epc, &epc_bytes) || epc_bytes.empty() ||
            epc_bytes.size() > 48) {
            if (error) *error = "Invalid selected EPC";
            return false;
        }

        INfcTransport *transport_raw = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!transport_ || !transport_->is_open() ||
                connection_.device_kind != DeviceKind::UHFReader) {
                if (error) *error = "Connect UHF reader first";
                return false;
            }
            if (scan_.running) {
                if (error) *error = "Stop inventory before saving tag";
                return false;
            }
            transport_raw = transport_.get();
        }

        UhfMemoryDump memory;
        memory.epc = selected_epc;
        const char *names[] = {"Reserved", "EPC", "TID", "User"};
        bool all_complete = true;
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::seconds(8);
        {
            std::lock_guard<std::mutex> op_lock(transport_op_mutex_);
            std::vector<uint8_t> filter = {0x00, static_cast<uint8_t>(epc_bytes.size())};
            filter.insert(filter.end(), epc_bytes.begin(), epc_bytes.end());
            std::vector<uint8_t> reply;
            std::string filter_error;
            const bool filter_ok = uhf_tag_command_locked(
                transport_raw, 0x85, filter, 800, &reply, &filter_error) &&
                reply.size() == 1 && reply[0] == 0x10;
            if (!filter_ok && filter_error.empty()) filter_error = "EPC filter failed";

            for (int bank = 0; bank < 4; ++bank) {
                UhfMemoryBankDump dump;
                dump.bank = bank;
                dump.name = names[bank];
                unsigned int offset = 0;
                // Keep the read bounded. A partial bank remains visible in
                // Saved with its status instead of blocking the UI indefinitely.
                while (filter_ok && offset < 128 &&
                       std::chrono::steady_clock::now() < deadline) {
                    unsigned int words = std::min(16u, 128u - offset);
                    bool advanced = false;
                    while (words > 0 && std::chrono::steady_clock::now() < deadline) {
                        std::vector<uint8_t> payload = {
                            static_cast<uint8_t>(bank), 0, 0,
                            static_cast<uint8_t>(offset >> 8),
                            static_cast<uint8_t>(offset),
                            0, static_cast<uint8_t>(words), 0, 0, 0, 0,
                        };
                        std::string read_error;
                        if (!uhf_tag_command_locked(transport_raw, 0x81, payload, 700,
                                                    &reply, &read_error)) {
                            dump.status = read_error;
                            break;
                        }
                        if (reply.size() == 1 && reply[0] == 0x23) {
                            if (words == 1) {
                                dump.complete = true;
                                dump.status = dump.hex.empty() ? "empty" : "complete";
                                break;
                            }
                            words /= 2;
                            continue;
                        }
                        std::string chunk;
                        if (!parse_uhf_tag_read_reply(reply, &chunk, &read_error)) {
                            dump.status = read_error;
                            break;
                        }
                        if (chunk.size() != words * 4) {
                            dump.status = "Short bank read";
                            break;
                        }
                        dump.hex += chunk;
                        offset += words;
                        advanced = true;
                        break;
                    }
                    if (!advanced) break;
                }
                if (!filter_ok) dump.status = filter_error;
                else if (offset == 128 && !dump.complete) dump.status = "Read limit (128 words)";
                else if (dump.status.empty() && !dump.complete) dump.status = "Time limit";
                all_complete &= dump.complete;
                memory.banks.push_back(std::move(dump));
            }

            if (filter_ok) {
                std::vector<uint8_t> ignored;
                std::string ignored_error;
                (void)uhf_tag_command_locked(transport_raw, 0x85, {0x01}, 250,
                                             &ignored, &ignored_error);
            }
        }

        SavedRecord record;
        if (!storage_.load_record_by_id(record_id, &record)) {
            if (error) *error = "Saved UHF record missing";
            return false;
        }
        record.meta.notes = all_complete ? "All UHF memory banks read" :
            "Partial UHF memory; inspect each bank status";
        record.uhf_memory = std::move(memory);
        if (!storage_.save_record(record, error)) return false;
        if (complete) *complete = all_complete;
        if (error) error->clear();
        return true;
    }

    void mark_uhf_tag_memory_failed(const std::string &record_id,
                                    const std::string &reason)
    {
        SavedRecord record;
        if (!storage_.load_record_by_id(record_id, &record) || !record.uhf_memory) return;
        for (auto &bank : record.uhf_memory->banks) {
            if (bank.status == "Reading...") bank.status = reason;
        }
        record.meta.notes = "Partial UHF memory: " + reason;
        (void)storage_.save_record(record, nullptr);
    }

    bool write_uhf_tag_bank(UhfMemoryBank bank,
                            const std::string &value_hex,
                            std::string *error = nullptr)
    {
        std::vector<uint8_t> value;
        if (!parse_hex_bytes(value_hex, &value) || value.empty() ||
            (value.size() % 2) != 0 || value.size() > 64) {
            if (error) *error = "Data must contain complete 16-bit words";
            return false;
        }

        INfcTransport *transport_raw = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!transport_ || !transport_->is_open() ||
                connection_.device_kind != DeviceKind::UHFReader) {
                if (error) *error = "Connect UHF reader first";
                return false;
            }
            if (scan_.running) {
                if (error) *error = "Stop inventory before tag access";
                return false;
            }
            transport_raw = transport_.get();
        }

        const uint8_t memory_bank = bank == UhfMemoryBank::Epc ? 0x01 :
                                    (bank == UhfMemoryBank::Tid ? 0x02 : 0x03);
        const uint8_t word_address = bank == UhfMemoryBank::Epc ? 0x02 : 0x00;
        std::vector<uint8_t> payload(11 + value.size(), 0x00);
        payload[4] = memory_bank;
        payload[8] = word_address;
        payload[10] = static_cast<uint8_t>(value.size() / 2);
        std::copy(value.begin(), value.end(), payload.begin() + 11);

        std::lock_guard<std::mutex> op_lock(transport_op_mutex_);
        std::vector<uint8_t> reply;
        if (!uhf_tag_command_locked(transport_raw, 0x82, payload, 3000, &reply, error)) {
            return false;
        }
        const uint8_t status = uhf_tag_reply_status(reply);
        if (status != 0x10) {
            if (error) *error = uhf_tag_error_text(status);
            return false;
        }

        std::vector<uint8_t> verify_payload = {
            memory_bank,
            0x00, 0x00, 0x00, word_address,
            0x00, static_cast<uint8_t>(value.size() / 2),
            0x00, 0x00, 0x00, 0x00,
        };
        if (!uhf_tag_command_locked(
                transport_raw, 0x81, verify_payload, 2500, &reply, error)) {
            if (error && error->empty()) *error = "Write succeeded; verification timed out";
            return false;
        }
        std::string verified;
        if (!parse_uhf_tag_read_reply(reply, &verified, error)) return false;
        if (verified != keep_hex_chars_upper(value_hex)) {
            if (error) *error = "Write verification mismatch";
            return false;
        }
        if (error) error->clear();
        return true;
    }

    bool export_uhf_csv(std::string *csv_path = nullptr, std::string *error = nullptr)
    {
        std::vector<UhfTagSnapshot> tags;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto &kv : uhf_tags_) tags.push_back(kv.second);
        }
        if (tags.empty()) {
            if (error) *error = "No UHF tag data to export";
            return false;
        }

        const std::string csv_dir = "/home/pi/rfid/uhf";
        ::mkdir("/home/pi/rfid", 0755);
        ::mkdir(csv_dir.c_str(), 0755);

        std::time_t now = std::time(nullptr);
        struct tm local_tm;
#if defined(_WIN32)
        localtime_s(&local_tm, &now);
#else
        localtime_r(&now, &local_tm);
#endif
        char date_buf[16];
        std::strftime(date_buf, sizeof(date_buf), "%Y%m%d", &local_tm);

        auto file_exists = [](const std::string &path) {
            std::ifstream f(path.c_str(), std::ios::in);
            return f.good();
        };

        std::string path = csv_dir + "/" + date_buf + ".csv";
        if (file_exists(path)) {
            bool found = false;
            for (int i = 1; i <= 999; ++i) {
                char suffix[16];
                std::snprintf(suffix, sizeof(suffix), "-%03d.csv", i);
                const std::string candidate = csv_dir + "/" + date_buf + suffix;
                if (!file_exists(candidate)) {
                    path = candidate;
                    found = true;
                    break;
                }
            }
            if (!found) {
                if (error) *error = "CSV name exhausted for today";
                return false;
            }
        }

        std::ofstream out(path.c_str(), std::ios::out | std::ios::trunc);
        if (!out.is_open()) {
            if (error) *error = "Open CSV failed";
            return false;
        }

        out << "first_seen,last_seen,epc,tid,pc,crc,rssi,frequency,antenna,read_count,raw_hex\n";
        for (const auto &tag : tags) {
            out << csv_escape(tag.first_seen) << ','
                << csv_escape(tag.last_seen) << ','
                << csv_escape(tag.epc) << ','
                << csv_escape(tag.tid) << ','
                << csv_escape(tag.pc) << ','
                << csv_escape(tag.crc) << ','
                << csv_escape(tag.rssi) << ','
                << csv_escape(tag.frequency) << ','
                << csv_escape(tag.antenna) << ','
                << tag.read_count << ','
                << csv_escape(tag.raw_hex)
                << '\n';
        }
        if (!out.good()) {
            if (error) *error = "Write CSV failed";
            return false;
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            uhf_last_csv_path_ = path;
        }
        push_log(std::string("Inventory CSV saved: ") + path);
        if (csv_path) *csv_path = path;
        if (error) error->clear();
        return true;
    }

    bool start_pn532_ndef_emulation(const std::string &uri, std::string *error = nullptr)
    {
        std::string target_uri = uri.empty() ? "https://m5stack.com" : uri;
        stop_pn532_ndef_emulation();

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!connection_.connected || connection_.device_kind != DeviceKind::PN532) {
                if (error) *error = "PN532 required for NDEF emulation";
                return false;
            }
            pn532_ndef_.running = true;
            pn532_ndef_.uri = target_uri;
            pn532_ndef_.status = "Starting";
            pn532_ndef_.error.clear();
        }

        cancel_pn532_ndef_.store(false);
        pn532_ndef_thread_ = std::thread([this, target_uri]() {
            perform_pn532_ndef_emulation(target_uri);
        });
        if (error) error->clear();
        return true;
    }

    void stop_pn532_ndef_emulation()
    {
        cancel_pn532_ndef_.store(true);
        if (pn532_ndef_thread_.joinable()) pn532_ndef_thread_.join();

        std::lock_guard<std::mutex> lock(mutex_);
        if (pn532_ndef_.running) {
            pn532_ndef_.running = false;
            pn532_ndef_.status = "Stopped";
        }
    }

    bool clear_last_scan_result(std::string *error = nullptr)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (scan_.running) {
                if (error) *error = "Operation already running";
                return false;
            }
            scan_.mfc_progress = MfcDumpProgress{};
            scan_.has_result = false;
            scan_.last_record = SavedRecord{};
            scan_.status = connection_.connected ? "Ready" : "Idle";
            scan_.error.clear();
            last_dump_success_ = false;
            uhf_continuous_mode_ = false;
            uhf_tags_.clear();
            uhf_last_csv_path_.clear();
        }
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            pending_log_lines_.clear();
        }
        if (error) error->clear();
        return true;
    }

    void clear_uhf_table()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        uhf_tags_.clear();
        uhf_last_csv_path_.clear();
    }

    std::vector<ProtocolKind> supported_protocols_for_current_device() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const bool connected = connection_.connected;
        const DeviceKind kind = connection_.device_kind;
        const TransportKind transport = connected ? connection_.endpoint.kind : intended_kind_;

        if (kind == DeviceKind::PN532) {
            return {ProtocolKind::Iso14443A};
        }
        if (kind == DeviceKind::PN532Killer) {
            return {ProtocolKind::Iso14443A, ProtocolKind::Iso14443B, ProtocolKind::Iso15693};
        }
        if (kind == DeviceKind::GroveNFC) {
            return {ProtocolKind::Iso14443A, ProtocolKind::Iso14443B,
                    ProtocolKind::Iso15693, ProtocolKind::Felica};
        }
        if (kind == DeviceKind::NFCUnit) {
            return {ProtocolKind::Iso14443A, ProtocolKind::Iso15693};
        }
        if (kind == DeviceKind::Rfid2Unit) {
            // WS1850S/MFRC522 frontend: ISO14443A (MIFARE/NTAG/Ultralight)
            // read/write; ISO14443B is detection-only.
            return {ProtocolKind::Iso14443A};
        }
        if (kind == DeviceKind::UHFReader) {
            return {ProtocolKind::Unknown};
        }

        if (transport == TransportKind::I2cBus) {
            return {ProtocolKind::Iso14443A, ProtocolKind::Iso14443B,
                    ProtocolKind::Iso15693, ProtocolKind::Felica};
        }
        return {ProtocolKind::Iso14443A, ProtocolKind::Iso14443B, ProtocolKind::Iso15693};
    }

    // Drain lines pushed in real-time during a Gen1A dump (called by UI each frame).
    std::vector<std::string> drain_pending_log()
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        std::vector<std::string> out;
        out.swap(pending_log_lines_);
        return out;
    }

    // Switch PN532Killer back to reader mode. Cancel any running EMU probe/dump first.
    void hw_switch_to_reader_mode()
    {
        NfcHexLog::get().log_event("reader", "switching to reader mode");
        stop_nfcunit_emulation_worker(false);
        stop_nfcunit_mfkey_sniffer(true);
        cancel_emu_probe_.store(true);
        if (emu_probe_thread_.joinable()) emu_probe_thread_.join();
        cancel_emu_probe_.store(false);
        cancel_emu_dump_.store(true);
        if (emu_dump_thread_.joinable()) emu_dump_thread_.join();
        cancel_emu_dump_.store(false);
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            emu_probe_running_ = false;
            emu_dump_running_  = false;
        }
        INfcTransport *transport_raw = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            transport_raw = transport_.get();
        }
        if (transport_raw && transport_raw->is_open()) {
            Pn532KillerClient client(transport_raw);
            client.set_work_mode(0x01, 0x01, 0x00, nullptr);
        }
    }

    // Write UID/block0 to classic magic cards (Gen1A/Gen2/Gen3/Gen4).
    // uid_hex must be 8 or 14 hex chars, block0_hex must be 32 hex chars.
    bool write_magic_uid(UidMagicGeneration generation,
                         const std::string &uid_hex,
                         const std::string &block0_hex,
                         const std::string &gen4_password,
                         const std::string &gen2_sector0_key_a,
                         std::string *error = nullptr)
    {
        INfcTransport *transport_raw = nullptr;
        I2cGroveNfcDevice *i2c_dev = nullptr;
        DeviceKind kind = DeviceKind::Unknown;
        bool busy = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            busy = scan_.running;
            transport_raw = transport_.get();
            i2c_dev = i2c_device_.get();
            kind = connection_.device_kind;
        }

        if (busy) {
            if (error) *error = "Scan/dump running";
            return false;
        }
        std::vector<uint8_t> uid;
        std::vector<uint8_t> block0;
        if (!parse_hex_bytes(uid_hex, &uid)) {
            if (error) *error = "Invalid UID hex";
            return false;
        }
        if (!parse_hex_bytes(block0_hex, &block0) || block0.size() != 16) {
            if (error) *error = "Invalid block0 hex";
            return false;
        }
        if (uid.size() != 4 && uid.size() != 7) {
            if (error) *error = "UID must be 4B or 7B";
            return false;
        }

        std::vector<uint8_t> gen2_key_a;
        if (generation == UidMagicGeneration::Gen2) {
            if (!parse_hex_bytes(gen2_sector0_key_a, &gen2_key_a) || gen2_key_a.size() != 6) {
                if (error) *error = "Sector0 KeyA must be 12 hex";
                return false;
            }
        }

        std::string gen4_pw;
        if (generation == UidMagicGeneration::Gen4) {
            for (char c : gen4_password) {
                if (!std::isspace(static_cast<unsigned char>(c))) {
                    gen4_pw.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
                }
            }
            if (gen4_pw.size() != 8 ||
                !std::all_of(gen4_pw.begin(), gen4_pw.end(),
                             [](char c) { return std::isxdigit(static_cast<unsigned char>(c)); })) {
                if (error) *error = "Gen4 password must be 8 hex";
                return false;
            }
        }

        if (kind == DeviceKind::NFCUnit) {
            if (!i2c_dev || !i2c_dev->is_open()) {
                if (error) *error = "NFC Unit not connected";
                return false;
            }
            if (generation == UidMagicGeneration::Gen1A) {
                return i2c_dev->writeNFCUnitGen1ABlock0(block0, error);
            }
            if (generation == UidMagicGeneration::Gen3) {
                if (error) *error = "NFC Unit Gen3 write is disabled (unsafe). Use PN532/PM3 for Gen3 UID changes.";
                return false;
            }
            if (generation == UidMagicGeneration::Gen4) {
                return i2c_dev->writeNFCUnitGen4Block0(uid, block0, gen4_password, error);
            }
            if (error) *error = "NFC Unit supports Gen1A and Gen4 only";
            return false;
        }

        if (!transport_raw || !transport_raw->is_open()) {
            if (error) *error = "Device not connected";
            return false;
        }
        if (kind != DeviceKind::PN532 && kind != DeviceKind::PN532Killer) {
            if (error) *error = "PN532/PN532Killer/NFC Unit required";
            return false;
        }

        Pn532KillerClient client(transport_raw);
        client.send_wakeup();
        client.sam_configuration(nullptr);

        std::string op_err;
        bool ok = false;
        switch (generation) {
        case UidMagicGeneration::Gen1A:
            ok = client.write_gen1a_block0(block0, &op_err);
            break;
        case UidMagicGeneration::Gen2:
            ok = client.write_gen2_block0(block0, gen2_key_a, &op_err);
            break;
        case UidMagicGeneration::Gen3:
            ok = client.set_classic_gen3_uid(uid, block0, &op_err);
            break;
        case UidMagicGeneration::Gen4:
            ok = client.set_gen4_uid(uid, block0, gen4_pw, &op_err);
            break;
        }

        if (!ok) {
            if (error) *error = op_err.empty() ? "UID write failed" : op_err;
            return false;
        }
        if (error) error->clear();
        return true;
    }

    // ── NFC Unit write tag (MFC/MFU/ISO15693) ────────────────────────────────
    // Writes dump data (from SavedRecord) back to a physical tag via NFC Unit.
    // Automatically detects Gen1A magic cards and uses backdoor write path.
    // progress: optional callback for per-step status lines.
    bool nfcunit_write_tag(const SavedRecord &record,
                           const std::function<void(const std::string &)> *progress = nullptr,
                           std::string *error = nullptr)
    {
        I2cGroveNfcDevice *i2c_dev = nullptr;
        DeviceKind kind = DeviceKind::Unknown;
        bool busy = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            busy = scan_.running;
            i2c_dev = i2c_device_.get();
            kind = connection_.device_kind;
        }

        if (busy) {
            if (error) *error = "Scan/dump running";
            return false;
        }
        if (kind != DeviceKind::NFCUnit && kind != DeviceKind::Rfid2Unit) {
            if (error) *error = "Only NFC Unit/RFID2 Unit supports tag write";
            return false;
        }
        if (!i2c_dev || !i2c_dev->is_open()) {
            if (error) *error = "NFC Unit not connected";
            return false;
        }

        // Stop any active listener/emulation before switching to reader mode
        i2c_dev->grove_join();   // prep needs the bus; writeCard isolates after
        i2c_dev->nfcunit_stop_listener();
        // Initialize ST25R3916B for reader mode if not yet configured
        i2c_dev->nfcunit_init_reader();

        return i2c_dev->writeCard(record.tag.protocol, record.tag.tag_type,
                                  record.tag.raw_data, &mifare_keys_hex_list_,
                                  progress, error);
    }

    bool spi_write_saved(const SavedRecord &record, int mode, const std::string &password,
                         const std::function<void(const std::string&)> &progress, std::string *error)
    {
        stop_nfcunit_mfkey_sniffer(true);
        std::lock_guard<std::mutex> op(transport_op_mutex_);
        NfcSpiDevice *dev = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (scan_.running || !spi_device_ || !spi_device_->is_open()) {
                if (error) *error="M5 NFC CAP busy or disconnected";
                return false;
            }
            dev=spi_device_.get();
        }
        if (record.tag.protocol != ProtocolKind::MifareClassic) {
            if(error) *error="SPI write supports MFC dumps only";return false;
        }
        return dev->write_mfc_dump(record.tag.raw_data,mode,password,&mifare_keys_hex_list_,progress,error);
    }

    // Write tag data via PN532 / PN532Killer (UART/USB transport).
    // First scans for a tag, detects its type, then routes to the appropriate
    // write path based on the LIVE CARD (not the saved record's protocol).
    bool pn532_write_tag(const SavedRecord &record,
                         const std::function<void(const std::string &)> *progress = nullptr,
                         std::string *error = nullptr)
    {
        INfcTransport *t = nullptr;
        DeviceKind kind = DeviceKind::Unknown;
        bool busy = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            busy = scan_.running;
            t = transport_.get();
            kind = connection_.device_kind;
        }
        if (busy) {
            if (error) *error = "Scan/dump running";
            return false;
        }
        if (!t || !t->is_open()) {
            if (error) *error = "PN532 not connected";
            return false;
        }
        if (kind != DeviceKind::PN532 && kind != DeviceKind::PN532Killer) {
            if (error) *error = "Only PN532/PN532Killer supports this write";
            return false;
        }

        Pn532KillerClient client(t);
        const auto &lines = record.tag.raw_data;
        const auto &tag_type = record.tag.tag_type;

        if (lines.empty()) {
            if (error) *error = "No data to write";
            return false;
        }

        auto emit = [&](const std::string &s) {
            if (progress && *progress) (*progress)(s);
        };

        // First, scan for a card and detect its type from the LIVE CARD.
        // We never trust the saved record's protocol — the physical card
        // may differ from what was originally scanned.
        emit("Scanning for card...");
        client.send_wakeup();
        client.sam_configuration(nullptr);

        TagInfo live_tag;
        if (client.in_list_passive_target_iso14443a(&live_tag, nullptr)) {
            // ISO14443A card detected — route based on live SAK
            emit("Found " + live_tag.tag_type + " UID:" + live_tag.uid);
            NfcHexLog::get().log_event("write", ("Found " + live_tag.tag_type + " UID:" + live_tag.uid).c_str());
            // classify_type2_tag() probes may have exhausted the card.
            // Re-select cleanly before writing.
            client.iso14443a_reselect_for_write();
            NfcHexLog::get().log_event("write", "card re-selected, routing to write...");
            if (live_tag.protocol == ProtocolKind::MifareClassic) {
                return pn532_write_mfc_with_tag(client, live_tag, lines, emit, error);
            } else {
                // NTAG / MFU / other Type 2
                return pn532_write_mfu_with_tag(client, live_tag, lines, emit, error);
            }
        }

        // Try ISO15693
        TagInfo iso15_tag;
        if (kind == DeviceKind::PN532Killer &&
            client.in_list_passive_target_iso15693(&iso15_tag, nullptr)) {
            emit("Found " + iso15_tag.tag_type + " UID:" + iso15_tag.uid);
            NfcHexLog::get().log_event("write", ("Found " + iso15_tag.tag_type + " UID:" + iso15_tag.uid).c_str());
            return pn532_write_iso15693_with_tag(client, iso15_tag, lines, emit, error);
        }

        if (error) *error = "No writable card detected";
        return false;
    }

private:
    static void pn532_parse_blocks(const std::vector<std::string> &lines,
                                   int block_count,
                                   std::vector<std::vector<uint8_t>> &blocks)
    {
        blocks.resize(static_cast<size_t>(block_count));
        int line_idx = 0;
        for (const auto &line : lines) {
            if (line.empty()) { ++line_idx; continue; }
            size_t colon = line.find(':');
            int blk = line_idx;
            std::string hex;
            if (colon != std::string::npos && colon + 1 < line.size()) {
                try { blk = std::stoi(line.substr(0, colon)); } catch (...) { blk = line_idx; }
                hex = line.substr(colon + 1);
            } else {
                hex = line;
            }
            if (blk < 0 || blk >= block_count) { ++line_idx; continue; }
            auto &dst = blocks[static_cast<size_t>(blk)];
            for (size_t i = 0; i + 1 < hex.size(); i += 2) {
                if (!std::isxdigit(static_cast<unsigned char>(hex[i])) ||
                    !std::isxdigit(static_cast<unsigned char>(hex[i + 1]))) continue;
                dst.push_back(static_cast<uint8_t>(std::strtoul(hex.substr(i, 2).c_str(), nullptr, 16)));
            }
            if (dst.size() > 16) dst.resize(16);
            ++line_idx;
        }
    }

    // ── PN532 MFC write — uses already-scanned tag ─────────────────────
    static bool pn532_write_mfc_with_tag(Pn532KillerClient &client,
                                         const TagInfo &live_tag,
                                         const std::vector<std::string> &lines,
                                         const std::function<void(const std::string &)> &emit,
                                         std::string *error)
    {
        const int block_count = (live_tag.tag_type.find("4K") != std::string::npos) ? 256 : 64;
        std::vector<std::vector<uint8_t>> blocks;
        pn532_parse_blocks(lines, block_count, blocks);

        if (blocks[0].size() < 16) {
            if (error) *error = "Missing block 0 in dump data";
            return false;
        }

        std::vector<uint8_t> uid_bytes;
        uid_bytes.reserve(live_tag.uid.size() / 2);
        for (size_t i = 0; i + 1 < live_tag.uid.size(); i += 2)
            uid_bytes.push_back(static_cast<uint8_t>(std::strtoul(live_tag.uid.substr(i, 2).c_str(), nullptr, 16)));
        if (uid_bytes.size() < 4) {
            if (error) *error = "Invalid UID";
            return false;
        }
        uint8_t uid4[4] = {uid_bytes[0], uid_bytes[1], uid_bytes[2], uid_bytes[3]};

        static const uint8_t default_key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
        static const uint8_t key_a0a1[6]    = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5};

        const int sector_count = (block_count == 256) ? 40 : 16;
        int written = 0;

        for (int sector = 0; sector < sector_count; ++sector) {
            const int first_block = (sector < 32) ? sector * 4 : 128 + (sector - 32) * 16;
            const int sector_blocks = (sector < 32) ? 4 : 16;
            const int trailer_block = first_block + sector_blocks - 1;

            if (sector > 0) {
                client.send_wakeup();
                client.sam_configuration(nullptr);
                TagInfo retag;
                if (!client.in_list_passive_target_iso14443a(&retag, nullptr)) {
                    emit("Sector " + std::to_string(sector) + " re-select failed, skipping");
                    continue;
                }
            }

            NfcHexLog::get().log_event("write", ("Sector " + std::to_string(sector) + " auth...").c_str());
            std::string auth_err;
            bool authed = client.mf_authenticate(static_cast<uint8_t>(first_block), false, default_key, uid4, &auth_err);
            if (!authed) {
                authed = client.mf_authenticate(static_cast<uint8_t>(first_block), true, default_key, uid4, nullptr);
            }
            if (!authed) {
                authed = client.mf_authenticate(static_cast<uint8_t>(first_block), false, key_a0a1, uid4, nullptr);
                if (!authed)
                    authed = client.mf_authenticate(static_cast<uint8_t>(first_block), true, key_a0a1, uid4, nullptr);
            }
            if (!authed) {
                emit("Sector " + std::to_string(sector) + " auth failed, skipping");
                NfcHexLog::get().log_event("write", ("Sector " + std::to_string(sector) + " auth FAILED").c_str());
                continue;
            }
            NfcHexLog::get().log_event("write", ("Sector " + std::to_string(sector) + " auth OK").c_str());

            for (int i = 0; i < sector_blocks; ++i) {
                const int blk = first_block + i;
                if (blk == trailer_block) continue;
                if (blocks[static_cast<size_t>(blk)].size() < 16) continue;

                std::string wr_err;
                if (client.mf_write_block_auth(static_cast<uint8_t>(blk), blocks[static_cast<size_t>(blk)], &wr_err)) {
                    ++written;
                    // Show block index + first 8 hex chars in footer
                    char progress[64];
                    const auto &bdata = blocks[static_cast<size_t>(blk)];
                    std::snprintf(progress, sizeof(progress), "Write block %d:%02X%02X%02X%02X%02X%02X%02X%02X...",
                                  blk, bdata[0], bdata[1], bdata[2], bdata[3],
                                  bdata[4], bdata[5], bdata[6], bdata[7]);
                    emit(progress);
                } else {
                    NfcHexLog::get().log_event("write", ("Write block " + std::to_string(blk) + " FAILED: " + wr_err).c_str());
                    emit("Write block " + std::to_string(blk) + " failed");
                }
            }
        }

        emit("MFC write done: " + std::to_string(written) + " blocks");
        if (error) error->clear();
        return written > 0;
    }

    // ── PN532 NTAG/MFU write — uses already-scanned tag ────────────────
    static bool pn532_write_mfu_with_tag(Pn532KillerClient &client,
                                         const TagInfo &live_tag,
                                         const std::vector<std::string> &lines,
                                         const std::function<void(const std::string &)> &emit,
                                         std::string *error)
    {
        std::map<int, std::vector<uint8_t>> pages;
        int line_idx = 0;
        for (const auto &line : lines) {
            if (line.empty()) { ++line_idx; continue; }
            size_t colon = line.find(':');
            int pg = line_idx;
            std::string hex;
            if (colon != std::string::npos && colon + 1 < line.size()) {
                // "NN: HEX" format — parse page number from prefix
                try { pg = std::stoi(line.substr(0, colon)); } catch (...) { pg = line_idx; }
                hex = line.substr(colon + 1);
            } else {
                // Raw hex — use line index as page number
                hex = line;
            }
            if (pg < 0) { ++line_idx; continue; }
            auto &dst = pages[pg];
            for (size_t i = 0; i + 1 < hex.size(); i += 2) {
                if (!std::isxdigit(static_cast<unsigned char>(hex[i])) ||
                    !std::isxdigit(static_cast<unsigned char>(hex[i + 1]))) continue;
                dst.push_back(static_cast<uint8_t>(std::strtoul(hex.substr(i, 2).c_str(), nullptr, 16)));
            }
            if (dst.size() > 4) dst.resize(4);
            ++line_idx;
        }

        if (pages.empty()) {
            if (error) *error = "No page data to write";
            return false;
        }

        int written = 0;
        for (auto &kv : pages) {
            const int pg = kv.first;
            if (pg < 4) continue;
            auto &data = kv.second;
            if (data.size() < 4) data.resize(4, 0);

            // Build hex representation for progress display
            char data_hex[9];
            std::snprintf(data_hex, sizeof(data_hex), "%02X%02X%02X%02X",
                          data[0], data[1], data[2], data[3]);

            std::vector<uint8_t> cmd = {0xA2, static_cast<uint8_t>(pg)};
            cmd.insert(cmd.end(), data.begin(), data.begin() + 4);
            std::vector<uint8_t> resp;
            std::string wr_err;
            if (client.in_data_exchange(0x01, cmd, &resp, &wr_err)) {
                ++written;
                char progress[48];
                std::snprintf(progress, sizeof(progress), "Write page %d:%s", pg, data_hex);
                emit(progress);
            } else {
                NfcHexLog::get().log_event("write", ("Write page " + std::to_string(pg) + " FAILED: " + wr_err).c_str());
                char msg[64];
                std::snprintf(msg, sizeof(msg), "Write page %d failed", pg);
                emit(msg);
            }
        }

        emit("NTAG write done: " + std::to_string(written) + " pages");
        if (error) error->clear();
        return written > 0;
    }

    // ── PN532Killer ISO15693 write — uses already-scanned tag ──────────
    static bool pn532_write_iso15693_with_tag(Pn532KillerClient &client,
                                              const TagInfo &live_tag,
                                              const std::vector<std::string> &lines,
                                              const std::function<void(const std::string &)> &emit,
                                              std::string *error)
    {
        const auto uid = NfcStorage::hex_string_to_bytes(live_tag.uid);
        if (uid.size() != 8) {
            if (error) *error = "Invalid ISO15693 target UID";
            return false;
        }

        std::map<int, std::vector<uint8_t>> blocks;
        for (size_t index = 0; index < lines.size(); ++index) {
            const auto &line = lines[index];
            if (line.empty()) continue;
            const size_t colon = line.find(':');
            char *end = nullptr;
            const long block = colon == std::string::npos
                ? static_cast<long>(index) : std::strtol(line.c_str(), &end, 10);
            const auto payload = line.substr(colon == std::string::npos ? 0 : colon + 1);
            std::string hex;
            for (unsigned char ch : payload) {
                if (!std::isspace(ch)) hex.push_back(static_cast<char>(ch));
            }
            if ((end && (end == line.c_str() || end != line.c_str() + colon)) ||
                block < 0 || block > 255 || hex.size() != 8 ||
                !std::all_of(hex.begin(), hex.end(), [](unsigned char ch) { return std::isxdigit(ch); })) {
                if (error) *error = "Invalid ISO15693 block at row " + std::to_string(index);
                return false;
            }
            blocks[static_cast<int>(block)] = NfcStorage::hex_string_to_bytes(hex);
        }
        if (blocks.empty()) {
            if (error) *error = "No block data to write";
            return false;
        }

        for (const auto &[block, data] : blocks) {
            if (!client.iso15693_write_verified(uid, static_cast<uint8_t>(block), data, error)) {
                if (error) *error = "ISO15693 block " + std::to_string(block) + ": " + *error;
                return false;
            }
            emit("Write block " + std::to_string(block) + ":" + NfcStorage::bytes_to_hex_string(data));
        }
        emit("ISO15693 write verified: " + std::to_string(blocks.size()) + " blocks");
        if (error) error->clear();
        return true;
    }

public:
    void set_mifare_key_list(const std::vector<std::string> &keys)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        mifare_keys_hex_list_ = keys;
    }

    bool scan_uid_once(std::string *uid_hex, std::string *error,
                       std::string *tag_type = nullptr)
    {
        INfcTransport *transport_raw = nullptr;
        I2cGroveNfcDevice *i2c_dev = nullptr;
        DeviceKind kind = DeviceKind::Unknown;
        bool busy = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            busy = scan_.running;
            transport_raw = transport_.get();
            i2c_dev = i2c_device_.get();
            kind = connection_.device_kind;
        }

        if (busy) {
            if (error) *error = "Scan/dump running";
            return false;
        }
        if (kind == DeviceKind::NFCUnit || kind == DeviceKind::GroveNFC ||
            kind == DeviceKind::Rfid2Unit) {
            if (!i2c_dev || !i2c_dev->is_open()) {
                if (error) *error = "I2C device not connected";
                return false;
            }
            I2cCardInfo card;
            if (!i2c_dev->readCard(card) || !card.valid) {
                if (error) *error = "no card";
                return false;
            }
            std::string normalized;
            normalized.reserve(card.uid.size());
            for (char ch : card.uid) {
                if (std::isxdigit(static_cast<unsigned char>(ch))) {
                    normalized.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(ch))));
                }
            }
            if (normalized.empty()) {
                if (error) *error = "invalid UID";
                return false;
            }
            if (uid_hex) *uid_hex = normalized;
            if (tag_type) *tag_type = card.protocol; // e.g. "MFC1K","MFC4K","NTAG213","MFUL",...
            if (error) error->clear();
            return true;
        }

        if (!transport_raw || !transport_raw->is_open()) {
            if (error) *error = "Device not connected";
            return false;
        }
        if (kind != DeviceKind::PN532 && kind != DeviceKind::PN532Killer) {
            if (error) *error = "PN532/PN532Killer/NFC Unit required";
            return false;
        }

        Pn532KillerClient client(transport_raw);
        client.send_wakeup();
        client.sam_configuration(nullptr);
        TagInfo tag;
        if (!client.in_list_passive_target_iso14443a(&tag, error)) {
            return false;
        }
        if (uid_hex) *uid_hex = tag.uid;
        if (tag_type) *tag_type = tag.tag_type; // e.g. "Mifare Classic 1K", "NTAG213", ...
        return true;
    }

    bool start_scan()
    {
        stop_pn532_ndef_emulation();
        stop_nfcunit_emulation_worker(false);
        stop_nfcunit_mfkey_sniffer(true);
        if (scan_thread_.joinable()) scan_thread_.join();
        cancel_uhf_scan_.store(false);
        // Cancel any running EMU probe/dump threads to avoid racing set_work_mode calls
        cancel_emu_probe_.store(true);
        if (emu_probe_thread_.joinable()) emu_probe_thread_.join();
        cancel_emu_probe_.store(false);
        cancel_emu_dump_.store(true);
        if (emu_dump_thread_.joinable()) emu_dump_thread_.join();
        cancel_emu_dump_.store(false);

        std::lock_guard<std::mutex> lock(mutex_);
        scan_.mfc_progress = MfcDumpProgress{};
        const bool i2c_connected = (i2c_device_ && i2c_device_->is_open() &&
                                    (connection_.endpoint.kind == TransportKind::I2cBus ||
                                     connection_.device_kind == DeviceKind::NFCUnit ||
                                     connection_.device_kind == DeviceKind::GroveNFC ||
                                     connection_.device_kind == DeviceKind::Rfid2Unit));
        const bool spi_connected = (spi_device_ && spi_device_->is_open() &&
                                    connection_.endpoint.kind == TransportKind::SpiBus);
        const bool transport_connected = (transport_ && transport_->is_open());
        if (!i2c_connected && !spi_connected && !transport_connected) {
            scan_.running = false;
            scan_.status = "No device";
            const bool i2c_expected = (connection_.endpoint.kind == TransportKind::I2cBus ||
                                       connection_.device_kind == DeviceKind::NFCUnit ||
                                       connection_.device_kind == DeviceKind::GroveNFC ||
                                       connection_.device_kind == DeviceKind::Rfid2Unit);
            const bool spi_expected = (connection_.endpoint.kind == TransportKind::SpiBus);
            scan_.error = spi_expected  ? "Connect SPI device first"
                        : i2c_expected  ? "Connect I2C device first"
                                        : "Connect USB/UART first";
            return false;
        }
        if (scan_.running) return false;

        scan_.running = true;
        scan_.has_result = false;
        scan_.status = "Scanning";
        scan_.error.clear();
        last_dump_success_ = false;
        uhf_continuous_mode_ = false;
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            pending_log_lines_.clear();
        }

        if (connection_.device_kind == DeviceKind::UHFReader) {
            scan_.status = "UHF scan";
            scan_thread_ = std::thread([this]() { perform_uhf_scan_worker(false); });
        } else {
            scan_thread_ = std::thread([this]() { perform_scan(); });
        }
        return true;
    }

    bool connect_and_scan(std::string *status = nullptr)
    {
        const auto state = connection_state();
        if (!state.connected) {
            if (!connect_current()) {
                if (status) *status = "Connect failed";
                return false;
            }
        }

        if (!start_scan()) {
            const auto scan = scan_state();
            if (status) *status = scan.error.empty() ? scan.status : scan.error;
            return false;
        }

        if (status) *status = "Scanning card...";
        return true;
    }

    // ── SPI Gen1A detection + dump (blocking, call on automation thread) ──────
    // Requires SPI to already be connected via select_spi_endpoint + connect_current.
    // Scans card, checks Gen1A backdoor, optionally dumps all 64 blocks.
    // Returns false on any failure; out_blocks may be nullptr for detect-only.
    bool spi_scan_gen1a(std::vector<std::vector<uint8_t>> *out_blocks,
                        I2cCardInfo *out_info,
                        std::string *error)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!spi_device_ || !spi_device_->is_open()) {
            if (error) *error = "SPI not connected";
            return false;
        }
        return spi_device_->scan_and_dump_gen1a(out_info, out_blocks, error);
    }

    // ── SPI passive-target (EMU) control ─────────────────────────────────────
    // All methods require SPI to be connected.

    bool spi_start_current_profile(std::string *error = nullptr)
    {
        // MFKey and EMU must never consume frames from the same listener.
        stop_nfcunit_mfkey_sniffer(true);
        stop_nfcunit_emulation_worker(false);
        int profile = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!spi_device_ || !spi_device_->is_open()) {
                if (error) *error = "SPI not connected";
                return false;
            }
            profile = spi_emu_profile_;
            selected_emulator_protocol_ = spi_profile_protocol_for_index(profile);
        }

        std::vector<uint8_t> uid;
        uint16_t atqa = 0;
        uint8_t sak = 0;
        if (!spi_profile_params_for_index(profile, &uid, &atqa, &sak)) {
            if (error) *error = "Unknown SPI profile";
            return false;
        }

        // Re-read the current JSON on every start, after stopping the old worker.
        // A running session owns a stable snapshot until explicitly restarted.
        stop_spi_emulation_worker(true);
        const ProtocolKind proto = spi_profile_protocol_for_index(profile);
        auto mem = storage_.load_emulator_memory(proto);
        if (proto == ProtocolKind::MifareClassic) {
            if (mem.size() != 1024) {
                if (error) *error = "MFC 1K JSON must contain 64 blocks of 16 bytes";
                return false;
            }
            uid.assign(mem.begin(), mem.begin()+4);
            atqa = 0x0004; sak = 0x08;
        } else {
            const size_t pages = profile == 1 ? 45 : 135;
            if (mem.empty() || mem.size()%4 || mem.size()<16 || mem.size()>pages*4) {
                if (error) *error = "Invalid NTAG JSON memory size for profile";
                return false;
            }
            mem.resize(pages*4, 0);
            uid = {mem[0],mem[1],mem[2],mem[4],mem[5],mem[6],mem[7]};
            atqa=0x0044; sak=0x00;
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            spi_ntag_mem_=std::move(mem);
        }

        return spi_start_listener_a(uid, atqa, sak, error);
    }

    bool spi_start_iso15693_emulation(std::string *error = nullptr)
    {
        stop_spi_emulation_worker(true);

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!spi_device_ || !spi_device_->is_open()) {
                if (error) *error = "SPI not connected";
                return false;
            }
        }

        push_log("[SPI] ISO15693 emulation unsupported: transparent listener requires MCU GPIO timing");
        if (error) *error = "SPI ISO15693 emulation requires transparent GPIO timing";
        return false;
    }

    bool spi_supports_iso15693_emulation() const
    {
        return false;
    }

    static std::string spi_iso15693_emulation_reason()
    {
        return "transparent_gpio_timing_required";
    }

    std::string spi_caps_status_line() const
    {
        std::ostringstream oss;
        oss << "spi_caps"
            << " nfca_emu=1"
            << " mfc1k=" << (spi_device_ && spi_device_->mfc_tx_driver_available()?1:0)
            << " mfc1k_read_only=1"
            << " ntag213=1"
            << " ntag215=1"
            << " iso15693_emu=" << (spi_supports_iso15693_emulation() ? 1 : 0)
            << " iso15693_reason=" << spi_iso15693_emulation_reason();
        return oss.str();
    }

    bool spi_start_listener_a(const std::vector<uint8_t> &uid, uint16_t atqa, uint8_t sak,
                              std::string *error = nullptr)
    {
        stop_spi_emulation_worker(true);

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!spi_device_ || !spi_device_->is_open()) {
                if (error) *error = "SPI not connected";
                return false;
            }
            if (!spi_device_->start_listener_a(uid, atqa, sak, error)) {
                return false;
            }
            if (sak==0x08 && !spi_device_->prepare_mfc_tx(error)) {
                spi_device_->stop_listener();
                return false;
            }
            spi_emu_uid_ = uid;
            spi_emu_atqa_ = atqa;
            spi_emu_sak_ = sak;
        }

        spi_emu_cancel_.store(false);
        spi_mfc_emulation_running_.store(sak==0x08);
        spi_emu_thread_ = std::thread([this]() { spi_listener_worker(); });
        return true;
    }

    void spi_stop_listener()
    {
        stop_spi_emulation_worker(true);
    }

    bool spi_mfc_emulation_active() const { return spi_mfc_emulation_running_.load(); }

    bool spi_listener_active() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return spi_device_ && spi_device_->listener_active();
    }

    // SPI NTAG emulation memory buffer (loaded from JSON at profile start)
    std::vector<uint8_t> spi_ntag_memory() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return spi_ntag_mem_;
    }

    // Load NTAG memory from JSON if not already loaded (call from UI render)
    void load_spi_ntag_memory_if_empty()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!spi_ntag_mem_.empty()) return;
        const ProtocolKind proto = spi_profile_protocol_for_index(spi_emu_profile_);
        std::vector<uint8_t> mem = storage_.load_emulator_memory(proto);
        if (mem.empty() && proto == ProtocolKind::Iso14443A) {
            const size_t pages = (spi_emu_profile_ == 1) ? kNfcUnitNtag213Pages : 135;
            mem = default_nfcunit_ntag_memory(pages, "https://m5stack.com");
        }
        spi_ntag_mem_ = std::move(mem);
    }

    bool can_dump_last_scan(std::string *error = nullptr) const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (scan_.running) {
            if (error) *error = "Operation already running";
            return false;
        }
        if (connection_.device_kind == DeviceKind::UHFReader) {
            if (error) *error = "UHF reader does not support NFC dump";
            return false;
        }
        if (!scan_.has_result) {
            if (error) *error = "Scan card first";
            return false;
        }
        if (connection_.endpoint.kind == TransportKind::I2cBus) {
            if (!i2c_device_ || !i2c_device_->is_open()) {
                if (error) *error = "I2C device not open";
                return false;
            }
            const auto p = scan_.last_record.tag.protocol;
            if (p != ProtocolKind::MifareClassic &&
                p != ProtocolKind::Iso14443A &&
                p != ProtocolKind::Iso15693) {
                if (error) *error = "I2C dump supports MFC/MFU/ISO15693 only";
                return false;
            }
            return true;
        }
        if (connection_.endpoint.kind == TransportKind::SpiBus) {
            if (!spi_device_ || !spi_device_->is_open()) {
                if (error) *error = "SPI device not open";
                return false;
            }
            const auto p = scan_.last_record.tag.protocol;
            if (p != ProtocolKind::MifareClassic &&
                p != ProtocolKind::Iso14443A &&
                p != ProtocolKind::Iso15693) {
                if (error) *error = "SPI dump supports MFC/MFU/ISO15693 only";
                return false;
            }
            return true;
        }
        if (!transport_ || !transport_->is_open()) {
            if (error) *error = "Connect device first";
            return false;
        }
        if (connection_.device_kind == DeviceKind::PN532 &&
            scan_.last_record.tag.protocol == ProtocolKind::Iso15693) {
            if (error) *error = "PN532 ISO15693 read not supported";
            return false;
        }
        return true;
    }

    bool start_dump_last_scan()
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (scan_.running) return false;
        }
        stop_pn532_ndef_emulation();
        if (scan_thread_.joinable()) scan_thread_.join();
        // Cancel any running EMU probe/dump threads to avoid racing set_work_mode calls
        cancel_emu_probe_.store(true);
        if (emu_probe_thread_.joinable()) emu_probe_thread_.join();
        cancel_emu_probe_.store(false);
        cancel_emu_dump_.store(true);
        if (emu_dump_thread_.joinable()) emu_dump_thread_.join();
        cancel_emu_dump_.store(false);

        std::string precheck_error;
        if (!can_dump_last_scan(&precheck_error)) {
            std::lock_guard<std::mutex> lock(mutex_);
            scan_.running = false;
            scan_.mfc_progress = MfcDumpProgress{};
            scan_.status = "Dump unavailable";
            scan_.error = precheck_error;
            return false;
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            scan_.running = true;
            scan_.mfc_progress = MfcDumpProgress{};
            scan_.status = "Dumping";
            scan_.error.clear();
            last_dump_success_ = false;
        }
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            pending_log_lines_.clear();
        }

        cancel_mfc_autopwn_.store(false);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            mfc_autopwn_active_.store(connection_.device_kind == DeviceKind::PN532Killer &&
                scan_.last_record.tag.protocol == ProtocolKind::MifareClassic &&
                scan_.last_record.tag.magic_type != "Gen1A");
            if (mfc_autopwn_active_.load()) {
                scan_.mfc_progress.visible = true;
                scan_.mfc_progress.stage = "prepare";
                scan_.mfc_progress.detail = "Keep card in place";
            }
        }
        scan_thread_ = std::thread([this]() {
            try {
                perform_dump_from_last_scan();
            } catch (const std::exception &e) {
                std::lock_guard<std::mutex> lock(mutex_);
                scan_.running = false;
                scan_.status = "Dump failed";
                scan_.error = e.what();
                if (scan_.mfc_progress.visible) {
                    scan_.mfc_progress.stage = "partial";
                    scan_.mfc_progress.detail = "AutoPwn failed";
                    push_log("ERR AutoPwn failed");
                }
                last_dump_success_ = false;
                mfc_autopwn_active_.store(false);
                if (transport_ && !transport_->is_open()) {
                    connection_.connected = false;
                    connection_.pn532_ready = false;
                    connection_.status = "Disconnected";
                }
            }
        });
        return true;
    }

    // ── Async write card ───────────────────────────────────────────────────────
    bool can_write_card(std::string *error = nullptr) const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (connection_.device_kind == DeviceKind::UHFReader) {
            if (error) *error = "UHF reader does not support card write";
            return false;
        }
        if (!scan_.has_result) {
            if (error) *error = "Scan card first";
            return false;
        }
        const auto p = scan_.last_record.tag.protocol;
        if (p != ProtocolKind::MifareClassic && p != ProtocolKind::Iso14443A) {
            if (error) *error = "Write supports MFC/NTAG only";
            return false;
        }
        return true;
    }

    bool start_write_card()
    {
        stop_pn532_ndef_emulation();
        if (scan_thread_.joinable()) scan_thread_.join();
        cancel_emu_probe_.store(true);
        if (emu_probe_thread_.joinable()) emu_probe_thread_.join();
        cancel_emu_probe_.store(false);
        cancel_emu_dump_.store(true);
        if (emu_dump_thread_.joinable()) emu_dump_thread_.join();
        cancel_emu_dump_.store(false);

        std::string precheck_error;
        if (!can_write_card(&precheck_error)) {
            if (scan_thread_.joinable()) scan_thread_.join();
            return false;
        }
        cancel_hw_write_.store(true);
        if (hw_write_thread_.joinable()) hw_write_thread_.join();
        cancel_hw_write_.store(false);
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            hw_write_running_ = true;
            hw_write_progress_ = 0;
            hw_write_ok_ = false;
            hw_write_error_.clear();
        }
        hw_write_thread_ = std::thread([this]() { perform_write_card(); });
        return true;
    }

    bool write_card_running() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return hw_write_running_;
    }

    bool write_card_ok() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return hw_write_ok_;
    }

    std::string write_card_error() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return hw_write_error_;
    }

    bool can_save_last_dump(std::string *error = nullptr) const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!scan_.has_result) {
            if (error) *error = "No scan result to save";
            return false;
        }
        if (!last_dump_success_) {
            if (error) *error = "Dump card first";
            return false;
        }
        if (scan_.last_record.tag.raw_data.empty()) {
            if (error) *error = "No dump data to save";
            return false;
        }
        return true;
    }

    bool save_last_scan(std::string *error = nullptr)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!scan_.has_result) {
            if (error) *error = "No scan result to save";
            return false;
        }
        if (!last_dump_success_) {
            if (error) *error = "Dump card first";
            return false;
        }
        if (scan_.last_record.tag.raw_data.empty()) {
            if (error) *error = "No dump data to save";
            return false;
        }
        return storage_.save_record(scan_.last_record, error);
    }

    bool delete_saved_record(const std::string &record_id, std::string *error = nullptr)
    {
        return storage_.delete_record(record_id, error);
    }

    bool load_record_by_id(const std::string &record_id, SavedRecord *record, std::string *error = nullptr)
    {
        return storage_.load_record_by_id(record_id, record);
    }

    // Load a record directly from a full file path (used by FileLoad directory browser)
    bool load_record_by_path(const std::string &full_path, SavedRecord *record, std::string *error = nullptr)
    {
        return storage_.load_record_by_path(full_path, record, error);
    }

    // Import external JSON dump (PM3/proxmark3) into Saved records.
    // Reads the source file, converts to M5CZ format, and saves to dumps/.
    bool import_record_from_file(const std::string &full_path, SavedRecord *record, std::string *error = nullptr)
    {
        return storage_.import_record_from_file(full_path, record, error);
    }

    std::vector<MifareKeyRecord> list_mifare_keys() const
    {
        return storage_.load_mifare_keys();
    }

    bool upsert_mifare_key(int index, const MifareKeyRecord &record, std::string *err = nullptr)
    {
        auto keys = storage_.load_mifare_keys();
        MifareKeyRecord normalized = record;
        normalized.key_hex = normalize_mifare_key_hex(record.key_hex);
        if (normalized.key_hex.size() != 12) {
            if (err) *err = "Key must be 12 hex chars";
            return false;
        }
        if (normalized.label.empty()) {
            normalized.label = std::string("Key ") + normalized.key_hex.substr(8, 4);
        }
        if (normalized.created_at.empty()) normalized.created_at = iso8601_now();
        if (normalized.source.empty()) normalized.source = "manual";

        for (size_t i = 0; i < keys.size(); ++i) {
            if (static_cast<int>(i) != index && normalize_mifare_key_hex(keys[i].key_hex) == normalized.key_hex) {
                if (err) *err = "Key already exists";
                return false;
            }
        }
        if (index < 0 || index >= static_cast<int>(keys.size())) keys.push_back(normalized);
        else keys[index] = normalized;

        if (!storage_.save_mifare_keys(keys)) {
            if (err) *err = "Failed to save keys";
            return false;
        }
        return true;
    }

    bool delete_mifare_key(int index, std::string *err = nullptr)
    {
        auto keys = storage_.load_mifare_keys();
        if (index < 0 || index >= static_cast<int>(keys.size())) {
            if (err) *err = "Key not found";
            return false;
        }
        keys.erase(keys.begin() + index);
        if (!storage_.save_mifare_keys(keys)) {
            if (err) *err = "Failed to save keys";
            return false;
        }
        return true;
    }

    bool toggle_mifare_key_enabled(int index, std::string *err = nullptr)
    {
        auto keys = storage_.load_mifare_keys();
        if (index < 0 || index >= static_cast<int>(keys.size())) {
            if (err) *err = "Key not found";
            return false;
        }
        keys[index].enabled = !keys[index].enabled;
        if (!storage_.save_mifare_keys(keys)) {
            if (err) *err = "Failed to save keys";
            return false;
        }
        return true;
    }

    // ── Key dictionary file service ──────────────────────────────────────────

    std::vector<std::string> list_key_files() const
    {
        return storage_.list_key_files();
    }

    std::vector<std::string> load_key_file(const std::string &filename) const
    {
        return storage_.load_key_file(filename);
    }

    bool save_key_file(const std::string &filename,
                       const std::vector<std::string> &keys,
                       std::string *err = nullptr) const
    {
        return storage_.save_key_file(filename, keys, err);
    }

    // Save keys from a SavedRecord's raw_data (MFC sector trailers) to <uid>.dic.
    bool save_keys_from_record(const SavedRecord &rec, std::string *err = nullptr) const
    {
        const std::string uid = rec.tag.uid.empty() ? rec.meta.record_id : rec.tag.uid;
        return storage_.save_uid_key_file(uid, rec.tag.raw_data, err);
    }

    // ── MFKey async crack ────────────────────────────────────────────────────

    struct MfkeyResult {
        uint32_t uid;
        uint8_t  sector;
        uint8_t  key_type; // 0=A, 1=B
        std::string key_hex; // empty if not found
    };

    struct NfcUnitMfkeyEntry {
        uint32_t uid = 0;
        uint32_t nt = 0;
        uint32_t nr = 0;
        uint32_t ar = 0;
        uint8_t sector = 0;
        uint8_t key_type = 0; // 0=A, 1=B
    };

    static uint32_t read_le_u32(const uint8_t *p)
    {
        if (!p) return 0;
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) |
               (static_cast<uint32_t>(p[3]) << 24);
    }

    static uint16_t bswap16_u16(uint16_t value)
    {
        return static_cast<uint16_t>((value >> 8) | (value << 8));
    }

    static uint16_t mfclassic_weak_prng_step16(uint16_t value)
    {
        return static_cast<uint16_t>(
            (value >> 1) |
            (((value ^ (value >> 2) ^ (value >> 3) ^ (value >> 5)) & 0x01u) << 15));
    }

    // Match Flipper's weak-PRNG nonce shape used by MIFARE Classic.
    static bool mfclassic_is_weak_prng_nonce(uint32_t nonce)
    {
        if (nonce == 0) return false;
        uint16_t x = static_cast<uint16_t>(nonce >> 16);
        x = bswap16_u16(x);
        for (uint8_t i = 0; i < 16; ++i) {
            x = mfclassic_weak_prng_step16(x);
        }
        x = bswap16_u16(x);
        return x == static_cast<uint16_t>(nonce & 0xFFFFu);
    }

    static uint32_t mfclassic_make_weak_nonce(uint16_t *state)
    {
        if (!state) return 0;
        const uint16_t upper_raw = *state;
        uint16_t lower_raw = upper_raw;
        for (uint8_t i = 0; i < 16; ++i) {
            lower_raw = mfclassic_weak_prng_step16(lower_raw);
        }
        *state = mfclassic_weak_prng_step16(upper_raw);
        return (static_cast<uint32_t>(bswap16_u16(upper_raw)) << 16) |
               static_cast<uint32_t>(bswap16_u16(lower_raw));
    }

    static uint8_t mfc_block_to_sector(uint8_t block)
    {
        if (block < 128) return static_cast<uint8_t>(block / 4);
        return static_cast<uint8_t>(32 + ((block - 128) / 16));
    }

    void stop_nfcunit_mfkey_sniffer(bool reset_reader_mode)
    {
        nfc_unit_mfkey_sniff_cancel_.store(true);
        if (nfc_unit_mfkey_sniff_thread_.joinable()) {
            nfc_unit_mfkey_sniff_thread_.join();
        }

        std::lock_guard<std::mutex> lock(mutex_);
        if (reset_reader_mode && spi_device_ && connection_.device_kind == DeviceKind::ST25RNFC) spi_device_->stop_listener();
        if (reset_reader_mode && i2c_device_ && i2c_device_->is_open()) {
            if (i2c_device_->is_nfc_unit()) {
                i2c_device_->nfcunit_stop_listener();
            } else {
                i2c_device_->writeMiscReg(i2c_reg::MISC_THRU, 0x00);
                i2c_device_->stopEmulation();
            }
        }
        nfc_unit_mfkey_sniff_running_.store(false);
    }

    void nfcunit_mfkey_sniff_worker(uint32_t uid)
    {
        NfcHexLog::get().log_event("mfkey32v2", "NFCUnit sniff worker started");

        uint16_t weak_nonce_state = static_cast<uint16_t>(std::random_device{}());
        uint32_t last_nt = 0;
        bool pending_auth = false;
        uint8_t pending_sector = 0;
        uint8_t pending_key_type = 0;
        uint32_t pending_nt = 0;
        auto auth_deadline = std::chrono::steady_clock::now();

        while (!nfc_unit_mfkey_sniff_cancel_.load()) {
            I2cGroveNfcDevice *dev = nullptr;
            NfcSpiDevice *spi = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                dev = i2c_device_.get();
                if (connection_.device_kind == DeviceKind::ST25RNFC) spi = spi_device_.get();
            }

            if (!spi && (!dev || !dev->is_open() || !dev->is_nfc_unit())) break;

            if (pending_auth && std::chrono::steady_clock::now() >= auth_deadline) pending_auth = false;
            std::vector<uint8_t> frame;
            if (!(spi ? spi->poll_listener_frame(frame, 25) : dev->nfcunit_poll_listener_frame(frame, 25))) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }

            // Logging AUTH before replying adds filesystem latency to its deadline.
            if (!((frame.size()==2 || frame.size()==4) && (frame[0]==0x60 || frame[0]==0x61)) &&
                !(!pending_auth && !frame.empty() &&
                  (frame[0] == 0x26 || frame[0] == 0x52 || frame[0] == 0x93)))
                NfcHexLog::get().log_rx(spi ? "MFKEY-SPI" : "MFKEY-I2C", frame.data(), frame.size());
            if (spi && !pending_auth) {
                const auto send_discovery = [&](const uint8_t *data, uint8_t size, bool crc) {
                    return spi ? spi->send_listener_frame(data, size, crc)
                               : dev->nfcunit_send_listener_frame(data, size, crc);
                };
                const uint8_t u[] = {uint8_t(uid >> 24), uint8_t(uid >> 16), uint8_t(uid >> 8), uint8_t(uid)};
                if (frame.size() == 1 && (frame[0] == 0x26 || frame[0] == 0x52)) {
                    const uint8_t atqa[] = {0x04, 0x00};
                    send_discovery(atqa, 2, false); continue;
                }
                if (frame.size() == 2 && frame[0] == 0x93 && frame[1] == 0x20) {
                    const uint8_t cl[] = {u[0], u[1], u[2], u[3], uint8_t(u[0]^u[1]^u[2]^u[3])};
                    send_discovery(cl, 5, false); continue;
                }
                if (frame.size() >= 7 && frame[0] == 0x93 && frame[1] == 0x70) {
                    const uint8_t sak[] = {0x08};
                    send_discovery(sak, 1, true); continue;
                }
            }


            if ((frame.size() == 2 || frame.size() == 4) && (frame[0] == 0x60 || frame[0] == 0x61)) {
                pending_auth = true;
                auth_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(300);
                pending_sector = mfc_block_to_sector(frame[1]);
                pending_key_type = (frame[0] == 0x61) ? 1 : 0;
                pending_nt = mfclassic_make_weak_nonce(&weak_nonce_state);
                if (pending_nt == 0 || pending_nt == last_nt || !mfclassic_is_weak_prng_nonce(pending_nt)) {
                    pending_nt = mfclassic_make_weak_nonce(&weak_nonce_state);
                }
                if (pending_nt == 0) {
                    // Keep a valid weak nonce fallback for atypical RNG edge cases.
                    pending_nt = 0x1AD31AD3;
                }
                last_nt = pending_nt;

                uint8_t nt_resp[4] = {
                    static_cast<uint8_t>(pending_nt & 0xFF),
                    static_cast<uint8_t>((pending_nt >> 8) & 0xFF),
                    static_cast<uint8_t>((pending_nt >> 16) & 0xFF),
                    static_cast<uint8_t>((pending_nt >> 24) & 0xFF),
                };
                std::reverse(nt_resp, nt_resp + 4);
                if (spi && !spi->listener_set_mfclassic_auth_rx(true)) { pending_auth=false; continue; }
                if (!spi && !dev->nfcunit_listener_set_mfclassic_auth_rx(true)) { pending_auth=false; continue; }
                const bool sent = spi ? spi->send_listener_frame(nt_resp, sizeof(nt_resp), false)
                                     : dev->nfcunit_send_listener_frame(nt_resp, sizeof(nt_resp), false);
                if (!sent) pending_auth = false;
                nfc_unit_mfkey_auth_requests_.fetch_add(1);
                NfcHexLog::get().log_rx(spi ? "MFKEY-SPI" : "MFKEY-I2C", frame.data(), frame.size());
                NfcHexLog::get().log_tx(spi ? "MFKEY-SPI" : "MFKEY-I2C", nt_resp, sizeof(nt_resp));
                continue;
            }

            if (pending_auth && frame.size() == 9) {
                std::vector<uint8_t> data(8,0);
                for (size_t b=0;b<8;++b) for (size_t bit=0;bit<8;++bit) {
                    const size_t pos=b*9+bit;
                    data[b] |= ((frame[pos/8] >> (pos%8)) & 1) << bit;
                }
                frame = std::move(data);
            }
            if (pending_auth && frame.size() == 8) {
                NfcUnitMfkeyEntry e;
                e.uid = uid;
                e.nt = pending_nt;
                e.nr = read_le_u32(frame.data());
                e.ar = read_le_u32(frame.data() + 4);
                {
                    auto be32 = [](const uint8_t *p) { return (uint32_t(p[0])<<24)|(uint32_t(p[1])<<16)|(uint32_t(p[2])<<8)|p[3]; };
                    e.nr = be32(frame.data()); e.ar = be32(frame.data()+4);
                }
                e.sector = pending_sector;
                e.key_type = pending_key_type;

                {
                    std::lock_guard<std::mutex> lk(nfc_unit_mfkey_mutex_);
                    nfc_unit_mfkey_entries_.push_back(e);
                }

                char line[96];
                std::snprintf(line, sizeof(line), "NFCUnit nonce s%u%c nt=%08X nr=%08X ar=%08X",
                              static_cast<unsigned>(e.sector), e.key_type ? 'B' : 'A',
                              e.nt, e.nr, e.ar);
                NfcHexLog::get().log_event("mfkey32v2", line);

                uint8_t at_resp[4] = {0, 0, 0, 0};
                if (spi) spi->send_listener_frame(at_resp, sizeof(at_resp), false);
                else dev->nfcunit_send_listener_frame(at_resp, sizeof(at_resp), false);
                NfcHexLog::get().log_tx(spi ? "MFKEY-SPI" : "MFKEY-I2C", at_resp, sizeof(at_resp));

                pending_auth = false;
            }
        }

        nfc_unit_mfkey_sniff_running_.store(false);
        NfcHexLog::get().log_event("mfkey32v2", "NFCUnit sniff worker stopped");
    }

    bool start_nfcunit_mfkey_sniffer(std::string *error = nullptr, bool preserve_entries = false)
    {
        // Best-effort stop stale worker before a new sniff session.
        nfc_unit_mfkey_sniff_cancel_.store(true);
        if (nfc_unit_mfkey_sniff_thread_.joinable()) {
            nfc_unit_mfkey_sniff_thread_.join();
        }

        std::lock_guard<std::mutex> lock(mutex_);
        const bool use_spi = connection_.device_kind == DeviceKind::ST25RNFC;
        if (use_spi ? (!spi_device_ || !spi_device_->is_open()) :
            (!i2c_device_ || !i2c_device_->is_open() || !i2c_device_->is_nfc_unit())) {
            if (error) *error = "NFC Unit not connected";
            return false;
        }

        std::string uid_hex = mfkey_sniff_uid_hex_;
        if (uid_hex.size() < 8) uid_hex = "11223344";
        uid_hex = keep_hex_chars_upper(uid_hex);
        if (uid_hex.size() < 8) uid_hex = "11223344";
        uid_hex = uid_hex.substr(0, 8);

        uint8_t uid[4] = {};
        for (int i = 0; i < 4; ++i) {
            uid[i] = static_cast<uint8_t>(std::stoul(uid_hex.substr(i * 2, 2), nullptr, 16));
        }
        const uint32_t uid_u32 = static_cast<uint32_t>(std::stoul(uid_hex, nullptr, 16));

        const std::vector<uint8_t> uid_vec = {uid[0], uid[1], uid[2], uid[3]};
        const bool emu_ok = use_spi
            ? spi_device_->start_listener_a(uid_vec, kNfcUnitMfc1kAtqa, kNfcUnitMfc1kSak, error)
            : i2c_device_->nfcunit_start_listener_a(uid_vec, kNfcUnitMfc1kAtqa, kNfcUnitMfc1kSak, false, true);
        if (!emu_ok) {
            if (error) *error = "NFC Unit listener init failed";
            return false;
        }

        {
            std::lock_guard<std::mutex> lk(nfc_unit_mfkey_mutex_);
            if (!preserve_entries || uid_u32 != nfc_unit_mfkey_uid_) {
                nfc_unit_mfkey_entries_.clear();
                nfc_unit_mfkey_auth_requests_.store(0);
            }
        }
        nfc_unit_mfkey_uid_ = uid_u32;
        nfc_unit_mfkey_sniff_cancel_.store(false);
        nfc_unit_mfkey_sniff_running_.store(true);
        nfc_unit_mfkey_sniff_thread_ = std::thread([this, uid_u32]() {
            nfcunit_mfkey_sniff_worker(uid_u32);
        });

        if (error) error->clear();
        return true;
    }

    // Synchronously set sniffer slot UID from 8-char hex string (e.g. "DEADBEEF").
    // Builds block0: uid[4] + BCC[1] + SAK(0x08)[1] + ATQA(0x04,0x00)[2] + pad[8]
    bool hw_sniff_set_uid(const std::string &uid_hex)
    {
        if (uid_hex.size() < 8) return false;
        {
            char msg[32];
            std::snprintf(msg, sizeof(msg), "set sniffer UID: %s", uid_hex.substr(0, 8).c_str());
            NfcHexLog::get().log_event("mfkey32v2", msg);
        }
        uint8_t uid[4];
        for (int i = 0; i < 4; ++i) {
            uid[i] = static_cast<uint8_t>(std::stoul(uid_hex.substr(i * 2, 2), nullptr, 16));
        }
        uint8_t block0[16] = {};
        block0[0] = uid[0]; block0[1] = uid[1]; block0[2] = uid[2]; block0[3] = uid[3];
        block0[4] = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]; // BCC
        block0[5] = 0x08; // SAK MFC 1K
        block0[6] = 0x04; block0[7] = 0x00; // ATQA
        // bytes 8-15 remain 0

        INfcTransport *transport_raw = nullptr;
        DeviceKind kind = DeviceKind::Unknown;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            transport_raw = transport_.get();
            kind = connection_.device_kind;
            mfkey_sniff_uid_hex_ = keep_hex_chars_upper(uid_hex.substr(0, 8));
        }

        if ((kind == DeviceKind::NFCUnit || kind == DeviceKind::ST25RNFC)) {
            return true;
        }

        if (!transport_raw || !transport_raw->is_open()) return false;
        Pn532KillerClient client(transport_raw);
        return client.sniff_set_uid(block0);
    }

    // Synchronously enter sniffer mode on the device.
    // with_card=false → mfkey32v2 (no-card), with_card=true → mfkey64 (card-present)
    bool hw_sniff_enter_mode(bool with_card, bool resume = false)
    {
        NfcHexLog::get().log_event(with_card ? "mfkey64" : "mfkey32v2",
                                   with_card ? "enter card-present sniffer mode" : "enter no-card sniffer mode");
        INfcTransport *transport_raw = nullptr;
        DeviceKind kind = DeviceKind::Unknown;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            transport_raw = transport_.get();
            kind = connection_.device_kind;
        }

        if ((kind == DeviceKind::NFCUnit || kind == DeviceKind::ST25RNFC)) {
            if (with_card) {
                NfcHexLog::get().log_event("mfkey64", "NFCUnit does not support card-present mfkey64 flow");
                return false;
            }
            std::string err;
            const bool ok = start_nfcunit_mfkey_sniffer(&err, resume);
            if (!ok && !err.empty()) NfcHexLog::get().log_event("mfkey32v2", err.c_str());
            return ok;
        }

        if (!transport_raw || !transport_raw->is_open()) return false;
        Pn532KillerClient client(transport_raw);
        return client.sniff_enter_mode(with_card);
    }

    std::thread staticnested_thread_;
    std::atomic<bool> staticnested_running_{false};
    bool staticnested_running() const { return staticnested_running_.load(); }
    std::string staticnested_status_;

    std::string staticnested_status() const {
        std::lock_guard<std::mutex> lock(pending_log_mutex_);
        return staticnested_status_;
    }
    void cancel_staticnested() { cancel_hw_mfkey_.store(true); }

    bool start_staticnested() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!connection_.connected || connection_.device_kind != DeviceKind::PN532Killer ||
                scan_.running || emu_dump_running_) return false;
        }
        {
            std::lock_guard<std::mutex> lock(pending_log_mutex_);
            if (hw_mfkey_running_ || hw_upload_running_) return false;
        }
        if (staticnested_thread_.joinable()) staticnested_thread_.join();
        {
            std::lock_guard<std::mutex> lock(pending_log_mutex_);
            hw_mfkey_running_ = true; hw_mfkey_progress_ = 0;
            hw_mfkey_results_.clear(); staticnested_status_ = "Scanning card";
        }
        cancel_hw_mfkey_.store(false);
        staticnested_running_.store(true);
        staticnested_thread_ = std::thread([this]() { perform_staticnested(); });
        return true;
    }

    void perform_staticnested() {
        std::vector<MfkeyResult> results;
        std::string status;
        std::string verified_uid;
        auto update = [&](const std::string &text, int progress) {
            std::lock_guard<std::mutex> lock(pending_log_mutex_);
            staticnested_status_ = text; hw_mfkey_progress_ = progress;
        };
        auto work = [&]() {
            std::lock_guard<std::mutex> op(transport_op_mutex_);
            if (!transport_ || !transport_->is_open()) { status = "Reader disconnected"; return; }
            const auto helper = std::string(hal_path_mfkey_bin_dir()) + "/staticnested";
            if (::access(helper.c_str(), X_OK) != 0) { status = "Staticnested helper missing"; return; }
            Pn532KillerClient client(transport_.get());
            if (!client.set_work_mode(1, 1, 0, &status)) return;
            TagInfo tag;
            if (!client.in_list_passive_target_iso14443a(&tag, &status)) return;
            verified_uid = tag.uid;
            const auto sak = tag.identity_fields["SAK"];
            const int sectors = sak == "18" ? 40 : (sak == "19" ? 32 : (sak == "08" ? 16 : (sak == "09" ? 5 : 0)));
            if (!sectors) { status = "Not a supported Classic card"; return; }
            std::vector<uint8_t> uid;
            if (!parse_hex_bytes(tag.uid, &uid) || uid.size() < 4) { status = "Invalid card UID"; return; }
            const uint8_t *uid4 = uid.data() + uid.size() - 4;
            const uint32_t authuid = (uint32_t(uid4[0])<<24)|(uint32_t(uid4[1])<<16)|(uint32_t(uid4[2])<<8)|uid4[3];
            auto trailer = [](int sector) { return uint8_t(sector < 32 ? sector*4+3 : 128+(sector-32)*16+15); };
            bool card_available = true;
            auto verify = [&](int sector, bool key_b, const std::vector<uint8_t> &key) {
                card_available = false;
                // Cards can briefly disappear after a failed authentication.
                // Retry selection before reporting removal, but never accept a different UID.
                for (int attempt=0; attempt<3 && !cancel_hw_mfkey_.load(); ++attempt) {
                    TagInfo current;
                    if (client.in_list_passive_target_iso14443a(&current, nullptr)) {
                        if (current.uid != tag.uid) return false;
                        card_available = true;
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(60));
                }
                return card_available && client.mf_authenticate(trailer(sector), key_b, key.data(), uid4, nullptr);
            };
            auto dictionary = storage_.load_mifare_keys();
            // The saved result list and the default .dic are separate sources.
            // Dictionary lines have no key type, so try both A and B.
            storage_.ensure_default_key_file();
            auto defaults = NfcStorage::default_mifare_keys();
            for (const auto &key : storage_.load_key_file("mfc_default.dic")) {
                for (const auto type : {MifareKeyType::KeyA, MifareKeyType::KeyB}) {
                    defaults.push_back({"Default dictionary", key, type, true, "default", ""});
                }
            }
            // Preserve saved entries, including explicit disables.
            for (const auto &entry : defaults) {
                const auto existing = std::find_if(dictionary.begin(),dictionary.end(),[&](const MifareKeyRecord &r) {
                    return keep_hex_chars_upper(r.key_hex)==entry.key_hex;
                });
                if (existing==dictionary.end()) dictionary.push_back(entry);
            }
            std::vector<MfkeyResult> known;
            // Try every enabled dictionary key for both authentication roles.
            for (int sector=0; sector<sectors && !cancel_hw_mfkey_.load(); ++sector) {
                for (int kb=0; kb<2 && !cancel_hw_mfkey_.load(); ++kb) {
                    update("Dictionary S" + std::to_string(sector) + (kb ? " B" : " A"), sector*40/sectors);
                    for (const auto &entry : dictionary) {
                        if (cancel_hw_mfkey_.load()) break;
                        if (!entry.enabled) continue;
                        std::vector<uint8_t> key;
                        if (!parse_hex_bytes(entry.key_hex, &key) || key.size()!=6) continue;
                        if (verify(sector, kb, key)) { known.push_back({authuid,uint8_t(sector),uint8_t(kb),entry.key_hex}); results.push_back(known.back()); break; }
                        if (!card_available) { status=cancel_hw_mfkey_.load() ? "Cancelled; partial results" : "Card removed or changed; partial results"; return; }
                    }
                }
            }
            if (known.empty()) { status = "No dictionary key authenticated"; return; }
            bool unsupported = false, probe_ok = false, probe_failed = false;
            for (int sector=0; sector<sectors && !cancel_hw_mfkey_.load(); ++sector) {
                for (int kb=0; kb<2 && !cancel_hw_mfkey_.load(); ++kb) {
                    auto found = std::find_if(known.begin(), known.end(), [&](const MfkeyResult &r) { return r.sector==sector && r.key_type==kb; });
                    if (found != known.end()) continue;
                    MfkeyResult recovered{authuid,uint8_t(sector),uint8_t(kb),{}};
                    update("Staticnested S" + std::to_string(sector) + (kb ? " B" : " A"), 40+(sector*2+kb)*60/(sectors*2));
                    std::set<std::string> attempted_seeds;
                    if (!unsupported) for (const auto &seed : known) {
                        if (!attempted_seeds.insert(seed.key_hex + std::to_string(seed.key_type)).second) continue;
                        if (cancel_hw_mfkey_.load()) break;
                        std::vector<uint8_t> key, session;
                        parse_hex_bytes(seed.key_hex, &key);
                        if (!verify(seed.sector, seed.key_type, key)) {
                            if (!card_available) { status=cancel_hw_mfkey_.load() ? "Cancelled; partial results" : "Card removed or changed; partial results"; return; }
                            continue;
                        }
                        if (!client.staticnested_probe(key,trailer(seed.sector),seed.key_type?0x61:0x60,trailer(sector),kb?0x61:0x60,&session,nullptr)) { probe_failed=true; continue; }
                        auto be = [&](int i) { return (uint32_t(session[i])<<24)|(uint32_t(session[i+1])<<16)|(uint32_t(session[i+2])<<8)|session[i+3]; };
                        if (be(0)!=authuid || session[4]!=(kb?0x61:0x60)) { probe_failed=true; continue; }
                        probe_ok=true;
                        if (be(5)!=0x01200145 && be(5)!=0x009080A2) { unsupported=true; break; }
                        char args[160];
                        std::snprintf(args,sizeof(args)," 0x%08x 0x%02x 0x%08x 0x%08x 0x%08x 0x%08x 2>&1",authuid,kb?0x61:0x60,be(5),be(9),be(13),be(17));
                        const std::string output = run_cmd_capture(("timeout 25s \""+helper+"\""+args).c_str());
                        std::istringstream lines(output); std::string line;
                        while (std::getline(lines,line)) {
                            const auto pos=line.find("... "); if(pos==std::string::npos) continue;
                            std::istringstream value(line.substr(pos+4)); std::string candidate; value>>candidate;
                            if(candidate.empty() || candidate.size()>12 || !std::all_of(candidate.begin(),candidate.end(),[](unsigned char c){return std::isxdigit(c);})) continue;
                            candidate=std::string(12-candidate.size(),'0')+candidate;
                            std::vector<uint8_t> bytes; parse_hex_bytes(candidate,&bytes);
                            if(verify(sector,kb,bytes)) { recovered.key_hex=keep_hex_chars_upper(candidate); break; }
                        }
                        if(!recovered.key_hex.empty()) break;
                    }
                    if(!recovered.key_hex.empty()) known.push_back(recovered);
                    results.push_back(recovered);
                }
            }
            // Preserve dictionary results even when the user cancels.
            for (const auto &r : known) if (std::none_of(results.begin(),results.end(),[&](const MfkeyResult &v){return r.sector==v.sector && r.key_type==v.key_type;})) results.push_back(r);
            status = cancel_hw_mfkey_.load() ? "Cancelled; partial results" : (unsupported ? "Non-static nonce; dictionary only" : ((!probe_ok && probe_failed) ? "Probe failed; check card/firmware" : "Verified " + std::to_string(known.size()) + "/" + std::to_string(sectors*2) + " keys"));
        };
        try { work(); } catch (const std::exception &e) { status=e.what(); }
        if (!verified_uid.empty()) {
            std::lock_guard<std::mutex> lock(mutex_);
            auto &key_map = mifare_read_key_maps_[verified_uid];
            for (const auto &result : results) {
                std::vector<uint8_t> key;
                if (!parse_hex_bytes(result.key_hex, &key) || key.size() != 6) continue;
                auto found = std::find_if(key_map.begin(), key_map.end(), [&](const MifareSectorKey &entry) {
                    return entry.sector == result.sector && entry.key_b == bool(result.key_type);
                });
                if (found == key_map.end()) key_map.push_back({result.sector, bool(result.key_type), key});
                else found->key = key;
            }
        }
        std::sort(results.begin(),results.end(),[](const MfkeyResult &a,const MfkeyResult &b) { return std::tie(a.sector,a.key_type)<std::tie(b.sector,b.key_type); });
        std::lock_guard<std::mutex> lock(pending_log_mutex_);
        hw_mfkey_results_=std::move(results); staticnested_status_=status;
        hw_mfkey_progress_=100; hw_mfkey_running_=false; staticnested_running_.store(false);
    }

    bool hw_start_mfkey_async(bool with_card)
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        if (hw_mfkey_running_) return false;
        cancel_hw_mfkey_.store(false);
        hw_mfkey_running_  = true;
        hw_mfkey_progress_ = 0;
        hw_mfkey_elapsed_ms_ = 0;
        hw_mfkey_started_at_ = std::chrono::steady_clock::now();
        hw_mfkey_results_.clear();
        hw_mfkey_thread_ = std::thread([this, with_card]() {
            perform_hw_mfkey(with_card);
        });
        hw_mfkey_thread_.detach();
        return true;
    }

    struct MfkeyCaptureStatus {
        size_t entries = 0;
        size_t best_group = 0;
        size_t ready_groups = 0;
        unsigned auth_requests = 0;
    };

    // A usable pair must belong to the same UID/sector/key and have different NTs.
    MfkeyCaptureStatus hw_mfkey_capture_status() const
    {
        MfkeyCaptureStatus status;
        status.auth_requests = nfc_unit_mfkey_auth_requests_.load();
        std::map<std::tuple<uint32_t, uint8_t, uint8_t>, std::set<uint32_t>> groups;
        std::lock_guard<std::mutex> lock(nfc_unit_mfkey_mutex_);
        for (const auto &entry : nfc_unit_mfkey_entries_)
            groups[{entry.uid, entry.sector, entry.key_type}].insert(entry.nt);
        for (const auto &group : groups) {
            status.entries += group.second.size();
            status.best_group = std::max(status.best_group, group.second.size());
            if (group.second.size() >= 2) ++status.ready_groups;
        }
        return status;
    }

    bool hw_mfkey_running() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return hw_mfkey_running_;
    }

    uint64_t hw_mfkey_elapsed_ms() const
    {
        std::lock_guard<std::mutex> lock(pending_log_mutex_);
        return hw_mfkey_running_ ? static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - hw_mfkey_started_at_).count()) : hw_mfkey_elapsed_ms_;
    }

    int hw_mfkey_progress() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return hw_mfkey_progress_;
    }

    std::vector<MfkeyResult> hw_mfkey_results() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        return hw_mfkey_results_;
    }

    // Import a cracked MFKey result into the internal MIFARE keys JSON.
    bool import_mfkey_result(const MfkeyResult &res, std::string *err = nullptr, bool *imported = nullptr)
    {
        if (imported) *imported = false;
        if (res.key_hex.size() != 12) { if (err) *err = "No key"; return false; }
        const std::string normalized = normalize_mifare_key_hex(res.key_hex);
        for (const auto &existing : storage_.load_mifare_keys()) {
            // Saved keys are a dictionary: identity is only the key value.
            if (normalize_mifare_key_hex(existing.key_hex) == normalized) return true;
        }
        MifareKeyRecord rec;
        rec.label    = "MFKey";
        rec.key_hex  = res.key_hex;
        rec.enabled  = true;
        rec.source   = "mfkey";
        if (!upsert_mifare_key(-1, rec, err)) return false;
        if (imported) *imported = true;
        return true;
    }

    std::vector<SavedRecord> list_saved_records() const
    {
        return storage_.list_records();
    }

    std::vector<EmulatorSlotRecord> emulator_slots() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return protocol_slots_padded_locked(selected_emulator_protocol_);
    }

    std::vector<EmulatorSlotRecord> emulator_slots_padded(ProtocolKind protocol) const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return protocol_slots_padded_locked(protocol);
    }

    void cycle_slot(int delta)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto &selected_slot = selected_slot_by_protocol_[selected_emulator_protocol_];
        selected_slot = (selected_slot + delta + 8) % 8;
    }

    int selected_slot_index() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = selected_slot_by_protocol_.find(selected_emulator_protocol_);
        return it == selected_slot_by_protocol_.end() ? 0 : it->second;
    }

    int selected_slot_index_for_protocol(ProtocolKind protocol) const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = selected_slot_by_protocol_.find(protocol);
        return it == selected_slot_by_protocol_.end() ? 0 : it->second;
    }

    ProtocolKind current_emulator_protocol() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return selected_emulator_protocol_;
    }

    static ProtocolKind nfcunit_profile_protocol_for_index(int profile)
    {
        switch (profile) {
        case 1: return ProtocolKind::Iso15693;
        case 0:
        default:
            return ProtocolKind::Iso14443A;
        }
    }

    static ProtocolKind spi_profile_protocol_for_index(int profile)
    {
        switch (profile) {
        case 0: return ProtocolKind::MifareClassic;
        case 1:
        case 2:
            return ProtocolKind::Iso14443A;
        default:
            return ProtocolKind::MifareClassic;
        }
    }

    static bool spi_profile_params_for_index(int profile,
                                             std::vector<uint8_t> *uid,
                                             uint16_t *atqa,
                                             uint8_t *sak)
    {
        if (!uid || !atqa || !sak) return false;
        switch (profile) {
        case 0: // MFC1K
            *uid = {0x04, 0xA1, 0xB2, 0xC3};
            *atqa = 0x0004;
            *sak = 0x08;
            return true;
        case 1: // NTAG213
            *uid = {0x04, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC};
            *atqa = 0x0044;
            *sak = 0x00;
            return true;
        case 2: // NTAG215
            *uid = {0x04, 0x51, 0x22, 0x33, 0x44, 0x55, 0x66};
            *atqa = 0x0044;
            *sak = 0x00;
            return true;
        default:
            return false;
        }
    }

    bool set_spi_profile_index(int profile)
    {
        if (profile < 0 || profile > 2) return false;
        stop_spi_emulation_worker(true);
        std::lock_guard<std::mutex> lock(mutex_);
        spi_emu_profile_ = profile;
        spi_ntag_mem_.clear();
        selected_emulator_protocol_ = spi_profile_protocol_for_index(spi_emu_profile_);
        return true;
    }

    int spi_profile_index() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return spi_emu_profile_;
    }

    void toggle_spi_profile()
    {
        stop_spi_emulation_worker(true);
        std::lock_guard<std::mutex> lock(mutex_);
        spi_emu_profile_ = (spi_emu_profile_ + 1) % 3;
        spi_ntag_mem_.clear();
        selected_emulator_protocol_ = spi_profile_protocol_for_index(spi_emu_profile_);
    }

    std::string spi_profile_label() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return spi_profile_label_for_index(spi_emu_profile_);
    }

    static std::string spi_profile_label_for_index(int profile)
    {
        switch (profile) {
        case 0: return "MFC 1K";
        case 1: return "NTAG213";
        case 2: return "NTAG215";
        default: return "MFC 1K";
        }
    }

    bool set_nfcunit_profile_index(int profile)
    {
        if (profile < 0 || profile > 1) return false;
        std::lock_guard<std::mutex> lock(mutex_);
        nfc_unit_emu_profile_ = profile;
        selected_emulator_protocol_ = nfcunit_profile_protocol_for_index(nfc_unit_emu_profile_);
        return true;
    }

    int nfcunit_profile_index() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return nfc_unit_emu_profile_;
    }

    void toggle_slot_protocol()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (selected_emulator_protocol_ == ProtocolKind::Iso14443A) selected_emulator_protocol_ = ProtocolKind::Iso14443B;
        else if (selected_emulator_protocol_ == ProtocolKind::Iso14443B) selected_emulator_protocol_ = ProtocolKind::Iso15693;
        else if (selected_emulator_protocol_ == ProtocolKind::Iso15693) selected_emulator_protocol_ = ProtocolKind::MifareClassic;
        else selected_emulator_protocol_ = ProtocolKind::Iso14443A;
    }

    void toggle_nfcunit_profile_protocol()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        nfc_unit_emu_profile_ = (nfc_unit_emu_profile_ + 1) % 2;
        selected_emulator_protocol_ = nfcunit_profile_protocol_for_index(nfc_unit_emu_profile_);
    }

    bool start_nfcunit_current_profile_emulation(std::string *error = nullptr)
    {
        stop_nfcunit_emulation_worker(false);

        ProtocolKind protocol = ProtocolKind::Iso14443A;
        int profile = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!i2c_device_ || !i2c_device_->is_open() || !i2c_device_->is_nfc_unit()) {
                if (error) *error = "NFC Unit not connected";
                return false;
            }
            profile = nfc_unit_emu_profile_;
            protocol = nfcunit_profile_protocol_for_index(profile);
            selected_emulator_protocol_ = protocol;

            std::string reset_err;
            if (!nfcunit_power_cycle_and_reopen_locked(&reset_err)) {
                if (error) *error = reset_err.empty() ? "NFC Unit power-cycle failed" : reset_err;
                return false;
            }
            nfc_unit_emu_profile_ = profile;
            selected_emulator_protocol_ = protocol;
        }
        if (protocol == ProtocolKind::Iso14443A || protocol == ProtocolKind::Iso15693) {
            (void)i2c_emulator_dump_lines(protocol);
            reload_i2c_profile_from_cache(protocol);
        }
        return grovenfc_activate(protocol, 0, error);
    }

    bool start_nfcunit_current_profile_emulation_no_reopen(std::string *error = nullptr)
    {
        stop_nfcunit_emulation_worker(false);

        ProtocolKind protocol = ProtocolKind::Iso14443A;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!i2c_device_ || !i2c_device_->is_open() || !i2c_device_->is_nfc_unit()) {
                if (error) *error = "NFC Unit not connected";
                return false;
            }
            protocol = nfcunit_profile_protocol_for_index(nfc_unit_emu_profile_);
            selected_emulator_protocol_ = protocol;
        }

        if (protocol == ProtocolKind::Iso14443A || protocol == ProtocolKind::Iso15693) {
            (void)i2c_emulator_dump_lines(protocol);
            reload_i2c_profile_from_cache(protocol);
        }

        if (protocol == ProtocolKind::Iso14443A) {
            return start_nfcunit_ntag_emulation_unlocked(error);
        }
        if (protocol == ProtocolKind::Iso15693) {
            return start_nfcunit_iso15693_emulation_unlocked(error);
        }
        if (error) *error = "NFC Unit does not support this protocol for emulation";
        return false;
    }

    bool start_nfcunit_current_profile_emulation_async()
    {
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            if (nfc_unit_emu_start_running_) return false;
        }
        if (nfc_unit_emu_start_thread_.joinable()) nfc_unit_emu_start_thread_.join();
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            nfc_unit_emu_start_running_ = true;
            nfc_unit_emu_start_has_result_ = false;
            nfc_unit_emu_start_ok_ = false;
            nfc_unit_emu_start_status_ = "starting";
            nfc_unit_emu_start_error_.clear();
            nfc_unit_emu_start_profile_ = nfcunit_profile_label();
        }
        std::fprintf(stderr, "[NFC-EMU-START] queued profile=%s\n", nfcunit_profile_label().c_str());
        nfc_unit_emu_start_thread_ = std::thread([this]() {
            perform_nfcunit_emu_start_worker();
        });
        return true;
    }

    NfcUnitEmuStartState nfcunit_emu_start_state() const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        NfcUnitEmuStartState state;
        state.running = nfc_unit_emu_start_running_;
        state.has_result = nfc_unit_emu_start_has_result_;
        state.ok = nfc_unit_emu_start_ok_;
        state.status = nfc_unit_emu_start_status_;
        state.error = nfc_unit_emu_start_error_;
        state.profile = nfc_unit_emu_start_profile_;
        return state;
    }

    std::string nfcunit_profile_label() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return nfcunit_profile_label_for_index(nfc_unit_emu_profile_);
    }

    static std::string nfcunit_profile_label_for_index(int profile)
    {
        switch (profile) {
        case 0: return "NTAG213";
        case 1: return "ISO15693";
        default: return "NTAG213";
        }
    }

    std::string nfcunit_ndef_uri() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return nfc_unit_ndef_uri_;
    }

    void set_nfcunit_ndef_uri(const std::string &uri)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        nfc_unit_ndef_uri_ = uri.empty() ? "https://m5stack.com" : uri;
    }

    std::string grove_ndef_uri(ProtocolKind protocol) const
    {
        return storage_.grove_ndef_uri(protocol);
    }

    bool set_grove_ndef_uri(ProtocolKind protocol, const std::string &uri, std::string *error)
    {
        const std::string safe_uri = uri.empty() ? "https://m5stack.com" : uri;
        std::vector<uint8_t> mem;
        if (protocol == ProtocolKind::Iso15693) {
            // Type 5 CC, followed by the NDEF Message TLV in user memory.
            // Leave optional reader commands disabled.
            mem = {0xE1, 0x40, 0x1F, 0x00};
            const auto tlv = build_ndef_uri_tlv(safe_uri);
            mem.insert(mem.end(), tlv.begin(), tlv.end());
            mem.resize(256);
        } else {
            mem = default_nfcunit_ntag_memory(45, safe_uri);
        }
        if (!storage_.save_grove_ndef_blocks(protocol, mem, safe_uri)) {
            if (error) *error = "Set URL failed (save error)";
            return false;
        }
        if (protocol == ProtocolKind::Iso14443A)
            storage_.save_emulator_default_dump(protocol, mem);
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            emu_slot_cache_.erase({protocol, 0});
        }
        return !grovenfc_emulation_running() || grovenfc_activate(protocol, 0, error);
    }

    bool emulation_allowed(std::string *reason = nullptr) const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (connection_.connected && (connection_.device_kind == DeviceKind::PN532Killer ||
                                      connection_.device_kind == DeviceKind::PN532 ||
                                      connection_.device_kind == DeviceKind::GroveNFC ||
                                      connection_.device_kind == DeviceKind::NFCUnit ||
                                      connection_.device_kind == DeviceKind::ST25RNFC)) {
            return true;
        }
        if (reason) {
            *reason = "PN532/PN532Killer/GroveNFC/NFCUnit/ST25R\nrequired for EMU";
        }
        return false;
    }

    // Reload the I2C device's profile buffer from the in-memory JSON cache,
    // so that "S" key always activates the same data shown on screen.
    void reload_i2c_profile_from_cache(ProtocolKind protocol)
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        auto it = emu_slot_cache_.find({protocol, 0});
        if (it == emu_slot_cache_.end() || !it->second.dump_loaded) return;

        // Build flat byte vector from the formatted dump lines ("00:HEXHEX...")
        std::vector<uint8_t> bytes;
        for (const auto &line : it->second.dump_lines) {
            size_t colon = line.find(':');
            std::string hex = (colon != std::string::npos) ? line.substr(colon + 1) : line;
            std::string pure;
            for (char c : hex) if (std::isxdigit((unsigned char)c)) pure += (char)std::toupper((unsigned char)c);
            for (size_t i = 0; i + 1 < pure.size(); i += 2) {
                char *end = nullptr;
                unsigned long val = std::strtoul(pure.substr(i, 2).c_str(), &end, 16);
                if (end && *end == '\0') bytes.push_back(static_cast<uint8_t>(val));
            }
        }

        // Keep the NFC Unit default dump in sync with the selected JSON profile.
        if (!bytes.empty()) {
            storage_.save_emulator_default_dump(protocol, bytes);
        }

        // Also update profile slot for consistency
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (emulator_slots_by_protocol_.count(protocol)) {
                auto &vec = emulator_slots_by_protocol_[protocol];
                if (!vec.empty()) vec[0].raw_data = it->second.dump_lines;
                storage_.save_emulator_slots_by_protocol(emulator_slots_by_protocol_);
            }
        }

        // Also persist to _0.json so consistency is maintained
        SavedRecord sr;
        sr.tag.protocol = protocol;
        sr.tag.uid = it->second.uid;
        sr.tag.raw_data = it->second.dump_lines;
        storage_.save_emulator_json_from_record(protocol, sr);
    }

    // Reset the active JSON file by copying from default/ directory.
    bool reset_emulator_json_from_default(ProtocolKind protocol)
    {
        // Invalidate cache so next render reloads
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            emu_slot_cache_.erase({protocol, 0});
        }
        bool ok = storage_.reset_emulator_json(protocol);
        push_log(std::string("[Reset] protocol=") + nfc_app::to_string(protocol) + " result=" + (ok ? "OK" : "FAIL"));
        // Also write to persistent operation log
        storage_.append_op_log(std::string("[Reset] ") + (ok ? "OK" : "FAIL") + " protocol=" + nfc_app::to_string(protocol));
        return ok;
    }

    bool grovenfc_emulation_running() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return grove_emu_running_;
    }

    // Activate GroveNFC emulation for the given protocol/slot (GroveNFC 0x48 only).
    bool grovenfc_activate(ProtocolKind protocol, int slot_index, std::string *error = nullptr)
    {
        stop_nfcunit_emulation_worker(false);
        const bool grove = connection_state().device_kind == DeviceKind::GroveNFC;
        std::vector<uint8_t> image;
        if (grove) {
            if (!grovenfc_deactivate()) {
                if (error) *error = "GroveNFC pause failed";
                return false;
            }
            const auto lines = i2c_emulator_dump_lines(protocol);
            const size_t stride = emulator_block_hex_chars(protocol) / 2;
            const size_t blocks = protocol == ProtocolKind::Iso14443A ? 45 : 64;
            const size_t header = protocol == ProtocolKind::Iso15693 ? 16 : 0;
            if (!lines.empty()) {
                image.resize(header + blocks * stride);
                for (const auto &line : lines) {
                    const size_t colon = line.find(':');
                    const size_t index = std::stoul(line.substr(0, colon), nullptr, 16);
                    if (index >= blocks) continue;
                    const auto bytes = NfcStorage::hex_string_to_bytes(line.substr(colon + 2));
                    if (bytes.size() == stride)
                        std::copy(bytes.begin(), bytes.end(), image.begin() + header + index * stride);
                }
                if (header != 0) {
                    std::lock_guard<std::mutex> cache_lock(pending_log_mutex_);
                    const auto uid = NfcStorage::hex_string_to_bytes(emu_slot_cache_[{protocol, 0}].uid);
                    const uint8_t example_uid[] = {0xC1, 0xC6, 0x02, 0xB9, 0x50, 0x00, 0x07, 0xE0};
                    std::copy(std::begin(example_uid), std::end(example_uid), image.begin());
                    if (uid.size() == 8 && uid.front() == 0xE0)
                        std::reverse_copy(uid.begin(), uid.end(), image.begin());
                }
            }
        }

        std::lock_guard<std::mutex> lock(mutex_);
        if (!i2c_device_ || !i2c_device_->is_open() ||
            (i2c_device_->device_kind() != DeviceKind::GroveNFC &&
             i2c_device_->device_kind() != DeviceKind::NFCUnit)) {
            if (error) *error = "I2C emulation device not connected";
            return false;
        }
        const int clamped_slot = (slot_index < 0 ? 0 : slot_index > 7 ? 7 : slot_index);

        if (i2c_device_->is_nfc_unit()) {
            if (protocol == ProtocolKind::Iso14443A) {
                return start_nfcunit_ntag_emulation_locked(clamped_slot, error);
            }
            if (protocol == ProtocolKind::Iso15693) {
                return start_nfcunit_iso15693_emulation_locked(error);
            }
            if (error) *error = "NFC Unit does not support this protocol for emulation";
            return false;
        }

        if (!i2c_device_->writeMiscReg(i2c_reg::MISC_RFON, 0x00) ||
            !i2c_device_->setSlot(static_cast<uint8_t>(clamped_slot))) {
            if (error) *error = "GroveNFC RF or slot setup failed";
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        if (protocol != ProtocolKind::Iso14443B &&
            !i2c_device_->write_grove_emulation_image(protocol, std::move(image))) {
            if (error) *error = "GroveNFC image missing or EEPROM write failed";
            return false;
        }

        bool ok = false;
        const char *emu_type = "NTAG";
        switch (protocol) {
        case ProtocolKind::MifareClassic:
            emu_type = "MFC1K";
            ok = i2c_device_->startEmulationMifare1K(); break;
        case ProtocolKind::Iso14443B:
            emu_type = "ISO14B";
            ok = i2c_device_->startEmulationChinaII(); break;
        case ProtocolKind::Iso15693:
            emu_type = "ISO15";
            ok = i2c_device_->startEmulationISO15();   break;
        default:
            ok = i2c_device_->startEmulationNtag213(); break;
        }
        grove_emu_running_ = ok;
        if (!ok) {
            if (error) *error = (std::string("GroveNFC activate failed: ") + emu_type).c_str();
            NfcHexLog::get().log_event("emu", (std::string("FAIL ") + emu_type).c_str());
        } else {
            NfcHexLog::get().log_event("emu", (std::string("OK ") + emu_type).c_str());
        }
        return ok;
    }

    bool grovenfc_deactivate()
    {
        stop_nfcunit_emulation_worker(false);
        std::lock_guard<std::mutex> lock(mutex_);
        if (!i2c_device_ || !i2c_device_->is_open()) return false;
        if (i2c_device_->is_nfc_unit()) {
            const bool ok_listener = i2c_device_->nfcunit_stop_listener();
            const bool ok_mode = i2c_device_->stopEmulation();
            nfc_unit_emu_running_.store(false);
            return ok_listener || ok_mode;
        }
        if (!i2c_device_->stopEmulation()) return false;
        grove_emu_running_ = false;
        return true;
    }

    void set_default_slot()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto &slots = emulator_slots_by_protocol_[selected_emulator_protocol_];
        ensure_protocol_slots_locked(selected_emulator_protocol_);
        const int selected_slot = selected_slot_by_protocol_[selected_emulator_protocol_];
        for (size_t i = 0; i < slots.size(); ++i) {
            slots[i].default_slot = (static_cast<int>(i) == selected_slot);
        }
        save_emulator_slots_locked();
    }

    bool upload_record_to_slot(const SavedRecord &record)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto &slot = current_slot_for_protocol_locked(record.tag.protocol, selected_slot_by_protocol_[record.tag.protocol]);
        slot.payload_record_id = record.meta.record_id;
        slot.protocol = record.tag.protocol;
        slot.raw_data = record.tag.raw_data;
        return save_emulator_slots_locked();
    }

    // Upload a record to a specific slot index (0-7); auto-expands slots as needed
    bool upload_record_to_slot_n(const SavedRecord &record, int slot_n)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto &slot = current_slot_for_protocol_locked(record.tag.protocol, slot_n);
        selected_slot_by_protocol_[record.tag.protocol] = slot_n;
        slot.payload_record_id = record.meta.record_id;
        slot.protocol = record.tag.protocol;
        slot.raw_data = record.tag.raw_data;
        return save_emulator_slots_locked();
    }

    bool upload_record_to_profile(ProtocolKind protocol, const SavedRecord &record)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto &slot = current_slot_for_protocol_locked(protocol, 0);
        selected_slot_by_protocol_[protocol] = 0;
        slot.payload_record_id = record.meta.record_id;
        slot.protocol = protocol;
        slot.raw_data = record.tag.raw_data;
        return save_emulator_slots_locked();
    }

    // GrooveNFC / NFCUnit emulation: upload dump to device EEPROM and start emulation.
    // For GroveNFC: writes dump to EEPROM, then calls grovenfc_activate.
    // For NFCUnit: saves dump to RAM buffer, then starts NFCUnit emulation.
    // No slot concept — data is loaded dynamically per protocol.
    bool i2c_emulate(ProtocolKind protocol, const SavedRecord &record, std::string *error = nullptr)
    {
        const std::vector<std::string> *source = &record.tag.raw_data;
        if (protocol == ProtocolKind::MifareClassic && record.mifare_dump.has_value() &&
            !record.mifare_dump->blocks_hex.empty()) {
            source = &record.mifare_dump->blocks_hex;
        }
        if (!source->empty()) {
            std::vector<uint8_t> bytes;
            for (const auto &line : *source) {
                std::string hex;
                if (!normalize_emu_hex(line, emulator_block_hex_chars(protocol), &hex)) continue;
                for (size_t i = 0; i + 1 < hex.size(); i += 2) {
                    bytes.push_back(static_cast<uint8_t>(
                        std::strtoul(hex.substr(i, 2).c_str(), nullptr, 16)));
                }
            }
            if (!bytes.empty()) storage_.save_emulator_default_dump(protocol, bytes);
        }

        // Also write to rfid/emulator/{protocol}_0.json so EMU tab sees updated data
        storage_.save_emulator_json_from_record(protocol, record);

        // Invalidate EMU cache so next render reloads from the updated JSON
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            emu_slot_cache_.erase({protocol, 0});
        }

        // Also save to emulator slot
        upload_record_to_profile(protocol, record);

        // Check device availability (quick check, no long lock)
        if (!i2c_device_ || !i2c_device_->is_open()) {
            if (error) *error = "I2C device not connected";
            return false;
        }

        // Verify protocol support
        if (i2c_device_->is_nfc_unit()) {
            if (protocol != ProtocolKind::Iso14443A &&
                protocol != ProtocolKind::MifareClassic &&
                protocol != ProtocolKind::Iso15693) {
                if (error) *error = "NFC Unit does not support this protocol for emulation";
                return false;
            }
        } else {
            // GroveNFC 0x48 supports: MFC1K, NTAG21x, ISO14B, ISO15
            if (protocol != ProtocolKind::MifareClassic &&
                protocol != ProtocolKind::Iso14443A &&
                protocol != ProtocolKind::Iso14443B &&
                protocol != ProtocolKind::Iso15693) {
                if (error) *error = "GroveNFC does not support this protocol for emulation";
                return false;
            }
        }

        // Switch protocol and delegate to existing activation (which handles lock)
        selected_emulator_protocol_ = protocol;
        return grovenfc_activate(protocol, 0, error);
    }

    // Returns exactly 8 slots (padded with empty ones if fewer exist)
    std::vector<EmulatorSlotRecord> emulator_slots_padded() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return protocol_slots_padded_locked(selected_emulator_protocol_);
    }

    bool rename_saved_record(const std::string &record_id, const std::string &new_name, std::string *err = nullptr)
    {
        SavedRecord r;
        if (!storage_.load_record_by_id(record_id, &r)) {
            if (err) *err = "Record not found";
            return false;
        }
        r.meta.display_name = new_name;
        return storage_.save_record(r, err);
    }

    bool update_record_hex(const std::string &record_id, const std::vector<std::string> &raw_data, std::string *err = nullptr)
    {
        SavedRecord r;
        if (!storage_.load_record_by_id(record_id, &r)) {
            if (err) *err = "Record not found";
            return false;
        }
        r.tag.raw_data = raw_data;
        return storage_.save_record(r, err);
    }

    bool download_slot_to_saved()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto &slot = current_slot_locked();
        SavedRecord record;
        record.meta.created_at = iso8601_now();
        record.meta.record_id = "emu_slot_" + std::to_string(slot.slot_index) + "_" + record.meta.created_at;
        record.meta.display_name = "Slot " + std::to_string(slot.slot_index) + " Snapshot";
        record.meta.source = "emulator_slot";
        record.meta.transport = TransportKind::Mock;
        record.meta.transport_path = "slot://" + std::to_string(slot.slot_index);
        record.tag.protocol = slot.protocol;
        record.tag.tag_type = "Emulator Slot";
        record.tag.uid = slot.payload_record_id;
        record.tag.raw_data = slot.raw_data;
        record.emulator_slot = slot;
        return storage_.save_record(record, nullptr);
    }

    // Returns true when a full dump for the given (protocol, slot) is cached in memory.
    bool emu_dump_loaded(ProtocolKind protocol, int slot) const
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        auto it = emu_slot_cache_.find({protocol, slot});
        return it != emu_slot_cache_.end() && it->second.dump_loaded;
    }

    // Save the most recently downloaded EMU dump (from memory cache) to permanent storage.
    // Called explicitly by the user via "Save Dump" in the EMU modal.
    bool save_emu_dump_cached(ProtocolKind protocol, int slot, std::string *err = nullptr)
    {
        std::vector<std::string> dump_lines;
        std::string uid;
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            auto it = emu_slot_cache_.find({protocol, slot});
            if (it == emu_slot_cache_.end() || !it->second.dump_loaded) {
                if (err) *err = "No cached dump for this slot";
                return false;
            }
            dump_lines = it->second.dump_lines;
            uid = it->second.uid;
        }
        TagInfo tag;
        tag.protocol = protocol;
        tag.uid = uid;
        for (const auto &line : dump_lines) {
            // Strip "NN: " prefix — use colon position, not fixed offset
            size_t colon = line.find(':');
            if (colon != std::string::npos && colon + 1 < line.size())
                tag.raw_data.push_back(line.substr(colon + 1));
            else
                tag.raw_data.push_back(line);
        }
        TransportEndpoint ep;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            ep = connection_.endpoint;
        }
        SavedRecord record;
        record.meta.created_at     = iso8601_now();
        record.meta.record_id      = std::string("emu_dump_") + to_string(protocol)
                                     + "_" + std::to_string(slot)
                                     + "_" + record.meta.created_at;
        record.meta.display_name   = std::string("EMU ") + to_string(protocol)
                                     + " Slot" + std::to_string(slot);
        record.meta.source         = "emu_download";
        record.meta.transport      = ep.kind;
        record.meta.transport_path = ep.path;
        record.tag = tag;
        return storage_.save_record(record, err);
    }

    // For I2C emulation devices (GroveNFC / NFC Unit):
    // build an on-screen dump cache from the selected local slot payload,
    // so UI can keep the same Download -> Save Dump flow as PN532Killer.
    bool cache_i2c_slot_dump(ProtocolKind protocol, int slot, std::string *err = nullptr)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!connection_.connected) {
            if (err) *err = "EMU device not connected";
            return false;
        }

        const bool i2c_mode = (connection_.endpoint.kind == TransportKind::I2cBus);
        const bool spi_st25r_mode = (connection_.endpoint.kind == TransportKind::SpiBus &&
                                     connection_.device_kind == DeviceKind::ST25RNFC);
        if (!i2c_mode && !spi_st25r_mode) {
            if (err) *err = "I2C/SPI EMU device not connected";
            return false;
        }
        const auto slots = protocol_slots_padded_locked(protocol);
        if (slot < 0 || slot >= static_cast<int>(slots.size())) {
            if (err) *err = "Invalid slot";
            return false;
        }
        const auto &slot_data = slots[slot].raw_data;
        if (slot_data.empty()) {
            if (err) *err = "Selected slot has no payload";
            return false;
        }

        std::vector<std::string> dump_lines;
        dump_lines.reserve(slot_data.size());

        for (size_t i = 0; i < slot_data.size(); ++i) {
            const std::string line = normalized_emu_dump_line(protocol, i, slot_data[i]);
            if (!line.empty()) dump_lines.push_back(line);
        }
        if (dump_lines.empty()) {
            if (err) *err = "Selected slot has no normalized dump blocks";
            return false;
        }

        auto &cache = emu_slot_cache_[{protocol, slot}];
        cache.probed = true;
        cache.dump_lines = std::move(dump_lines);
        cache.dump_loaded = true;

        if (cache.uid.empty()) cache.uid = uid_from_normalized_dump(protocol, cache.dump_lines);
        if (err) err->clear();
        return true;
    }

    // Return cached dump lines for the given protocol (I2C/GroveNFC/NFCUnit).
    // Loads from rfid/emulator/{protocol}_0.json; falls back to defaults.
    std::vector<std::string> i2c_emulator_dump_lines(ProtocolKind protocol)
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        auto it = emu_slot_cache_.find({protocol, 0});
        if (it != emu_slot_cache_.end() && it->second.dump_loaded)
            return it->second.dump_lines;

        // Try loading structured JSON from the protocol-specific emulator directory.
        std::string json_path = storage_.emulator_json_path(protocol);
        std::string uid_from_json;
        std::vector<std::string> lines;

        {
            std::ifstream in(json_path.c_str());
            if (in.is_open()) {
                try {
                    nlohmann::json j;
                    in >> j;
                    // Parse UID from card.uid field
                    if (j.contains("card") && j["card"].contains("uid") && j["card"]["uid"].is_string()) {
                        uid_from_json = j["card"]["uid"].get<std::string>();
                    }
                    // Parse blocks: { "0": "04311DA0", ... } — handles both "0" and "00" keys
                    if (j.contains("blocks") && j["blocks"].is_object()) {
                        const auto &blocks = j["blocks"];
                        std::vector<int> keys;
                        for (auto itb = blocks.begin(); itb != blocks.end(); ++itb) {
                            try { keys.push_back(std::stoi(itb.key())); } catch (...) {}
                        }
                        std::sort(keys.begin(), keys.end());
                        for (int k : keys) {
                            // Look up by both zero-padded and plain key formats
                            const std::string key_plain = std::to_string(k);
                            char key_pad[4];
                            std::snprintf(key_pad, sizeof(key_pad), "%02d", k);
                            const std::string key_str = blocks.contains(key_pad) ? std::string(key_pad) :
                                                         blocks.contains(key_plain) ? key_plain : "";
                            if (key_str.empty()) continue;
                            if (!blocks[key_str].is_string()) continue;
                            const std::string line = normalized_emu_dump_line(
                                protocol, static_cast<size_t>(k), blocks[key_str].get<std::string>());
                            if (!line.empty()) lines.push_back(line);
                        }
                    }
                    // Fallback: if no blocks field but data_hex present, chunk it
                    if (lines.empty() && j.contains("data_hex") && j["data_hex"].is_string()) {
                        std::string raw = j["data_hex"].get<std::string>();
                        std::string pure;
                        for (char c : raw) if (std::isxdigit((unsigned char)c)) pure += (char)std::toupper((unsigned char)c);
                        int bytes_per_line = (protocol == ProtocolKind::MifareClassic) ? 16 : 4;
                        size_t block_index = 0;
                        for (size_t pos = 0; pos < pure.size(); ++block_index) {
                            std::string chunk = pure.substr(pos, bytes_per_line * 2);
                            pos += chunk.size();
                            const std::string line = normalized_emu_dump_line(protocol, block_index, chunk);
                            if (!line.empty()) lines.push_back(line);
                        }
                    }
                } catch (...) {
                    NfcHexLog::get().log_event("emu", "invalid emulator JSON");
                }
            }
        }

        // If JSON loading failed or file doesn't exist, fall back to default slot data
        if (lines.empty()) {
            const auto slots = protocol_slots_padded_locked(protocol);
            if (!slots.empty() && !slots[0].raw_data.empty()) {
                lines.reserve(slots[0].raw_data.size());
                for (size_t i = 0; i < slots[0].raw_data.size(); ++i) {
                    const std::string line = normalized_emu_dump_line(protocol, i, slots[0].raw_data[i]);
                    if (!line.empty()) lines.push_back(line);
                }
            }
        }

        auto &cache = emu_slot_cache_[{protocol, 0}];
        cache.probed = true;
        cache.dump_lines = std::move(lines);
        cache.dump_loaded = true;
        // Use JSON UID if available, otherwise extract from first dump line
        if (!uid_from_json.empty()) {
            cache.uid.clear();
            for (const unsigned char ch : uid_from_json) {
                if (std::isxdigit(ch)) cache.uid.push_back(static_cast<char>(std::toupper(ch)));
            }
        } else {
            cache.uid = uid_from_normalized_dump(protocol, cache.dump_lines);
        }
        return cache.dump_lines;
    }

private:
    static size_t emulator_block_hex_chars(ProtocolKind protocol)
    {
        return protocol == ProtocolKind::MifareClassic ? 32u : 8u;
    }

    static bool normalize_emu_hex(const std::string &raw, size_t expected, std::string *pure)
    {
        if (!pure) return false;
        std::string payload = raw;
        const size_t colon = payload.find(':');
        if (colon != std::string::npos) {
            if (colon == 0 || colon > 2) return false;
            for (size_t i = 0; i < colon; ++i) {
                if (!std::isxdigit(static_cast<unsigned char>(payload[i]))) return false;
            }
            payload = payload.substr(colon + 1);
        }

        std::string normalized;
        normalized.reserve(expected);
        for (const unsigned char ch : payload) {
            if (std::isxdigit(ch)) {
                normalized.push_back(static_cast<char>(std::toupper(ch)));
            } else if (!std::isspace(ch) && ch != '-' && ch != '_') {
                return false;
            }
        }
        if (normalized.size() != expected) return false;
        *pure = std::move(normalized);
        return true;
    }

    static std::string normalized_emu_dump_line(ProtocolKind protocol,
                                                size_t block_index,
                                                const std::string &raw)
    {
        std::string pure;
        if (!normalize_emu_hex(raw, emulator_block_hex_chars(protocol), &pure)) return {};
        char prefix[8];
        std::snprintf(prefix, sizeof(prefix), "%02X: ", static_cast<unsigned>(block_index));
        return std::string(prefix) + pure;
    }

    static std::string uid_from_normalized_dump(ProtocolKind protocol,
                                                const std::vector<std::string> &lines)
    {
        if (lines.empty()) return {};
        const size_t first_colon = lines[0].find(':');
        if (first_colon == std::string::npos) return {};
        std::string first;
        if (!normalize_emu_hex(lines[0], emulator_block_hex_chars(protocol), &first)) return {};
        if (protocol == ProtocolKind::MifareClassic) return first.substr(0, 8);
        if (protocol == ProtocolKind::Iso14443A && lines.size() > 1) {
            std::string second;
            if (normalize_emu_hex(lines[1], 8, &second)) return first.substr(0, 6) + second;
        }
        return {};
    }

    static constexpr size_t kNfcUnitNtag213Pages = 45;

    static bool parse_i2c_endpoint_path(const std::string &path, std::string *bus, uint8_t *addr)
    {
        const auto colon_pos = path.rfind(':');
        if (colon_pos == std::string::npos || colon_pos + 1 >= path.size()) return false;
        std::string bus_path = path.substr(0, colon_pos);
        std::string addr_text = path.substr(colon_pos + 1);
        if (bus_path.empty() || addr_text.empty()) return false;
        try {
            const unsigned long v = std::stoul(addr_text, nullptr, 16);
            if (v > 0x7F) return false;
            if (bus) *bus = bus_path;
            if (addr) *addr = static_cast<uint8_t>(v);
            return true;
        } catch (...) {
            return false;
        }
    }

    bool nfcunit_reopen_i2c_for_worker(std::string *error)
    {
        TransportEndpoint endpoint;
        std::unique_ptr<I2cGroveNfcDevice> old_device;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (connection_.endpoint.kind == TransportKind::I2cBus) {
                endpoint = connection_.endpoint;
            } else if (!endpoints_.empty() && selected_endpoint_ >= 0 && selected_endpoint_ < static_cast<int>(endpoints_.size()) &&
                       endpoints_[selected_endpoint_].kind == TransportKind::I2cBus) {
                endpoint = endpoints_[selected_endpoint_];
            } else {
                if (error) *error = "No I2C endpoint selected";
                return false;
            }
            old_device = std::move(i2c_device_);
            connection_.connected = false;
            connection_.endpoint = endpoint;
            connection_.status = "Connecting NFC Unit";
            connection_.detail = endpoint.path;
            connection_.device_kind = DeviceKind::Unknown;
        }

        if (old_device) old_device->close();

        std::string bus;
        uint8_t addr = 0;
        if (!parse_i2c_endpoint_path(endpoint.path, &bus, &addr)) {
            std::lock_guard<std::mutex> lock(mutex_);
            connection_.connected = false;
            connection_.device_kind = DeviceKind::NotConnected;
            connection_.status = "Connect failed";
            connection_.detail = "Invalid I2C endpoint";
            if (error) *error = connection_.detail;
            return false;
        }

        // Fast path: a healthy module does not need a power cycle between
        // scans — join the mux, probe and boot directly (~100 ms).  Only if
        // that fails (module freshly wedged, wedged bus, unpowered clamp)
        // fall back to the slow physical recovery below.
        NfcTransportFactory::grove_gpio_enable_bcm(4, true);
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        auto new_device = std::make_unique<I2cGroveNfcDevice>();
        std::string i2c_error;
        if (!new_device->open(bus, addr, &i2c_error) || !new_device->is_nfc_unit()) {
            new_device->close();
            new_device.reset();

            // Slow path — bus-wedge self-heal (hardware-verified on
            // CardputerZero): a confused or unpowered Grove module can
            // clamp SDA and wedge the whole I2C1 bus — then even rail
            // writes fail because they go through the wedged bus (M5IOE1
            // expander).  The mux select pin is a SoC GPIO and stays
            // drivable while the bus is stuck: isolating the Grove pins
            // first releases the host-side lines (the onboard keyboard
            // resumes within milliseconds), after which the rail
            // power-cycle reaches the module and resets it clean.  The
            // rail-off period (>4 s) matches the module's discharge time,
            // measured on hardware.
            NfcTransportFactory::grove_gpio_enable_bcm(4, false);
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            NfcTransportFactory::set_grove_5v(false);
            std::this_thread::sleep_for(std::chrono::milliseconds(4000));
            NfcTransportFactory::set_grove_5v(true);
            std::this_thread::sleep_for(std::chrono::milliseconds(2000));
            NfcTransportFactory::grove_gpio_enable_bcm(4, true);
            std::this_thread::sleep_for(std::chrono::milliseconds(500));

            new_device = std::make_unique<I2cGroveNfcDevice>();
            if (!new_device->open(bus, addr, &i2c_error) || !new_device->is_nfc_unit()) {
                new_device->close();
                new_device.reset();
                NfcTransportFactory::grove_gpio_enable_bcm(4, false);   // leave isolated: keyboard stays alive
                std::lock_guard<std::mutex> lock(mutex_);
                connection_.connected = false;
                connection_.device_kind = DeviceKind::NotConnected;
                connection_.status = "Connect failed";
                connection_.detail = i2c_error.empty() ? "NFC Unit not found" : ("I2C open failed: " + i2c_error);
                if (error) *error = connection_.detail;
                return false;
            }
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            i2c_device_ = std::move(new_device);
            connection_.connected = true;
            connection_.endpoint = endpoint;
            connection_.device_kind = DeviceKind::NFCUnit;
            connection_.pn532_ready = true;
            connection_.status = "Connected NFCUnit";
            connection_.detail = std::string("NFCUnit @") + endpoint.path;
            selected_emulator_protocol_ = nfcunit_profile_protocol_for_index(nfc_unit_emu_profile_);
        }

        if (error) error->clear();
        return true;
    }

    bool nfcunit_power_cycle_and_reopen_locked(std::string *error)
    {
        if (connection_.endpoint.kind != TransportKind::I2cBus ||
            connection_.device_kind != DeviceKind::NFCUnit) {
            if (error) error->clear();
            return true;
        }

        std::string bus;
        uint8_t addr = 0;
        if (!parse_i2c_endpoint_path(connection_.endpoint.path, &bus, &addr)) {
            if (error) *error = "Invalid I2C endpoint";
            return false;
        }

        if (i2c_device_) {
            i2c_device_->close();
            i2c_device_.reset();
        }

        // Equivalent to unplug/replug: power-cycle Grove 5V — in the SAFE
        // order (isolate the mux first, restore power, then join).  The
        // legacy order here joined the mux while the module was unpowered,
        // which clamps SDA on this board and wedges the whole shared bus.
        NfcTransportFactory::grove_gpio_enable_bcm(4, false);
        NfcTransportFactory::set_grove_5v(false);
        std::this_thread::sleep_for(std::chrono::milliseconds(4000));
        NfcTransportFactory::set_grove_5v(true);
        std::this_thread::sleep_for(std::chrono::milliseconds(2000));
        NfcTransportFactory::grove_gpio_enable_bcm(4, true);
        std::this_thread::sleep_for(std::chrono::milliseconds(500));

        i2c_device_ = std::make_unique<I2cGroveNfcDevice>();
        std::string i2c_error;
        if (!i2c_device_->open(bus, addr, &i2c_error)) {
            connection_.connected = false;
            connection_.device_kind = DeviceKind::NotConnected;
            if (error) *error = std::string("I2C reopen failed: ") + i2c_error;
            i2c_device_.reset();   // close() isolates the Grove pins
            return false;
        }

        connection_.connected = true;
        connection_.device_kind = i2c_device_->device_kind();
        connection_.status = std::string("Connected ") + to_string(connection_.device_kind);
        char ver[128];
        std::snprintf(ver, sizeof(ver), "%s @%s",
                  to_string(connection_.device_kind), connection_.endpoint.path.c_str());
        connection_.detail = ver;

        if (error) error->clear();
        return true;
    }

    static std::vector<uint8_t> parse_emulator_line_payload(const std::string &line)
    {
        std::string payload = line;
        const auto colon = payload.find(':');
        if (colon != std::string::npos && colon + 1 < payload.size()) {
            payload = payload.substr(colon + 1);
        }
        std::vector<uint8_t> out;
        if (!parse_hex_bytes(payload, &out)) out.clear();
        return out;
    }

    static size_t nfcunit_ntag_pages_for_profile(int profile)
    {
        (void)profile;
        return kNfcUnitNtag213Pages;
    }

    static uint8_t nfcunit_ntag_cc_size_for_pages(size_t pages)
    {
        (void)pages;
        return 0x12;
    }

    static uint8_t nfcunit_ntag_version_storage_for_pages(size_t pages)
    {
        (void)pages;
        return 0x0F;
    }

    static std::vector<uint8_t> build_ndef_uri_tlv(const std::string &uri_in)
    {
        std::string uri = uri_in.empty() ? "https://m5stack.com" : uri_in;
        uint8_t uri_id = 0x00;
        std::string body = uri;
        if (uri.rfind("https://", 0) == 0) {
            uri_id = 0x04;
            body = uri.substr(8);
        } else if (uri.rfind("http://", 0) == 0) {
            uri_id = 0x03;
            body = uri.substr(7);
        }
        if (body.size() > 120) body.resize(120);

        std::vector<uint8_t> msg;
        msg.reserve(5 + body.size());
        msg.push_back(0xD1);
        msg.push_back(0x01);
        msg.push_back(static_cast<uint8_t>(1 + body.size()));
        msg.push_back(0x55);
        msg.push_back(uri_id);
        msg.insert(msg.end(), body.begin(), body.end());

        std::vector<uint8_t> tlv;
        tlv.reserve(3 + msg.size());
        tlv.push_back(0x03);
        tlv.push_back(static_cast<uint8_t>(msg.size()));
        tlv.insert(tlv.end(), msg.begin(), msg.end());
        tlv.push_back(0xFE);
        return tlv;
    }

    static std::vector<uint8_t> build_ntag213_nfc_forum_area(const std::string &uri)
    {
        std::vector<uint8_t> out = {0x01, 0x03, 0xA0, 0x0C, 0x34};
        const auto ndef = build_ndef_uri_tlv(uri);
        out.insert(out.end(), ndef.begin(), ndef.end());
        return out;
    }

    static std::vector<uint8_t> default_nfcunit_ntag_memory(size_t pages, const std::string &uri)
    {
        std::vector<uint8_t> mem(pages * 4, 0x00);
        const uint8_t uid7[7] = {0x04, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC};
        const uint8_t bcc0 = static_cast<uint8_t>(0x88 ^ uid7[0] ^ uid7[1] ^ uid7[2]);
        const uint8_t bcc1 = static_cast<uint8_t>(uid7[3] ^ uid7[4] ^ uid7[5] ^ uid7[6]);
        mem[0] = uid7[0]; mem[1] = uid7[1]; mem[2] = uid7[2]; mem[3] = bcc0;
        mem[4] = uid7[3]; mem[5] = uid7[4]; mem[6] = uid7[5]; mem[7] = uid7[6];
        mem[8] = bcc1; mem[9] = 0x48; mem[10] = 0x00; mem[11] = 0x00;
        mem[12] = 0xE1; mem[13] = 0x10; mem[14] = nfcunit_ntag_cc_size_for_pages(pages); mem[15] = 0x00;
        const size_t cfg = (pages - 5) * 4;
        mem[cfg + 0] = 0x00; mem[cfg + 1] = 0x00; mem[cfg + 2] = 0x00; mem[cfg + 3] = 0xBD;
        mem[cfg + 4] = 0x04; mem[cfg + 5] = 0x00; mem[cfg + 6] = 0x00; mem[cfg + 7] = 0xFF;
        mem[cfg + 8] = 0x00; mem[cfg + 9] = 0x05; mem[cfg + 10] = 0x00; mem[cfg + 11] = 0x00;
        mem[cfg + 12] = 0x00; mem[cfg + 13] = 0x00; mem[cfg + 14] = 0x00; mem[cfg + 15] = 0x00;
        mem[cfg + 16] = 0x00; mem[cfg + 17] = 0x00; mem[cfg + 18] = 0x00; mem[cfg + 19] = 0x00;

        const auto tlv = build_ntag213_nfc_forum_area(uri);
        const size_t ndef_start = 16;
        const size_t ndef_end = cfg;
        if (ndef_end > ndef_start) {
            std::fill(mem.begin() + static_cast<ptrdiff_t>(ndef_start),
                      mem.begin() + static_cast<ptrdiff_t>(ndef_end),
                      0x00);
            const size_t copy_len = std::min(tlv.size(), ndef_end - ndef_start);
            std::memcpy(mem.data() + ndef_start, tlv.data(), copy_len);
        }
        return mem;
    }

    static void apply_nfcunit_ntag213_url_layout(std::vector<uint8_t> &mem, size_t pages, const std::string &uri)
    {
        if (pages <= 5 || mem.size() < pages * 4) return;
        const size_t ndef_start = 16;
        const size_t ndef_end = (pages - 5) * 4;
        if (ndef_end <= ndef_start) return;
        const auto area = build_ntag213_nfc_forum_area(uri.empty() ? "https://m5stack.com" : uri);
        std::fill(mem.begin() + static_cast<ptrdiff_t>(ndef_start),
                  mem.begin() + static_cast<ptrdiff_t>(ndef_end),
                  0x00);
        const size_t copy_len = std::min(area.size(), ndef_end - ndef_start);
        std::memcpy(mem.data() + ndef_start, area.data(), copy_len);
    }

    static void apply_slot_dump_to_ntag_memory(const EmulatorSlotRecord &slot, std::vector<uint8_t> &mem)
    {
        const size_t max_pages = mem.size() / 4;
        for (size_t i = 0; i < slot.raw_data.size() && i < max_pages; ++i) {
            std::vector<uint8_t> page = parse_emulator_line_payload(slot.raw_data[i]);
            if (page.size() >= 4) {
                std::memcpy(mem.data() + (i * 4), page.data(), 4);
            }
        }
    }

    static void normalize_nfcunit_ntag213_identity(std::vector<uint8_t> &mem)
    {
        if (mem.size() < 16) return;
        uint8_t uid7[7] = {mem[0], mem[1], mem[2], mem[4], mem[5], mem[6], mem[7]};
        bool all_zero = true;
        for (uint8_t b : uid7) {
            if (b != 0x00) {
                all_zero = false;
                break;
            }
        }
        if (all_zero || uid7[0] != 0x04) {
            const uint8_t def_uid[7] = {0x04, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC};
            std::memcpy(uid7, def_uid, sizeof(uid7));
            mem[0] = uid7[0]; mem[1] = uid7[1]; mem[2] = uid7[2];
            mem[4] = uid7[3]; mem[5] = uid7[4]; mem[6] = uid7[5]; mem[7] = uid7[6];
        }
        mem[3] = static_cast<uint8_t>(0x88 ^ uid7[0] ^ uid7[1] ^ uid7[2]);
        mem[8] = static_cast<uint8_t>(uid7[3] ^ uid7[4] ^ uid7[5] ^ uid7[6]);
        // Keep page2 byte1 from the loaded dump (do not force 0x48),
        // so NFC Unit profile data matches GroveNFC JSON payload exactly.
    }

    bool start_nfcunit_ntag_emulation_unlocked(std::string *error)
    {
        EmulatorSlotRecord slot_copy;
        size_t pages = kNfcUnitNtag213Pages;
        std::string uri;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!i2c_device_ || !i2c_device_->is_open() || !i2c_device_->is_nfc_unit()) {
                if (error) *error = "NFC Unit not connected";
                return false;
            }
            ensure_protocol_slots_locked(ProtocolKind::Iso14443A);
            slot_copy = current_slot_for_protocol_locked(ProtocolKind::Iso14443A, 0);
            pages = nfcunit_ntag_pages_for_profile(nfc_unit_emu_profile_);
            uri = nfc_unit_ndef_uri_;
        }

        auto mem = default_nfcunit_ntag_memory(pages, uri);
        apply_slot_dump_to_ntag_memory(slot_copy, mem);
        apply_nfcunit_ntag213_url_layout(mem, pages, uri);

        normalize_nfcunit_ntag213_identity(mem);
        mem[12] = 0xE1;
        mem[13] = 0x10;
        mem[14] = nfcunit_ntag_cc_size_for_pages(pages);
        mem[15] = 0x00;

        log_i2c_load_payload("NTAG213", mem);

        std::vector<uint8_t> uid = {mem[0], mem[1], mem[2], mem[4], mem[5], mem[6], mem[7]};

        I2cGroveNfcDevice *dev = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!i2c_device_ || !i2c_device_->is_open() || !i2c_device_->is_nfc_unit()) {
                if (error) *error = "NFC Unit not connected";
                return false;
            }
            dev = i2c_device_.get();
        }

        if (!dev->nfcunit_start_listener_a(uid, 0x0044, 0x00)) {
            if (error) *error = "NFC Unit NFC-A listener activation failed";
            return false;
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            nfc_unit_ntag_pages_ = pages;
            nfc_unit_ntag_mem_ = std::move(mem);
            nfc_unit_emu_cancel_.store(false);
            nfc_unit_emu_running_.store(true);
            nfc_unit_emu_protocol_ = ProtocolKind::Iso14443A;
            nfc_unit_emu_thread_ = std::thread([this]() { nfcunit_ntag213_worker(); });
        }

        push_log("[NFCUnit] " + nfcunit_profile_label_for_index(nfc_unit_emu_profile_) + " emulation started");
        if (error) error->clear();
        return true;
    }

    bool start_nfcunit_iso15693_emulation_unlocked(std::string *error)
    {
        // M5UnitNFC exposes listener/emulation layers for NFC-A and NFC-F only.
        // startEmulationISO15() belongs to the GroveNFC 0x48 register bridge and
        // cannot configure the raw ST25R3916 NFC Unit at 0x50.
        push_log("[NFCUnit] ISO15693 tag emulation unsupported (use GroveNFC)");
        if (error) *error = "NFC Unit cannot emulate ISO15693; use GroveNFC";
        return false;
    }

    bool start_nfcunit_mifare_emulation_unlocked(std::string *error)
    {
        I2cGroveNfcDevice *dev = nullptr;
        uint32_t uid_value = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!i2c_device_ || !i2c_device_->is_open() || !i2c_device_->is_nfc_unit()) {
                if (error) *error = "NFC Unit not connected";
                return false;
            }
            dev = i2c_device_.get();
            uid_value = nfc_unit_mfkey_uid_;
        }

        dev->nfcunit_stop_listener();
        const std::vector<uint8_t> uid = {
            static_cast<uint8_t>((uid_value >> 24) & 0xFF),
            static_cast<uint8_t>((uid_value >> 16) & 0xFF),
            static_cast<uint8_t>((uid_value >> 8) & 0xFF),
            static_cast<uint8_t>(uid_value & 0xFF)
        };
        const bool ok = dev->nfcunit_start_listener_a(uid, kNfcUnitMfc1kAtqa, kNfcUnitMfc1kSak, true);

        {
            std::lock_guard<std::mutex> lock(mutex_);
            nfc_unit_emu_running_.store(ok);
            nfc_unit_emu_protocol_ = ProtocolKind::MifareClassic;
            if (ok) {
                nfc_unit_emu_cancel_.store(false);
                nfc_unit_emu_thread_ = std::thread([this]() { nfcunit_mifare_listener_worker(); });
            }
        }
        if (ok) {
            push_log("[NFCUnit] MFC 1K ID emulation started (UID/SAK/ATQA only)");
            if (error) error->clear();
        } else if (error) {
            *error = "NFC Unit MFC 1K emulation start failed";
        }
        return ok;
    }

    bool start_nfcunit_ntag_emulation_locked(int slot_index, std::string *error)
    {
        ensure_protocol_slots_locked(ProtocolKind::Iso14443A);
        const auto &slot = current_slot_for_protocol_locked(ProtocolKind::Iso14443A, slot_index);
        nfc_unit_ntag_pages_ = nfcunit_ntag_pages_for_profile(nfc_unit_emu_profile_);
        nfc_unit_ntag_mem_ = default_nfcunit_ntag_memory(nfc_unit_ntag_pages_, nfc_unit_ndef_uri_);
        apply_slot_dump_to_ntag_memory(slot, nfc_unit_ntag_mem_);
        apply_nfcunit_ntag213_url_layout(nfc_unit_ntag_mem_, nfc_unit_ntag_pages_, nfc_unit_ndef_uri_);

        normalize_nfcunit_ntag213_identity(nfc_unit_ntag_mem_);
        nfc_unit_ntag_mem_[12] = 0xE1;
        nfc_unit_ntag_mem_[13] = 0x10;
        nfc_unit_ntag_mem_[14] = nfcunit_ntag_cc_size_for_pages(nfc_unit_ntag_pages_);
        nfc_unit_ntag_mem_[15] = 0x00;

        log_i2c_load_payload("NTAG213", nfc_unit_ntag_mem_);

        std::vector<uint8_t> uid = {
            nfc_unit_ntag_mem_[0], nfc_unit_ntag_mem_[1], nfc_unit_ntag_mem_[2],
            nfc_unit_ntag_mem_[4], nfc_unit_ntag_mem_[5], nfc_unit_ntag_mem_[6], nfc_unit_ntag_mem_[7]
        };
        if (!i2c_device_->nfcunit_start_listener_a(uid, 0x0044, 0x00)) {
            if (error) *error = "NFC Unit NFC-A listener activation failed";
            return false;
        }

        nfc_unit_emu_cancel_.store(false);
        nfc_unit_emu_running_.store(true);
        nfc_unit_emu_protocol_ = ProtocolKind::Iso14443A;
        nfc_unit_emu_thread_ = std::thread([this]() { nfcunit_ntag213_worker(); });
        push_log("[NFCUnit] " + nfcunit_profile_label_for_index(nfc_unit_emu_profile_) + " emulation started");
        if (error) error->clear();
        return true;
    }

    bool start_nfcunit_iso15693_emulation_locked(std::string *error)
    {
        if (!i2c_device_ || !i2c_device_->is_open() || !i2c_device_->is_nfc_unit()) {
            if (error) *error = "NFC Unit not connected";
            return false;
        }
        i2c_device_->nfcunit_stop_listener();
        nfc_unit_emu_running_.store(false);
        push_log("[NFCUnit] ISO15693 tag emulation unsupported (use GroveNFC)");
        if (error) *error = "NFC Unit cannot emulate ISO15693; use GroveNFC";
        return false;
    }

    bool start_nfcunit_mifare_emulation_locked(std::string *error)
    {
        if (!i2c_device_ || !i2c_device_->is_open() || !i2c_device_->is_nfc_unit()) {
            if (error) *error = "NFC Unit not connected";
            return false;
        }
        i2c_device_->nfcunit_stop_listener();
        const std::vector<uint8_t> uid = {
            static_cast<uint8_t>((nfc_unit_mfkey_uid_ >> 24) & 0xFF),
            static_cast<uint8_t>((nfc_unit_mfkey_uid_ >> 16) & 0xFF),
            static_cast<uint8_t>((nfc_unit_mfkey_uid_ >> 8) & 0xFF),
            static_cast<uint8_t>(nfc_unit_mfkey_uid_ & 0xFF)
        };
        const bool ok = i2c_device_->nfcunit_start_listener_a(uid, kNfcUnitMfc1kAtqa, kNfcUnitMfc1kSak, true);
        nfc_unit_emu_running_.store(ok);
        nfc_unit_emu_protocol_ = ProtocolKind::MifareClassic;
        if (ok) {
            nfc_unit_emu_cancel_.store(false);
            nfc_unit_emu_thread_ = std::thread([this]() { nfcunit_mifare_listener_worker(); });
        }
        if (ok) {
            push_log("[NFCUnit] MFC 1K ID emulation started (UID/SAK/ATQA only)");
            if (error) error->clear();
        } else if (error) {
            *error = "NFC Unit MFC 1K emulation start failed";
        }
        return ok;
    }

    bool start_nfcunit_felica_emulation_locked(std::string *error)
    {
        const uint8_t idm[8] = {0x01, 0x2E, 0x50, 0xE5, 0x3C, 0x4B, 0x4F, 0x29};
        const uint8_t pmm[8] = {0x00, 0xF1, 0x00, 0x00, 0x00, 0x01, 0x43, 0x00};
        if (!i2c_device_->nfcunit_start_listener_f(idm, pmm, 0xFFFF)) {
            if (error) *error = "NFC Unit NFC-F listener activation failed";
            return false;
        }
        nfc_unit_emu_cancel_.store(false);
        nfc_unit_emu_running_.store(true);
        nfc_unit_emu_protocol_ = ProtocolKind::Felica;
        nfc_unit_emu_thread_ = std::thread([this]() { nfcunit_felica_worker(); });
        push_log("[NFCUnit] NFC-F emulation started");
        if (error) error->clear();
        return true;
    }

    void perform_nfcunit_emu_start_worker()
    {
        auto set_status = [this](const std::string &status) {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            nfc_unit_emu_start_status_ = status;
        };

        set_status("connecting");
        std::fprintf(stderr, "[NFC-EMU-START] worker connecting\n");
        bool ok = false;
        std::string err;
        if (!nfcunit_reopen_i2c_for_worker(&err)) {
            std::fprintf(stderr, "[NFC-EMU-START] reopen failed err=%s\n", err.c_str());
        } else {
            set_status("starting");
            std::fprintf(stderr, "[NFC-EMU-START] starting listener\n");
            for (int attempt = 0; attempt < 2 && !ok; ++attempt) {
                err.clear();
                ok = start_nfcunit_current_profile_emulation_no_reopen(&err);
                std::fprintf(stderr, "[NFC-EMU-START] attempt=%d ok=%d err=%s\n",
                             attempt + 1, ok ? 1 : 0, err.c_str());
                if (!ok) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(160));
                    std::string reopen_err;
                    (void)nfcunit_reopen_i2c_for_worker(&reopen_err);
                }
            }
        }

        const std::string profile = nfcunit_profile_label();
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            nfc_unit_emu_start_running_ = false;
            nfc_unit_emu_start_has_result_ = true;
            nfc_unit_emu_start_ok_ = ok;
            nfc_unit_emu_start_status_ = ok ? "running" : "failed";
            nfc_unit_emu_start_error_ = err;
            nfc_unit_emu_start_profile_ = profile;
        }
        std::fprintf(stderr, "[NFC-EMU-START] done ok=%d profile=%s err=%s\n",
                     ok ? 1 : 0, profile.c_str(), err.c_str());
    }

    void stop_nfcunit_emulation_worker(bool stop_listener)
    {
        nfc_unit_emu_cancel_.store(true);
        if (nfc_unit_emu_thread_.joinable()) nfc_unit_emu_thread_.join();
        nfc_unit_emu_running_.store(false);
        nfc_unit_emu_protocol_ = ProtocolKind::Unknown;
        if (stop_listener) {
            std::lock_guard<std::mutex> lock(mutex_);
            if (i2c_device_ && i2c_device_->is_open() && i2c_device_->is_nfc_unit()) {
                i2c_device_->nfcunit_stop_listener();
                i2c_device_->stopEmulation();
            }
        }
    }

    void stop_spi_emulation_worker(bool stop_listener)
    {
        spi_mfc_emulation_running_.store(false);
        spi_emu_cancel_.store(true);
        if (spi_emu_thread_.joinable()) spi_emu_thread_.join();
        if (stop_listener) {
            std::lock_guard<std::mutex> lock(mutex_);
            if (spi_device_) {
                spi_device_->stop_listener();
            }
        }
    }

    void nfcunit_ntag213_worker()
    {
        static constexpr uint8_t kAck = 0x0A;
        static constexpr uint8_t kNak = 0x00;
        static constexpr uint8_t kTearing = 0xBD;
        uint32_t counter0 = 0;
        uint8_t version[8] = {0x00, 0x04, 0x04, 0x02, 0x01, 0x00,
                              nfcunit_ntag_version_storage_for_pages(nfc_unit_ntag_pages_), 0x03};
        const std::vector<uint8_t> uid = {
            nfc_unit_ntag_mem_[0], nfc_unit_ntag_mem_[1], nfc_unit_ntag_mem_[2],
            nfc_unit_ntag_mem_[4], nfc_unit_ntag_mem_[5], nfc_unit_ntag_mem_[6], nfc_unit_ntag_mem_[7]
        };

        while (!nfc_unit_emu_cancel_.load()) {
            std::vector<uint8_t> frame;
            bool got = false;
            I2cGroveNfcDevice *dev = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                dev = i2c_device_.get();
            }
            if (dev && dev->is_open() && dev->is_nfc_unit()) {
                got = dev->nfcunit_poll_listener_frame(frame, 20);
            }
            if (!got || frame.empty()) {
                continue;
            }

            std::vector<uint8_t> response;
            const uint8_t cmd = frame[0];
            if (cmd == 0x30 && frame.size() >= 2) {
                const size_t pages = nfc_unit_ntag_mem_.size() / 4;
                const size_t start = frame[1];
                if (start < pages) {
                    response.reserve(16);
                    for (size_t p = start; p < start + 4; ++p) {
                        if (p < pages) {
                            response.insert(response.end(), nfc_unit_ntag_mem_.begin() + static_cast<ptrdiff_t>(p * 4),
                                            nfc_unit_ntag_mem_.begin() + static_cast<ptrdiff_t>(p * 4 + 4));
                        } else {
                            response.insert(response.end(), 4, 0x00);
                        }
                    }
                }
            } else if (cmd == 0x3A && frame.size() >= 3 && frame[1] <= frame[2]) {
                const size_t pages = nfc_unit_ntag_mem_.size() / 4;
                const size_t start = frame[1];
                const size_t end = std::min(static_cast<size_t>(frame[2]), pages > 0 ? pages - 1 : 0);
                if (start < pages && start <= end) {
                    const size_t len = (end - start + 1) * 4;
                    if (len <= 0xFF) {
                        response.assign(nfc_unit_ntag_mem_.begin() + static_cast<ptrdiff_t>(start * 4),
                                        nfc_unit_ntag_mem_.begin() + static_cast<ptrdiff_t>(start * 4 + len));
                    }
                }
            } else if (cmd == 0x60 && frame.size() == 1) {
                response.assign(version, version + sizeof(version));
            } else if (cmd == 0x3C && frame.size() >= 2 && frame[1] == 0x00) {
                response.assign(32, 0x00);
            } else if (cmd == 0x39 && frame.size() >= 2 && frame[1] == 0x02) {
                response = {static_cast<uint8_t>(counter0 & 0xFF), static_cast<uint8_t>((counter0 >> 8) & 0xFF), static_cast<uint8_t>((counter0 >> 16) & 0xFF)};
            } else if (cmd == 0x3E && frame.size() >= 2 && frame[1] == 0x02) {
                response = {kTearing};
            } else if (cmd == 0xA2 && frame.size() == 6) {
                const uint8_t page = frame[1];
                const size_t off = static_cast<size_t>(page) * 4;
                if (page >= 4 && page <= 39 && off + 4 <= nfc_unit_ntag_mem_.size()) {
                    std::memcpy(nfc_unit_ntag_mem_.data() + off, frame.data() + 2, 4);
                    response = {kAck};
                }
            } else if (cmd == 0x1B && frame.size() >= 5) {
                response = {nfc_unit_ntag_mem_[176], nfc_unit_ntag_mem_[177]};
            }

            // Let ST25R passive-target auto response handle anti-collision/select/halt.
            // Replying with NAK here can break reader-side activation flow.
            if (response.empty() &&
                (cmd == 0x26 || cmd == 0x52 || cmd == 0x93 || cmd == 0x95 || cmd == 0x50)) {
                continue;
            }

            const bool short_response = response.empty();

            {
                bool tx_ok = false;
                I2cGroveNfcDevice *tx_dev = nullptr;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    tx_dev = i2c_device_.get();
                }
                if (tx_dev && tx_dev->is_open() && tx_dev->is_nfc_unit()) {
                    if (short_response) {
                        tx_ok = tx_dev->nfcunit_send_listener_short_frame(kNak, 4);
                    } else if (response.size() == 1 && response[0] == kAck) {
                        tx_ok = tx_dev->nfcunit_send_listener_short_frame(kAck, 4);
                    } else if (response.size() == 1 && response[0] == kNak) {
                        tx_ok = tx_dev->nfcunit_send_listener_short_frame(kNak, 4);
                    } else {
                        tx_ok = tx_dev->nfcunit_send_listener_frame(response.data(), static_cast<uint8_t>(response.size()));
                    }
                    if (!tx_ok && !nfc_unit_emu_cancel_.load()) {
                        NfcHexLog::get().log_event("NFC-I2C", "NTAG tx failed, auto-restart listener");
                        tx_dev->nfcunit_stop_listener();
                        if (tx_dev->nfcunit_start_listener_a(uid, 0x0044, 0x00)) {
                            NfcHexLog::get().log_event("NFC-I2C", "NTAG listener restarted");
                        } else {
                            NfcHexLog::get().log_event("NFC-I2C", "NTAG listener restart failed");
                        }
                    }
                }
            }
        }
    }

    void nfcunit_felica_worker()
    {
        while (!nfc_unit_emu_cancel_.load()) {
            std::vector<uint8_t> frame;
            bool got = false;
            I2cGroveNfcDevice *dev = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                dev = i2c_device_.get();
            }
            if (dev && dev->is_open() && dev->is_nfc_unit()) {
                got = dev->nfcunit_poll_listener_frame(frame, 20);
            }
            if (!got || frame.size() < 2) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }
            const uint8_t cmd = frame[1];
            if (cmd != 0x06 && cmd != 0x08) {
                continue;
            }
            push_log(cmd == 0x06 ? "[NFCUnit] NFC-F read request received" : "[NFCUnit] NFC-F write request received");
        }
    }

    void nfcunit_mifare_listener_worker()
    {
        while (!nfc_unit_emu_cancel_.load()) {
            std::vector<uint8_t> frame;
            bool got = false;
            I2cGroveNfcDevice *dev = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                dev = i2c_device_.get();
            }
            if (dev && dev->is_open() && dev->is_nfc_unit()) {
                // MIFARE emulation relies on the same listener state machine.
                // Keep polling even when payload frames are ignored.
                got = dev->nfcunit_poll_listener_frame(frame, 20);
            }
            if (!got) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        }
    }

    void spi_listener_worker()
    {
#if defined(__linux__)
        // Transparent MFC replies must not be delayed by ordinary UI work.
        // Only this joinable RF worker is promoted; its policy ends on exit.
        sched_param rf_priority{};
        rf_priority.sched_priority = 20; // APPLaunch's existing RT priority limit
        if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &rf_priority)!=0) {
            rf_priority.sched_priority=10;
            (void)pthread_setschedparam(pthread_self(), SCHED_FIFO, &rf_priority);
        }
        // Keep turnaround work off the CPU serving most peripheral IRQs.
        cpu_set_t available;
        if (pthread_getaffinity_np(pthread_self(), sizeof(available), &available)==0) {
            for (int cpu=CPU_SETSIZE-1;cpu>=0;--cpu) {
                if (!CPU_ISSET(cpu,&available)) continue;
                cpu_set_t rf_cpu; CPU_ZERO(&rf_cpu); CPU_SET(cpu,&rf_cpu);
                (void)pthread_setaffinity_np(pthread_self(), sizeof(rf_cpu), &rf_cpu);
                break;
            }
        }
#endif
        auto calc_bcc = [](uint8_t a, uint8_t b, uint8_t c, uint8_t d) -> uint8_t {
            return static_cast<uint8_t>(a ^ b ^ c ^ d);
        };

        MfcEmulator mfc;
        uint16_t nonce_state = static_cast<uint16_t>(std::random_device{}());
        bool anticollision_started = false;
        bool anticollision_done    = false;  // SAK sent, now in data-exchange state

        // NTAG version page (GET_VERSION response)
        static const uint8_t ntag_version[8] = {0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x0B, 0x03};

        while (!spi_emu_cancel_.load()) {
            std::vector<uint8_t> frame;
            bool got = false;
            NfcSpiDevice *dev = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                dev = spi_device_.get();
            }
            if (dev && dev->is_open() && dev->listener_active()) {
                // Keep polling to drive listener state transitions even when
                // payload frames are ignored.
                got = dev->poll_listener_frame(frame, 20);
            }

            if (got && !frame.empty()) {
                std::vector<uint8_t> uid;
                uint16_t atqa = 0;
                uint8_t sak = 0;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    uid = spi_emu_uid_;
                    atqa = spi_emu_atqa_;
                    sak = spi_emu_sak_;
                }

                const bool is_mfc = sak == 0x08;
                if (is_mfc && mfc.state() != MfcEmulator::State::Idle && dev->listener_mfclassic_raw_rx()) {
                    std::vector<uint8_t> encrypted;
                    size_t bits=0;
                    const bool replied=mfc.handle(frame,spi_ntag_mem_,encrypted,bits);
                    const bool sent=replied && dev->send_listener_raw_frame(encrypted,bits);
                    if (std::getenv("NFC_SPI_LISTENER_TRACE")) std::fprintf(stderr,"[SPI-MFC] rx=%s state=%d tx=%s bits=%zu ok=%d\n",
                        bytes_to_hex_string(frame.data(),frame.size()).c_str(),int(mfc.state()),
                        bytes_to_hex_string(encrypted.data(),encrypted.size()).c_str(),bits,int(sent));
                    continue;
                }
                if (is_mfc) mfc.reset();
                // Normal NFC-A commands include a CRC in the chip FIFO.
                if (frame.size()>=3) {
                    const uint16_t c=MfcEmulator::crc(frame.data(),frame.size()-2);
                    if (frame[frame.size()-2]==uint8_t(c) && frame.back()==uint8_t(c>>8)) frame.resize(frame.size()-2);
                }
                if (is_mfc && frame.size()==2 && (frame[0]==0x60 || frame[0]==0x61)) {
                    std::vector<uint8_t> nt;
                    uint32_t uid32=0;for(size_t i=uid.size()-4;i<uid.size();++i) uid32=(uid32<<8)|uid[i];
                    const uint32_t nonce=mfclassic_make_weak_nonce(&nonce_state);
                    if (mfc.challenge(frame[1],frame[0]==0x61,uid32,nonce,spi_ntag_mem_,nt)) {
                        dev->listener_set_mfclassic_auth_rx(true);
                        dev->send_listener_frame(nt.data(),nt.size(),false);
                    }
                    continue;
                }
                // Hardware passive-target memory performs selection autonomously.
                if (!is_mfc && (frame[0]==0x30 || frame[0]==0x3A || frame[0]==0x60 || frame[0]==0x3C || frame[0]==0x1B || frame[0]==0xA2))
                    anticollision_done=true;
                const uint8_t cmd0 = frame[0];
                const uint8_t cmd1 = frame.size() > 1 ? frame[1] : 0x00;

                const bool is_short_poll = (cmd0 == 0x26 || cmd0 == 0x52);
                const bool is_shifted_short_poll = (cmd0 == 0x13 || cmd0 == 0x29);

                // ── REQA/WUPA resets the state machine ──────────────────────
                if (is_short_poll && !is_shifted_short_poll) {
                    anticollision_started = false;
                    anticollision_done    = false;
                }

                if (anticollision_started && (is_short_poll || is_shifted_short_poll)) {
                    std::fprintf(stderr, "[SPI-EMU] reset anticollision on short poll cmd=%02X\n", cmd0);
                    std::fflush(stderr);
                    anticollision_started = false;
                    anticollision_done    = false;
                }

                if ((cmd0 == 0x93 && (cmd1 == 0x20 || cmd1 == 0x70)) ||
                    (cmd0 == 0x95 && (cmd1 == 0x20 || cmd1 == 0x70))) {
                    anticollision_started = true;
                }
                if (cmd0 == 0x50 && cmd1 == 0x00) {
                    anticollision_started = false;
                    anticollision_done    = false;
                }

                // Some readers can expose a right-shifted echo of short frames
                // (e.g. 0x52 -> 0x29). Do not answer those artifacts.
                if (is_shifted_short_poll) {
                    std::fprintf(stderr, "[SPI-EMU] ignore shifted short poll cmd=%02X\n", cmd0);
                    std::fflush(stderr);
                    continue;
                }

                std::vector<uint8_t> response;
                bool with_crc = false;
                bool handled = false;

                // ── Anticollision phase ────────────────────────────────────
                if (!anticollision_done) {
                    // REQA / WUPA short frame: ATQA (2 bytes, no CRC).
                    if (is_short_poll) {
                        response = {
                            static_cast<uint8_t>((atqa >> 8) & 0xFF),
                            static_cast<uint8_t>(atqa & 0xFF)
                        };
                        handled = true;
                    }
                    // ANTICOLLISION CL1 -> UID CL1/BCC (no CRC)
                    else if (cmd0 == 0x93 && cmd1 == 0x20) {
                        if (uid.size() == 4) {
                            response = {uid[0], uid[1], uid[2], uid[3],
                                        calc_bcc(uid[0], uid[1], uid[2], uid[3])};
                        } else if (uid.size() == 7) {
                            response = {0x88, uid[0], uid[1], uid[2],
                                        calc_bcc(0x88, uid[0], uid[1], uid[2])};
                        }
                        with_crc = false;
                        handled = !response.empty();
                    }
                    // SELECT CL1 -> SAK (with CRC)
                    else if (cmd0 == 0x93 && cmd1 == 0x70) {
                        const uint8_t sak_cl1 = (uid.size() == 7)
                            ? static_cast<uint8_t>(sak | 0x04)
                            : static_cast<uint8_t>(sak & static_cast<uint8_t>(~0x04));
                        response = {sak_cl1};
                        with_crc = true;
                        handled = true;
                        // 4-byte UID selection completes at CL1; enter data-exchange
                        if (uid.size() == 4) {
                            anticollision_started = false;
                            anticollision_done    = true;
                        }
                    }
                    // ANTICOLLISION CL2 (for 7-byte UID)
                    else if (uid.size() == 7 && cmd0 == 0x95 && cmd1 == 0x20) {
                        response = {uid[3], uid[4], uid[5], uid[6],
                                    calc_bcc(uid[3], uid[4], uid[5], uid[6])};
                        handled = true;
                    }
                    // SELECT CL2 -> final SAK (with CRC), enter data-exchange
                    else if (uid.size() == 7 && cmd0 == 0x95 && cmd1 == 0x70) {
                        response = {static_cast<uint8_t>(sak & static_cast<uint8_t>(~0x04))};
                        with_crc = true;
                        handled = true;
                        anticollision_started = false;
                        anticollision_done    = true;
                    }
                }

                // ── NTAG Data-exchange phase (after anticollision) ─────────
                if (!handled && anticollision_done && !is_mfc) {
                    const std::vector<uint8_t> &mem = spi_ntag_mem_;
                    const size_t pages = mem.size() / 4;

                    if (cmd0 == 0x30 && frame.size() >= 2) {
                        // READ (4 pages)
                        const size_t start = frame[1];
                        if (start < pages) {
                            response.reserve(16);
                            for (size_t p = start; p < start + 4; ++p) {
                                if (p < pages) {
                                    response.insert(response.end(),
                                        mem.begin() + static_cast<ptrdiff_t>(p * 4),
                                        mem.begin() + static_cast<ptrdiff_t>(p * 4 + 4));
                                } else {
                                    // Type 2 READ wraps to page zero at the memory boundary.
                                    const auto wrapped=(p%pages)*4;
                                    response.insert(response.end(),mem.begin()+wrapped,mem.begin()+wrapped+4);
                                }
                            }
                        }
                        with_crc = true;
                        handled = !response.empty();
                    } else if (cmd0 == 0x3A && frame.size() >= 3 && frame[1] <= frame[2]) {
                        // FAST_READ
                        const size_t start = frame[1];
                        const size_t end = std::min(static_cast<size_t>(frame[2]),
                                                    pages > 0 ? pages - 1 : 0);
                        if (start < pages && start <= end) {
                            const size_t len = (end - start + 1) * 4;
                            if (len <= 0xFF) {
                                response.assign(
                                    mem.begin() + static_cast<ptrdiff_t>(start * 4),
                                    mem.begin() + static_cast<ptrdiff_t>(start * 4 + len));
                                with_crc = true;
                                handled = true;
                            }
                        }
                    } else if (cmd0 == 0x60 && frame.size() == 1) {
                        // GET_VERSION
                        response.assign(ntag_version, ntag_version + sizeof(ntag_version));
                        response[6] = pages > 45 ? 0x11 : 0x0F;
                        with_crc = true;
                        handled = true;
                    } else if (cmd0 == 0x3C && frame.size() >= 2 && frame[1] == 0x00) {
                        // READ_SIG
                        response.assign(32, 0x00);
                        with_crc = true;
                        handled = true;
                    } else if (cmd0 == 0xA2 && frame.size() == 6) {
                        // WRITE (pages 4-39 for NTAG213)
                        const uint8_t page = frame[1];
                        const size_t off = static_cast<size_t>(page) * 4;
                        if (page >= 4 && off + 4 <= mem.size()) {
                            std::lock_guard<std::mutex> lock(mutex_);
                            std::memcpy(spi_ntag_mem_.data() + off, frame.data() + 2, 4);
                            response = {0x0A};  // ACK
                            with_crc = true;
                            handled = true;
                        }
                    } else if (cmd0 == 0x1B && frame.size() >= 5) {
                        // PWD_AUTH: return PACK (pages 44-45 = bytes 176-177)
                        if (mem.size() >= 180) {
                            response = {mem[176], mem[177]};
                            with_crc = true;
                            handled = true;
                        }
                    }

                    if (!handled) {
                        // Unrecognized data-exchange command: NAK
                        response = {0x00};  // NAK
                        with_crc = true;
                        handled = true;
                    }
                }

                if (handled && !response.empty()) {
                    bool tx_ok = false;
                    {
                        std::lock_guard<std::mutex> lock(mutex_);
                        NfcSpiDevice *tx_dev = spi_device_.get();
                        if (tx_dev && tx_dev->is_open() && tx_dev->listener_active()) {
                            tx_ok = tx_dev->send_listener_frame(
                                response.data(),
                                static_cast<uint8_t>(response.size()),
                                with_crc);
                        }
                    }
                    std::fprintf(stderr, "[SPI-EMU] tx len=%zu crc=%u ok=%u cmd=%02X/%02X data=%s\n",
                                 response.size(),
                                 with_crc ? 1u : 0u,
                                 tx_ok ? 1u : 0u,
                                 cmd0,
                                 cmd1,
                                 bytes_to_hex_string(response.data(), response.size()).c_str());
                    std::fflush(stderr);

                    // If tx failed, reset state to allow fresh anticollision
                    if (!tx_ok) {
                        anticollision_done = false;
                    }
                } else {
                    std::fprintf(stderr, "[SPI-EMU] unhandled cmd=%02X/%02X len=%zu data=%s\n",
                                 cmd0,
                                 cmd1,
                                 frame.size(),
                                 bytes_to_hex_string(frame.data(), frame.size()).c_str());
                    std::fflush(stderr);
                }
            }

            if (!got) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        }
    }

    void nfcunit_iso15693_keepalive_worker()
    {
        int fail_streak = 0;
        while (!nfc_unit_emu_cancel_.load()) {
            bool ok = false;
            I2cGroveNfcDevice *dev = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                dev = i2c_device_.get();
            }
            if (dev && dev->is_open() && dev->is_nfc_unit()) {
                ok = dev->nfcunit_refresh_iso15_emulation();
            }

            if (!ok) {
                ++fail_streak;
                if (fail_streak == 1 || (fail_streak % 100) == 0) {
                    NfcHexLog::get().log_event("NFC-I2C", "ISO15693 keepalive refresh failed");
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(40));
                continue;
            }

            fail_streak = 0;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }

    bool open_transport_locked(const TransportEndpoint &endpoint, std::string *error)
    {
        if (transport_) {
            transport_->close();
            transport_.reset();
        }

        std::unique_ptr<INfcTransport> inner = NfcTransportFactory::create(endpoint);
        if (!inner) {
            if (error) *error = "create transport failed";
            return false;
        }

        std::unique_ptr<INfcTransport> wrapped(new LoggingTransport(std::move(inner), "NFC"));
        if (!wrapped->open(endpoint, error)) {
            return false;
        }
        transport_ = std::move(wrapped);
        if (error) error->clear();
        return true;
    }

    struct UhfTagSnapshot {
        std::string first_seen;
        std::string last_seen;
        std::string epc;
        std::string tid;
        std::string pc;
        std::string crc;
        std::string rssi;
        std::string frequency;
        std::string antenna;
        int read_count = 0;
        std::string raw_hex;
    };

    static std::string csv_escape(const std::string &value)
    {
        bool need_quote = false;
        for (char ch : value) {
            if (ch == ',' || ch == '"' || ch == '\n' || ch == '\r') {
                need_quote = true;
                break;
            }
        }
        if (!need_quote) return value;
        std::string out;
        out.reserve(value.size() + 4);
        out.push_back('"');
        for (char ch : value) {
            if (ch == '"') out += "\"\"";
            else out.push_back(ch);
        }
        out.push_back('"');
        return out;
    }

    static std::string to_upper_ascii(std::string value)
    {
        for (char &ch : value) {
            ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
        }
        return value;
    }

    static std::string keep_hex_chars_upper(const std::string &value)
    {
        std::string out;
        out.reserve(value.size());
        for (char ch : value) {
            if (std::isxdigit(static_cast<unsigned char>(ch))) {
                out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(ch))));
            }
        }
        return out;
    }

    static std::string bytes_to_hex_string(const uint8_t *data, size_t len, size_t max_len = 0)
    {
        if (!data || len == 0) return {};
        const size_t use_len = (max_len == 0 || max_len > len) ? len : max_len;
        std::ostringstream oss;
        oss << std::uppercase << std::hex << std::setfill('0');
        for (size_t i = 0; i < use_len; ++i) {
            oss << std::setw(2) << static_cast<int>(data[i]);
        }
        if (use_len < len) oss << "...";
        return oss.str();
    }

    static void log_i2c_load_payload(const char *label, const std::vector<uint8_t> &data)
    {
        if (!label || !label[0]) label = "EMU";
        if (data.empty()) {
            NfcHexLog::get().log_event("NFC-I2C", (std::string(label) + " load: empty").c_str());
            return;
        }

        char msg[160];
        std::snprintf(msg, sizeof(msg), "%s load bytes=%zu head=%s",
                      label,
                      data.size(),
                      bytes_to_hex_string(data.data(), data.size(), 32).c_str());
        NfcHexLog::get().log_event("NFC-I2C", msg);

        // Write payload in chunks so the iic log captures exactly what was loaded.
        size_t offset = 0;
        while (offset < data.size()) {
            const size_t chunk = std::min<size_t>(64, data.size() - offset);
            NfcHexLog::get().log_tx("I2C", data.data() + offset, chunk);
            offset += chunk;
        }
    }

    static std::string bytes_to_readable_ascii(const std::vector<uint8_t> &bytes)
    {
        std::string out;
        out.reserve(bytes.size());
        for (uint8_t b : bytes) {
            const unsigned char ch = static_cast<unsigned char>(b);
            if (ch >= 32 && ch <= 126) out.push_back(static_cast<char>(ch));
            else out.push_back(' ');
        }
        return out;
    }

    static std::string extract_label_token(const std::string &text_up, const std::string &label)
    {
        const std::string token = label + ":";
        const size_t pos = text_up.find(token);
        if (pos == std::string::npos) return {};

        size_t index = pos + token.size();
        while (index < text_up.size() &&
               (text_up[index] == ' ' || text_up[index] == '=' || text_up[index] == '\t')) {
            ++index;
        }

        std::string out;
        while (index < text_up.size()) {
            const char ch = text_up[index];
            const bool ok = std::isalnum(static_cast<unsigned char>(ch)) ||
                            ch == '-' || ch == '.' || ch == '/' || ch == ':';
            if (!ok) break;
            out.push_back(ch);
            ++index;
        }
        return out;
    }

    static std::vector<std::string> extract_hex_tokens(const std::string &text_up)
    {
        std::vector<std::string> tokens;
        std::string cur;
        for (char ch : text_up) {
            if (std::isxdigit(static_cast<unsigned char>(ch))) {
                cur.push_back(ch);
            } else {
                if (cur.size() >= 8 && (cur.size() % 2) == 0) tokens.push_back(cur);
                cur.clear();
            }
        }
        if (cur.size() >= 8 && (cur.size() % 2) == 0) tokens.push_back(cur);
        return tokens;
    }

    static bool looks_like_epc(const std::string &epc)
    {
        if (epc.size() < 8 || (epc.size() % 2) != 0) return false;
        bool all_zero = true;
        for (char ch : epc) {
            if (!std::isxdigit(static_cast<unsigned char>(ch))) return false;
            if (ch != '0') all_zero = false;
        }
        return !all_zero;
    }

    static bool is_accepted_uhf_inventory_epc(const std::string &epc)
    {
        if (epc.size() > 96) return false;
        if (!looks_like_epc(epc)) return false;
        const std::string up = to_upper_ascii(epc);
        // Some readers emit this placeholder when no real tag was inventoried.
        if (up.rfind("E280690000", 0) == 0) return false;
        return true;
    }

    static std::vector<uint8_t> build_uhf_bb_frame(uint8_t cmd, const std::vector<uint8_t> &payload)
    {
        const uint16_t len = static_cast<uint16_t>(payload.size());
        std::vector<uint8_t> frame;
        frame.reserve(payload.size() + 8);
        frame.push_back(0xBB);
        frame.push_back(0x00);
        frame.push_back(cmd);
        frame.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
        frame.push_back(static_cast<uint8_t>(len & 0xFF));
        frame.insert(frame.end(), payload.begin(), payload.end());
        uint8_t sum = 0;
        for (size_t i = 1; i < frame.size(); ++i) sum = static_cast<uint8_t>(sum + frame[i]);
        frame.push_back(sum);
        frame.push_back(0x7E);
        return frame;
    }

    static std::vector<uint8_t> build_uhf_a0_frame(uint8_t cmd, const std::vector<uint8_t> &payload)
    {
        // Android reference (UhfUsbReader.kt):
        // frame = A0 | len(payload+3) | addr(0x00) | cmd | payload | checksum(two's complement)
        std::vector<uint8_t> frame;
        frame.reserve(payload.size() + 5);
        frame.push_back(0xA0);
        frame.push_back(static_cast<uint8_t>(payload.size() + 3));
        frame.push_back(0x00);
        frame.push_back(cmd);
        frame.insert(frame.end(), payload.begin(), payload.end());

        int checksum_source = 0;
        for (uint8_t b : frame) checksum_source = (checksum_source + (b & 0xFF)) & 0xFF;
        const uint8_t checksum = static_cast<uint8_t>(((~checksum_source) + 1) & 0xFF);
        frame.push_back(checksum);
        return frame;
    }

    static bool extract_a0_frames(const std::vector<uint8_t> &raw,
                                  std::vector<std::vector<uint8_t>> *frames)
    {
        if (frames) frames->clear();
        if (raw.empty() || !frames) return false;

        size_t index = 0;
        while (index < raw.size()) {
            while (index < raw.size() && raw[index] != 0xA0) ++index;
            if (index + 2 > raw.size()) break;

            const size_t frame_len = static_cast<size_t>(raw[index + 1]) + 2;
            if (frame_len < 5 || index + frame_len > raw.size()) break;

            frames->push_back(std::vector<uint8_t>(raw.begin() + index,
                                                   raw.begin() + index + frame_len));
            index += frame_len;
        }
        return !frames->empty();
    }

    static bool parse_a0_frame(const std::vector<uint8_t> &frame,
                               uint8_t *cmd,
                               std::vector<uint8_t> *data)
    {
        if (frame.size() < 5) return false;
        if (frame[0] != 0xA0) return false;

        const int len = frame[1] & 0xFF;
        if (len < 3) return false;
        if (frame.size() != static_cast<size_t>(len + 2)) return false;

        // Android mtools parity: full frame checksum must fold to 0x00.
        int checksum_total = 0;
        for (uint8_t b : frame) {
            checksum_total = (checksum_total + (b & 0xFF)) & 0xFF;
        }
        if (checksum_total != 0) return false;

        if (cmd) *cmd = frame[3];
        if (data) {
            const int data_len = len - 3;
            if (data_len <= 0) {
                data->clear();
            } else {
                data->assign(frame.begin() + 4, frame.begin() + 4 + data_len);
            }
        }
        return true;
    }

    static bool write_all(INfcTransport *transport,
                          const std::vector<uint8_t> &frame,
                          std::string *error)
    {
        if (!transport || !transport->is_open()) {
            if (error) *error = "transport not open";
            return false;
        }
        const ssize_t sent = transport->write_bytes(frame.data(), frame.size(), error);
        if (sent < 0 || static_cast<size_t>(sent) != frame.size()) {
            if (error && error->empty()) *error = "short write";
            return false;
        }
        return true;
    }

    bool uhf_exchange_command_locked(INfcTransport *transport,
                                     uint8_t cmd,
                                     const std::vector<uint8_t> &payload,
                                     int listen_ms,
                                     std::vector<uint8_t> *raw_response,
                                     std::string *error)
    {
        if (raw_response) raw_response->clear();
        std::string io_error;

        auto read_window = [&](std::vector<uint8_t> *out) {
            if (!out) return;
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(listen_ms);
            while (std::chrono::steady_clock::now() < deadline) {
                uint8_t buf[256] = {};
                std::string read_err;
                const ssize_t got = transport->read_bytes(buf, sizeof(buf), 40, &read_err);
                if (got > 0) {
                    out->insert(out->end(), buf, buf + got);
                    std::vector<std::vector<uint8_t>> frames;
                    if (extract_a0_frames(*out, &frames)) {
                        for (const auto &frame : frames) {
                            uint8_t response_cmd = 0;
                            if (parse_a0_frame(frame, &response_cmd, nullptr) &&
                                response_cmd == cmd) {
                                return;
                            }
                        }
                    }
                    continue;
                }
                if (got < 0) {
                    io_error = read_err;
                    break;
                }
            }
        };

        std::vector<uint8_t> merged;
        // Prefer Android-compatible A0 framing first (UhfUsbReader.kt), then keep BB as fallback.
        const std::vector<uint8_t> a0_frame = build_uhf_a0_frame(cmd, payload);
        if (write_all(transport, a0_frame, &io_error)) {
            read_window(&merged);
        }
        if (merged.empty()) {
            const std::vector<uint8_t> bb_frame = build_uhf_bb_frame(cmd, payload);
            if (write_all(transport, bb_frame, &io_error)) {
                read_window(&merged);
            }
        }

        if (raw_response) *raw_response = merged;
        if (!merged.empty()) {
            if (error) error->clear();
            return true;
        }
        if (error) *error = io_error.empty() ? "no response" : io_error;
        return false;
    }

    bool uhf_tag_command_locked(INfcTransport *transport,
                                uint8_t cmd,
                                const std::vector<uint8_t> &payload,
                                int listen_ms,
                                std::vector<uint8_t> *reply_data,
                                std::string *error)
    {
        if (reply_data) reply_data->clear();
        std::string io_error;
        if (!write_all(transport, build_uhf_a0_frame(cmd, payload), &io_error)) {
            if (error) *error = io_error.empty() ? "UHF command write failed" : io_error;
            return false;
        }

        std::vector<uint8_t> raw;
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(listen_ms);
        while (std::chrono::steady_clock::now() < deadline) {
            uint8_t buf[256] = {};
            std::string read_error;
            const ssize_t got = transport->read_bytes(buf, sizeof(buf), 40, &read_error);
            if (got < 0) {
                if (error) *error = read_error.empty() ? "UHF command read failed" : read_error;
                return false;
            }
            if (got == 0) continue;
            raw.insert(raw.end(), buf, buf + got);

            std::vector<std::vector<uint8_t>> frames;
            if (!extract_a0_frames(raw, &frames)) continue;
            for (const auto &frame : frames) {
                uint8_t response_cmd = 0;
                std::vector<uint8_t> data;
                if (!parse_a0_frame(frame, &response_cmd, &data) || response_cmd != cmd) continue;
                if (reply_data) *reply_data = std::move(data);
                if (error) error->clear();
                return true;
            }
        }
        if (error) *error = "UHF tag response timeout";
        return false;
    }

    static uint8_t uhf_tag_reply_status(const std::vector<uint8_t> &reply)
    {
        if (reply.size() == 1) return reply[0];
        if (reply.size() >= 6) {
            const size_t record_end = 3 + static_cast<size_t>(reply[2]);
            if (record_end < reply.size()) return reply[record_end];
        }
        return 0xFF;
    }

    static const char *uhf_tag_error_text(uint8_t status)
    {
        switch (status) {
        case 0x10: return "OK";
        case 0x20: return "No tag in field";
        case 0x22: return "Wrong access password";
        case 0x23: return "Memory overrun";
        case 0x24: return "Memory is locked";
        case 0x31: return "Tag access failed";
        case 0x32: return "Tag read failed";
        case 0x33: return "Tag write failed";
        default: return "Tag operation failed";
        }
    }

    static bool parse_uhf_tag_read_reply(const std::vector<uint8_t> &reply,
                                         std::string *value_hex,
                                         std::string *error)
    {
        if (value_hex) value_hex->clear();
        if (reply.size() == 1) {
            if (error) *error = uhf_tag_error_text(reply[0]);
            return false;
        }
        if (reply.size() < 6) {
            if (error) *error = "Malformed tag read response";
            return false;
        }

        const size_t record_len = reply[2];
        const size_t record_end = 3 + record_len;
        if (record_end + 3 > reply.size()) {
            if (error) *error = "Malformed tag data record";
            return false;
        }
        size_t read_len = reply[record_end];
        if (record_end + 4 <= reply.size()) {
            const size_t extended_len =
                (static_cast<size_t>(reply[record_end]) << 8) | reply[record_end + 1];
            if (extended_len > 0 && extended_len <= record_len) read_len = extended_len;
        }
        if (read_len == 0 || read_len > record_len || record_end < read_len) {
            if (error) *error = "Invalid tag data length";
            return false;
        }
        const std::string parsed = bytes_to_hex_string(
            reply.data() + record_end - read_len, read_len);
        if (value_hex) *value_hex = parsed;
        if (error) error->clear();
        return true;
    }

    bool uhf_inventory_round_locked(INfcTransport *transport,
                                    const TransportEndpoint &endpoint,
                                    int listen_ms,
                                    bool stop_after_first_tag,
                                    std::string *error)
    {
        std::string io_error;
        if (!write_all(transport, build_uhf_a0_frame(0x89, {0x01}), &io_error)) {
            if (error) *error = io_error;
            return false;
        }

        bool found_tag = false;
        std::vector<uint8_t> pending;
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(listen_ms);
        while (std::chrono::steady_clock::now() < deadline &&
               !cancel_uhf_scan_.load()) {
            uint8_t buf[256] = {};
            std::string read_error;
            const ssize_t got = transport->read_bytes(buf, sizeof(buf), 20, &read_error);
            if (got < 0) {
                io_error = read_error;
                break;
            }
            if (got == 0) continue;

            pending.insert(pending.end(), buf, buf + got);
            while (!pending.empty()) {
                const auto start = std::find(pending.begin(), pending.end(), 0xA0);
                if (start != pending.begin()) pending.erase(pending.begin(), start);
                if (pending.size() < 2) break;

                const size_t frame_len = static_cast<size_t>(pending[1]) + 2;
                if (frame_len < 5) {
                    pending.erase(pending.begin());
                    continue;
                }
                if (pending.size() < frame_len) break;

                std::vector<uint8_t> frame(pending.begin(), pending.begin() + frame_len);
                pending.erase(pending.begin(), pending.begin() + frame_len);
                const auto tags = parse_uhf_tags_from_raw(frame);
                if (tags.empty()) continue;

                // Publish each complete report immediately; the UI no longer waits
                // for the remainder of the inventory collection window.
                merge_uhf_tags(tags, endpoint);
                uhf_tag_present_.store(true, std::memory_order_relaxed);
                found_tag = true;
                if (stop_after_first_tag) {
                    if (error) error->clear();
                    return true;
                }
            }
        }

        if (error) *error = io_error;
        return found_tag;
    }

    bool uhf_detect_on_open_transport_locked(INfcTransport *transport, std::string *detail)
    {
        if (!transport || !transport->is_open()) return false;

        std::lock_guard<std::mutex> op_lock(transport_op_mutex_);
        std::vector<uint8_t> raw;
        std::string err;
        if (!uhf_exchange_command_locked(transport, 0x72, {}, 160, &raw, &err)) {
            return false;
        }

        bool signature = false;
        std::string version_text;

        std::vector<std::vector<uint8_t>> a0_frames;
        if (extract_a0_frames(raw, &a0_frames)) {
            for (const auto &frame : a0_frames) {
                uint8_t frame_cmd = 0;
                std::vector<uint8_t> data;
                if (!parse_a0_frame(frame, &frame_cmd, &data)) continue;
                if (frame_cmd != 0x72) continue;
                signature = true;

                if (data.size() >= 3) {
                    version_text = std::to_string(static_cast<int>(data[0])) + "." +
                                   std::to_string(static_cast<int>(data[1])) + "." +
                                   std::to_string(static_cast<int>(data[2]));
                }
                break;
            }
        }

        if (!signature) {
            const std::string ascii_raw = bytes_to_readable_ascii(raw);
            const std::string ascii = to_upper_ascii(ascii_raw);
            if (ascii.find("UHF") != std::string::npos ||
                ascii.find("EPC") != std::string::npos ||
                ascii.find("RSSI") != std::string::npos ||
                ascii.find("TID") != std::string::npos) {
                signature = true;
            }
        }

        if (!signature) {
            for (size_t i = 0; i + 6 < raw.size(); ++i) {
                if (raw[i] == 0xBB && raw[i + 1] <= 0x02) {
                    signature = true;
                    break;
                }
            }
        }
        if (!signature) return false;

        if (detail) {
            if (!version_text.empty()) {
                *detail = std::string("UHFReader FW ") + version_text;
            } else {
                *detail = std::string("UHFReader response: ") +
                          bytes_to_hex_string(raw.data(), raw.size(), 32);
            }
        }
        return true;
    }

    std::vector<UhfTagSnapshot> parse_uhf_tags_from_raw(const std::vector<uint8_t> &raw) const
    {
        std::vector<UhfTagSnapshot> out;
        if (raw.empty()) return out;

        auto parse_a0_realtime_data = [&](const std::vector<uint8_t> &data) {
            if (data.size() < 5) return;

            auto try_layout = [&](size_t pc_offset, size_t epc_offset, bool has_antenna, size_t antenna_offset) -> bool {
                if (data.size() < pc_offset + 2) return false;

                const int pc = ((data[pc_offset] & 0xFF) << 8) | (data[pc_offset + 1] & 0xFF);
                const int epc_words = (pc >> 11) & 0x1F;
                const int epc_len = epc_words * 2;
                if (epc_len <= 0 || epc_len > 62) return false;

                const size_t epc_end = epc_offset + static_cast<size_t>(epc_len);
                if (epc_end > data.size()) return false;

                UhfTagSnapshot row;
                row.epc = keep_hex_chars_upper(
                    bytes_to_hex_string(data.data() + epc_offset, static_cast<size_t>(epc_len)));

                if (!is_accepted_uhf_inventory_epc(row.epc)) return false;

                char pc_buf[8];
                std::snprintf(pc_buf, sizeof(pc_buf), "%04X", pc & 0xFFFF);
                row.pc = pc_buf;

                if (has_antenna && antenna_offset < data.size()) {
                    row.antenna = std::to_string(static_cast<int>(data[antenna_offset] & 0xFF));
                }

                const size_t meta_offset = epc_end;
                if (data.size() >= meta_offset + 7) {
                    const int32_t rssi =
                        (static_cast<int32_t>(data[meta_offset + 0]) << 24) |
                        (static_cast<int32_t>(data[meta_offset + 1]) << 16) |
                        (static_cast<int32_t>(data[meta_offset + 2]) << 8) |
                        (static_cast<int32_t>(data[meta_offset + 3]));
                    row.rssi = std::to_string(rssi);

                    const int freq_hz =
                        ((data[meta_offset + 4] & 0xFF) << 16) |
                        ((data[meta_offset + 5] & 0xFF) << 8) |
                        (data[meta_offset + 6] & 0xFF);
                    row.frequency = std::to_string(freq_hz);
                }

                row.raw_hex = bytes_to_hex_string(data.data(), data.size(), 64);
                row.read_count = 1;
                out.push_back(row);
                return true;
            };

            // Layout A (Android reference): [ant][pc_hi][pc_lo][epc...][rssi(4)][freq(3)]
            if (try_layout(1, 3, true, 0)) return;
            // Layout B (some modules): [pc_hi][pc_lo][epc...][rssi(4)][freq(3)]
            if (try_layout(0, 2, false, 0)) return;
            // Layout C (status + antenna prefix): [status][ant][pc_hi][pc_lo][epc...]
            (void)try_layout(2, 4, true, 1);
        };

        auto parse_a0_inventory_buffer_data = [&](const std::vector<uint8_t> &data) {
            if (data.size() < 11) return;

            const int inv_data_len = data[0] & 0xFF;
            if (inv_data_len < 4) return;

            const size_t required_len = 1u + static_cast<size_t>(inv_data_len) + 4u + 3u + 1u + 1u;
            if (data.size() < required_len) return;

            const size_t inv_start = 1;
            const size_t inv_end = inv_start + static_cast<size_t>(inv_data_len);
            const size_t meta_offset = inv_end;

            UhfTagSnapshot row;
            row.pc = keep_hex_chars_upper(
                bytes_to_hex_string(data.data() + inv_start, 2));
            row.crc = keep_hex_chars_upper(
                bytes_to_hex_string(data.data() + inv_end - 2, 2));
            row.epc = keep_hex_chars_upper(
                bytes_to_hex_string(data.data() + inv_start + 2, static_cast<size_t>(inv_data_len - 4)));

            if (!is_accepted_uhf_inventory_epc(row.epc)) return;

            const uint32_t rssi =
                ((data[meta_offset + 0] & 0xFFu) << 24) |
                ((data[meta_offset + 1] & 0xFFu) << 16) |
                ((data[meta_offset + 2] & 0xFFu) << 8) |
                (data[meta_offset + 3] & 0xFFu);
            row.rssi = std::to_string(static_cast<unsigned long long>(rssi));

            const uint32_t freq_hz =
                ((data[meta_offset + 4] & 0xFFu) << 16) |
                ((data[meta_offset + 5] & 0xFFu) << 8) |
                (data[meta_offset + 6] & 0xFFu);
            row.frequency = std::to_string(static_cast<unsigned long long>(freq_hz));

            row.antenna = std::to_string(static_cast<int>(data[meta_offset + 7] & 0xFF));
            row.read_count = static_cast<int>(data[meta_offset + 8] & 0xFF);
            if (row.read_count <= 0) row.read_count = 1;
            row.raw_hex = bytes_to_hex_string(data.data(), data.size(), 64);
            out.push_back(row);
        };

        std::vector<std::vector<uint8_t>> a0_frames;
        if (extract_a0_frames(raw, &a0_frames)) {
            for (const auto &frame : a0_frames) {
                uint8_t cmd = 0;
                std::vector<uint8_t> data;
                if (!parse_a0_frame(frame, &cmd, &data)) continue;
                if (cmd == 0x72) continue; // firmware response, not EPC payload
                if (cmd == 0x89) {
                    parse_a0_realtime_data(data);
                } else if (cmd == 0x8A) {
                    parse_a0_inventory_buffer_data(data);
                }
            }
            if (!out.empty()) return out;
        }

        auto parse_one = [&](const std::vector<uint8_t> &chunk) {
            if (chunk.empty()) return;
            const std::string chunk_ascii_up = to_upper_ascii(bytes_to_readable_ascii(chunk));
            UhfTagSnapshot row;
            row.epc       = keep_hex_chars_upper(extract_label_token(chunk_ascii_up, "EPC"));
            row.tid       = keep_hex_chars_upper(extract_label_token(chunk_ascii_up, "TID"));
            row.pc        = keep_hex_chars_upper(extract_label_token(chunk_ascii_up, "PC"));
            row.crc       = keep_hex_chars_upper(extract_label_token(chunk_ascii_up, "CRC"));
            row.rssi      = extract_label_token(chunk_ascii_up, "RSSI");
            row.frequency = extract_label_token(chunk_ascii_up, "FREQ");
            row.antenna   = extract_label_token(chunk_ascii_up, "ANT");

            if (row.epc.empty()) {
                auto tokens = extract_hex_tokens(chunk_ascii_up);
                std::sort(tokens.begin(), tokens.end(),
                          [](const std::string &a, const std::string &b) { return a.size() > b.size(); });
                for (const auto &token : tokens) {
                    if (is_accepted_uhf_inventory_epc(token) && token.size() <= 96) {
                        row.epc = token;
                        break;
                    }
                }
            }

            if (!is_accepted_uhf_inventory_epc(row.epc)) return;
            row.raw_hex = bytes_to_hex_string(chunk.data(), chunk.size(), 64);
            row.read_count = 1;
            out.push_back(row);
        };

        parse_one(raw);

        // Parse BB frames to avoid missing tags from binary payload reports.
        for (size_t i = 0; i + 6 < raw.size();) {
            if (raw[i] != 0xBB) {
                ++i;
                continue;
            }
            const uint16_t len = static_cast<uint16_t>((raw[i + 3] << 8) | raw[i + 4]);
            const size_t frame_len = static_cast<size_t>(len) + 7;
            if (i + frame_len > raw.size()) break;
            if (raw[i + frame_len - 1] == 0x7E && len > 0) {
                const size_t payload_start = i + 5;
                const std::vector<uint8_t> payload(raw.begin() + payload_start,
                                                   raw.begin() + payload_start + len);

                // Binary inventory reports commonly contain [RSSI][PC][EPC][CRC]
                // or [PC][EPC][CRC]. PC bits 15..11 carry the EPC word count.
                auto try_bb_layout = [&](size_t pc_offset) -> bool {
                    if (pc_offset + 2 > payload.size()) return false;
                    const uint16_t pc = static_cast<uint16_t>(
                        (static_cast<uint16_t>(payload[pc_offset]) << 8) |
                        payload[pc_offset + 1]);
                    const size_t epc_len = static_cast<size_t>((pc >> 11) & 0x1F) * 2;
                    const size_t epc_offset = pc_offset + 2;
                    if (epc_len == 0 || epc_offset + epc_len > payload.size()) return false;

                    UhfTagSnapshot row;
                    row.epc = keep_hex_chars_upper(
                        bytes_to_hex_string(payload.data() + epc_offset, epc_len));
                    if (!is_accepted_uhf_inventory_epc(row.epc)) return false;

                    char pc_buf[8];
                    std::snprintf(pc_buf, sizeof(pc_buf), "%04X", pc);
                    row.pc = pc_buf;
                    if (pc_offset > 0) {
                        row.rssi = std::to_string(static_cast<int>(
                            static_cast<int8_t>(payload[0])));
                    }
                    if (epc_offset + epc_len + 2 <= payload.size()) {
                        row.crc = keep_hex_chars_upper(bytes_to_hex_string(
                            payload.data() + epc_offset + epc_len, 2));
                    }
                    row.raw_hex = bytes_to_hex_string(payload.data(), payload.size(), 64);
                    row.read_count = 1;
                    out.push_back(row);
                    return true;
                };

                if (!try_bb_layout(1) && !try_bb_layout(0)) {
                    parse_one(payload);
                }
            }
            i += frame_len;
        }

        return out;
    }

    static void merge_if_empty(std::string *target, const std::string &value)
    {
        if (target && target->empty() && !value.empty()) *target = value;
    }

    TagInfo uhf_snapshot_to_tag_info(const UhfTagSnapshot &tag) const
    {
        TagInfo info;
        info.protocol = ProtocolKind::Unknown;
        info.tag_type = "UHF EPC Gen2";
        info.uid = tag.epc;
        if (!tag.tid.empty()) info.identity_fields["TID"] = tag.tid;
        if (!tag.pc.empty()) info.identity_fields["PC"] = tag.pc;
        if (!tag.crc.empty()) info.identity_fields["CRC"] = tag.crc;
        if (!tag.rssi.empty()) info.identity_fields["RSSI"] = tag.rssi;
        if (!tag.frequency.empty()) info.identity_fields["FREQ"] = tag.frequency;
        if (!tag.antenna.empty()) info.identity_fields["ANT"] = tag.antenna;
        info.identity_fields["READ_COUNT"] = std::to_string(tag.read_count);
        if (!tag.raw_hex.empty()) info.raw_data.push_back(tag.raw_hex);
        return info;
    }

    void merge_uhf_tags(const std::vector<UhfTagSnapshot> &detected, const TransportEndpoint &endpoint)
    {
        for (const auto &row : detected) {
            if (!is_accepted_uhf_inventory_epc(row.epc)) continue;

            UhfTagSnapshot snapshot;
            bool first_seen = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                UhfTagSnapshot &slot = uhf_tags_[row.epc];
                first_seen = slot.read_count == 0;
                if (first_seen) {
                    slot.first_seen = iso8601_now();
                    slot.epc = row.epc;
                    slot.read_count = 0;
                }
                slot.last_seen = iso8601_now();
                slot.read_count += 1;
                merge_if_empty(&slot.tid, row.tid);
                merge_if_empty(&slot.pc, row.pc);
                merge_if_empty(&slot.crc, row.crc);
                merge_if_empty(&slot.rssi, row.rssi);
                merge_if_empty(&slot.frequency, row.frequency);
                merge_if_empty(&slot.antenna, row.antenna);
                if (!row.raw_hex.empty()) slot.raw_hex = row.raw_hex;
                snapshot = slot;

                scan_.has_result = true;
                scan_.status = uhf_continuous_mode_ ? "UHF continuous" : "UHF scan ready";
                scan_.error.clear();
                scan_.last_record = make_record_from_tag(
                    uhf_snapshot_to_tag_info(snapshot), endpoint, false, "uhf_scan");
            }

            if (first_seen) {
                std::string line = "EPC " + snapshot.epc;
                if (!snapshot.rssi.empty()) line += " RSSI:" + snapshot.rssi;
                if (!snapshot.antenna.empty()) line += " ANT:" + snapshot.antenna;
                line += " CNT:" + std::to_string(snapshot.read_count);
                push_log(line);
            }
        }
    }

    void perform_uhf_scan_worker(bool continuous)
    {
        NfcHexLog::get().log_event("uhf", continuous ? "start continuous scan" : "start single scan");

        TransportEndpoint endpoint;
        INfcTransport *transport_raw = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            endpoint = connection_.endpoint;
            transport_raw = transport_.get();
        }

        if (!transport_raw || !transport_raw->is_open()) {
            std::lock_guard<std::mutex> lock(mutex_);
            scan_.running = false;
            scan_.status = "No UHF device";
            scan_.error = "UHF reader disconnected";
            uhf_continuous_mode_ = false;
            return;
        }

        push_log(continuous ? "> UHF continuous scan..." : "> UHF scan once...");

        bool found_any = false;
        int idle_rounds = 0;
        const auto once_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1800);

        while (true) {
            if (cancel_uhf_scan_.load()) break;

            const auto round_started = std::chrono::steady_clock::now();
            std::string io_err;
            bool round_found = false;
            {
                std::lock_guard<std::mutex> op_lock(transport_op_mutex_);
                round_found = uhf_inventory_round_locked(
                    transport_raw, endpoint, 220, !continuous, &io_err);
            }

            uhf_tag_present_.store(round_found, std::memory_order_relaxed);
            if (round_found) {
                found_any = true;
                idle_rounds = 0;
            } else {
                ++idle_rounds;
            }

            if (!continuous) {
                if (found_any) break;
                if (std::chrono::steady_clock::now() >= once_deadline) break;
                if (idle_rounds > 8) break;
            }

            const auto next_round = round_started +
                                    std::chrono::milliseconds(continuous ? 250 : 80);
            std::this_thread::sleep_until(next_round);
        }

        uhf_tag_present_.store(false, std::memory_order_relaxed);

        {
            std::lock_guard<std::mutex> op_lock(transport_op_mutex_);
            std::string ignore;
            uhf_exchange_command_locked(transport_raw, 0x8C, {}, 60, nullptr, &ignore);
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            scan_.running = false;
            if (continuous) {
                scan_.status = "UHF stopped";
                scan_.error.clear();
            } else if (found_any) {
                scan_.status = "UHF scan ready";
                scan_.error.clear();
            } else {
                scan_.status = "No UHF tag";
                scan_.error = "no tag detected";
            }
            uhf_continuous_mode_ = false;
        }

        if (continuous && cancel_uhf_scan_.load()) {
            push_log("UHF scan stopped");
        } else if (!found_any && !continuous) {
            push_log("No UHF tag detected");
        }
    }

    static bool parse_hex_bytes(const std::string &value, std::vector<uint8_t> *out)
    {
        if (!out) return false;
        std::string hex;
        hex.reserve(value.size());
        for (char ch : value) {
            if (std::isxdigit(static_cast<unsigned char>(ch))) {
                hex.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(ch))));
            }
        }
        if (hex.empty() || (hex.size() % 2) != 0) return false;

        out->clear();
        out->reserve(hex.size() / 2);
        for (size_t i = 0; i + 1 < hex.size(); i += 2) {
            const std::string byte_str = hex.substr(i, 2);
            out->push_back(static_cast<uint8_t>(std::stoul(byte_str, nullptr, 16)));
        }
        return true;
    }

    static std::string normalize_mifare_key_hex(const std::string &value)
    {
        std::string out;
        out.reserve(value.size());
        for (char ch : value) {
            if (std::isxdigit(static_cast<unsigned char>(ch))) {
                out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(ch))));
            }
        }
        return out;
    }

    void perform_scan()
    {
        NfcHexLog::get().log_event("scan", "start scan");
        auto equals_ci = [](const std::string &a, const char *b) {
            if (!b || a.size() != std::strlen(b)) return false;
            for (size_t i = 0; i < a.size(); ++i) {
                const char ca = static_cast<char>(std::toupper(static_cast<unsigned char>(a[i])));
                const char cb = static_cast<char>(std::toupper(static_cast<unsigned char>(b[i])));
                if (ca != cb) return false;
            }
            return true;
        };

        auto to_upper = [](std::string s) {
            for (char &ch : s) {
                ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
            }
            return s;
        };

        auto normalize_identity_hex = [&](std::string value) {
            value = to_upper(std::move(value));
            std::string out;
            out.reserve(value.size());
            for (char ch : value) {
                if (std::isxdigit(static_cast<unsigned char>(ch))) out.push_back(ch);
            }
            return out;
        };

        auto find_identity = [&](const TagInfo &tag, const char *key) -> std::string {
            for (const auto &kv : tag.identity_fields) {
                if (equals_ci(kv.first, key)) return kv.second;
            }
            return {};
        };

        auto extract_detail_field_hex = [&](const std::string &detail, const char *key) -> std::string {
            if (!key || !*key || detail.empty()) return {};
            const std::string key_token = std::string(key) + ":";
            const std::string detail_up = to_upper(detail);
            const size_t pos = detail_up.find(to_upper(key_token));
            if (pos == std::string::npos) return {};
            size_t start = pos + key_token.size();
            while (start < detail_up.size() && std::isspace(static_cast<unsigned char>(detail_up[start]))) ++start;
            std::string out;
            while (start < detail_up.size()) {
                const char ch = detail_up[start];
                if (!std::isxdigit(static_cast<unsigned char>(ch))) break;
                out.push_back(ch);
                ++start;
            }
            return out;
        };

        auto extract_detail_field_text = [&](const std::string &detail, const char *key) -> std::string {
            if (!key || !*key || detail.empty()) return {};
            const std::string key_token = to_upper(std::string(key) + ":");
            const std::string detail_up = to_upper(detail);
            const size_t pos = detail_up.find(key_token);
            if (pos == std::string::npos) return {};

            size_t start = pos + key_token.size();
            while (start < detail.size() && std::isspace(static_cast<unsigned char>(detail[start]))) ++start;
            size_t end = start;
            while (end < detail.size()) {
                const char ch = detail[end];
                if (ch == ',' || ch == ';' || ch == '|' || ch == '\r' || ch == '\n') break;
                ++end;
            }

            while (end > start && std::isspace(static_cast<unsigned char>(detail[end - 1]))) --end;
            if (end <= start) return {};
            return detail.substr(start, end - start);
        };

        auto emit_scan_summary = [&](const TagInfo &tag) {
            const std::string protocol = to_string(tag.protocol);
            const std::string uid = tag.uid;
            const std::string type = tag.tag_type;
            push_log(std::string("Type: ") + (type.empty() ? protocol : type));
            push_log("UID: " + uid);

            if (tag.protocol == ProtocolKind::Iso15693) {
                const std::string afi = normalize_identity_hex(find_identity(tag, "AFI"));
                const std::string dsfid = normalize_identity_hex(find_identity(tag, "DSFID"));
                std::string ic_ref = normalize_identity_hex(find_identity(tag, "IC_REF"));
                if (ic_ref.empty()) ic_ref = normalize_identity_hex(find_identity(tag, "IC Reference"));

                std::string block_size = find_identity(tag, "BLOCK_SIZE");
                if (block_size.empty()) block_size = find_identity(tag, "BLOCK_COUNT");
                const std::string block_bytes = find_identity(tag, "BLOCK_BYTES");

                push_log(std::string("AFI: ") + (afi.empty() ? "-" : ("0x" + afi)));
                push_log(std::string("DSFID: ") + (dsfid.empty() ? "-" : ("0x" + dsfid)));
                push_log(std::string("IC Reference: ") + (ic_ref.empty() ? "-" : ("0x" + ic_ref)));
                push_log(std::string("Block size: ") + (block_size.empty() ? "-" : block_size));
                if (!block_bytes.empty()) {
                    push_log(std::string("Block bytes: ") + block_bytes);
                }
                return;
            }

            const std::string atqa_norm = normalize_identity_hex(find_identity(tag, "ATQA"));
            const std::string sak_norm = normalize_identity_hex(find_identity(tag, "SAK"));
            push_log(std::string("ATQA: ") + (atqa_norm.empty() ? "-" : atqa_norm));
            push_log(std::string("SAK: ") + (sak_norm.empty() ? "-" : sak_norm));

            std::string type_up = to_upper(type);
            std::string proto_up = to_upper(protocol);
            const bool is_mfc_family =
                (type_up.find("MIFARE CLASSIC") != std::string::npos) ||
                (type_up.find("MFC1K") != std::string::npos) ||
                (type_up.find("MFC4K") != std::string::npos) ||
                (type_up.find("MFCMINI") != std::string::npos) ||
                (sak_norm == "08" || sak_norm == "09" || sak_norm == "18" ||
                 sak_norm == "28" || sak_norm == "38" ||
                 sak_norm == "88" || sak_norm == "98") ||
                ((proto_up.find("MIFARE") != std::string::npos || proto_up.find("MFC") != std::string::npos) &&
                 (type_up.find("1K") != std::string::npos ||
                  type_up.find("4K") != std::string::npos ||
                  type_up.find("MINI") != std::string::npos));
            if (is_mfc_family) {
                push_log(std::string("MAGIC: ") + (tag.magic_type.empty() ? "Normal" : tag.magic_type));
            }
        };

        auto emit_scan_tail = [&]() {
            push_log("=====================");
        };

        // Snapshot connection under lock, then release so UI can call scan_state() freely.
        TransportEndpoint endpoint;
        DeviceKind device_kind = DeviceKind::Unknown;
        INfcTransport *transport_raw = nullptr;
        I2cGroveNfcDevice *i2c_dev = nullptr;
        NfcSpiDevice *spi_dev = nullptr;
        bool use_i2c_path = false;
        bool use_spi_path = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            endpoint    = connection_.endpoint;
            device_kind = connection_.device_kind;
            transport_raw = transport_.get();
            i2c_dev = i2c_device_.get();
            spi_dev = spi_device_.get();
            use_i2c_path = (i2c_dev && i2c_dev->is_open() &&
                            (endpoint.kind == TransportKind::I2cBus ||
                             device_kind == DeviceKind::NFCUnit ||
                             device_kind == DeviceKind::GroveNFC));
            use_spi_path = (spi_dev && spi_dev->is_open() &&
                            endpoint.kind == TransportKind::SpiBus);
        }

        SavedRecord record;
        std::string error;
        bool success = false;

        if (use_i2c_path) {
            NfcHexLog::get().log_event("scan", "path i2c");
            I2cGroveNfcDevice *dev = i2c_dev;
            if (!dev || !dev->is_open()) {
                std::lock_guard<std::mutex> lock(mutex_);
                scan_.running = false;
                scan_.status = "I2C device not open";
                scan_.error = "No I2C device";
                return;
            }
            if (dev->is_nfc_unit()) {
                push_log("> Reset NFC Unit reader...");
                std::string reset_err;
                if (!nfcunit_reopen_i2c_for_worker(&reset_err)) {
                    std::lock_guard<std::mutex> lock(mutex_);
                    scan_.running = false;
                    scan_.status = "I2C reset failed";
                    scan_.error = reset_err.empty() ? "NFC Unit reset failed" : reset_err;
                    return;
                }
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    endpoint = connection_.endpoint;
                    device_kind = connection_.device_kind;
                    dev = i2c_device_.get();
                }
                if (!dev || !dev->is_open()) {
                    std::lock_guard<std::mutex> lock(mutex_);
                    scan_.running = false;
                    scan_.status = "I2C device not open";
                    scan_.error = "No I2C device after reset";
                    return;
                }
            }
            push_log("> Scanning I2C NFC...");
            I2cCardInfo card;
            if (dev->is_nfc_unit()) {
                dev->nfcunit_stop_listener();
            }
            const bool card_ok = dev->readCard(card);
            if (card_ok && card.valid) {
                TagInfo tag;
                std::string uid_norm;
                uid_norm.reserve(card.uid.size());
                for (char ch : card.uid) {
                    if (std::isxdigit(static_cast<unsigned char>(ch))) {
                        uid_norm.push_back(static_cast<char>(
                            std::toupper(static_cast<unsigned char>(ch))));
                    }
                }
                tag.uid = uid_norm.empty() ? card.uid : uid_norm;
                tag.protocol = i2c_protocol_to_kind(card.protocol);
                tag.tag_type = i2c_protocol_to_tag_type(card.protocol);
                tag.magic_type = card.magic_type;
                tag.raw_data.clear();

                if (tag.protocol == ProtocolKind::Iso15693) {
                    tag.identity_fields.erase("ATQA");
                    tag.identity_fields.erase("SAK");

                    const std::string dsfid = extract_detail_field_hex(card.detail, "DSFID");
                    const std::string afi = extract_detail_field_hex(card.detail, "AFI");
                    const std::string ic_ref = extract_detail_field_hex(card.detail, "IC Reference");
                    const std::string block_size = extract_detail_field_text(card.detail, "Block size");
                    const std::string block_bytes = extract_detail_field_text(card.detail, "Block bytes");
                    if (!dsfid.empty()) tag.identity_fields["DSFID"] = dsfid;
                    if (!afi.empty()) tag.identity_fields["AFI"] = afi;
                    if (!ic_ref.empty()) tag.identity_fields["IC_REF"] = ic_ref;
                    if (!block_size.empty()) tag.identity_fields["BLOCK_SIZE"] = block_size;
                    if (!block_bytes.empty()) tag.identity_fields["BLOCK_BYTES"] = block_bytes;
                    if (tag.identity_fields.find("DSFID") == tag.identity_fields.end()) tag.identity_fields["DSFID"] = "00";
                    if (tag.identity_fields.find("AFI") == tag.identity_fields.end()) tag.identity_fields["AFI"] = "00";
                } else {
                    const std::string detail_atqa = !card.atqa_hex.empty()
                        ? card.atqa_hex : extract_detail_field_hex(card.detail, "ATQA");
                    const std::string detail_sak = !card.sak_hex.empty()
                        ? card.sak_hex : extract_detail_field_hex(card.detail, "SAK");
                    if (!detail_atqa.empty()) tag.identity_fields["ATQA"] = detail_atqa;
                    if (!detail_sak.empty()) tag.identity_fields["SAK"] = detail_sak;
                }

                emit_scan_summary(tag);
                emit_scan_tail();

                const std::string src = dev->is_nfc_unit() ? "nfc_unit" : "grovenfc";
                record = make_record_from_tag(tag, endpoint, false, src);
                success = true;
            } else {
                push_log("No card detected");
                emit_scan_tail();
                error = card_ok ? "no card present" : card.detail;
            }
            std::lock_guard<std::mutex> lock(mutex_);
            scan_.running = false;
            scan_.last_record = record;
            scan_.has_result = success;
            scan_.status = success ? "Card found" : "No card";
            scan_.error = error;
            return;
        } else if (endpoint.kind == TransportKind::I2cBus) {
            NfcHexLog::get().log_event("scan", "path i2c-missing-device");
            std::lock_guard<std::mutex> lock(mutex_);
            scan_.running = false;
            scan_.status = "I2C device not open";
            scan_.error = "No I2C device";
            return;
        } else if (use_spi_path) {
            NfcHexLog::get().log_event("scan", "path spi");
            push_log("> Scanning M5 NFC CAP (SPI)...");
            I2cCardInfo card;
            const bool card_ok = spi_dev->readCard(&card);
            if (card_ok && card.valid) {
                TagInfo tag;
                std::string uid_norm;
                uid_norm.reserve(card.uid.size());
                for (char ch : card.uid) {
                    if (std::isxdigit(static_cast<unsigned char>(ch))) {
                        uid_norm.push_back(static_cast<char>(
                            std::toupper(static_cast<unsigned char>(ch))));
                    }
                }
                tag.uid = uid_norm.empty() ? card.uid : uid_norm;
                tag.protocol = i2c_protocol_to_kind(card.protocol);
                tag.tag_type = i2c_protocol_to_tag_type(card.protocol);
                tag.magic_type = card.magic_type;
                tag.raw_data.clear();

                // SPI ST25R does not expose magic type in readCard(); probe it here
                // so READ page can show Gen1A/Normal like PN532/I2C paths.
                const bool mfc_like = (tag.protocol == ProtocolKind::MifareClassic) ||
                                      (to_upper(tag.tag_type).find("MIFARE CLASSIC") != std::string::npos);
                if (mfc_like) {
                    std::string magic_err;
                    if (spi_dev->scan_and_dump_gen1a(nullptr, nullptr, &magic_err)) {
                        tag.magic_type = "Gen1A";
                    } else if (tag.magic_type.empty()) {
                        tag.magic_type = "Normal";
                    }
                }

                if (tag.protocol == ProtocolKind::Iso15693) {
                    tag.identity_fields.erase("ATQA");
                    tag.identity_fields.erase("SAK");
                    if (tag.identity_fields.find("DSFID") == tag.identity_fields.end()) tag.identity_fields["DSFID"] = "00";
                    if (tag.identity_fields.find("AFI") == tag.identity_fields.end()) tag.identity_fields["AFI"] = "00";
                } else {
                    if (!card.atqa_hex.empty()) tag.identity_fields["ATQA"] = card.atqa_hex;
                    if (!card.sak_hex.empty()) tag.identity_fields["SAK"] = card.sak_hex;
                }
                emit_scan_summary(tag);
                emit_scan_tail();
                record = make_record_from_tag(tag, endpoint, false, "st25r");
                success = true;
            } else {
               // ISO14443A failed → try ISO15693 SubCarrierStream
               push_log("ISO14443 no tag found");
               I2cCardInfo iso15_info;
                std::string iso15_err;
                NfcSpiDevice::Iso15Info iso15;
                if (spi_dev->scan_and_dump_iso15693(&iso15_info, nullptr, &iso15_err, &iso15)) {
                    TagInfo tag;
                    std::string uid_norm;
                    uid_norm.reserve(iso15_info.uid.size());
                    for (char ch : iso15_info.uid) {
                        if (std::isxdigit(static_cast<unsigned char>(ch))) {
                            uid_norm.push_back(static_cast<char>(
                                std::toupper(static_cast<unsigned char>(ch))));
                        }
                    }
                    tag.uid = uid_norm.empty() ? iso15_info.uid : uid_norm;
                    tag.protocol = ProtocolKind::Iso15693;
                    tag.tag_type = "ISO15693";
                    tag.identity_fields["DSFID"] = iso15.dsfid.empty() ? "00" : iso15.dsfid;
                    tag.identity_fields["AFI"] = iso15.afi.empty() ? "00" : iso15.afi;
                    tag.identity_fields["BLOCK_SIZE"] = std::to_string(iso15.block_count);
                    tag.identity_fields["BLOCK_BYTES"] = std::to_string(iso15.block_bytes);
                    if (!iso15.ic_ref.empty()) tag.identity_fields["IC_REF"] = iso15.ic_ref;
                    if (!iso15_info.detail.empty()) {
                        push_log(iso15_info.detail);
                    }
                    emit_scan_summary(tag);
                    emit_scan_tail();
                    record = make_record_from_tag(tag, endpoint, false, "st25r-iso15");
                    success = true;
                } else {
                    push_log("ISO15693 no tag found");
                    emit_scan_tail();
                }
            }
            std::lock_guard<std::mutex> lock(mutex_);
            scan_.running = false;
            scan_.last_record = record;
            scan_.has_result = success;
            scan_.status = success ? "Card found" : "No card";
            scan_.error = error;
            return;
        } else if (endpoint.kind == TransportKind::SpiBus) {
            NfcHexLog::get().log_event("scan", "path spi-missing-device");
            std::lock_guard<std::mutex> lock(mutex_);
            scan_.running = false;
            scan_.status = "SPI device not open";
            scan_.error = "No SPI device";
            return;
        }

        NfcHexLog::get().log_event("scan", "path transport");

        if (endpoint.kind == TransportKind::Mock) {
            record = build_mock_record(endpoint);
            emit_scan_summary(record.tag);
            emit_scan_tail();
            success = true;
        } else {
            if (!transport_raw) {
                std::lock_guard<std::mutex> lock(mutex_);
                scan_.running = false;
                scan_.status = "No transport";
                scan_.error = "Transport lost during scan";
                return;
            }

            // All I/O done WITHOUT holding mutex_ so UI thread can call scan_state() freely.
            Pn532KillerClient client(transport_raw);

            // For PN532Killer, InListPassiveTarget may return instantly (~50ms) with
            // "no passive target found" because the firmware ignores MxRtyPassiveActivation.
            // Poll for up to 4 seconds (matching nfc-usb-test behaviour) so the user
            // has time to place the card after pressing the scan button.
            // For plain PN532, set_rf_passive_retries(0x20) is configured during
            // detect_device, so each call already waits ~820ms – one call is enough.
            TagInfo tag;
            bool real_ok = false;
            {
                auto deadline = std::chrono::steady_clock::now()
                                + std::chrono::seconds(4);
                while (!real_ok && std::chrono::steady_clock::now() < deadline) {
                    tag = TagInfo{};
                    real_ok = client.in_list_passive_target_iso14443a(&tag, &error);
                    if (!real_ok)
                        std::this_thread::sleep_for(std::chrono::milliseconds(150));
                }
            }
           // Try ISO15693 if 14A found nothing — for PN532Killer, also
           // try ISO14443B before falling back to the hex log overlay.
           if (!real_ok) {
               push_log("ISO14443 no tag found");
               // ISO15693 (PN532Killer only)
               if (!real_ok && device_kind == DeviceKind::PN532Killer) {
                   std::string err15;
                   tag = TagInfo{};
                   real_ok = client.in_list_passive_target_iso15693(&tag, &err15);
                   if (!real_ok) {
                       push_log("ISO15693 no tag found");
                   }
               }
           }
            if (real_ok) {
                if (tag.protocol == ProtocolKind::Iso15693) {
                    tag.identity_fields.erase("ATQA");
                    tag.identity_fields.erase("SAK");
                    tag.magic_type.clear();
                    if (find_identity(tag, "DSFID").empty()) tag.identity_fields["DSFID"] = "00";
                    if (find_identity(tag, "AFI").empty()) tag.identity_fields["AFI"] = "00";
                }

                auto is_mfc_like = [&]() {
                    if (tag.protocol == ProtocolKind::MifareClassic) return true;
                    const std::string type_up = to_upper(tag.tag_type);
                    if (type_up.find("MIFARE CLASSIC") != std::string::npos) return true;
                    std::string sak = normalize_identity_hex(find_identity(tag, "SAK"));
                    if (sak.size() >= 2) {
                        if (sak == "08" || sak == "09" || sak == "18" ||
                            sak == "28" || sak == "38" ||
                            sak == "88" || sak == "98") return true;
                    }
                    return false;
                };

                const bool can_magic_probe = is_mfc_like();

                if (can_magic_probe) {
                    std::string magic_err;
                    // Probe Gen3 first to avoid redundant HALT(0x50 0x00) on Gen3 cards.
                    if (client.is_gen3(&magic_err, &tag)) {
                        tag.magic_type = "Gen3";
                    } else if (client.is_gen1a(&magic_err)) {
                        tag.magic_type = "Gen1A";
                    } else if (client.is_gen4("00000000", &magic_err)) {
                        tag.magic_type = "Gen4";
                    } else {
                        // Explicitly mark MFC cards as Normal when all magic probes fail,
                        // so UI always shows a MAGIC line under SAK.
                        tag.magic_type = "Normal";
                    }
                }

                emit_scan_summary(tag);

                for (const auto &kv : tag.identity_fields) {
                    if (equals_ci(kv.first, "ATQA") || equals_ci(kv.first, "SAK") ||
                        equals_ci(kv.first, "UID_LEN") || equals_ci(kv.first, "UIDLEN")) continue;
                    push_log("  " + kv.first + ": " + kv.second);
                }
                emit_scan_tail();
                client.release_target_if_listed();
            } else {
                emit_scan_tail();
            }

            if (real_ok) {
                const std::string scan_source =
                    (device_kind == DeviceKind::PN532Killer) ? "pn532killer" :
                    (device_kind == DeviceKind::PN532)       ? "pn532"       : "nfc";
                record = make_record_from_tag(tag, endpoint, false, scan_source);
                success = true;
            }
        }

        std::lock_guard<std::mutex> lock(mutex_);
        scan_.running = false;
        scan_.has_result = success;
        scan_.last_record = record;
        scan_.status = success ? "Scan ready" : "Scan failed";
        scan_.error = success ? record.meta.notes : "No tag found";
    }

    // Only the helper's compact protocol is allowed onto the small Read view.
    static std::string mfc_short_text(const std::string &text)
    {
        std::string out;
        for (unsigned char c : text) {
            if (out.size() == 38) break;
            out += (c >= 32 && c <= 126) ? static_cast<char>(c) : ' ';
        }
        return out;
    }

    void consume_mfc_stdout(const std::string &line)
    {
        if (line.rfind("@LOG ", 0) == 0) {
            const auto text = mfc_short_text(line.substr(5));
            if (!text.empty()) push_log(text);
            return;
        }
        if (line.rfind("@MFC ", 0) != 0 || line.size() > 2048) return;
        try {
            const auto json = nlohmann::json::parse(line.substr(5));
            if (!json.is_object()) return;
            std::lock_guard<std::mutex> lock(mutex_);
            auto next = scan_.mfc_progress;
            if (json.contains("stage")) {
                if (!json["stage"].is_string()) return;
                const auto stage = json["stage"].get<std::string>();
                static const std::set<std::string> stages = {"prepare", "scan", "dictionary", "darkside",
                    "staticnested", "nested", "hardnested", "dump", "verify", "done"};
                if (!stages.count(stage)) return;
                if (next.stage != stage) { next.current = 0; next.total = 0; next.candidate_key.clear(); }
                next.stage = stage;
            }
            if (json.contains("detail")) {
                if (!json["detail"].is_string()) return;
                next.detail = mfc_short_text(json["detail"].get<std::string>());
            }
            if (json.contains("method")) {
                if (!json["method"].is_string()) return;
                next.method = mfc_short_text(json["method"].get<std::string>());
            }
            if (json.contains("candidate_key")) {
                if (!json["candidate_key"].is_string()) return;
                const auto value = json["candidate_key"].get<std::string>();
                if (!value.empty() && (value.size() != 12 ||
                    value.find_first_not_of("0123456789ABCDEF") != std::string::npos)) return;
                next.candidate_key = value;
            }
            auto count = [&](const char *name, int &value, int max) {
                if (!json.contains(name)) return true;
                const auto &v = json[name];
                if (!v.is_number_integer()) return false;
                // Compare before conversion, including unsigned JSON integers.
                if (v.is_number_unsigned()) value = v.get<uint64_t>() > static_cast<uint64_t>(max)
                    ? max : static_cast<int>(v.get<uint64_t>());
                else { const auto n = v.get<int64_t>(); value = static_cast<int>(std::max<int64_t>(0, std::min<int64_t>(max, n))); }
                return true;
            };
            // sector/block keep -1 as "none"; ordinary counters clamp to zero.
            auto signed_count = [&](const char *name, int &value, int max) {
                if (!json.contains(name)) return true;
                const auto &v = json[name];
                if (!v.is_number_integer()) return false;
                if (v.is_number_unsigned()) value = v.get<uint64_t>() > static_cast<uint64_t>(max)
                    ? max : static_cast<int>(v.get<uint64_t>());
                else { const auto n = v.get<int64_t>(); value = static_cast<int>(std::max<int64_t>(-1, std::min<int64_t>(max, n))); }
                return true;
            };
            if (!count("current", next.current, 1000000) || !count("total", next.total, 1000000) ||
                !count("keys_found", next.keys_found, 80) || !count("keys_total", next.keys_total, 80) ||
                !signed_count("sector", next.sector, 40) || !signed_count("block", next.block, 256) ||
                !count("remaining_s", next.remaining_s, 1000000) ||
                !count("elapsed_s", next.elapsed_s, 1000000)) return;
            if (json.contains("keys")) {
                if (!json["keys"].is_array()) return;
                next.keys = {};
                const size_t n = std::min<size_t>(json["keys"].size(), next.keys.size());
                for (size_t i = 0; i < n; ++i) {
                    const auto &v = json["keys"][i];
                    if (!v.is_number_integer()) return;
                    const int status = v.is_number_unsigned() ? (v.get<uint64_t>() > 2 ? -1 : static_cast<int>(v.get<uint64_t>()))
                                                              : static_cast<int>(v.get<int64_t>());
                    if (status < 0 || status > 2) return;
                    next.keys[i] = static_cast<uint8_t>(status);
                }
            }
            if (next.total > 0) next.current = std::min(next.current, next.total);
            if (next.keys_total > 0) next.keys_found = std::min(next.keys_found, next.keys_total);
            next.visible = true;
            scan_.mfc_progress = std::move(next);
            if (!scan_.mfc_progress.stage.empty()) scan_.status = scan_.mfc_progress.stage;
        } catch (const std::exception &) {
            // Malformed helper output must neither interrupt recovery nor leak into UI logs.
        }
    }

    std::atomic<bool> cancel_mfc_autopwn_{false};
    std::atomic<bool> mfc_autopwn_active_{false};

    void perform_dump_from_last_scan()
    {
        std::lock_guard<std::mutex> operation(transport_op_mutex_);
        NfcHexLog::get().log_event("dump", "start dump from last scan");

        TransportEndpoint endpoint;
        DeviceKind device_kind = DeviceKind::Unknown;
        INfcTransport *transport_raw = nullptr;
        I2cGroveNfcDevice *i2c_dev = nullptr;
        NfcSpiDevice *spi_dev = nullptr;
        SavedRecord base_record;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            endpoint = connection_.endpoint;
            device_kind = connection_.device_kind;
            transport_raw = transport_.get();
            i2c_dev = i2c_device_.get();
            spi_dev = spi_device_.get();
            base_record = scan_.last_record;
        }

        SavedRecord record = base_record;
        record.tag.raw_data.clear();
        record.tag.block_log.clear();
        record.mifare_dump.reset();

        std::string error;
        bool success = false;

        const std::function<void(const std::string &)> emit_read_data = [this](const std::string &line) {
            // Reader callbacks also report status. Data rows start with their index.
            if (!line.empty() && std::isdigit(static_cast<unsigned char>(line.front())))
                push_log(line);
        };

        auto emit_dump_lines = [this](const std::vector<std::string> &lines) {
            for (const auto &line : lines) {
                if (!line.empty()) push_log(line);
            }
        };

        auto bytes_to_hex = [](const std::vector<uint8_t> &bytes) {
            std::string out;
            out.reserve(bytes.size() * 2);
            char hb[3];
            for (uint8_t byte : bytes) {
                std::snprintf(hb, sizeof(hb), "%02X", byte);
                out += hb;
            }
            return out;
        };

        auto to_upper_copy = [](std::string s) {
            for (char &ch : s) {
                ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
            }
            return s;
        };

        auto normalize_hex = [&](std::string value) {
            value = to_upper_copy(std::move(value));
            std::string out;
            out.reserve(value.size());
            for (char ch : value) {
                if (std::isxdigit(static_cast<unsigned char>(ch))) out.push_back(ch);
            }
            return out;
        };

        auto find_identity_field = [&](const TagInfo &tag, const char *key) -> std::string {
            if (!key || !*key) return {};
            const std::string key_up = to_upper_copy(key);
            for (const auto &kv : tag.identity_fields) {
                if (to_upper_copy(kv.first) == key_up) return kv.second;
            }
            return {};
        };

        auto is_mfc_family = [&](const TagInfo &tag) {
            if (tag.protocol == ProtocolKind::MifareClassic) return true;
            const std::string type_up = to_upper_copy(tag.tag_type);
            if (type_up.find("MIFARE CLASSIC") != std::string::npos) return true;
            if (type_up.find(" S20") != std::string::npos || type_up.find(" S50") != std::string::npos ||
                type_up.find(" S70") != std::string::npos) return true;
            const std::string sak = normalize_hex(find_identity_field(tag, "SAK"));
                return (sak == "08" || sak == "09" || sak == "18" ||
                    sak == "28" || sak == "38" || sak == "88" || sak == "98");
        };

        auto is_desfire_family = [&](const TagInfo &tag) {
            const std::string type_up = to_upper_copy(tag.tag_type);
            if (type_up.find("DESFIRE") != std::string::npos) return true;
            const std::string sak = normalize_hex(find_identity_field(tag, "SAK"));
            return sak == "20";
        };

        auto emit_desfire_info_only = [&](SavedRecord &target_record) {
            push_log("> MIFARE DESFire detected");
            push_log("> Info-only mode (dump not supported)");
            const std::string uid = target_record.tag.uid.empty() ? "-" : target_record.tag.uid;
            const std::string atqa = normalize_hex(find_identity_field(target_record.tag, "ATQA"));
            const std::string sak = normalize_hex(find_identity_field(target_record.tag, "SAK"));

            std::vector<std::string> info_lines;
            info_lines.push_back(std::string("Type:") +
                                 (target_record.tag.tag_type.empty() ? "MIFARE DESFire"
                                                                     : target_record.tag.tag_type));
            info_lines.push_back(std::string("UID:") + uid);
            info_lines.push_back(std::string("ATQA:") + (atqa.empty() ? "-" : atqa));
            info_lines.push_back(std::string("SAK:") + (sak.empty() ? "-" : sak));
            info_lines.push_back("DESFire dump is not supported yet.");

            emit_dump_lines(info_lines);
            target_record.tag.raw_data = info_lines;
        };

        if (endpoint.kind == TransportKind::I2cBus) {
            if (!i2c_dev || !i2c_dev->is_open()) {
                error = "I2C device not open";
                push_log(std::string("ERR ") + error);
            } else {
                ProtocolKind dump_protocol = record.tag.protocol;
                if (dump_protocol == ProtocolKind::Iso14443A) {
                    if (is_desfire_family(record.tag)) {
                        emit_desfire_info_only(record);
                        success = true;
                    } else if (is_mfc_family(record.tag)) {
                        dump_protocol = ProtocolKind::MifareClassic;
                        record.tag.protocol = ProtocolKind::MifareClassic;
                        if (record.tag.tag_type.empty()) record.tag.tag_type = "MIFARE Classic";
                    }
                }

                const bool is_mfc = (dump_protocol == ProtocolKind::MifareClassic);
                if (!success) {
                    push_log(std::string("> Dumping I2C ") + (is_mfc ? "MFC" :
                        (dump_protocol == ProtocolKind::Iso15693 ? "ISO15693" : "MFU/NTAG")) + "...");
                }

                std::vector<std::string> mfc_default_keys;
                if (!success && is_mfc && record.tag.magic_type != "Gen1A") {
                    std::set<std::string> uniq;
                    auto append_key = [&](const std::string &raw_hex) {
                        std::string key;
                        key.reserve(12);
                        for (char c : raw_hex) {
                            if (std::isxdigit(static_cast<unsigned char>(c))) {
                                key.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
                                if (key.size() == 12) break;
                            }
                        }
                        if (key.size() != 12) return;
                        if (uniq.insert(key).second) mfc_default_keys.push_back(key);
                    };

                    const auto json_keys = storage_.load_mifare_keys();
                    for (const auto &k : json_keys) {
                        if (!k.enabled) continue;
                        append_key(k.key_hex);
                    }

                    const auto key_files = storage_.list_key_files();
                    for (const auto &fn : key_files) {
                        const auto file_keys = storage_.load_key_file(fn);
                        for (const auto &k : file_keys) append_key(k);
                    }

                }

                std::vector<std::string> dump_lines;
                std::string i2c_magic_type;
                std::string dump_err;
                const bool i2c_dump_ok = !success && i2c_dev->dumpCard(dump_protocol,
                                                  record.tag.uid,
                                                  record.tag.tag_type,
                                                  is_mfc ? &mfc_default_keys : nullptr,
                                                  &i2c_magic_type,
                                                  dump_lines,
                                                  &emit_read_data,
                                                  &dump_err);
                const bool all_mfc_blocks = !dump_lines.empty() &&
                    std::all_of(dump_lines.begin(), dump_lines.end(),
                        [](const std::string &line) { return !line.empty(); });
                if (i2c_dump_ok && is_mfc && !all_mfc_blocks && dump_err.empty())
                    dump_err = "MFC dump incomplete (unreadable blocks)";
                if (i2c_dump_ok && (!is_mfc || all_mfc_blocks)) {
                    record.tag.protocol = dump_protocol;
                    record.tag.raw_data = dump_lines;
                    if (!i2c_magic_type.empty()) {
                        record.tag.magic_type = i2c_magic_type;
                        push_log(std::string("MAGIC: ") + i2c_magic_type);
                    }

                    if (dump_protocol == ProtocolKind::MifareClassic) {
                        record.mifare_dump = MifareClassicDump{};
                        const int block_count = static_cast<int>(dump_lines.size());
                        record.mifare_dump->block_count = block_count;
                        record.mifare_dump->sector_count = (block_count >= 256) ? 40 :
                                                           (block_count >= 128) ? 32 :
                                                           (block_count >= 64)  ? 16 :
                                                           (block_count >= 20)  ? 5 : 0;
                        record.mifare_dump->blocks_hex = dump_lines;
                        record.mifare_dump->attack.method = AttackMethod::DefaultKeys;
                        record.mifare_dump->attack.status = AttackStatus::Success;
                        record.mifare_dump->attack.dump_obtained = !dump_lines.empty();
                    }

                    push_log("Tip: Press Ctrl+S to save dump.");
                    success = !record.tag.raw_data.empty();
                } else if (!success) {
                    error = dump_err.empty() ? "I2C dump failed" : dump_err;
                    // Keep block positions and diagnostics for incomplete MFC
                    // reads, while leaving last_dump_success_ false.
                    if (is_mfc && !dump_lines.empty()) {
                        record.mifare_dump = MifareClassicDump{};
                        auto &dump = *record.mifare_dump;
                        dump.block_count = static_cast<int>(dump_lines.size());
                        dump.sector_count = dump_lines.size() == 256 ? 40 : (dump_lines.size() == 128 ? 32 :
                            (dump_lines.size() == 64 ? 16 : (dump_lines.size() == 20 ? 5 : 0)));
                        dump.blocks_hex = dump_lines;
                        dump.attack.method = AttackMethod::DefaultKeys;
                        dump.attack.status = AttackStatus::Failed;
                        dump.attack.reason = error;
                        for (size_t i = 0; i < dump_lines.size(); ++i) {
                            char prefix[12];
                            std::snprintf(prefix, sizeof(prefix), "%02d:", static_cast<int>(i));
                            record.tag.raw_data.push_back(dump_lines[i].empty()
                                ? std::string(prefix) + "<UNREADABLE>" : dump_lines[i]);
                        }
                    }
                    push_log(std::string("ERR ") + error);
                }
            }
        } else if (endpoint.kind == TransportKind::SpiBus) {
            if (!spi_dev || !spi_dev->is_open()) {
                error = "SPI device not open";
                push_log(std::string("ERR ") + error);
            } else if (is_desfire_family(record.tag)) {
                emit_desfire_info_only(record);
                // Info is not a memory dump and must not enable dump Save.
                error = "DESFire application dump is not supported";
            } else if (is_mfc_family(record.tag) && record.tag.magic_type != "Gen1A") {
                push_log("> Dumping SPI MFC (authenticated keys)...");
                std::vector<std::string> dictionary;
                auto append_key = [&](const std::string &raw) {
                    const auto key = normalize_mifare_key_hex(raw);
                    if (key.size() == 12 && std::find(dictionary.begin(), dictionary.end(), key) == dictionary.end())
                        dictionary.push_back(key);
                };
                for (const auto &entry : storage_.load_mifare_keys())
                    if (entry.enabled) append_key(entry.key_hex);
                for (const auto &filename : storage_.list_key_files())
                    for (const auto &key : storage_.load_key_file(filename)) append_key(key);
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    const auto found = mifare_read_key_maps_.find(base_record.tag.uid);
                    if (found != mifare_read_key_maps_.end())
                        for (const auto &entry : found->second) append_key(bytes_to_hex(entry.key));
                }
                std::vector<std::string> lines;
                std::string magic;
                // The live dump stream contains only data rows. Authentication
                // and retry diagnostics stay in Ctrl+L; one summary follows data.
                const auto &progress = emit_read_data;
                success = spi_dev->read_mfc_dump(record.tag.uid, record.tag.tag_type,
                    &dictionary, &magic, lines, progress, &error);
                record.tag.protocol = ProtocolKind::MifareClassic;
                record.tag.magic_type = magic.empty() ? "Normal" : magic;
                record.mifare_dump = MifareClassicDump{};
                auto &dump = *record.mifare_dump;
                dump.block_count = static_cast<int>(lines.size());
                dump.sector_count = lines.size() == 256 ? 40 : (lines.size() == 128 ? 32 :
                    (lines.size() == 64 ? 16 : (lines.size() == 20 ? 5 : 0)));
                dump.blocks_hex = lines;
                dump.attack.method = AttackMethod::DefaultKeys;
                dump.attack.status = success ? AttackStatus::Success : AttackStatus::Failed;
                dump.attack.dump_obtained = success;
                dump.attack.reason = error;
                for (size_t i = 0; i < lines.size(); ++i) {
                    char prefix[12];
                    std::snprintf(prefix, sizeof(prefix), "%02d:", static_cast<int>(i));
                    record.tag.raw_data.push_back(lines[i].empty()
                        ? std::string(prefix) + "<UNREADABLE>" : lines[i]);
                }
                if (success) push_log("OK " + std::to_string(lines.size()) + "/" +
                    std::to_string(lines.size()) + " blocks; Ctrl+S to save");
                else push_log(error.rfind("ERR ", 0) == 0 ? error :
                    std::string("ERR ") + (error.empty() ? "MFC dump incomplete" : error));
            } else {
                // Determine card type from scan result to pick dump method
                const auto p = base_record.tag.protocol;
                const auto &id = base_record.tag.identity_fields;
                const bool is_mfc = (p == ProtocolKind::MifareClassic);
                // All selected SAK=00 NFC-A tags use the Type 2 / Ultralight
                // read path. ATQA is not a reliable NTAG-vs-MFU discriminator.
                const bool is_ntag = (p == ProtocolKind::Iso14443A &&
                    id.count("SAK") && normalize_hex(id.at("SAK")) == "00");

                I2cCardInfo card_info;
                std::vector<std::vector<uint8_t>> blocks;
                std::string dump_err;
                bool dumped = false;

                const auto emit_block = [this, &bytes_to_hex](int block, const std::vector<uint8_t> &data) {
                    if (data.empty()) return;
                    char prefix[8];
                    std::snprintf(prefix, sizeof(prefix), "%02d:", block);
                    push_log(std::string(prefix) + bytes_to_hex(data));
                };
                if (is_ntag) {
                    push_log("> Dumping SPI ST25R (NTAG/MFU)...");
                    int pages = 0;
                    dumped = spi_dev->scan_and_dump_mfu(&card_info, &blocks, &pages, &dump_err, emit_block);
                } else if (p == ProtocolKind::Iso15693) {
                    push_log("> Dumping SPI ST25R (ISO15693)...");
                    dumped = spi_dev->scan_and_dump_iso15693(&card_info, &blocks, &dump_err, nullptr, emit_block);
                } else if (is_mfc && base_record.tag.magic_type == "Gen1A") {
                    push_log("> Dumping SPI ST25R (Gen1A)...");
                    dumped = spi_dev->scan_and_dump_gen1a(&card_info, &blocks, &dump_err, emit_block);
                } else {
                    dump_err = "SPI dump supports MFC, Type 2 and ISO15693; this card needs another application protocol";
                }

                if (dumped) {
                    const bool is_iso15 = (p == ProtocolKind::Iso15693);

                    record.tag.uid = card_info.uid;
                    const auto proto = i2c_protocol_to_kind(card_info.protocol);
                    if (proto != ProtocolKind::Unknown) record.tag.protocol = proto;
                    const std::string type = i2c_protocol_to_tag_type(card_info.protocol);
                    if (!type.empty()) record.tag.tag_type = type;
                    if (!is_iso15) {
                        if (is_ntag) record.tag.magic_type = "Normal";
                        else record.tag.magic_type = "Gen1A";
                    }
                    if (!card_info.atqa_hex.empty()) record.tag.identity_fields["ATQA"] = card_info.atqa_hex;
                    if (!card_info.sak_hex.empty()) record.tag.identity_fields["SAK"] = card_info.sak_hex;
                    if (is_iso15) {
                        record.tag.identity_fields.erase("ATQA");
                        record.tag.identity_fields.erase("SAK");
                        record.tag.identity_fields["DSFID"] = "00";
                        record.tag.identity_fields["AFI"] = "00";
                    }

                    std::vector<std::string> dump_lines;
                    dump_lines.reserve(blocks.size());
                    for (size_t i = 0; i < blocks.size(); ++i) {
                        char prefix[8];
                        std::snprintf(prefix, sizeof(prefix), "%02d:", static_cast<int>(i));
                        const std::string line = std::string(prefix) + bytes_to_hex(blocks[i]);
                        dump_lines.push_back(line);
                        record.tag.raw_data.push_back(line);
                    }

                    record.mifare_dump = MifareClassicDump{};
                    record.mifare_dump->sector_count = is_mfc ? 16 : 0;
                    record.mifare_dump->block_count = static_cast<int>(dump_lines.size());
                    record.mifare_dump->blocks_hex = dump_lines;
                    record.mifare_dump->attack.method = AttackMethod::None;
                    record.mifare_dump->attack.status = AttackStatus::Success;
                    record.mifare_dump->attack.dump_obtained = !dump_lines.empty();

                    if (is_ntag || is_iso15) {
                        if (!dump_err.empty()) push_log(std::string("WARN ") + dump_err);
                        push_log("Tip: Press Ctrl+S to save dump.");
                    } else {
                        push_log(spi_dev->gen1a_summary());
                    }
                    success = !record.tag.raw_data.empty();
                } else {
                    error = (!is_ntag && p != ProtocolKind::Iso15693 && !spi_dev->gen1a_summary().empty())
                        ? spi_dev->gen1a_summary() : (dump_err.empty() ? "SPI dump failed" : dump_err);
                    push_log(error.rfind("ERR ", 0) == 0 ? error : std::string("ERR ") + error);
                }
            }
        } else if (endpoint.kind == TransportKind::Mock) {
            record = build_mock_record(endpoint);
            success = true;
        } else if (device_kind == DeviceKind::PN532Killer &&
                   base_record.tag.protocol == ProtocolKind::MifareClassic &&
                   base_record.tag.magic_type != "Gen1A") {
            push_log("> MFC AutoPwn: keep card in place");
            std::vector<std::string> dictionary;
            auto append_key = [&](const std::string &raw) {
                const auto key = normalize_mifare_key_hex(raw);
                if (key.size() == 12 && std::find(dictionary.begin(), dictionary.end(), key) == dictionary.end())
                    dictionary.push_back(key);
            };
            for (const auto &entry : storage_.load_mifare_keys())
                if (entry.enabled) append_key(entry.key_hex);
            for (const auto &filename : storage_.list_key_files())
                for (const auto &key : storage_.load_key_file(filename)) append_key(key);
            {
                std::lock_guard<std::mutex> lock(mutex_);
                for (const auto &key : mifare_read_key_maps_[base_record.tag.uid])
                    append_key(bytes_to_hex(key.key));
                if (transport_raw) transport_raw->close();
            }
            MfcAutopwnResult result;
            bool compact_result_logged = false;
            try {
                result = run_mfc_autopwn(std::string(hal_path_data_dir()) + "/autopwn", endpoint,
                    base_record.tag.uid, dictionary, [this, &compact_result_logged](const std::string &line) {
                        if (line.rfind("@LOG Partial:", 0) == 0 || line.rfind("@LOG Complete:", 0) == 0)
                            compact_result_logged = true;
                        consume_mfc_stdout(line);
                    }, std::chrono::minutes(90), &cancel_mfc_autopwn_);
            } catch (const std::exception &e) {
                result.error = e.what();
            }
            std::string reopen_error;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (!transport_raw || !transport_raw->open(endpoint, &reopen_error)) {
                    connection_.connected = false;
                    connection_.pn532_ready = false;
                    connection_.status = "Disconnected";
                    connection_.detail = "Reader reopen failed: " + reopen_error;
                }
                auto &cached = mifare_read_key_maps_[base_record.tag.uid];
                for (const auto &key : result.keys) {
                    const auto found = std::find_if(cached.begin(), cached.end(), [&](const MifareSectorKey &entry) {
                        return entry.sector == key.sector && entry.key_b == key.key_b;
                    });
                    if (found == cached.end()) cached.push_back(key);
                    else *found = key;
                }
            }
            if (transport_raw && transport_raw->is_open()) {
                Pn532KillerClient reader(transport_raw);
                reader.set_work_mode(1, 1, 0, nullptr);
                reader.sam_configuration(nullptr);
            }
            record.mifare_dump = MifareClassicDump{};
            record.mifare_dump->sector_count = result.blocks.size() == 256 ? 40 :
                (result.blocks.size() == 128 ? 32 : (result.blocks.size() == 64 ? 16 :
                (result.blocks.size() == 20 ? 5 : 0)));
            record.mifare_dump->block_count = static_cast<int>(result.blocks.size());
            record.mifare_dump->blocks_hex = result.blocks;
            record.mifare_dump->attack.method = AttackMethod::AutoPwn;
            record.mifare_dump->attack.status = result.complete ? AttackStatus::Success : AttackStatus::Failed;
            record.mifare_dump->attack.dump_obtained = result.complete;
            record.mifare_dump->attack.reason = result.error;
            for (size_t i = 0; i < result.blocks.size(); ++i) {
                char prefix[12];
                std::snprintf(prefix, sizeof(prefix), "%02d:", static_cast<int>(i));
                record.tag.raw_data.push_back(std::string(prefix) +
                    (result.blocks[i].empty() ? "<UNREADABLE>" : result.blocks[i]));
            }
            success = result.complete;
            error = result.error;
            const int blocks_read = static_cast<int>(std::count_if(result.blocks.begin(), result.blocks.end(),
                [](const std::string &block) { return !block.empty(); }));
            const int blocks_total = static_cast<int>(result.blocks.size());
            const int keys_total = record.mifare_dump->sector_count * 2;
            int firmware_complete = 0, firmware_total = 0;
            if (result.detail.is_object() && result.detail.contains("firmware_collection") &&
                result.detail["firmware_collection"].is_array()) {
                for (const auto &capture : result.detail["firmware_collection"]) {
                    if (!capture.is_object() || firmware_total >= 80) continue;
                    ++firmware_total;
                    if (capture.contains("complete") && capture["complete"].is_boolean() &&
                        capture["complete"].get<bool>()) ++firmware_complete;
                }
            }
            {
                std::lock_guard<std::mutex> lock(mutex_);
                auto &progress = scan_.mfc_progress;
                progress.visible = true;
                progress.stage = success ? "done" : "partial";
                if (blocks_total > 0) {
                    progress.current = blocks_read;
                    progress.total = blocks_total;
                    progress.keys_total = keys_total;
                    progress.keys_found = std::min(80, static_cast<int>(result.keys.size()));
                } else if (!result.keys.empty()) {
                    progress.keys_found = std::min(80, static_cast<int>(result.keys.size()));
                }
                progress.keys_found = progress.keys_total > 0
                    ? std::min(progress.keys_found, progress.keys_total) : progress.keys_found;
                progress.firmware_complete = firmware_complete;
                progress.firmware_total = firmware_total;
                progress.detail = success ? "Verified dump ready" : firmware_total > 0
                    ? "FW " + std::to_string(firmware_complete) + "/" + std::to_string(firmware_total) +
                        (firmware_complete == firmware_total ? "; keys incomplete" : "; capture incomplete")
                    : "Dump incomplete";
            }
            if (success && !compact_result_logged) push_log("OK Dump verified; Ctrl+S to save");
            else if (!success && !compact_result_logged) {
                push_log(mfc_short_text("ERR Partial: " + std::to_string(blocks_read) + "/" +
                    std::to_string(blocks_total) + " blocks, " + std::to_string(result.keys.size()) +
                    "/" + std::to_string(keys_total) + " keys"));
                if (!error.empty()) push_log(mfc_short_text("ERR " + error));
            }
            if (!reopen_error.empty()) push_log("ERR Reader reopen failed");
        } else {
            if (!transport_raw) {
                error = "Transport lost during dump";
                push_log(std::string("ERR ") + error);
            } else {
                Pn532KillerClient client(transport_raw);
                TagInfo live_tag;
                bool card_ok = false;

                push_log("> Detecting card for dump...");
                if (base_record.tag.protocol == ProtocolKind::Iso15693) {
                    card_ok = client.in_list_passive_target_iso15693(&live_tag, &error);
                } else {
                    card_ok = client.in_list_passive_target_iso14443a(&live_tag, &error);
                }

                if (!card_ok) {
                    push_log(std::string("ERR ") + (error.empty() ? "no card" : error));
                } else {
                    const bool same_or_compatible_protocol =
                        (live_tag.protocol == base_record.tag.protocol) ||
                        ((live_tag.protocol == ProtocolKind::Iso14443A || live_tag.protocol == ProtocolKind::MifareClassic) &&
                         (base_record.tag.protocol == ProtocolKind::Iso14443A || base_record.tag.protocol == ProtocolKind::MifareClassic));
                    if (!same_or_compatible_protocol) {
                        error = "Card type mismatch, rescan card";
                        push_log(std::string("ERR ") + error);
                    } else {
                        record.tag.uid = live_tag.uid;
                        if (live_tag.protocol != ProtocolKind::Unknown)
                            record.tag.protocol = live_tag.protocol;
                        if (!live_tag.tag_type.empty()) record.tag.tag_type = live_tag.tag_type;
                        if (!live_tag.identity_fields.empty())
                            record.tag.identity_fields = live_tag.identity_fields;

                        bool handled = false;
                        if (record.tag.protocol == ProtocolKind::Iso14443A &&
                            is_desfire_family(record.tag)) {
                            emit_desfire_info_only(record);
                            success = true;
                            handled = true;
                        }

                        if (!handled && record.tag.protocol == ProtocolKind::Iso14443A &&
                            (base_record.tag.protocol == ProtocolKind::MifareClassic || is_mfc_family(record.tag))) {
                            record.tag.protocol = ProtocolKind::MifareClassic;
                            if (to_upper_copy(record.tag.tag_type).find("MIFARE CLASSIC") == std::string::npos &&
                                !base_record.tag.tag_type.empty()) {
                                record.tag.tag_type = base_record.tag.tag_type;
                            }
                            handled = false;
                        }

                        if (!handled && record.tag.protocol == ProtocolKind::Iso15693) {
                            if (device_kind == DeviceKind::PN532) {
                                error = "PN532 ISO15693 read not supported";
                                push_log(std::string("ERR ") + error);
                            } else {
                            push_log("> Dumping ISO15693 blocks...");
                            std::vector<std::vector<uint8_t>> blocks;
                            std::string dump_err;
                            if (client.iso15693_read_all_blocks(&blocks, &dump_err, emit_read_data)) {
                                for (size_t i = 0; i < blocks.size(); ++i) {
                                    char prefix[8];
                                    std::snprintf(prefix, sizeof(prefix), "%02d:", static_cast<int>(i));
                                    const std::string line = std::string(prefix) + bytes_to_hex(blocks[i]);
                                    record.tag.raw_data.push_back(line);
                                }
                                push_log("Tip: Press Ctrl+S to save dump.");
                                success = !record.tag.raw_data.empty();
                            } else {
                                error = dump_err.empty() ? "ISO15693 dump failed" : dump_err;
                                push_log(std::string("ERR ") + error);
                            }
                            }
                        } else if (!handled && record.tag.protocol == ProtocolKind::Iso14443A) {
                            push_log("> Dumping NTAG/Ultralight pages...");
                            std::vector<std::vector<uint8_t>> pages;
                            std::string ntag_type;
                            std::string dump_err;
                            if (client.ntag_read_all_pages(&pages, &ntag_type, &dump_err, emit_read_data)) {
                                if (!ntag_type.empty()) record.tag.tag_type = ntag_type;
                                for (size_t i = 0; i < pages.size(); ++i) {
                                    char prefix[8];
                                    std::snprintf(prefix, sizeof(prefix), "%02d:", static_cast<int>(i));
                                    const std::string line = std::string(prefix) + bytes_to_hex(pages[i]);
                                    record.tag.raw_data.push_back(line);
                                }
                                if (pages.size() > 24)
                                    push_log("Tip: Press Ctrl+S to save dump.");
                                success = !record.tag.raw_data.empty();
                            } else {
                                error = dump_err.empty() ? "NTAG dump failed" : dump_err;
                                push_log(std::string("ERR ") + error);
                            }
                        } else if (!handled && record.tag.protocol == ProtocolKind::MifareClassic) {
                            std::vector<std::string> mfc_blocks;
                            bool mfc_read_ok = false;
                            const int sc = record.tag.tag_type.find("Mini") != std::string::npos ? 5 :
                                (record.tag.tag_type.find("2K") != std::string::npos ? 32 :
                                (record.tag.tag_type.find("4K") != std::string::npos ? 40 : 16));

                            if ((device_kind == DeviceKind::PN532 || device_kind == DeviceKind::PN532Killer) &&
                                (base_record.tag.magic_type.empty() || base_record.tag.magic_type == "Gen1A")) {
                                std::string magic_err;
                                // Keep the same probe order as scan path to reduce duplicate HALT logs.
                                if (client.is_gen3(&magic_err, &live_tag)) {
                                    record.tag.magic_type = "Gen3";
                                    push_log("MAGIC: Gen3");
                                } else if (client.is_gen1a(&magic_err)) {
                                    record.tag.magic_type = "Gen1A";
                                    push_log("MAGIC: Gen1A");
                                    push_log("> Reading Gen1A blocks...");
                                    client.read_gen1a_full(nullptr, &record.tag.block_log, &magic_err,
                                        [this](const std::string &line) { push_log(line); },
                                        (device_kind == DeviceKind::PN532Killer) ? 5 : 0);
                                } else if (client.is_gen4("00000000", &magic_err)) {
                                    record.tag.magic_type = "Gen4";
                                    push_log("MAGIC: Gen4");
                                }
                            }

                            if (record.tag.magic_type != "Gen1A") {
                                push_log("> Reading MFC blocks (saved + dictionary keys)...");
                                std::vector<uint8_t> uid_bytes;
                                for (size_t i = 0; i + 1 < live_tag.uid.size(); i += 2) {
                                    uid_bytes.push_back(static_cast<uint8_t>(
                                        std::stoi(live_tag.uid.substr(i, 2), nullptr, 16)));
                                }
                                std::vector<std::string> dictionary;
                                for (const auto &entry : storage_.load_mifare_keys()) {
                                    if (entry.enabled) dictionary.push_back(entry.key_hex);
                                }
                                for (const auto &filename : storage_.list_key_files()) {
                                    const auto keys = storage_.load_key_file(filename);
                                    dictionary.insert(dictionary.end(), keys.begin(), keys.end());
                                }
                                std::vector<MifareSectorKey> key_map;
                                {
                                    std::lock_guard<std::mutex> lock(mutex_);
                                    key_map = mifare_read_key_maps_[live_tag.uid];
                                }
                                std::string mfc_err;
                                mfc_read_ok = client.read_mifare_standard(uid_bytes, sc, &mfc_blocks, &mfc_err,
                                    emit_read_data, dictionary, &key_map);
                                {
                                    std::lock_guard<std::mutex> lock(mutex_);
                                    mifare_read_key_maps_[live_tag.uid] = std::move(key_map);
                                }
                                if (!mfc_read_ok && !mfc_err.empty()) error = mfc_err;
                            }

                            record.mifare_dump = MifareClassicDump{};
                            record.mifare_dump->sector_count = sc;
                            record.mifare_dump->block_count = (sc <= 32) ? sc * 4 : 32 * 4 + (sc - 32) * 16;

                            if (mfc_read_ok) {
                                record.mifare_dump->blocks_hex = mfc_blocks;
                                record.mifare_dump->attack.method = AttackMethod::DefaultKeys;
                                record.mifare_dump->attack.status = AttackStatus::Success;
                                record.mifare_dump->attack.dump_obtained = true;
                                record.tag.raw_data = mfc_blocks;
                                success = true;
                            } else if (record.tag.magic_type == "Gen1A" && !record.tag.block_log.empty()) {
                                record.mifare_dump->blocks_hex.assign(record.mifare_dump->block_count, "");
                                for (const auto &line : record.tag.block_log) {
                                    if (line.size() >= 4 && line[2] == ':') {
                                        const int blk = std::stoi(line.substr(0, 2), nullptr, 10);
                                        if (blk >= 0 && blk < record.mifare_dump->block_count)
                                            record.mifare_dump->blocks_hex[blk] = line.substr(3);
                                    }
                                }
                                record.mifare_dump->attack.method = AttackMethod::None;
                                record.mifare_dump->attack.status = AttackStatus::Success;
                                record.mifare_dump->attack.dump_obtained = true;
                                record.tag.raw_data = record.mifare_dump->blocks_hex;
                                success = true;
                            } else {
                                if (error.empty()) error = "Mifare dump failed";
                                record.mifare_dump->attack.status = AttackStatus::Failed;
                                record.mifare_dump->attack.reason = error;
                                record.mifare_dump->blocks_hex = mfc_blocks;
                                for (size_t i = 0; i < mfc_blocks.size(); ++i) {
                                    char prefix[12];
                                    std::snprintf(prefix, sizeof(prefix), "%02d:", static_cast<int>(i));
                                    record.tag.raw_data.push_back(std::string(prefix) +
                                        (mfc_blocks[i].empty() ? "<UNREADABLE>" : mfc_blocks[i]));
                                }
                                push_log(std::string("ERR ") + error);
                            }
                        } else if (!handled) {
                            error = "Unsupported protocol for dump";
                            push_log(std::string("ERR ") + error);
                        }
                    }
                }

                client.release_target_if_listed();
            }
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            scan_.running = false;
            scan_.has_result = true;
            if (success) {
                scan_.last_record = record;
                scan_.status = "Dump ready";
                scan_.error.clear();
                last_dump_success_ = true;
            } else {
                scan_.last_record = (record.mifare_dump && !record.tag.raw_data.empty()) ? record : base_record;
                scan_.status = "Dump failed";
                scan_.error = error.empty() ? "dump failed" : error;
                last_dump_success_ = false;
            }
        }
        mfc_autopwn_active_.store(false);
    }

    static std::vector<uint8_t> build_ndef_message_from_uri(const std::string &uri)
    {
        auto starts_with = [](const std::string &s, const char *prefix) {
            return s.rfind(prefix, 0) == 0;
        };

        std::vector<uint8_t> record;
        if (starts_with(uri, "https://") || starts_with(uri, "http://") ||
            starts_with(uri, "tel:") || starts_with(uri, "mailto:")) {
            uint8_t prefix = 0x00;
            std::string rest = uri;
            if (starts_with(uri, "http://www.")) {
                prefix = 0x01;
                rest = uri.substr(11);
            } else if (starts_with(uri, "https://www.")) {
                prefix = 0x02;
                rest = uri.substr(12);
            } else if (starts_with(uri, "http://")) {
                prefix = 0x03;
                rest = uri.substr(7);
            } else if (starts_with(uri, "https://")) {
                prefix = 0x04;
                rest = uri.substr(8);
            } else if (starts_with(uri, "tel:")) {
                prefix = 0x05;
                rest = uri.substr(4);
            } else if (starts_with(uri, "mailto:")) {
                prefix = 0x06;
                rest = uri.substr(7);
            }

            std::vector<uint8_t> payload;
            payload.reserve(rest.size() + 1);
            payload.push_back(prefix);
            payload.insert(payload.end(), rest.begin(), rest.end());

            record = {0xD1, 0x01, static_cast<uint8_t>(payload.size()), 0x55};
            record.insert(record.end(), payload.begin(), payload.end());
        } else {
            std::vector<uint8_t> payload = {0x02, 0x65, 0x6E};
            payload.insert(payload.end(), uri.begin(), uri.end());
            record = {0xD1, 0x01, static_cast<uint8_t>(payload.size()), 0x54};
            record.insert(record.end(), payload.begin(), payload.end());
        }

        std::vector<uint8_t> out;
        const uint16_t ndef_len = static_cast<uint16_t>(record.size());
        out.push_back(static_cast<uint8_t>((ndef_len >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(ndef_len & 0xFF));
        out.insert(out.end(), record.begin(), record.end());
        return out;
    }

    void perform_pn532_ndef_emulation(const std::string &uri)
    {
        INfcTransport *transport_raw = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            transport_raw = transport_.get();
            pn532_ndef_.status = "Initializing";
            pn532_ndef_.error.clear();
        }
        if (!transport_raw || !transport_raw->is_open()) {
            std::lock_guard<std::mutex> lock(mutex_);
            pn532_ndef_.running = false;
            pn532_ndef_.status = "Init failed";
            pn532_ndef_.error = "Transport not available";
            return;
        }

        // Target mode exchanges must be exclusive on the transport.
        std::lock_guard<std::mutex> op_lock(transport_op_mutex_);

        Pn532KillerClient client(transport_raw);
        const std::vector<uint8_t> tg_init_cfg = {
            0x04, 0x08, 0x00, 0x11, 0x22, 0x33, 0x60, 0x01, 0xFE, 0xA2,
            0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4,
            0xC5, 0xC6, 0xC7, 0xFF, 0xFF, 0xAA, 0x99, 0x88, 0x77, 0x66,
            0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0x00
        };

        {
            std::lock_guard<std::mutex> lock(mutex_);
            pn532_ndef_.status = "Waiting for reader";
        }

        std::string init_err;
        client.send_wakeup();
        client.sam_configuration(nullptr);
        std::vector<uint8_t> init_resp;
        const bool init_ok = client.tg_init_as_target_wait(
            tg_init_cfg,
            [this]() { return cancel_pn532_ndef_.load(); },
            &init_resp,
            &init_err);

        if (!init_ok) {
            std::lock_guard<std::mutex> lock(mutex_);
            pn532_ndef_.running = false;
            if (cancel_pn532_ndef_.load()) {
                pn532_ndef_.status = "Stopped";
                pn532_ndef_.error.clear();
            } else {
                pn532_ndef_.status = "Init failed";
                pn532_ndef_.error = init_err.empty() ? "TgInitAsTarget failed" : init_err;
            }
            return;
        }

        const std::vector<uint8_t> cc = {
            0x00, 0x0F, 0x20, 0x00, 0x54, 0x00, 0xFF, 0x04,
            0x06, 0xE1, 0x04, 0x00, 0xFF, 0x00, 0x00
        };
        const std::vector<uint8_t> ndef = build_ndef_message_from_uri(uri);

        enum class TagFile { None, CC, Ndef };
        TagFile current_file = TagFile::None;

        {
            std::lock_guard<std::mutex> lock(mutex_);
            pn532_ndef_.status = "Emulating";
            pn532_ndef_.error.clear();
        }

        while (!cancel_pn532_ndef_.load()) {
            std::vector<uint8_t> req;
            std::string req_err;
            if (!client.tg_get_data(&req, &req_err)) {
                if (!req_err.empty()) {
                    std::lock_guard<std::mutex> lock(mutex_);
                    pn532_ndef_.error = req_err;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
                continue;
            }
            if (req.empty()) continue;

            const uint8_t tg_status = req[0];
            if (tg_status == 0x29 || tg_status == 0x25) {
                std::vector<uint8_t> init_resp;
                client.tg_init_as_target(tg_init_cfg, &init_resp, nullptr);
                current_file = TagFile::None;
                continue;
            }

            if (req.size() < 6) continue;
            std::vector<uint8_t> apdu(req.begin() + 1, req.end());
            if (apdu.size() < 5) continue;

            const uint8_t ins = apdu[1];
            const uint8_t p1 = apdu[2];
            const uint8_t p2 = apdu[3];
            const uint8_t lc = apdu[4];
            std::vector<uint8_t> rsp;

            // ISO7816 constants used by Bruce's PN532 NDEF emulation flow.
            constexpr uint8_t INS_SELECT_FILE = 0xA4;
            constexpr uint8_t INS_READ_BINARY = 0xB0;
            constexpr uint8_t INS_UPDATE_BINARY = 0xD6;
            constexpr uint8_t SW1_OK = 0x90;
            constexpr uint8_t SW2_OK = 0x00;
            constexpr uint8_t SW1_NF = 0x6A;
            constexpr uint8_t SW2_NF = 0x82;

            if (ins == INS_SELECT_FILE) {
                if (p1 == 0x00) { // select by id
                    if (p2 != 0x0C) {
                        rsp = {SW1_OK, SW2_OK};
                    } else if (lc == 0x02 && apdu.size() >= 7 && apdu[5] == 0xE1 &&
                               (apdu[6] == 0x03 || apdu[6] == 0x04)) {
                        current_file = (apdu[6] == 0x03) ? TagFile::CC : TagFile::Ndef;
                        rsp = {SW1_OK, SW2_OK};
                    } else {
                        rsp = {SW1_NF, SW2_NF};
                    }
                } else if (p1 == 0x04) { // select by AID
                    rsp = {SW1_OK, SW2_OK};
                } else {
                    rsp = {SW1_NF, SW2_NF};
                }
            } else if (ins == INS_READ_BINARY) {
                const uint16_t offset = static_cast<uint16_t>((p1 << 8) | p2);
                const uint8_t le = lc;
                if (current_file == TagFile::CC) {
                    if (offset + le <= cc.size()) {
                        rsp.insert(rsp.end(), cc.begin() + offset, cc.begin() + offset + le);
                    }
                    rsp.push_back(SW1_OK);
                    rsp.push_back(SW2_OK);
                } else if (current_file == TagFile::Ndef) {
                    if (offset + le <= ndef.size()) {
                        rsp.insert(rsp.end(), ndef.begin() + offset, ndef.begin() + offset + le);
                    }
                    rsp.push_back(SW1_OK);
                    rsp.push_back(SW2_OK);
                } else {
                    rsp = {SW1_NF, SW2_NF};
                }
            } else if (ins == INS_UPDATE_BINARY) {
                rsp = {SW1_OK, SW2_OK};
            } else {
                rsp = {SW1_NF, SW2_NF};
            }

            if (!rsp.empty()) {
                std::string set_err;
                client.tg_set_data(rsp, &set_err);
                if (!set_err.empty()) {
                    std::lock_guard<std::mutex> lock(mutex_);
                    pn532_ndef_.error = set_err;
                }
            }
        }

        client.in_release_all();
        {
            std::lock_guard<std::mutex> lock(mutex_);
            pn532_ndef_.running = false;
            if (pn532_ndef_.status != "Init failed") pn532_ndef_.status = "Stopped";
        }
    }

    SavedRecord build_mock_record(const TransportEndpoint &endpoint) const
    {
        // Rotate through card types so mock scanner appears dynamic
        const int kind = scan_mock_counter_++ % 3;

        TagInfo tag;
        if (kind == 0) {
            tag.protocol = ProtocolKind::MifareClassic;
            tag.tag_type = "Mifare Classic 1K";
            tag.uid = "DE AD BE EF";
            tag.identity_fields["ATQA"] = "0004";
            tag.identity_fields["SAK"]  = "08";
            tag.identity_fields["capacity"] = "1K";
            tag.raw_data = {
                "Block0:  DE AD BE EF 21 08 04 00 46 49 4C 4C 45 44 4B 45",
                "Block1:  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
                "Block3:  FF FF FF FF FF FF FF 07 80 69 FF FF FF FF FF FF",
            };
        } else if (kind == 1) {
            tag.protocol = ProtocolKind::Iso14443A;
            tag.tag_type = "NFC-A Type 4 (NTAG213)";
            tag.uid = "04 B3 7C 2A";
            tag.identity_fields["ATQA"] = "0044";
            tag.identity_fields["SAK"]  = "00";
            tag.identity_fields["type"] = "NTAG213 144B";
            tag.raw_data = {
                "UID: 04 B3 7C 2A",
                "CC: E1 10 12 00  (NDEF 144B)",
                "NDEF: https://m5stack.com/products/cardputer",
            };
        } else {
            tag.protocol = ProtocolKind::Iso15693;
            tag.tag_type = "ISO 15693 (iCODE SLI)";
            tag.uid = "E0 04 01 00 5A 4B 3C 2D";
            tag.identity_fields["dsfid"] = "00";
            tag.identity_fields["afi"]   = "00";
            tag.identity_fields["blocks"] = "32 x 4B";
            tag.raw_data = {
                "UID(rev): E0 04 01 00 5A 4B 3C 2D",
                "DSFID:00  AFI:00  Blocks:32x4B",
                "Block0: 48 65 6C 6C  ('Hell')",
            };
        }

        SavedRecord record = make_record_from_tag(tag, endpoint, true, "mock_scan");
        if (kind == 0) {
            MifareClassicDump dump;
            dump.sector_count = 16;
            dump.block_count  = 64;
            dump.attack.method = AttackMethod::DefaultKeys;
            dump.attack.status = AttackStatus::Success;
            dump.attack.dump_obtained = true;
            // Generate 64 mock blocks of 16 bytes each.
            // Sector trailers (blocks 3,7,11,...,63) use FF..FF key pattern.
            for (int blk = 0; blk < 64; ++blk) {
                char hex[33];
                const bool trailer = ((blk + 1) % 4 == 0);
                if (blk == 0) {
                    // Block 0: UID + manufacturer data
                    std::snprintf(hex, sizeof(hex), "DEADBEEF2108040046494C4C45444B45");
                } else if (trailer) {
                    std::snprintf(hex, sizeof(hex), "FFFFFFFFFFFF078069FFFFFFFFFFFF%02X", blk);
                } else {
                    std::snprintf(hex, sizeof(hex), "000000000000000000000000000000%02X", blk);
                }
                dump.blocks_hex.push_back(hex);
            }
            // Populate raw_data so the Hex Editor shows all 64 blocks.
            record.tag.raw_data = dump.blocks_hex;
            record.mifare_dump = dump;
        }
        record.meta.notes = "Mock data — PN532Killer command set pending";
        return record;
    }

    SavedRecord make_record_from_tag(const TagInfo &tag, const TransportEndpoint &endpoint, bool mock, const std::string &source) const
    {
        SavedRecord record;
        record.meta.created_at = iso8601_now();
        record.meta.record_id = make_record_id(tag);
        record.meta.display_name = make_record_name(tag);
        record.meta.source = source;
        record.meta.transport = endpoint.kind;
        record.meta.transport_path = endpoint.path;
        record.meta.mock = mock;
        record.tag = tag;
        return record;
    }

    EmulatorSlotRecord &current_slot_locked()
    {
        return current_slot_for_protocol_locked(selected_emulator_protocol_, selected_slot_by_protocol_[selected_emulator_protocol_]);
    }

    EmulatorSlotRecord &current_slot_for_protocol_locked(ProtocolKind protocol, int slot_index)
    {
        ensure_protocol_slots_locked(protocol);
        auto &slots = emulator_slots_by_protocol_[protocol];
        if (slot_index < 0) slot_index = 0;
        if (slot_index > 7) slot_index = 7;
        return slots[slot_index];
    }

    void ensure_protocol_slots_locked(ProtocolKind protocol)
    {
        auto &slots = emulator_slots_by_protocol_[protocol];
        while (static_cast<int>(slots.size()) < 8) {
            EmulatorSlotRecord empty;
            empty.slot_index = static_cast<int>(slots.size());
            empty.protocol = protocol;
            slots.push_back(empty);
        }
        for (size_t i = 0; i < slots.size(); ++i) {
            slots[i].slot_index = static_cast<int>(i);
            slots[i].protocol = protocol;
        }
    }

    // Extract raw bytes from profile slot for EEPROM write.
    std::vector<uint8_t> slot_data_bytes_for_emulation_locked(ProtocolKind protocol, int slot)
    {
        const auto slots = protocol_slots_padded_locked(protocol);
        if (slot < 0 || slot >= static_cast<int>(slots.size())) return {};
        const auto &raw = slots[slot].raw_data;
        if (raw.empty()) return {};
        std::vector<uint8_t> bytes;
        for (const auto &line : raw) {
            std::string pure;
            size_t c = line.find(':');
            std::string hex = (c != std::string::npos && c + 1 < line.size()) ? line.substr(c + 1) : line;
            for (char ch : hex) if (std::isxdigit((unsigned char)ch)) pure += (char)std::toupper((unsigned char)ch);
            for (size_t i = 0; i + 1 < pure.size(); i += 2) {
                char *end = nullptr;
                unsigned long val = std::strtoul(pure.substr(i, 2).c_str(), &end, 16);
                if (end && *end == '\0') bytes.push_back(static_cast<uint8_t>(val));
            }
        }
        return bytes;
    }

    std::vector<EmulatorSlotRecord> protocol_slots_padded_locked(ProtocolKind protocol) const
    {
        auto it = emulator_slots_by_protocol_.find(protocol);
        std::vector<EmulatorSlotRecord> slots = (it == emulator_slots_by_protocol_.end()) ? std::vector<EmulatorSlotRecord>{} : it->second;
        while (static_cast<int>(slots.size()) < 8) {
            EmulatorSlotRecord empty;
            empty.slot_index = static_cast<int>(slots.size());
            empty.protocol = protocol;
            slots.push_back(empty);
        }
        return slots;
    }

    bool save_emulator_slots_locked()
    {
        ensure_protocol_slots_locked(ProtocolKind::Iso14443A);
        ensure_protocol_slots_locked(ProtocolKind::Iso14443B);
        ensure_protocol_slots_locked(ProtocolKind::Iso15693);
        ensure_protocol_slots_locked(ProtocolKind::MifareClassic);
        return storage_.save_emulator_slots_by_protocol(emulator_slots_by_protocol_);
    }

    // Push a log line from ANY thread without holding mutex_.
    void push_log(const std::string &line)
    {
        if (line.find("[Detect]") == 0) return;
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        pending_log_lines_.push_back(line);
    }

    mutable std::mutex mutex_;
    mutable std::mutex pending_log_mutex_;          // separate — safe to lock inside scan thread
    std::mutex transport_op_mutex_;                 // serialize all transport write/read cycles
    std::vector<std::string> pending_log_lines_;    // real-time per-block lines, drained by UI
    NfcStorage storage_;
    std::vector<TransportEndpoint> endpoints_;
    int selected_endpoint_ = 0;
    TransportKind intended_kind_ = TransportKind::UsbSerial; // tracks user intent even when no device
    std::unique_ptr<INfcTransport> transport_;
    std::unique_ptr<I2cGroveNfcDevice> i2c_device_;
    std::unique_ptr<NfcSpiDevice> spi_device_;
    ConnectionState connection_;
    ScanState scan_;
    std::unordered_map<std::string, UhfTagSnapshot> uhf_tags_;
    bool uhf_continuous_mode_ = false;
    std::atomic<bool> uhf_tag_present_{false};
    std::string uhf_last_csv_path_;
    std::atomic<bool> cancel_uhf_scan_{false};
    bool last_dump_success_ = false;
    ProtocolKind selected_emulator_protocol_ = ProtocolKind::MifareClassic;
    std::map<ProtocolKind, int> selected_slot_by_protocol_;
    std::map<ProtocolKind, std::vector<EmulatorSlotRecord>> emulator_slots_by_protocol_;
    std::thread scan_thread_;
    std::thread probe_thread_;
    std::thread emu_probe_thread_;
    std::atomic<bool> cancel_emu_probe_{false};
    std::thread emu_dump_thread_;
    std::atomic<bool> cancel_emu_dump_{false};
    std::thread pn532_ndef_thread_;
    std::atomic<bool> cancel_pn532_ndef_{false};
    std::thread hw_upload_thread_;
    std::atomic<bool> cancel_hw_upload_{false};
    std::thread hw_mfkey_thread_;
    std::atomic<bool> cancel_hw_mfkey_{false};
    std::thread nfc_unit_mfkey_sniff_thread_;
    std::atomic<bool> nfc_unit_mfkey_sniff_cancel_{false};
    std::atomic<bool> nfc_unit_mfkey_sniff_running_{false};
    std::thread nfc_unit_emu_start_thread_;
    std::thread nfc_unit_emu_thread_;
    std::atomic<bool> nfc_unit_emu_cancel_{false};
    std::thread spi_emu_thread_;
    std::atomic<bool> spi_emu_cancel_{false};
    std::atomic<bool> spi_mfc_emulation_running_{false};
    int spi_emu_profile_ = 1;  // 0=MFC 1K, 1=NTAG213, 2=NTAG215
    std::vector<uint8_t> spi_emu_uid_;
    uint16_t spi_emu_atqa_ = 0;
    uint8_t spi_emu_sak_ = 0;
    std::vector<uint8_t> spi_ntag_mem_;  // Stable JSON snapshot: MFC blocks or NTAG pages
    bool grove_emu_running_ = false;
    std::atomic<bool> nfc_unit_emu_running_{false};
    ProtocolKind nfc_unit_emu_protocol_ = ProtocolKind::Iso14443A;
    int nfc_unit_emu_profile_ = 0;  // 0=NTAG213, 1=ISO15693
    std::string nfc_unit_ndef_uri_ = "https://m5stack.com";
    size_t nfc_unit_ntag_pages_ = kNfcUnitNtag213Pages;
    std::vector<uint8_t> nfc_unit_ntag_mem_;
    mutable std::mutex nfc_unit_mfkey_mutex_;
    std::vector<NfcUnitMfkeyEntry> nfc_unit_mfkey_entries_;
    std::atomic<unsigned> nfc_unit_mfkey_auth_requests_{0};
    std::map<std::string, std::vector<MifareSectorKey>> mifare_read_key_maps_; // guarded by mutex_
    std::vector<std::string> mifare_keys_hex_list_;  // MFC key list for auth (dump + write)
    std::string mfkey_sniff_uid_hex_ = "11223344";
    static constexpr uint32_t kNfcUnitMfc1kUid = 0x11223344;
    static constexpr uint16_t kNfcUnitMfc1kAtqa = 0x0004;
    static constexpr uint8_t kNfcUnitMfc1kSak = 0x08;
    uint32_t nfc_unit_mfkey_uid_ = kNfcUnitMfc1kUid;
    std::map<std::pair<ProtocolKind,int>, EmuSlotInfo> emu_slot_cache_;
    bool emu_probe_running_ = false;
    bool emu_dump_running_  = false;
    bool hw_upload_running_ = false;
    int  hw_upload_progress_ = 0;   // 0-64 (blocks uploaded so far)
    bool hw_upload_ok_       = false;
    bool hw_mfkey_running_   = false;
    int  hw_mfkey_progress_  = 0;
    uint64_t hw_mfkey_elapsed_ms_ = 0;
    std::chrono::steady_clock::time_point hw_mfkey_started_at_{};
    bool nfc_unit_emu_start_running_ = false;
    bool nfc_unit_emu_start_has_result_ = false;
    bool nfc_unit_emu_start_ok_ = false;
    std::string nfc_unit_emu_start_status_;
    std::string nfc_unit_emu_start_error_;
    std::string nfc_unit_emu_start_profile_;
    std::vector<MfkeyResult> hw_mfkey_results_;
    std::string emu_probe_error_;
    mutable int scan_mock_counter_ = 0;
    std::vector<DeviceProbeResult> probe_results_;
    bool probe_running_ = false;
    UartConfig uart_config_;
    // Async UART test
    std::thread uart_test_thread_;
    bool uart_test_running_ = false;          // guarded by pending_log_mutex_
    std::string uart_test_result_;            // guarded by pending_log_mutex_
    std::vector<std::string> uart_test_log_lines_; // guarded by pending_log_mutex_
    // Async write card
    std::thread hw_write_thread_;
    std::atomic<bool> cancel_hw_write_{false};
    bool hw_write_running_ = false;          // guarded by pending_log_mutex_
    int  hw_write_progress_ = 0;             // 0-100
    bool hw_write_ok_       = false;          // guarded by pending_log_mutex_
    std::string hw_write_error_;              // guarded by pending_log_mutex_
    Pn532NdefState pn532_ndef_;

    void finish_uart_test(const std::string &result)
    {
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        uart_test_result_ = result;
        uart_test_running_ = false;
    }

    void perform_write_card()
    {
        TransportEndpoint endpoint;
        INfcTransport *transport_raw = nullptr;
        SavedRecord record;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            endpoint = connection_.endpoint;
            transport_raw = transport_.get();
            record = scan_.last_record;
        }

        bool ok = false;
        std::string write_error;

        if (!transport_raw || !transport_raw->is_open()) {
            write_error = "transport not open"; goto done;
        }

        {
            std::lock_guard<std::mutex> op_lock(transport_op_mutex_);
            Pn532KillerClient client(transport_raw);
            const auto p = record.tag.protocol;

            TagInfo tag;
            if (!client.in_list_passive_target_iso14443a(&tag, &write_error))
                { write_error = "re-select failed: " + write_error; goto done; }

            // Parse hex UID to bytes
            std::vector<uint8_t> uid_bytes;
            for (size_t ui = 0; ui + 1 < tag.uid.size(); ui += 2) {
                char hb[3] = {tag.uid[ui], tag.uid[ui+1], 0};
                uid_bytes.push_back(static_cast<uint8_t>(strtoul(hb, nullptr, 16)));
            }
            if (uid_bytes.size() < 4) { write_error = "invalid UID"; goto done; }
            uint8_t uid4[4] = {uid_bytes[uid_bytes.size()-4], uid_bytes[uid_bytes.size()-3],
                               uid_bytes[uid_bytes.size()-2], uid_bytes[uid_bytes.size()-1]};

            if (p == ProtocolKind::MifareClassic) {
                const uint8_t key[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
                if (!client.mf_authenticate(4, false, key, uid4, &write_error))
                    { write_error = "auth failed: " + write_error; goto done; }
                std::vector<uint8_t> td(16, 0xAA);
                if (!client.mf_write_block_auth(4, td, &write_error))
                    { write_error = "write block 4 failed: " + write_error; goto done; }
                hw_write_progress_ = 50;
            } else if (p == ProtocolKind::Iso14443A) {
                std::vector<uint8_t> pd = {0xAA,0xBB,0xCC,0xDD};
                if (!client.ntag_write_page(8, pd, &write_error))
                    { write_error = "write page 8 failed: " + write_error; goto done; }
                hw_write_progress_ = 50;
            } else {
                write_error = "unsupported protocol"; goto done;
            }
        }
        ok = true; write_error.clear();
    done:
        {
            std::lock_guard<std::mutex> lk(pending_log_mutex_);
            hw_write_running_ = false;
            hw_write_ok_ = ok;
            hw_write_error_ = write_error;
            if (ok) hw_write_progress_ = 100;
        }
    }

    void perform_emu_slot_probe(ProtocolKind protocol, int slot)
    {
        {
            char msg[64];
            std::snprintf(msg, sizeof(msg), "probe EMU slot %d", slot + 1);
            NfcHexLog::get().log_event("emu-probe", msg);
        }
        INfcTransport *transport_raw = nullptr;
        TransportKind ep_kind = TransportKind::UsbSerial;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            transport_raw = transport_.get();
            ep_kind = connection_.endpoint.kind;
        }
        // Serialize all UART/USB operations — prevents interleaving with dump/upload threads
        std::lock_guard<std::mutex> op_lock(transport_op_mutex_);

        EmuSlotInfo info;
        info.probed = true;

        if (transport_raw && transport_raw->is_open()) {
            Pn532KillerClient client(transport_raw);
            const uint8_t type_byte = emu_type_byte(protocol);

            // Switch hardware to this emulator slot and stay in EMU mode.
            std::string sw_err;
            client.set_work_mode(0x02, type_byte, static_cast<uint8_t>(slot), &sw_err);

            // Breakable wait for hardware to stabilize.
            // UART needs more time than USB-CDC for the device to settle after SetWorkMode.
            const int stabilize_ticks = (ep_kind == TransportKind::UartSerial) ? 30 : 15;
            for (int i = 0; i < stabilize_ticks; ++i) {
                if (cancel_emu_probe_.load()) {
                    std::lock_guard<std::mutex> lk(pending_log_mutex_);
                    emu_probe_running_ = false;
                    return;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }

            // Prepare read session; UART requires longer flush before reading.
            client.emu_prepare_read(type_byte, static_cast<uint8_t>(slot));
            std::this_thread::sleep_for(std::chrono::milliseconds(
                (ep_kind == TransportKind::UartSerial) ? 60 : 20));

            if (protocol == ProtocolKind::MifareClassic) {
                // MFC: block0 bytes[0..3] = 4-byte UID; retry up to 3 times on failure
                std::vector<uint8_t> block0;
                for (int retry = 0; retry < 3; ++retry) {
                    if (client.emu_download_block(type_byte, static_cast<uint8_t>(slot), 0, &block0)
                        && block0.size() >= 4) break;
                    block0.clear();
                    std::this_thread::sleep_for(std::chrono::milliseconds(
                        (ep_kind == TransportKind::UartSerial) ? 40 : 10));
                }
                if (block0.size() >= 4) {
                    const size_t n = std::min(block0.size(), size_t{16});
                    char buf[33] = {};
                    for (size_t i = 0; i < n; ++i)
                        snprintf(buf + i * 2, 3, "%02X", block0[i]);
                    info.block0_hex = buf;
                    snprintf(buf, 9, "%02X%02X%02X%02X",
                             block0[0], block0[1], block0[2], block0[3]);
                    info.uid = buf;
                }
            } else if (protocol == ProtocolKind::Iso15693) {
                // ISO15693: UID at special index 0xFE00, 8 bytes reversed
                std::vector<uint8_t> uid_bytes;
                if (client.emu_download_block(type_byte, static_cast<uint8_t>(slot), 0xFE00, &uid_bytes)
                    && uid_bytes.size() >= 8) {
                    char buf[17] = {};
                    // Reversed display: uid_bytes[7..0]
                    for (int i = 7; i >= 0; --i)
                        snprintf(buf + (7 - i) * 2, 3, "%02X", uid_bytes[i]);
                    info.uid = buf;
                }
                // Also read block0 so the right panel can show data before full download.
                std::vector<uint8_t> blk0;
                if (client.emu_download_block(type_byte, static_cast<uint8_t>(slot), 0, &blk0)
                    && !blk0.empty()) {
                    const size_t n = std::min(blk0.size(), size_t{16});
                    char buf[33] = {};
                    for (size_t i = 0; i < n; ++i)
                        snprintf(buf + i * 2, 3, "%02X", blk0[i]);
                    info.block0_hex = buf;
                }
            } else {
                // NTAG/MFU: page0[0..2] + page1[0..3] = 7-byte UID
                std::vector<uint8_t> page0, page1;
                if (client.emu_download_block(type_byte, static_cast<uint8_t>(slot), 0, &page0)
                    && page0.size() >= 4) {
                    char buf[9] = {};
                    for (size_t i = 0; i < 4; ++i)
                        snprintf(buf + i * 2, 3, "%02X", page0[i]);
                    info.block0_hex = buf;  // page0 hex
                }
                if (client.emu_download_block(type_byte, static_cast<uint8_t>(slot), 1, &page1)
                    && page0.size() >= 3 && page1.size() >= 4) {
                    char buf[15] = {};
                    snprintf(buf, 15, "%02X%02X%02X%02X%02X%02X%02X",
                             page0[0], page0[1], page0[2],
                             page1[0], page1[1], page1[2], page1[3]);
                    info.uid = buf;
                }
            }
        }

        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        emu_slot_cache_[{protocol, slot}] = info;
        emu_probe_running_ = false;
    }

    // ── HW Upload (hfmfeload-based): upload a MFC SavedRecord to a HW EMU slot ─
    // Uses setEmulatorData (0x1E): one frame per block + done frame (index=0xFFFF).
    void perform_hw_upload(int slot, SavedRecord record)
    {
        {
            char msg[64];
            std::snprintf(msg, sizeof(msg), "upload to HW slot %d", slot + 1);
            NfcHexLog::get().log_event("upload", msg);
        }
        INfcTransport *transport_raw = nullptr;
        TransportEndpoint endpoint;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            transport_raw = transport_.get();
            endpoint      = connection_.endpoint;
        }
        // Serialize all transport operations
        std::lock_guard<std::mutex> op_lock(transport_op_mutex_);

        bool ok = false;
        if (transport_raw && transport_raw->is_open() && record.tag.raw_data.size() == 64) {
            Pn532KillerClient client(transport_raw);
            constexpr uint8_t type_mfc = 1;
            const uint8_t actual_slot = static_cast<uint8_t>(slot);
            const bool is_uart = (endpoint.kind == TransportKind::UartSerial);

            auto parse_mfc_block_hex = [](const std::string &raw, std::vector<uint8_t> *out) -> bool {
                if (!out) return false;
                std::string line = raw;
                // Accept optional "N:" or "NN:" prefix used by dump views.
                // Must handle both: "0:HEXDATA" (single digit) and "00:HEXDATA" (two digits).
                size_t colon_pos = line.find(':');
                if (colon_pos != std::string::npos && colon_pos >= 1 && colon_pos <= 2) {
                    bool all_hex = true;
                    for (size_t i = 0; i < colon_pos; ++i) {
                        if (!std::isxdigit(static_cast<unsigned char>(line[i]))) {
                            all_hex = false;
                            break;
                        }
                    }
                    if (all_hex) line = line.substr(colon_pos + 1);
                }

                std::string compact;
                compact.reserve(32);
                for (unsigned char ch : line) {
                    if (std::isxdigit(ch)) compact.push_back(static_cast<char>(std::toupper(ch)));
                }
                if (compact.size() != 32) return false;

                out->clear();
                out->reserve(16);
                auto from_hex = [](char c) -> int {
                    if (c >= '0' && c <= '9') return c - '0';
                    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                    return -1;
                };
                for (int i = 0; i < 16; ++i) {
                    const int hi = from_hex(compact[static_cast<size_t>(i * 2)]);
                    const int lo = from_hex(compact[static_cast<size_t>(i * 2 + 1)]);
                    if (hi < 0 || lo < 0) return false;
                    out->push_back(static_cast<uint8_t>((hi << 4) | lo));
                }
                return true;
            };

            // Do NOT call set_work_mode before uploading.
            // pn532-python hf_mf_load uploads all blocks first, then calls set_work_mode(EMULATOR)
            // after upload_done.  Calling set_work_mode before may cause the device to reject
            // subsequent setEmulatorData frames.

            bool any_fail = false;
            std::vector<std::vector<uint8_t>> uploaded_blocks(64);
            for (int blk = 0; blk < 64; ++blk) {
                if (cancel_hw_upload_.load()) break;
                // Parse hex string to 16 bytes
                const std::string &hex = record.tag.raw_data[static_cast<size_t>(blk)];
                std::vector<uint8_t> data;
                if (!parse_mfc_block_hex(hex, &data)) {
                    char msg[96] = {};
                    std::snprintf(msg, sizeof(msg), "upload failed: invalid block format at %02d", blk);
                    NfcHexLog::get().log_event("upload", msg);
                    any_fail = true;
                    break;
                }
                // Retry each block up to 3 times to handle UART noise
                bool blk_ok = false;
                for (int retry = 0; retry < 3 && !cancel_hw_upload_.load(); ++retry) {
                    if (client.emu_upload_block(type_mfc, actual_slot,
                                               static_cast<uint16_t>(blk), data)) {
                        blk_ok = true;
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(is_uart ? 20 : 5));
                }
                if (!blk_ok) { any_fail = true; break; }
                uploaded_blocks[static_cast<size_t>(blk)] = data;
                {
                    std::lock_guard<std::mutex> lk(pending_log_mutex_);
                    hw_upload_progress_ = blk + 1;
                }
                // UART needs more inter-block gap than USB
                std::this_thread::sleep_for(std::chrono::milliseconds(is_uart ? 20 : 5));
            }
            if (!any_fail && !cancel_hw_upload_.load()) {
                if (!client.emu_upload_done(type_mfc, actual_slot)) {
                    NfcHexLog::get().log_event("upload", "upload_done failed");
                    any_fail = true;
                }
                // Switch to emulator mode AFTER uploading (pn532-python hf_mf_load flow:
                // upload_data_block * N -> upload_data_block_done -> set_work_mode EMULATOR).
                std::string sw_err;
                if (!any_fail && !client.set_work_mode(0x02, type_mfc, actual_slot, &sw_err)) {
                    NfcHexLog::get().log_event("upload", ("set_work_mode failed: " + sw_err).c_str());
                    any_fail = true;
                }

                if (!any_fail) {
                    client.emu_prepare_read(type_mfc, actual_slot);
                    std::this_thread::sleep_for(std::chrono::milliseconds(is_uart ? 40 : 15));
                    const int verify_blocks[] = {0, 1, 2, 3, 63};
                    for (int vblk : verify_blocks) {
                        std::vector<uint8_t> readback;
                        if (!client.emu_download_block(type_mfc, actual_slot,
                                                       static_cast<uint16_t>(vblk), &readback) ||
                            readback.size() < 16) {
                            char msg[96] = {};
                            std::snprintf(msg, sizeof(msg), "verify failed: read block %02d", vblk);
                            NfcHexLog::get().log_event("upload", msg);
                            any_fail = true;
                            break;
                        }
                        if (!std::equal(uploaded_blocks[static_cast<size_t>(vblk)].begin(),
                                        uploaded_blocks[static_cast<size_t>(vblk)].end(),
                                        readback.begin())) {
                            char msg[96] = {};
                            std::snprintf(msg, sizeof(msg), "verify failed: mismatch block %02d", vblk);
                            NfcHexLog::get().log_event("upload", msg);
                            any_fail = true;
                            break;
                        }
                    }
                }

                ok = !any_fail;
            }
        }

        NfcHexLog::get().log_event("upload", ok ? "upload done OK" : "upload failed");
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        hw_upload_running_  = false;
        hw_upload_ok_       = ok;
    }

    // ── MFKey crack worker ────────────────────────────────────────────────────
    // Fetches sniff nonces from PN532Killer and calls mfkey64/mfkey32v2 binaries.
    void perform_hw_mfkey(bool with_card)
    {
        const auto calculation_started = std::chrono::steady_clock::now();
        NfcHexLog::get().log_event(with_card ? "mfkey64" : "mfkey32v2",
                                   with_card ? "start mfkey64" : "start mfkey32v2");
        // Wait for device to finish saving sniffer log after reader-mode switch.
        // Without this delay, GetSnifferLog arrives while device is still committing.
        NfcHexLog::get().log_event(with_card ? "mfkey64" : "mfkey32v2", "waiting for device to save sniff log");
        std::this_thread::sleep_for(std::chrono::milliseconds(600));
        NfcHexLog::get().log_event(with_card ? "mfkey64" : "mfkey32v2", "fetching nonce entries");
        INfcTransport *transport_raw = nullptr;
        DeviceKind kind = DeviceKind::Unknown;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            transport_raw = transport_.get();
            kind = connection_.device_kind;
        }
        std::vector<MfkeyResult> results;

        std::vector<Pn532KillerClient::MfkeyEntry> entries;
        if ((kind == DeviceKind::NFCUnit || kind == DeviceKind::ST25RNFC)) {
            if (with_card) {
                NfcHexLog::get().log_event("mfkey64", "NFCUnit path supports mfkey32v2 only");
            } else {
                std::vector<NfcUnitMfkeyEntry> local_entries;
                {
                    std::lock_guard<std::mutex> lk(nfc_unit_mfkey_mutex_);
                    local_entries = nfc_unit_mfkey_entries_;
                }
                for (const auto &e : local_entries) {
                    Pn532KillerClient::MfkeyEntry pe{};
                    pe.uid = e.uid;
                    pe.nt = e.nt;
                    pe.nr = e.nr;
                    pe.ar = e.ar;
                    pe.at = 0;
                    pe.sector = e.sector;
                    pe.key_type = e.key_type;
                    pe.has_at = false;
                    entries.push_back(pe);
                }
            }
        } else {
            // Serialize transport access against probe/dump/upload threads
            std::lock_guard<std::mutex> op_lock(transport_op_mutex_);
            if (transport_raw && transport_raw->is_open()) {
                Pn532KillerClient client(transport_raw);
                entries = client.sniff_get_mfkey_entries(with_card);
            }
        }

        if (!entries.empty()) {
            const int total = static_cast<int>(entries.size());
            {
                char msg[64];
                std::snprintf(msg, sizeof(msg), "got %d nonce entries", total);
                NfcHexLog::get().log_event(with_card ? "mfkey64" : "mfkey32v2", msg);
            }
            const std::string bin_dir = hal_path_mfkey_bin_dir();

            if (with_card) {
                // mfkey64: card-present — one auth session per entry
                // De-duplicate by (uid, nt, nr, ar, at)
                std::set<std::tuple<uint32_t,uint32_t,uint32_t,uint32_t,uint32_t>> seen;
                int done = 0;
                for (const auto &e : entries) {
                    if (cancel_hw_mfkey_.load()) break;
                    auto key = std::make_tuple(e.uid, e.nt, e.nr, e.ar, e.at);
                    if (!seen.insert(key).second) continue;
                    char cmd[512];
                    std::snprintf(cmd, sizeof(cmd),
                        "\"%s/mfkey64\" %08x %08x %08x %08x %08x 2>/dev/null",
                        bin_dir.c_str(), e.uid, e.nt, e.nr, e.ar, e.at);
                    NfcHexLog::get().log_event("mfkey64", cmd);
                    std::string out = run_cmd_capture(cmd);
                    MfkeyResult res{e.uid, e.sector, e.key_type, {}};
                    res.key_hex = parse_mfkey_result(out);
                    if (!out.empty()) NfcHexLog::get().log_event("mfkey64", out.substr(0, out.find('\n')).c_str());
                    results.push_back(res);
                    ++done;
                    std::lock_guard<std::mutex> lk(pending_log_mutex_);
                    hw_mfkey_progress_ = done * 100 / std::max(1, total);
                }
            } else {
                // mfkey32v2: no-card — needs 2 nonce pairs per (uid, sector, key_type)
                using GroupKey = std::tuple<uint32_t, uint8_t, uint8_t>;
                std::map<GroupKey, std::vector<Pn532KillerClient::MfkeyEntry>> groups;
                std::set<std::tuple<uint32_t, uint8_t, uint8_t, uint32_t, uint32_t, uint32_t>> seen_caps;
                for (const auto &e : entries) {
                    auto cap = std::make_tuple(e.uid, e.sector, e.key_type, e.nt, e.nr, e.ar);
                    if (!seen_caps.insert(cap).second) continue;
                    groups[{e.uid, e.sector, e.key_type}].push_back(e);
                }
                const int group_count = static_cast<int>(groups.size());
                int done = 0;
                for (auto &[gk, caps] : groups) {
                    if (cancel_hw_mfkey_.load()) break;
                    const auto [uid, sector, key_type] = gk;
                    MfkeyResult res{uid, sector, key_type, {}};
                    // Try all pairs until a key is found
                    for (size_t i = 0; i < caps.size() && res.key_hex.empty(); ++i) {
                        for (size_t j = i + 1; j < caps.size() && res.key_hex.empty(); ++j) {
                            if (caps[i].nt == caps[j].nt) continue;
                            char cmd[512];
                            std::snprintf(cmd, sizeof(cmd),
                                "\"%s/mfkey32v2\" %08x %08x %08x %08x %08x %08x %08x 2>/dev/null",
                                bin_dir.c_str(), uid,
                                caps[i].nt, caps[i].nr, caps[i].ar,
                                caps[j].nt, caps[j].nr, caps[j].ar);
                            NfcHexLog::get().log_event("mfkey32v2", cmd);
                            std::string out = run_cmd_capture(cmd);
                            if (!out.empty()) NfcHexLog::get().log_event("mfkey32v2", out.substr(0, out.find('\n')).c_str());
                            res.key_hex = parse_mfkey_result(out);
                        }
                    }
                    results.push_back(res);
                    ++done;
                    std::lock_guard<std::mutex> lk(pending_log_mutex_);
                    hw_mfkey_progress_ = done * 100 / std::max(1, group_count);
                }
            }
        } else {
            NfcHexLog::get().log_event(with_card ? "mfkey64" : "mfkey32v2", "no nonce entries captured");
        }

        {
            int found_count = 0;
            for (const auto &r : results) if (!r.key_hex.empty()) ++found_count;
            char msg[64];
            std::snprintf(msg, sizeof(msg), "done, %d/%d keys found", found_count, static_cast<int>(results.size()));
            NfcHexLog::get().log_event(with_card ? "mfkey64" : "mfkey32v2", msg);
        }
        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        hw_mfkey_elapsed_ms_ = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - calculation_started).count());
        hw_mfkey_running_  = false;
        hw_mfkey_progress_ = 100;
        hw_mfkey_results_  = results;
    }

    // Run a shell command and capture stdout (max 4KB).
    static std::string run_cmd_capture(const char *cmd)
    {
        FILE *f = popen(cmd, "r");
        if (!f) return {};
        std::string out;
        char buf[256];
        while (fgets(buf, sizeof(buf), f)) out += buf;
        pclose(f);
        return out;
    }

    // Parse "Found Key: [XXXXXXXXXXXX]" from mfkey output.
    static std::string parse_mfkey_result(const std::string &output)
    {
        static const char *PREFIX = "Found Key: [";
        const size_t pos = output.find(PREFIX);
        if (pos == std::string::npos) return {};
        const size_t start = pos + strlen(PREFIX);
        const size_t end   = output.find(']', start);
        if (end == std::string::npos || end <= start) return {};
        std::string key = output.substr(start, end - start);
        // Normalize to uppercase 12 chars
        if (key.size() < 12) key = std::string(12 - key.size(), '0') + key;
        for (char &c : key) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return key.size() == 12 ? key : std::string{};
    }

    // ── Full dump download (triggered by user action "Download Data") ─────────
    // Downloads all blocks/pages from the current HW EMU slot and stores formatted
    // hex lines in EmuSlotInfo::dump_lines.  Runs in a background thread.
    void perform_emu_slot_dump(ProtocolKind protocol, int slot)
    {
        {
            char msg[64];
            std::snprintf(msg, sizeof(msg), "fetch dump slot %d", slot + 1);
            NfcHexLog::get().log_event("emu-dump", msg);
        }
        INfcTransport *transport_raw = nullptr;
        TransportEndpoint endpoint;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            transport_raw = transport_.get();
            endpoint      = connection_.endpoint;
        }
        // Serialize all transport operations
        std::lock_guard<std::mutex> op_lock(transport_op_mutex_);

        std::vector<std::string> lines;
        bool ok = false;

        if (transport_raw && transport_raw->is_open()) {
            Pn532KillerClient client(transport_raw);
            const uint8_t type_byte = emu_type_byte(protocol);

            // Determine block count and bytes per block
            int block_count  = 64;
            int bytes_per_block = 16;
            if (protocol == ProtocolKind::Iso14443A) {          // NTAG
                block_count  = 45;  // NTAG213 default
                bytes_per_block = 4;
            } else if (protocol == ProtocolKind::Iso15693) {
                block_count  = 40;
                bytes_per_block = 4;
            }

            // Switch hardware to the correct slot before dumping.
            // Without this, switching slots then downloading reads stale data.
            std::string sw_err;
            client.set_work_mode(0x02, type_byte, static_cast<uint8_t>(slot), &sw_err);
            const int stabilize_ticks = (endpoint.kind == TransportKind::UartSerial) ? 30 : 15;
            for (int i = 0; i < stabilize_ticks; ++i) {
                if (cancel_emu_dump_.load()) {
                    std::lock_guard<std::mutex> lk(pending_log_mutex_);
                    emu_dump_running_ = false;
                    return;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }

            client.emu_prepare_read(type_byte, static_cast<uint8_t>(slot));
            std::this_thread::sleep_for(std::chrono::milliseconds(
                (endpoint.kind == TransportKind::UartSerial) ? 60 : 20));

            for (int blk = 0; blk < block_count; ++blk) {
                if (cancel_emu_dump_.load()) break;

                std::vector<uint8_t> data;
                if (!client.emu_download_block(type_byte, static_cast<uint8_t>(slot),
                                               static_cast<uint16_t>(blk), &data)) break;

                // Format line: "00: XXYYZZ..." (no spaces between bytes)
                char linebuf[80] = {};
                int pos = snprintf(linebuf, sizeof(linebuf), "%02X: ", blk);
                const int max_bytes = std::min((int)data.size(), bytes_per_block);
                for (int b = 0; b < max_bytes; ++b)
                    pos += snprintf(linebuf + pos, sizeof(linebuf) - pos, "%02X", data[b]);
                lines.push_back(linebuf);
                ok = true;

                std::this_thread::sleep_for(std::chrono::milliseconds(
                    (endpoint.kind == TransportKind::UartSerial) ? 20 : 5));
            }
        }

        // Dump data is stored in cache only — NOT auto-saved to storage.
        // User must explicitly call save_emu_dump_cached() (e.g. via "Save Dump" in UI).

        std::lock_guard<std::mutex> lk(pending_log_mutex_);
        if (ok) {
            auto &info = emu_slot_cache_[{protocol, slot}];
            info.dump_lines  = std::move(lines);
            info.dump_loaded = true;
        }
        emu_dump_running_ = false;
    }

    void perform_probe_all()
    {
        // Take a snapshot of endpoints to probe (without holding the lock)
        std::vector<TransportEndpoint> to_probe;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto &ep : endpoints_) {
                if (ep.kind != TransportKind::I2cBus) to_probe.push_back(ep);
            }
        }

        for (size_t i = 0; i < to_probe.size(); ++i) {
            const auto &ep = to_probe[i];
            DeviceProbeResult result;
            result.path      = ep.path;
            result.transport = ep.kind;
            result.probing   = false;

            // Open a temporary transport
            auto transport = NfcTransportFactory::create(ep);
            std::string open_error;
            if (!transport->open(ep, &open_error)) {
                result.device_kind = DeviceKind::NotConnected;
                result.error = open_error;
            } else {
                Pn532KillerClient client(transport.get());
                std::string fw;
                std::string err;
                result.device_kind = client.detect_device(&fw, &err);
                result.firmware    = fw;
                result.error       = err;
                transport->close();
            }

            // Update probe_results_ entry in place
            std::lock_guard<std::mutex> lock(mutex_);
            if (i < probe_results_.size()) {
                probe_results_[i] = result;
            }
        }

        std::lock_guard<std::mutex> lock(mutex_);
        probe_running_ = false;
    }

};

} // namespace nfc_app
