#pragma once

#include "nfc_protocol.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <set>
#include <string>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
#endif

namespace nfc_app {

struct MfcAutopwnResult {
    bool complete = false;
    std::vector<std::string> blocks; // Empty string means unreadable block.
    std::vector<MifareSectorKey> keys; // Only independently authenticated helper keys.
    std::string error;
    nlohmann::json detail = nlohmann::json::object();
};

namespace mfc_autopwn_detail {
inline bool hex_string(const std::string &value, size_t length)
{
    if (value.size() != length) return false;
    for (unsigned char ch : value)
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))) return false;
    return true;
}
inline std::string upper_hex(std::string value)
{
    for (char &ch : value) if (ch >= 'a' && ch <= 'f') ch -= 'a' - 'A';
    return value;
}
inline std::string uid_hex(const std::vector<uint8_t> &uid)
{
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    for (uint8_t ch : uid) { out += digits[ch >> 4]; out += digits[ch & 15]; }
    return out;
}

// Result contract: uid, sector_count, complete, blocks (ordered hex strings,
// empty for unknown), keys [{sector, key_b, key:12-hex}], optional reason.
// Preserve diagnostics in detail, but never turn a malformed/partial dump into
// complete output. In particular an exit code alone does not establish success.
inline void decode_result(MfcAutopwnResult &out, const std::string &expected_uid)
{
    const auto &j = out.detail;
    if (!j.is_object() || !j.contains("uid") || !j["uid"].is_string() ||
        upper_hex(j["uid"].get<std::string>()) != upper_hex(expected_uid)) {
        out.error = "Autopwn result UID is missing or differs from the selected card";
        return;
    }
    if (!j.contains("sector_count") || !j["sector_count"].is_number_integer()) {
        out.error = "Autopwn result has no valid sector_count"; return;
    }
    const int sectors = j["sector_count"].get<int>();
    // The adapter can fail before identifying card geometry (missing device,
    // initialization failure, card absent). Preserve that explicit diagnosis
    // only for this exact empty failure envelope, not malformed partial dumps.
    if (sectors == 0 && j.contains("complete") && j["complete"].is_boolean() && !j["complete"].get<bool>() &&
        j.contains("blocks") && j["blocks"].is_array() && j["blocks"].empty() &&
        j.contains("keys") && j["keys"].is_array() && j["keys"].empty() &&
        j.contains("reason") && j["reason"].is_string() && !j["reason"].get<std::string>().empty()) {
        out.error = j["reason"].get<std::string>(); return;
    }
    const size_t block_count = sectors == 5 ? 20 : sectors == 16 ? 64 : sectors == 32 ? 128 : sectors == 40 ? 256 : 0;
    if (!block_count) { out.error = "Autopwn result has unsupported sector_count"; return; }
    if (!j.contains("blocks") || !j["blocks"].is_array() || j["blocks"].size() != block_count) {
        out.error = "Autopwn result block count does not match card geometry"; return;
    }
    bool readable = true;
    for (const auto &block : j["blocks"]) {
        if (!block.is_string()) { out.error = "Autopwn result contains a non-string block"; out.blocks.clear(); return; }
        const std::string hex = block.get<std::string>();
        if (!hex.empty() && !hex_string(hex, 32)) { out.error = "Autopwn result contains an invalid block"; out.blocks.clear(); return; }
        readable = readable && !hex.empty();
        out.blocks.push_back(upper_hex(hex));
    }
    if (!j.contains("keys") || !j["keys"].is_array()) { out.error = "Autopwn result has no keys array"; return; }
    std::set<std::pair<int, bool>> slots;
    for (const auto &entry : j["keys"]) {
        if (!entry.is_object() || !entry.contains("sector") || !entry["sector"].is_number_integer() ||
            !entry.contains("key_b") || !entry["key_b"].is_boolean() ||
            !entry.contains("key") || !entry["key"].is_string()) {
            out.error = "Autopwn result contains an invalid key record"; out.keys.clear(); return;
        }
        const int sector = entry["sector"].get<int>();
        const bool key_b = entry["key_b"].get<bool>();
        const std::string key = entry["key"].get<std::string>();
        if (sector < 0 || sector >= sectors || !hex_string(key, 12) || !slots.emplace(sector, key_b).second) {
            out.error = "Autopwn result contains an invalid or duplicate key slot"; out.keys.clear(); return;
        }
        std::vector<uint8_t> bytes;
        for (size_t i = 0; i < key.size(); i += 2)
            bytes.push_back(static_cast<uint8_t>(std::strtoul(key.substr(i, 2).c_str(), nullptr, 16)));
        out.keys.push_back({sector, key_b, std::move(bytes)});
    }
    // Trailer reads mask unknown keys with zero bytes. A full block array
    // therefore cannot establish a complete dump without every A/B key slot.
    if (out.keys.size() != static_cast<size_t>(sectors * 2)) {
        out.complete = false;
        out.error = "Incomplete sector keys";
        if (j.contains("reason") && j["reason"].is_string() && !j["reason"].get<std::string>().empty())
            out.error += ": " + j["reason"].get<std::string>();
        return;
    }
    out.complete = j.contains("complete") && j["complete"].is_boolean() && j["complete"].get<bool>() && readable;
    if (!out.complete) {
        out.error = j.contains("reason") && j["reason"].is_string() ? j["reason"].get<std::string>() : "Autopwn returned a partial recovery";
        if (out.error.empty()) out.error = "Autopwn returned a partial recovery";
    }
}

#ifndef _WIN32
struct TempFiles {
    std::string dir;
    ~TempFiles() {
        // Only remove the exact directory returned by our mkdtemp call. Resolve
        // it first: macOS maps /tmp to /private/tmp. Never follow a substituted
        // root symlink or accept a parent/traversal path. remove_all itself does
        // not follow symlinks inside this private directory.
        if (dir.empty()) return;
        try {
            const std::filesystem::path path(dir);
            const std::string name = path.filename().string();
            constexpr const char *prefix = "rfid-autopwn-";
            if (!path.is_absolute() || path.parent_path() != "/tmp" ||
                name.size() != std::strlen(prefix) + 6 || name.compare(0, std::strlen(prefix), prefix) != 0) return;
            for (size_t i = std::strlen(prefix); i < name.size(); ++i)
                if (!std::isalnum(static_cast<unsigned char>(name[i]))) return;
            std::error_code ec;
            if (std::filesystem::is_symlink(std::filesystem::symlink_status(path, ec)) || ec) return;
            const auto resolved = std::filesystem::canonical(path, ec);
            if (ec) return;
            const auto parent = std::filesystem::canonical("/tmp", ec);
            if (ec || resolved.parent_path() != parent || resolved.filename() != path.filename()) return;
            std::filesystem::remove_all(resolved, ec);
        } catch (...) { /* Cleanup must not throw during stack unwinding. */ }
    }
};
struct Child {
    pid_t pid = -1;
    int fd = -1;
    ~Child() {
        if (fd >= 0) ::close(fd);
        if (pid > 0) {
            ::kill(-pid, SIGKILL);
            ::kill(pid, SIGKILL);
            while (::waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
        }
    }
};
#endif
} // namespace mfc_autopwn_detail

// Caller must exclusively own the endpoint and close its transport before this
// call, then reopen/reinitialize it afterwards. The child owns the serial port
// for the duration of recovery. No DeviceService dependency or shell execution.
inline MfcAutopwnResult run_mfc_autopwn(
    const std::string &helper_root, const TransportEndpoint &endpoint,
    const std::string &expected_uid, const std::vector<std::string> &dictionary,
    const std::function<void(const std::string &)> &log = {},
    std::chrono::seconds timeout = std::chrono::minutes(30),
    const std::atomic<bool> *cancel = nullptr)
{
    MfcAutopwnResult out;
#ifdef _WIN32
    out.error = "Autopwn helper runner requires POSIX process support";
#else
    using namespace mfc_autopwn_detail;
    if ((endpoint.kind != TransportKind::UsbSerial && endpoint.kind != TransportKind::UartSerial) || endpoint.path.empty()) {
        out.error = "Autopwn helper requires a serial transport endpoint"; return out;
    }
    if (!(expected_uid.size() == 8 || expected_uid.size() == 14 || expected_uid.size() == 20) ||
        !hex_string(expected_uid, expected_uid.size())) {
        out.error = "Autopwn requires a 4, 7, or 10 byte UID as hex"; return out;
    }
    if (helper_root.empty() || timeout.count() <= 0) { out.error = "Invalid autopwn helper root or timeout"; return out; }
    for (const auto &key : dictionary) if (!hex_string(key, 12)) {
        out.error = "Autopwn dictionary keys must contain exactly 12 hex characters"; return out;
    }
    std::array<char, 64> pattern{};
    const std::string base = "/tmp/rfid-autopwn-XXXXXX";
    std::copy(base.begin(), base.end(), pattern.begin());
    char *created = ::mkdtemp(pattern.data());
    if (!created) { out.error = "Cannot create private autopwn temporary directory"; return out; }
    TempFiles temp{created};
    const std::string dictionary_path = temp.dir + "/dictionary.txt";
    const std::string result_path = temp.dir + "/result.json";
    {
        std::ofstream file(dictionary_path);
        for (const auto &key : dictionary) file << upper_hex(key) << '\n';
        file.close();
        if (!file) { out.error = "Cannot write autopwn dictionary"; return out; }
    }
    const std::string script = helper_root + "/script/rfid_autopwn.py";
    if (::access(script.c_str(), R_OK) != 0) { out.error = "Autopwn helper script is unavailable: " + script; return out; }
    int pipes[2];
    if (::pipe(pipes) != 0) { out.error = "Cannot create autopwn log pipe"; return out; }
    // Keep both pipe descriptors above stdio, even if a caller closed stdout
    // or stderr. Spawn's close actions must not close the new log descriptors.
    for (int &fd : pipes) {
        if (fd <= STDERR_FILENO) {
            const int moved = ::fcntl(fd, F_DUPFD, STDERR_FILENO + 1);
            if (moved < 0) {
                ::close(pipes[0]); ::close(pipes[1]); out.error = "Cannot allocate autopwn log descriptors"; return out;
            }
            ::close(fd);
            fd = moved;
        }
        if (::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
            ::close(pipes[0]); ::close(pipes[1]); out.error = "Cannot protect autopwn log descriptors"; return out;
        }
    }
    // Prepare argv in the parent. posix_spawnp avoids running C++ or libc
    // allocation/locking code in a fork child of this multithreaded application.
    std::vector<std::string> arguments = {"python3", "-u", script, "--port", endpoint.path,
        "--uid", upper_hex(expected_uid), "--dictionary", dictionary_path, "--result", result_path,
        "--baud", std::to_string(endpoint.baud_rate)};
    std::vector<char *> argv;
    for (auto &arg : arguments) argv.push_back(const_cast<char *>(arg.c_str()));
    argv.push_back(nullptr);
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    int spawn_error = ::posix_spawn_file_actions_init(&actions);
    if (spawn_error != 0) {
        ::close(pipes[0]); ::close(pipes[1]); out.error = "Cannot initialize autopwn spawn actions"; return out;
    }
    spawn_error = ::posix_spawnattr_init(&attributes);
    if (spawn_error != 0) {
        ::posix_spawn_file_actions_destroy(&actions);
        ::close(pipes[0]); ::close(pipes[1]); out.error = "Cannot initialize autopwn spawn attributes"; return out;
    }
    // POSIX_SPAWN_SETPGROUP with pgroup=0 creates a group whose ID is the
    // child's PID before exec, eliminating the parent/child setpgid race.
    pid_t spawned = -1;
    if (!(spawn_error = ::posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP)) &&
        !(spawn_error = ::posix_spawnattr_setpgroup(&attributes, 0)) &&
        !(spawn_error = ::posix_spawn_file_actions_adddup2(&actions, pipes[1], STDOUT_FILENO)) &&
        !(spawn_error = ::posix_spawn_file_actions_adddup2(&actions, pipes[1], STDERR_FILENO)) &&
        !(spawn_error = ::posix_spawn_file_actions_addclose(&actions, pipes[0])) &&
        !(spawn_error = ::posix_spawn_file_actions_addclose(&actions, pipes[1]))) {
        // spawn leaves pid unspecified on failure; keep the child guard inert.
        spawn_error = ::posix_spawnp(&spawned, argv[0], &actions, &attributes, argv.data(), ::environ);
    }
    ::posix_spawn_file_actions_destroy(&actions);
    ::posix_spawnattr_destroy(&attributes);
    ::close(pipes[1]);
    if (spawn_error != 0) {
        ::close(pipes[0]);
        out.error = "Cannot spawn autopwn helper: " + std::string(std::strerror(spawn_error));
        return out;
    }
    Child child;
    child.pid = spawned;
    child.fd = pipes[0];

    const int flags = ::fcntl(child.fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(child.fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        out.error = "Cannot configure autopwn log pipe"; return out;
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::string pending;
    bool exited = false, eof = false, timed_out = false;
    int status = 0;
    auto emit = [&](const std::string &line) {
        if (log) { try { log(line); } catch (...) { /* Logging must not leak a child process. */ } }
    };
    while (!exited || !eof) {
        if (cancel && cancel->load()) { out.error = "Cancelled"; return out; }
        if (std::chrono::steady_clock::now() >= deadline) { timed_out = true; break; }
        struct pollfd event = {eof ? -1 : child.fd, POLLIN, 0};
        const int polled = ::poll(&event, 1, 100);
        if (polled < 0 && errno != EINTR) { out.error = "Cannot read autopwn helper logs"; break; }
        if (polled > 0) {
            char bytes[4096];
            for (int chunk = 0; chunk < 64; ++chunk) {
                const ssize_t n = ::read(child.fd, bytes, sizeof(bytes));
                if (n > 0) {
                    for (ssize_t i = 0; i < n; ++i) {
                        if (bytes[i] == '\n' || bytes[i] == '\r') { if (!pending.empty()) { emit(pending); pending.clear(); } }
                        else { pending += bytes[i]; if (pending.size() >= 16384) { emit(pending); pending.clear(); } }
                    }
                } else if (n == 0) { eof = true; break; }
                else if (errno == EINTR) continue;
                else if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                else { eof = true; out.error = "Autopwn log pipe read failed"; break; }
            }
        }
        if (!exited) {
            const pid_t waited = ::waitpid(child.pid, &status, WNOHANG);
            if (waited == child.pid) exited = true;
            else if (waited < 0 && errno != EINTR) { out.error = "Cannot collect autopwn helper exit status"; break; }
        }
        // Once the Python owner exits, terminate any solver descendants that
        // retained the pipe. They must never extend ownership of the device.
        if (exited) ::kill(-child.pid, SIGKILL);
    }
    if (!pending.empty()) emit(pending);
    if (timed_out) { out.error = "Autopwn helper exceeded total timeout"; return out; }
    if (!exited) return out; // Child guard kills and reaps it.
    ::kill(-child.pid, SIGKILL);
    child.pid = -1; // Already reaped; never signal a recycled PID in the guard.
    const std::string process_error = !out.error.empty() ? out.error :
        !WIFEXITED(status) ? "Autopwn helper terminated by signal" :
        WEXITSTATUS(status) != 0 ? "Autopwn helper exited with status " + std::to_string(WEXITSTATUS(status)) : "";
    try {
        std::ifstream file(result_path, std::ios::binary | std::ios::ate);
        if (!file || file.tellg() < 0 || file.tellg() > 2 * 1024 * 1024) {
            out.error = process_error.empty() ? "Autopwn helper did not produce a valid result file" : process_error; return out;
        }
        file.seekg(0);
        file >> out.detail;
        out.error.clear();
        decode_result(out, expected_uid);
        if (!process_error.empty()) { out.complete = false; out.error = process_error + (out.error.empty() ? "" : ": " + out.error); }
    } catch (const std::exception &ex) {
        out.complete = false;
        out.error = "Cannot parse autopwn helper result: " + std::string(ex.what());
    }
#endif
    return out;
}

inline MfcAutopwnResult run_mfc_autopwn(
    const std::string &helper_root, const TransportEndpoint &endpoint,
    const std::vector<uint8_t> &expected_uid, const std::vector<std::string> &dictionary,
    const std::function<void(const std::string &)> &log = {},
    std::chrono::seconds timeout = std::chrono::minutes(30),
    const std::atomic<bool> *cancel = nullptr)
{
    return run_mfc_autopwn(helper_root, endpoint, mfc_autopwn_detail::uid_hex(expected_uid), dictionary, log, timeout, cancel);
}

} // namespace nfc_app
