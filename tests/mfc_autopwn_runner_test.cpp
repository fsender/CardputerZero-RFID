#include "../main/nfc/nfc_mfc_autopwn.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace nfc_app;

int main()
{
#ifndef _WIN32
    char name[] = "/tmp/rfid-runner-test-XXXXXX";
    assert(mkdtemp(name));
    const std::filesystem::path root(name);
    std::filesystem::create_directory(root / "script");
    std::filesystem::create_directory(root / "outside");
    std::ofstream(root / "outside/sentinel") << "preserve";
    std::ofstream(root / "script/rfid_autopwn.py") << R"PY(
import argparse, json, os, subprocess, sys, time
p=argparse.ArgumentParser()
for opt in ('port', 'uid', 'dictionary', 'result', 'baud'): p.add_argument('--'+opt)
a=p.parse_args()
assert a.baud == '230400'
assert open(a.dictionary).read() == 'AABBCCDDEEFF\n'
print('stage dictionary', flush=True)
tmp=os.path.dirname(a.result)
os.makedirs(os.path.join(tmp,'nonces','nested'))
open(os.path.join(tmp,'nonces','nested','hardnested.bin'),'wb').write(b'nonce data')
open(os.path.join(tmp,'darkside.tmp'),'w').write('solver scratch')
os.symlink(os.path.join(os.path.dirname(os.path.dirname(__file__)),'outside'),os.path.join(tmp,'external'))
print('temporary '+tmp, flush=True)
if a.port in ('timeout', 'cancel'):
    child=subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])
    print('solver '+str(child.pid), flush=True)
    time.sleep(120)
if a.port == 'malformed':
    open(a.result,'w').write('{broken')
    sys.exit(0)
j=dict(complete=True,uid=a.uid,sector_count=5,blocks=['00'*16]*20,
       keys=[dict(sector=sector,key_b=key_b,key=bytes([170,187,204,221,238,255]).hex())
             for sector in range(5) for key_b in (False,True)])
if a.port == 'missing-keys': j['keys'].pop()
if a.port == 'unavailable': j.update(complete=False,sector_count=0,blocks=[],keys=[],reason='No card detected')
if a.port == 'malformed-empty': j.update(sector_count=0,blocks=[],keys=[],reason='Must reject complete empty dump')
if a.port == 'partial': j.update(complete=False,reason='keys unavailable'); j['blocks'][3]=''
if a.port == 'wrong-uid': j['uid']='DEADBEEF'
if a.port == 'short': j['blocks'].pop()
if a.port == 'bad-key': j['keys'][0]['key']='bad'
json.dump(j,open(a.result,'w'))
if a.port == 'nonzero': sys.exit(3)
)PY";
    TransportEndpoint endpoint;
    endpoint.kind = TransportKind::UsbSerial;
    endpoint.baud_rate = 230400;
    std::vector<std::string> logs, temporary_paths;
    auto capture_temporary = [&](const std::string &line) {
        if (line.rfind("temporary ", 0) == 0) temporary_paths.push_back(line.substr(10));
    };
    auto log = [&](const std::string &line) { logs.push_back(line); capture_temporary(line); };
    auto run = [&](const std::string &mode) {
        endpoint.path = mode;
        return run_mfc_autopwn(root.string(), endpoint, "11223344", {"aabbccddeeff"}, log);
    };
    auto full = run("full");
    assert(full.complete && full.error.empty() && full.blocks.size() == 20 && full.keys.size() == 10);
    assert(full.keys[0].key == std::vector<uint8_t>({0xAA,0xBB,0xCC,0xDD,0xEE,0xFF}));
    assert(!logs.empty() && logs[0] == "stage dictionary");
    auto missing_keys = run("missing-keys");
    assert(!missing_keys.complete && missing_keys.error == "Incomplete sector keys");
    assert(missing_keys.blocks.size() == 20 && missing_keys.keys.size() == 9);
    auto unavailable = run("unavailable");
    assert(!unavailable.complete && unavailable.error == "No card detected" && unavailable.blocks.empty());
    auto invalid_empty = run("malformed-empty");
    assert(!invalid_empty.complete && invalid_empty.error.find("unsupported sector_count") != std::string::npos);
    auto partial = run("partial");
    assert(!partial.complete && partial.error == "keys unavailable" && partial.blocks[3].empty());
    for (const auto &mode : {"wrong-uid", "short", "malformed", "bad-key", "nonzero"}) {
        auto result = run(mode);
        assert(!result.complete && !result.error.empty());
    }
    auto failed = run("nonzero");
    assert(failed.blocks.size() == 20 && failed.keys.size() == 10);
    endpoint.path = "timeout";
    pid_t solver = -1;
    auto child_log = [&](const std::string &line) {
        capture_temporary(line);
        if (line.rfind("solver ", 0) == 0) solver = std::stoi(line.substr(7));
    };
    auto started = std::chrono::steady_clock::now();
    auto timed = run_mfc_autopwn(root.string(), endpoint, "11223344", {"AABBCCDDEEFF"}, child_log, std::chrono::seconds(1));
    assert(!timed.complete && timed.error.find("timeout") != std::string::npos && solver > 0);
    assert(std::chrono::steady_clock::now() - started < std::chrono::seconds(5));
    std::atomic<bool> cancelled{false};
    endpoint.path = "cancel";
    auto cancelling_log = [&](const std::string &line) {
        capture_temporary(line);
        if (line.rfind("solver ", 0) == 0) cancelled = true;
    };
    auto stopped = run_mfc_autopwn(root.string(), endpoint, "11223344", {"AABBCCDDEEFF"}, cancelling_log, std::chrono::seconds(30), &cancelled);
    assert(!stopped.complete && stopped.error == "Cancelled");
    endpoint.path = "full";
    auto invalid = run_mfc_autopwn(root.string(), endpoint, "11223344", {"BAD"});
    assert(!invalid.complete && invalid.error.find("dictionary") != std::string::npos);
    assert(temporary_paths.size() == 13);
    for (const auto &path : temporary_paths) assert(!std::filesystem::exists(path));
    assert(std::filesystem::exists(root / "outside/sentinel"));
    {
        // Refuse cleanup of a path that was not generated by this runner.
        mfc_autopwn_detail::TempFiles unrelated{root.string()};
    }
    assert(std::filesystem::exists(root / "outside/sentinel"));
    // This directory is the exact successful mkdtemp return value owned above.
    std::filesystem::remove_all(root);
    std::cout << "PASS: helper logs, complete/partial validation, malformed results, exit failures, timeout, cancellation\n";
#endif
}
