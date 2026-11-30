#include "../main/nfc/nfc_i2c_device.hpp"

#include <cassert>
#include <iostream>
#include <set>

using namespace nfc_app;

namespace {
using Block = std::array<uint8_t, 16>;
using Key = std::array<uint8_t, 6>;
const Key key_a{{255,255,255,255,255,255}};
const Key key_b{{0x11,0x22,0x33,0x44,0x55,0x66}};

int sector_for(int block) { return block < 128 ? block / 4 : 32 + (block - 128) / 16; }
int trailer_for(int sector) { return sector < 32 ? sector * 4 + 3 : 128 + (sector - 32) * 16 + 15; }

struct FakeCard {
    int sectors = 16;
    uint8_t sak = 8;
    std::vector<uint8_t> uid{1,2,3,4};
    std::vector<Block> memory;
    std::set<int> no_auth_sectors;
    std::set<int> missing_blocks;
    int transient_block = -1;
    bool transient_failed = false;
    int b_only_block = -1;
    int change_selection = -1;
    int selections = 0;
    int authentications = 0;
    int reads = 0;
    int plain_reads = 0;
    int selected_sector = -1;
    uint8_t auth_command = 0;
    bool session = false;
    bool changed = false;
    bool magic = false;
    bool b_available = false;

    explicit FakeCard(int count = 16) : sectors(count), sak(count == 40 ? 0x18 : count == 5 ? 0x09 : 0x08) {
        memory.resize(count == 40 ? 256 : count * 4);
        for (size_t block = 0; block < memory.size(); ++block) memory[block].fill(static_cast<uint8_t>(block));
        for (int sector = 0; sector < sectors; ++sector) {
            auto &trailer = memory[static_cast<size_t>(trailer_for(sector))];
            trailer.fill(0);
            trailer[6] = 0xFF; trailer[7] = 0x07; trailer[8] = 0x80; trailer[9] = 0x69;
        }
    }

    I2cGroveNfcDevice::St25rBackend backend() {
        I2cGroveNfcDevice::St25rBackend backend;
        backend.write_reg = [](uint8_t, uint8_t) { return true; };
        backend.select = [this](std::vector<uint8_t> &out, uint8_t &selected_sak) {
            ++selections;
            session = false;
            out = uid;
            selected_sak = sak;
            if (change_selection > 0 && selections >= change_selection) {
                changed = true;
                out.back() ^= 0x80;
            }
            return true;
        };
        backend.detect_magic = [this](const std::string &, uint8_t) { return magic ? "Gen1A" : ""; };
        backend.authenticate = [this](uint8_t command, uint8_t block, const Key &key,
                                       const std::vector<uint8_t> &selected_uid, Crypto1Local &) {
            ++authentications;
            assert(!changed); // Never authenticate another UID after reselect changed.
            assert(selected_uid == uid);
            selected_sector = sector_for(block);
            auth_command = command;
            session = !no_auth_sectors.count(selected_sector) &&
                ((command == 0x60 && key == key_a) ||
                 (b_available && command == 0x61 && key == key_b));
            return session;
        };
        backend.read_encrypted = [this](Crypto1Local &, uint8_t block, Block &data) {
            ++reads;
            assert(!changed);
            assert(session && selected_sector == sector_for(block));
            if (missing_blocks.count(block) || (block == b_only_block && auth_command != 0x61) ||
                (block == transient_block && !transient_failed)) {
                if (block == transient_block) transient_failed = true;
                session = false; // Real read failures consume/desynchronize Crypto1.
                return false;
            }
            data = memory[block];
            return true;
        };
        backend.read_plain = [this](uint8_t block, uint8_t *data) {
            ++plain_reads;
            assert(magic);
            if (missing_blocks.count(block)) return false;
            std::copy(memory[block].begin(), memory[block].end(), data);
            return true;
        };
        return backend;
    }
};

struct Result {
    bool complete;
    std::string error, magic;
    std::vector<std::string> blocks, progress;
    std::vector<int> reads_at_data_callback;
};

Result dump(FakeCard &card, const std::vector<std::string> &keys = {}, const std::string &uid = "01:02:03:04") {
    I2cGroveNfcDevice reader;
    reader.set_st25r_backend(card.backend());
    Result result;
    result.complete = reader.read_mfc_dump(uid, card.sectors == 40 ? "MIFARE Classic 4K" :
        card.sectors == 5 ? "MIFARE Mini" : "MIFARE Classic 1K", &keys,
        &result.magic, result.blocks, [&](const std::string &line) {
            result.progress.push_back(line);
            if (!line.empty() && std::isdigit(static_cast<unsigned char>(line[0])))
                result.reads_at_data_callback.push_back(card.reads);
        }, &result.error);
    return result;
}

std::string payload(const std::string &line) { return line.substr(line.find(':') + 1); }

void geometry_and_masked_keys() {
    for (int sectors : {5, 16, 40}) {
        FakeCard card(sectors);
        const auto result = dump(card);
        assert(result.complete && result.error.empty());
        assert(result.blocks.size() == card.memory.size());
        assert(card.reads == static_cast<int>(card.memory.size()));
        assert(card.authentications == sectors); // Retain a working Crypto1 session per sector.
        // Every block is published before the next hardware read, not buffered
        // until the sector/dump completes. Only one final summary follows it.
        assert(result.progress.size() == card.memory.size() + 1);
        assert(result.reads_at_data_callback.size() == card.memory.size());
        for (size_t block = 0; block < result.blocks.size(); ++block) {
            assert(result.progress[block] == result.blocks[block]);
            assert(result.reads_at_data_callback[block] == static_cast<int>(block + 1));
            assert(result.blocks[block].substr(0, result.blocks[block].find(':')) ==
                   (block < 10 ? "0" : "") + std::to_string(block));
            assert(payload(result.blocks[block]).size() == 32);
        }
        for (int sector = 0; sector < sectors; ++sector) {
            const std::string trailer = payload(result.blocks[trailer_for(sector)]);
            assert(trailer.substr(0, 12) == std::string(12, 'F'));
            assert(trailer.substr(12, 8) == "FF078069");
            assert(trailer.substr(20, 12) == "000000000000"); // Unknown B is not fabricated.
        }
    }
}

void retry_and_permission_fallback() {
    FakeCard transient;
    transient.transient_block = 5;
    auto result = dump(transient);
    assert(result.complete && transient.transient_failed);
    assert(transient.authentications == 17); // A failed read reselects/re-authenticates.

    FakeCard permissions;
    permissions.b_available = true;
    permissions.b_only_block = 1;
    result = dump(permissions, {std::string(12, 'F'), "112233445566", "112233445566", "bad"});
    assert(result.complete);
    assert(payload(result.blocks[3]) == "FFFFFFFFFFFFFF078069112233445566");
    assert(result.progress.size() == 65); // Retries never interleave extra log rows.
    for (size_t block = 0; block < result.blocks.size(); ++block)
        assert(result.progress[block] == result.blocks[block]);

    FakeCard readable_b;
    std::copy(key_b.begin(), key_b.end(), readable_b.memory[3].begin() + 10);
    result = dump(readable_b);
    assert(result.complete);
    assert(payload(result.blocks[3]).substr(20, 12) == "112233445566"); // Preserve actual trailer data.
}

void partial_and_identity_failures() {
    FakeCard missing;
    missing.missing_blocks.insert(5);
    auto result = dump(missing);
    assert(!result.complete && result.blocks.size() == 64 && result.blocks[5].empty());
    assert(!result.blocks[6].empty()); // Failed block must not poison next block's cipher session.
    assert(result.error.find("63/64") != std::string::npos);

    FakeCard sector;
    sector.no_auth_sectors.insert(7);
    result = dump(sector);
    assert(!result.complete && result.error.find("60/64") != std::string::npos);
    for (int block = 28; block < 32; ++block) assert(result.blocks[block].empty());

    FakeCard no_auth;
    for (int s = 0; s < 16; ++s) no_auth.no_auth_sectors.insert(s);
    result = dump(no_auth);
    assert(!result.complete && result.error.find("authentication failed") != std::string::npos);
    assert(std::all_of(result.blocks.begin(), result.blocks.end(), [](const std::string &line) { return line.empty(); }));
    assert(no_auth.reads == 0);

    FakeCard mismatch;
    result = dump(mismatch, {}, "AABBCCDD");
    assert(!result.complete && result.error.find("UID changed") != std::string::npos);
    assert(result.blocks.empty() && mismatch.authentications == 0);

    FakeCard swapped;
    swapped.change_selection = 3;
    result = dump(swapped);
    assert(!result.complete && result.error.find("UID/type changed") != std::string::npos);
    assert(swapped.reads == 4 && swapped.authentications == 1);
    assert(!result.blocks[0].empty() && result.blocks[4].empty());
}

void gen1a_and_long_uid() {
    FakeCard card;
    card.magic = true;
    auto result = dump(card);
    assert(result.complete && result.magic == "Gen1A" && card.authentications == 0 && card.plain_reads == 64);
    assert(payload(result.blocks[3]).substr(0, 12) == "000000000000"); // No guessed key in plain dump.
    card.missing_blocks.insert(7);
    result = dump(card);
    assert(!result.complete && result.blocks[7].empty() && result.error.find("63/64") != std::string::npos);

    FakeCard long_uid;
    long_uid.uid = {4,1,2,3,4,5,6};
    result = dump(long_uid, {}, "04010203040506");
    assert(result.complete);
}
} // namespace

int main() {
    geometry_and_masked_keys();
    retry_and_permission_fallback();
    partial_and_identity_failures();
    gen1a_and_long_uid();
    std::cout << "PASS: ST25R Mini/1K/4K authenticated dumps, retries, A/B fallback, partial/no-auth, UID guards, trailer keys and Gen1A\n";
}
