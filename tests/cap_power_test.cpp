#include "../main/hal/hal_cap_power.hpp"

#include <cassert>
#include <iostream>
#include <string>
#include <vector>

namespace {

// Each scenario models a fresh process. Production code must never clear the
// retained flag after CAP initialization has begun.
void fresh_process()
{
    rfid_board::cap_supply_retained().store(false);
}

struct FakePower {
    std::vector<std::string> events;
    bool route_ok = true;
    bool enable_ok = true;
    bool supply_ok = true;

    bool enable()
    {
        return rfid_board::enable_cap_shared_power(
            [this]() {
                // Retention must precede even the first fallible operation.
                assert(rfid_board::retain_ext_supply(false));
                events.push_back("route-gpio");
                return route_ok;
            },
            [this]() {
                assert(rfid_board::retain_ext_supply(false));
                events.push_back("gpio26-high");
                return enable_ok;
            },
            [this]() {
                assert(rfid_board::retain_ext_supply(false));
                events.push_back("ext5v-on");
                return supply_ok;
            });
    }
};

void unused_cap_allows_power_off()
{
    fresh_process();
    assert(!rfid_board::retain_ext_supply(false));
    assert(rfid_board::retain_ext_supply(true));
    // Merely requesting USB power must not latch CAP retention.
    assert(!rfid_board::retain_ext_supply(false));
}

void successful_initialization_and_recovery()
{
    fresh_process();
    FakePower power;
    const std::vector<std::string> expected{
        "route-gpio", "gpio26-high", "ext5v-on"};
    assert(power.enable());
    assert(power.events == expected);
    assert(rfid_board::retain_ext_supply(false));
    assert(rfid_board::retain_ext_supply(true));

    // Reinitialization/recovery repeats the safe high-only sequence, and must
    // not clear the shared-supply requirement between calls.
    power.events.clear();
    assert(power.enable());
    assert(power.events == expected);
    assert(rfid_board::retain_ext_supply(false));

    // A later connection failure must not undo a previously successful setup.
    power.events.clear();
    power.route_ok = false;
    assert(!power.enable());
    assert(power.events == std::vector<std::string>{"route-gpio"});
    assert(rfid_board::retain_ext_supply(false));
}

void failed_initialization_retains_supply()
{
    for (int failed_stage = 0; failed_stage < 3; ++failed_stage) {
        fresh_process();
        FakePower power;
        power.route_ok = failed_stage != 0;
        power.enable_ok = failed_stage != 1;
        power.supply_ok = failed_stage != 2;
        assert(!power.enable());

        const std::vector<std::string> sequence{
            "route-gpio", "gpio26-high", "ext5v-on"};
        const std::vector<std::string> expected(
            sequence.begin(), sequence.begin() + failed_stage + 1);
        // No later operation is attempted after a failure.
        assert(power.events == expected);
        assert(rfid_board::retain_ext_supply(false));
        assert(rfid_board::retain_ext_supply(true));

        // A failed setup can be retried without a low-power interval.
        power.events.clear();
        power.route_ok = power.enable_ok = power.supply_ok = true;
        assert(power.enable());
        assert(power.events == sequence);
        assert(rfid_board::retain_ext_supply(false));
    }
}

} // namespace

int main()
{
    unused_cap_allows_power_off();
    successful_initialization_and_recovery();
    failed_initialization_retains_supply();
    std::cout << "PASS: CAP power ordering, repeat setup, all failure stages, "
                 "retry retention and non-CAP power-off\n";
}
