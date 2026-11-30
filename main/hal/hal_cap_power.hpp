#pragma once

#include <atomic>

namespace rfid_board {

// CAP POWER_EN (GPIO26) supplies the CC1101 SPI pins on the shared LCD bus.
// Once CAP setup starts, even a failed probe must not power that rail down.
// Retain this process-wide state across disconnect, page changes and exit.
inline std::atomic<bool> &cap_supply_retained()
{
    static std::atomic<bool> retained{false};
    return retained;
}

inline bool retain_ext_supply(bool requested)
{
    return requested || cap_supply_retained().load();
}

// Keep ordering explicit and testable without physical GPIO access. GPIO26
// is POWER_EN, not a reset pin: every invocation (including recovery) sets it
// high. EXT5V is controlled through the system LED interface, never polarity
// guessing on a system-owned GPIO5.
template <typename SetRoute, typename SetEnable, typename SetSupply>
bool enable_cap_shared_power(SetRoute set_gpio_route, SetEnable set_enable_high,
                             SetSupply set_supply_on)
{
    cap_supply_retained().store(true);
    if (!set_gpio_route()) return false;
    if (!set_enable_high()) return false;
    return set_supply_on();
}

} // namespace rfid_board
