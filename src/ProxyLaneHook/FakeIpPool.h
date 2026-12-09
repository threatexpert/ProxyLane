#pragma once

#include <stdint.h>

namespace FakeIp
{
constexpr uint32_t FirstHostOffset = 10;

struct IPv4Pool
{
    uint32_t network;
    uint32_t hostMask;

    bool Contains(uint32_t address) const { return (address & ~hostMask) == network; }
    bool IsValid() const
    {
        // Offset 10 must fit before the broadcast address.
        return hostMask > FirstHostOffset && (hostMask & (hostMask + 1)) == 0 &&
            (network & hostMask) == 0 && network >= 0x01000000 &&
            (network | hostMask) < 0xe0000000 && !Contains(0x7f000001);
    }
};

constexpr IPv4Pool DefaultPool = {0xc6120000, 0xffff};
constexpr IPv4Pool LoopbackPool = {0x7fff0000, 0xffff};
constexpr wchar_t DefaultText[] = L"198.18.0.0/16";
constexpr wchar_t LoopbackText[] = L"127.255.0.0/16";

template <typename Char>
bool Parse(const Char* text, IPv4Pool& pool)
{
    if (!*text) {
        pool = DefaultPool;
        return true;
    }

    uint32_t network = 0;
    for (unsigned i = 0; i < 5; ++i) {
        if (*text < '0' || *text > '9' || (*text == '0' && text[1] >= '0' && text[1] <= '9'))
            return false;
        uint32_t number = 0;
        do {
            number = number * 10 + (*text++ - '0');
            if (number > 255) return false;
        } while (*text >= '0' && *text <= '9');

        if (i == 4) {
            if (*text || number == 0 || number >= 32) return false;
            const IPv4Pool parsed = {network, 0xffffffffu >> number};
            if (!parsed.IsValid()) return false;
            pool = parsed;
            return true;
        }
        if (*text++ != (i == 3 ? '/' : '.')) return false;
        network = (network << 8) | number;
    }
    return false;
}
}
