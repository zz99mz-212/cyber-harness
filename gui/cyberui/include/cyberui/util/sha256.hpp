// cyberui - small SHA-256 implementation (FIPS 180-4) for golden hashes.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace cyberui {

struct Sha256Digest {
    std::uint8_t bytes[32] {};

    std::string hex() const;
    bool operator==(const Sha256Digest& o) const;
};

Sha256Digest sha256(const void* data, std::size_t size);
inline Sha256Digest sha256(const std::string& s) { return sha256(s.data(), s.size()); }

}  // namespace cyberui
