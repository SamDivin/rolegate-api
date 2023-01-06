#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace rolegate {

static constexpr std::array<uint32_t, 64> K256 = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32U - n)); }

std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len) {
    uint32_t h[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };

    uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    size_t padded_len = ((len + 9 + 63) / 64) * 64;
    std::vector<uint8_t> msg(padded_len, 0);
    if (len > 0) std::memcpy(msg.data(), data, len);
    msg[len] = 0x80U;
    for (int i = 0; i < 8; ++i) {
        msg[padded_len - 1 - i] = static_cast<uint8_t>((bit_len >> (i * 8)) & 0xffU);
    }

    for (size_t chunk = 0; chunk < padded_len; chunk += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            size_t j = chunk + i * 4;
            w[i] = (static_cast<uint32_t>(msg[j]) << 24) |
                   (static_cast<uint32_t>(msg[j + 1]) << 16) |
                   (static_cast<uint32_t>(msg[j + 2]) << 8) |
                   static_cast<uint32_t>(msg[j + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + K256[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        out[i * 4] = static_cast<uint8_t>((h[i] >> 24) & 0xffU);
        out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xffU);
        out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xffU);
        out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xffU);
    }
    return out;
}

std::array<uint8_t, 32> hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* msg, size_t msg_len) {
    std::array<uint8_t, 64> k_pad{};
    if (key_len > 64) {
        auto hashed = sha256(key, key_len);
        std::memcpy(k_pad.data(), hashed.data(), 32);
    } else if (key_len > 0) {
        std::memcpy(k_pad.data(), key, key_len);
    }

    std::vector<uint8_t> inner(64 + msg_len);
    std::array<uint8_t, 64 + 32> outer{};
    for (size_t i = 0; i < 64; ++i) {
        inner[i] = k_pad[i] ^ 0x36U;
        outer[i] = k_pad[i] ^ 0x5cU;
    }
    if (msg_len > 0) std::memcpy(inner.data() + 64, msg, msg_len);
    auto inner_hash = sha256(inner.data(), inner.size());
    std::memcpy(outer.data() + 64, inner_hash.data(), 32);
    return sha256(outer.data(), outer.size());
}

// Single-block 32-byte PBKDF2-HMAC-SHA256 key derivation (RFC 8018)
std::array<uint8_t, 32> pbkdf2_hmac_sha256_32(const std::string& password, const std::string& salt, uint32_t iterations) {
    std::vector<uint8_t> salt_block(salt.size() + 4);
    std::memcpy(salt_block.data(), salt.data(), salt.size());
    salt_block[salt.size()] = 0;
    salt_block[salt.size() + 1] = 0;
    salt_block[salt.size() + 2] = 0;
    salt_block[salt.size() + 3] = 1;

    auto u = hmac_sha256(
        reinterpret_cast<const uint8_t*>(password.data()), password.size(),
        salt_block.data(), salt_block.size()
    );
    auto result = u;
    for (uint32_t i = 1; i < iterations; ++i) {
        u = hmac_sha256(
            reinterpret_cast<const uint8_t*>(password.data()), password.size(),
            u.data(), u.size()
        );
        for (size_t b = 0; b < 32; ++b) {
            result[b] ^= u[b];
        }
    }
    return result;
}

std::string to_hex(const std::array<uint8_t, 32>& bytes) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : bytes) oss << std::setw(2) << static_cast<int>(b);
    return oss.str();
}

bool constant_time_hex_eq(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

} // namespace rolegate

#ifdef STANDALONE_CLI
int main() {
    using namespace rolegate;
    // Protocol over stdin (tab-delimited):
    // PBKDF2\t<password>\t<salt>\t<iterations>
    // VERIFY_PBKDF2\t<password>\t<salt>\t<iterations>\t<expectedHex>
    // SIGN_HMAC\t<secret>\t<payload>
    // VERIFY_HMAC\t<secret>\t<payload>\t<expectedHex>
    std::string line;
    if (!std::getline(std::cin, line)) return 1;

    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t tab = line.find('\t', start);
        if (tab == std::string::npos) {
            parts.push_back(line.substr(start));
            break;
        }
        parts.push_back(line.substr(start, tab - start));
        start = tab + 1;
    }

    if (parts[0] == "PBKDF2" && parts.size() >= 4) {
        uint32_t iters = static_cast<uint32_t>(std::stoul(parts[3]));
        auto dk = pbkdf2_hmac_sha256_32(parts[1], parts[2], iters);
        std::cout << "{\"derivedHex\":\"" << to_hex(dk) << "\"}\n";
        return 0;
    }
    if (parts[0] == "VERIFY_PBKDF2" && parts.size() >= 5) {
        uint32_t iters = static_cast<uint32_t>(std::stoul(parts[3]));
        auto dk = to_hex(pbkdf2_hmac_sha256_32(parts[1], parts[2], iters));
        bool ok = constant_time_hex_eq(dk, parts[4]);
        std::cout << "{\"valid\":" << (ok ? "true" : "false") << "}\n";
        return 0;
    }
    if (parts[0] == "SIGN_HMAC" && parts.size() >= 3) {
        auto mac = hmac_sha256(
            reinterpret_cast<const uint8_t*>(parts[1].data()), parts[1].size(),
            reinterpret_cast<const uint8_t*>(parts[2].data()), parts[2].size()
        );
        std::cout << "{\"signatureHex\":\"" << to_hex(mac) << "\"}\n";
        return 0;
    }
    if (parts[0] == "VERIFY_HMAC" && parts.size() >= 4) {
        auto mac = to_hex(hmac_sha256(
            reinterpret_cast<const uint8_t*>(parts[1].data()), parts[1].size(),
            reinterpret_cast<const uint8_t*>(parts[2].data()), parts[2].size()
        ));
        bool ok = constant_time_hex_eq(mac, parts[3]);
        std::cout << "{\"valid\":" << (ok ? "true" : "false") << "}\n";
        return 0;
    }
    return 1;
}
#endif
