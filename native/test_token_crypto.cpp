#include <cassert>
#include <iostream>
#include "token_crypto_cpp20.cpp"

int main() {
    using namespace rolegate;

    // RFC 7914 / NIST PBKDF2-HMAC-SHA256 test vector: password="password", salt="salt", c=1
    auto tv1 = to_hex(pbkdf2_hmac_sha256_32("password", "salt", 1));
    assert(tv1 == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");

    // c=2 vector
    auto tv2 = to_hex(pbkdf2_hmac_sha256_32("password", "salt", 2));
    assert(tv2 == "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");

    assert(constant_time_hex_eq(tv2, tv2));
    assert(!constant_time_hex_eq(tv1, tv2));

    std::cout << "[C++20 RoleGate Crypto] PASS: RFC PBKDF2-HMAC-SHA256 vectors & constant-time comparison verified.\n";
    return 0;
}
