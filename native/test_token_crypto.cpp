#include <cassert>
#include <iostream>
#include "token_crypto_cpp20.cpp"

int main() {
    using namespace rolegate;

    // RFC 7914 / NIST PBKDF2-HMAC-SHA256 test vector: password="password", salt="salt", c=1
    auto tv1 = to_hex(pbkdf2_hmac_sha256_32("password", "salt", 1));
    assert(tv1 == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
