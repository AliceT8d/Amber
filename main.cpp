#include "crypto.h"
#include "rsa.h"
#include <cstring>
#include <iostream>
#include <vector>

int main()
{
    std::vector<unsigned char> key1(256), key2(256);
    generate_random_bytes(key1.data(), 32);
    std::memcpy(key2.data(), key1.data(), 32);

    int pubkey_len, prikey_len;
    std::vector<unsigned char> pubkey(4096), prikey(4096);
    gen_rsa2048_keypair_der(pubkey.data(), &pubkey_len, prikey.data(), &prikey_len);

    rsa2048_pubkey_encrypt_32bytes(pubkey.data(), pubkey_len, key2.data());
    std::cout << "encrypted, expect not 0: " << std::memcmp(key1.data(), key2.data(), 32) << std::endl;
    rsa2048_prikey_decrypt_256bytes(prikey.data(), prikey_len, key2.data());
    std::cout << "decrypted, expect 0: " << std::memcmp(key1.data(), key2.data(), 32) << std::endl;

    return 0;
}
