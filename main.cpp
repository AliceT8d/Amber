#include "rsa.h"
#include <iostream>
#include <vector>

int main()
{
    int prikey_len = 4096;
    int pubkey_len = 4096;
    std::vector<unsigned char> prikey(prikey_len);
    std::vector<unsigned char> pubkey(pubkey_len);

    if (!gen_rsa2048_keypair_der(pubkey.data(), &pubkey_len,
                                 prikey.data(), &prikey_len)) {
        std::cerr << "gen_rsa2048_keypair failed" << std::endl;
        return 1;
    }

    char pub_pem[4096] = { 0 };
    char pri_pem[4096] = { 0 };
    int pub_pem_len = sizeof(pub_pem);
    int pri_pem_len = sizeof(pri_pem);

    if (!rsa_pubkey_d2p(pubkey.data(), pubkey_len, pub_pem, &pub_pem_len)) {
        std::cerr << "rsa_pubkey_d2p failed" << std::endl;
        return 1;
    }
    if (!rsa_prikey_d2p(prikey.data(), prikey_len, pri_pem, &pri_pem_len)) {
        std::cerr << "rsa_prikey_d2p failed" << std::endl;
        return 1;
    }

    std::cout << pub_pem << std::endl;
    std::cout << pri_pem << std::endl;

    return 0;
}
