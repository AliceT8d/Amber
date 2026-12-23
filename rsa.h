#ifndef AMBER_RSA_H
#define AMBER_RSA_H

extern "C" {
bool gen_rsa2048_keypair_der(unsigned char* pubkey, int* pubkey_len, unsigned char* prikey, int* prikey_len);
bool rsa_pubkey_d2p(const unsigned char* pubkey_der, int der_len, char* pubkey_pem, int* pem_len);
bool rsa_prikey_d2p(const unsigned char* prikey_der, int der_len, char* prikey_pem, int* pem_len);
}

#endif // AMBER_RSA_H
