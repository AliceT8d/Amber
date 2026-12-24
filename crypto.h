#ifndef AMBER_CRYPTO_H
#define AMBER_CRYPTO_H

extern "C" {
bool generate_random_bytes(unsigned char* bytes, int len);
bool derive_bytes_hkdf(unsigned char* buffer, int byte_len, int target_len);
bool rsa2048_pubkey_encrypt_32bytes(const unsigned char* pubkey_der, int pubkey_len, unsigned char* bytes);
bool rsa2048_prikey_decrypt_256bytes(const unsigned char* prikey_der, int prikey_len, unsigned char* bytes);
}

#endif // AMBER_CRYPTO_H
