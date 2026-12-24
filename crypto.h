#ifndef AMBER_CRYPTO_H
#define AMBER_CRYPTO_H

extern "C" {
bool generate_random_bytes(unsigned char* bytes, int len);
bool derive_bytes_hkdf(unsigned char* buffer, int byte_len, int target_len);
}

#endif // AMBER_CRYPTO_H
