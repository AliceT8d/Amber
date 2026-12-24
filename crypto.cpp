#include "crypto.h"
#include <cstring>
#include <memory>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <vector>

#define CHECK(condition)  \
    do {                  \
        if (!(condition)) \
            return false; \
    } while (false)

namespace {
struct OpensslEvpKdfDeleter {
    void operator()(EVP_KDF* kdf) const noexcept
    {
        if (kdf) {
            EVP_KDF_free(kdf);
        }
    }
};

struct OpensslEvpKdfCtxDeleter {
    void operator()(EVP_KDF_CTX* ctx) const noexcept
    {
        if (ctx) {
            EVP_KDF_CTX_free(ctx);
        }
    }
};

struct OpensslEvpKeyDeleter {
    void operator()(EVP_PKEY* pkey) const noexcept
    {
        if (pkey)
            EVP_PKEY_free(pkey);
    }
};

struct OpensslEvpKeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* ctx) const noexcept
    {
        if (ctx)
            EVP_PKEY_CTX_free(ctx);
    }
};
}

extern "C" {
bool generate_random_bytes(unsigned char* bytes, int len)
{
    if (!bytes || !len)
        return false;
    return RAND_bytes(bytes, len) == 1;
}

bool derive_bytes_hkdf(unsigned char* buffer, int byte_len, int target_len)
{
    if (!buffer || byte_len <= 0 || target_len <= 0 || byte_len >= target_len || target_len > 4096)
        return false;
    auto kdf = std::unique_ptr<EVP_KDF, OpensslEvpKdfDeleter>(EVP_KDF_fetch(NULL, "HKDF", NULL));
    if (!kdf) return false;

    auto ctx = std::unique_ptr<EVP_KDF_CTX, OpensslEvpKdfCtxDeleter>(EVP_KDF_CTX_new(kdf.get()));
    if (!ctx) return false;

    std::vector<unsigned char> m_bytes(byte_len);
    std::memcpy(m_bytes.data(), buffer, byte_len);

    std::vector<unsigned char> out(target_len);

    const OSSL_PARAM params[3] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, const_cast<char*>("SHA256"), 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, m_bytes.data(), byte_len),
        OSSL_PARAM_construct_end()
    };

    if (EVP_KDF_derive(ctx.get(), out.data(),
                       target_len, params)
        != 1)
        return false;

    std::memcpy(buffer, out.data(), target_len);
    return true;
}

bool rsa2048_pubkey_encrypt_32bytes(const unsigned char* pubkey_der, int pubkey_len, unsigned char* bytes)
{
    if (!pubkey_der || pubkey_len <= 0 || !bytes) {
        return false;
    }
    std::vector<unsigned char> out(256);
    unsigned long long out_len = 0;

    const unsigned char* p = pubkey_der;
    auto pkey = std::unique_ptr<EVP_PKEY, OpensslEvpKeyDeleter>(
        d2i_PublicKey(EVP_PKEY_RSA, nullptr, &p, pubkey_len));
    if (p != pubkey_der + pubkey_len) return false;

    auto ctx = std::unique_ptr<EVP_PKEY_CTX, OpensslEvpKeyCtxDeleter>(EVP_PKEY_CTX_new(pkey.get(), nullptr));
    if (EVP_PKEY_encrypt_init(ctx.get()) != 1) return false;

    CHECK(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) > 0);
    CHECK(EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), EVP_sha256()) > 0);
    CHECK(EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), EVP_sha256()) > 0);
    CHECK(EVP_PKEY_encrypt(ctx.get(), nullptr, &out_len, bytes, 32) == 1);
    CHECK(out_len == 256);
    CHECK(EVP_PKEY_encrypt(ctx.get(), out.data(), &out_len, bytes, 32) == 1);
    CHECK(out_len == 256);
    std::memcpy(bytes, out.data(), out_len);
    return true;
}

bool rsa2048_prikey_decrypt_256bytes(const unsigned char* prikey_der, int prikey_len, unsigned char* bytes)
{
    if (!prikey_der || prikey_len <= 0 || !bytes) {
        return false;
    }
    std::vector<unsigned char> out(256);
    unsigned long long out_len = 0;

    const unsigned char* p = prikey_der;
    auto pkey = std::unique_ptr<EVP_PKEY, OpensslEvpKeyDeleter>(
        d2i_PrivateKey(EVP_PKEY_RSA, nullptr, &p, prikey_len));
    if (p != prikey_der + prikey_len) return false;

    auto ctx = std::unique_ptr<EVP_PKEY_CTX, OpensslEvpKeyCtxDeleter>(EVP_PKEY_CTX_new(pkey.get(), nullptr));
    if (EVP_PKEY_decrypt_init(ctx.get()) != 1) return false;

    CHECK(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) > 0);
    CHECK(EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), EVP_sha256()) > 0);
    CHECK(EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), EVP_sha256()) > 0);
    CHECK(EVP_PKEY_decrypt(ctx.get(), nullptr, &out_len, bytes, 256) == 1);
    CHECK(out_len == 256);
    CHECK(EVP_PKEY_decrypt(ctx.get(), out.data(), &out_len, bytes, 256) == 1);
    CHECK(out_len == 32);
    std::memcpy(bytes, out.data(), out_len);
    std::memset(bytes + 32, 0, 256 - 32);
    return true;
}
}
