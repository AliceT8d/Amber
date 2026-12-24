#include "crypto.h"
#include <cstring>
#include <memory>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <vector>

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
}
