#include <cstring>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <sys/stat.h>

namespace {
struct OpensslEvpKeyDeleter {
    void operator()(EVP_PKEY* pkey) const noexcept
    {
        if (pkey)
            EVP_PKEY_free(pkey);
    }
};
struct OpensslBioDeleter {
    void operator()(BIO* b) const noexcept
    {
        if (b) BIO_free(b);
    }
};
}

extern "C" {

bool gen_rsa2048_keypair_der(unsigned char* pubkey, int* pubkey_len, unsigned char* prikey, int* prikey_len)
{
    if (!prikey || !prikey_len || !pubkey || !pubkey_len)
        return false;
    auto pkey = std::unique_ptr<EVP_PKEY, OpensslEvpKeyDeleter>(EVP_RSA_gen(2048));
    if (!pkey) return false;

    int m_prikey_len = i2d_PrivateKey(pkey.get(), NULL);
    int m_pubkey_len = i2d_PublicKey(pkey.get(), NULL);
    if (m_prikey_len <= 0 || m_pubkey_len <= 0 || m_prikey_len > *prikey_len || m_pubkey_len > *pubkey_len)
        return false;

    *prikey_len = i2d_PrivateKey(pkey.get(), &prikey);
    *pubkey_len = i2d_PublicKey(pkey.get(), &pubkey);

    m_prikey_len = i2d_PrivateKey(pkey.get(), &prikey);
    if (m_prikey_len <= 0 || m_prikey_len > *prikey_len)
        return false;
    *prikey_len = m_prikey_len;

    m_pubkey_len = i2d_PublicKey(pkey.get(), &pubkey);
    if (m_pubkey_len <= 0 || m_pubkey_len > *pubkey_len)
        return false;
    *pubkey_len = m_pubkey_len;

    return true;
}

static bool rsa_key_d2p(const unsigned char* key_der, int der_len, char* key_pem, int* pem_len, bool is_pubkey)
{
    if (!key_der || der_len <= 0 || !key_pem || !pem_len || *pem_len <= 0)
        return false;

    const unsigned char* p = key_der;
    EVP_PKEY* raw = nullptr;
    if (is_pubkey)
        raw = d2i_PublicKey(EVP_PKEY_RSA, nullptr, &p, der_len);
    else
        raw = d2i_PrivateKey(EVP_PKEY_RSA, nullptr, &p, der_len);
    if (!raw) return false;

    std::unique_ptr<EVP_PKEY, OpensslEvpKeyDeleter> pkey(raw);
    if (p != key_der + der_len) return false;

    std::unique_ptr<BIO, OpensslBioDeleter> bio(BIO_new(BIO_s_mem()));
    if (!bio) return false;

    int pr = 0;
    if (is_pubkey) {
        pr = PEM_write_bio_PUBKEY(bio.get(), pkey.get());
    } else {
        pr = PEM_write_bio_PrivateKey(bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr);
    }
    if (pr != 1) {
        return false;
    }

    char* data = nullptr;
    int len = BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || !data || len + 1 > *pem_len)
        return false;

    std::memcpy(key_pem, data, len);
    key_pem[len] = '\0';
    *pem_len = len;

    return true;
}

bool rsa_pubkey_d2p(const unsigned char* pubkey_der, int der_len, char* pubkey_pem, int* pem_len)
{
    return rsa_key_d2p(pubkey_der, der_len, pubkey_pem, pem_len, true);
}

bool rsa_prikey_d2p(const unsigned char* prikey_der, int der_len, char* prikey_pem, int* pem_len)
{
    return rsa_key_d2p(prikey_der, der_len, prikey_pem, pem_len, false);
}
}
