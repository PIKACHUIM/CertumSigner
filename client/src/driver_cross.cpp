#include "driver_cross.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

namespace cs {

namespace driver_cross_data {
extern const char *const kMicrosoftRootPem;
const std::vector<const char *> &embedded_cross_pems();
} // namespace driver_cross_data

namespace {

std::vector<X509 *> parse_cert_pems(const std::vector<std::string> &pems) {
    std::vector<X509 *> out;
    for (const auto &pem : pems) {
        if (pem.empty()) continue;
        BIO *bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
        if (!bio) continue;
        while (X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
            if (cert) out.push_back(cert);
        }
        BIO_free(bio);
    }
    return out;
}

std::vector<X509 *> parse_cert_texts(const std::vector<const char *> &pems) {
    std::vector<std::string> list;
    list.reserve(pems.size());
    for (const char *pem : pems) {
        if (pem) list.emplace_back(pem);
    }
    return parse_cert_pems(list);
}

void free_certs(std::vector<X509 *> &certs) {
    for (X509 *cert : certs) X509_free(cert);
    certs.clear();
}

std::string name_text(X509_NAME *name) {
    if (!name) return {};
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) return {};
    X509_NAME_print_ex(bio, name, 0, XN_FLAG_ONELINE);
    BUF_MEM *memory = nullptr;
    BIO_get_mem_ptr(bio, &memory);
    std::string out = memory && memory->data ? std::string(memory->data, memory->length) : std::string();
    BIO_free(bio);
    return out;
}

/** 在链里找 root 自身（subject == 交叉证书 subject）时，公钥必须一致，避免同名不同密钥误判 */
bool public_key_matches_root(const std::vector<X509 *> &chain, X509 *cross) {
    bool found_subject = false;
    for (X509 *cert : chain) {
        if (X509_NAME_cmp(X509_get_subject_name(cert), X509_get_subject_name(cross)) != 0) continue;
        found_subject = true;
        EVP_PKEY *a = X509_get0_pubkey(cert);
        EVP_PKEY *b = X509_get0_pubkey(cross);
        if (a && b && EVP_PKEY_eq(a, b) == 1) return true;
    }
    // 链里没有 root 证书时（常见：只带中间证书），无法比对公钥，按 subject 名称匹配
    return !found_subject;
}

struct Match {
    X509 *cross = nullptr;
    std::string subject;
};

Match find_match(const std::vector<X509 *> &chain, const std::vector<X509 *> &cross_certs) {
    for (X509 *cross : cross_certs) {
        X509_NAME *cross_subject = X509_get_subject_name(cross);
        for (X509 *cert : chain) {
            if (X509_NAME_cmp(cross_subject, X509_get_issuer_name(cert)) != 0) continue;
            if (!public_key_matches_root(chain, cross)) continue;
            Match match;
            match.cross = cross;
            match.subject = name_text(cross_subject);
            return match;
        }
    }
    return {};
}

std::string cross_pem(X509 *cross) {
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) return {};
    if (!PEM_write_bio_X509(bio, cross)) {
        BIO_free(bio);
        return {};
    }
    BUF_MEM *memory = nullptr;
    BIO_get_mem_ptr(bio, &memory);
    std::string out = memory && memory->data ? std::string(memory->data, memory->length) : std::string();
    BIO_free(bio);
    return out;
}

} // namespace

bool driver_cross_supported(const std::string &leaf_pem, const std::vector<std::string> &chain_pems,
                            std::string *matched_subject) {
    std::vector<std::string> all = chain_pems;
    all.insert(all.begin(), leaf_pem);
    std::vector<X509 *> chain = parse_cert_pems(all);
    std::vector<X509 *> cross_certs = parse_cert_texts(driver_cross_data::embedded_cross_pems());
    const Match match = find_match(chain, cross_certs);
    const bool ok = match.cross != nullptr;
    if (ok && matched_subject) *matched_subject = match.subject;
    free_certs(chain);
    free_certs(cross_certs);
    return ok;
}

std::vector<std::string> driver_cross_chain_pems(const std::string &leaf_pem,
                                                 const std::vector<std::string> &chain_pems) {
    std::vector<std::string> out;
    std::vector<std::string> all = chain_pems;
    all.insert(all.begin(), leaf_pem);
    std::vector<X509 *> chain = parse_cert_pems(all);
    std::vector<X509 *> cross_certs = parse_cert_texts(driver_cross_data::embedded_cross_pems());
    const Match match = find_match(chain, cross_certs);
    if (match.cross) {
        const std::string cross = cross_pem(match.cross);
        if (!cross.empty()) out.push_back(cross);
        if (driver_cross_data::kMicrosoftRootPem && *driver_cross_data::kMicrosoftRootPem) {
            out.emplace_back(driver_cross_data::kMicrosoftRootPem);
        }
    }
    free_certs(chain);
    free_certs(cross_certs);
    return out;
}

} // namespace cs
