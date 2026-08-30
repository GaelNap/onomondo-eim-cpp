// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "crypto_utils.hpp"

#include <memory>
#include <stdexcept>

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "config.hpp"
#include "db.hpp"
#include "esipa_tags.hpp"
#include "logger.hpp"

namespace eim {
namespace crypto {

namespace {

using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

X509Ptr x509_from_der(const Bytes &der)
{
    const unsigned char *p = der.data();
    X509 *cert = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    if (cert == nullptr)
        throw std::runtime_error("cannot parse DER certificate");
    return X509Ptr(cert, X509_free);
}

X509Ptr x509_from_pem_file(const std::string &path)
{
    std::string pem = read_file(path);
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    X509 *cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
    if (cert == nullptr)
        throw std::runtime_error("cannot parse PEM certificate: " + path);
    return X509Ptr(cert, X509_free);
}

// Return the curve name of the certificate public key, restricted to the two
// curves permitted by SGP.22/SGP.32. Empty string when neither matches.
std::string cert_curve_name(X509 *cert)
{
    EVP_PKEY *pkey = X509_get0_pubkey(cert);
    if (pkey == nullptr || EVP_PKEY_base_id(pkey) != EVP_PKEY_EC)
        return "";
    char name[64] = {0};
    size_t len = 0;
    if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, name, sizeof(name),
                                       &len) != 1)
        return "";
    std::string group(name);
    if (group == "prime256v1" || group == "P-256")
        return "prime256v1";
    if (group == "brainpoolP256r1")
        return "brainpoolP256r1";
    return "";
}

// Extract the raw public key point (uncompressed, 65 bytes) from the
// certificate.
Bytes cert_pubkey_point(X509 *cert)
{
    X509_PUBKEY *pubkey = X509_get_X509_PUBKEY(cert);
    const unsigned char *pk = nullptr;
    int pklen = 0;
    X509_ALGOR *alg = nullptr;
    if (X509_PUBKEY_get0_param(nullptr, &pk, &pklen, &alg, pubkey) != 1)
        throw std::runtime_error("cannot extract public key point");
    return Bytes(pk, pk + pklen);
}

// Build an EVP_PKEY from a raw EC point and a named curve.
PkeyPtr pubkey_from_point(const Bytes &point, const std::string &curve)
{
    std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> bld(OSSL_PARAM_BLD_new(),
                                                                        OSSL_PARAM_BLD_free);
    OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, curve.c_str(), 0);
    OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(),
                                     point.size());
    std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> params(
        OSSL_PARAM_BLD_to_param(bld.get()), OSSL_PARAM_free);

    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY *pkey = nullptr;
    if (EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &pkey, EVP_PKEY_PUBLIC_KEY, params.get()) != 1)
        throw std::runtime_error("cannot build EC public key");
    return PkeyPtr(pkey, EVP_PKEY_free);
}

bool digest_verify(EVP_PKEY *pkey, const Bytes &message, const Bytes &der_signature)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey) != 1)
        return false;
    return EVP_DigestVerify(ctx.get(), der_signature.data(), der_signature.size(), message.data(),
                            message.size()) == 1;
}

// Verify that "subject" was signed with the public key of "issuer".
bool verify_cert(X509 *issuer, X509 *subject)
{
    EVP_PKEY *pkey = X509_get0_pubkey(issuer);
    if (pkey == nullptr)
        return false;
    if (X509_verify(subject, pkey) == 1)
        return true;
    LOG_ERROR("Certificate verification failed");
    return false;
}

// Find the configured root CI certificate that issued the EUM certificate.
std::optional<X509Ptr> get_root_cert(X509 *eum_cert)
{
    for (const std::string &path : config().root_ci_certs) {
        try {
            X509Ptr root = x509_from_pem_file(path);
            if (X509_NAME_cmp(X509_get_issuer_name(eum_cert),
                              X509_get_subject_name(root.get())) == 0)
                return root;
        } catch (const std::exception &e) {
            LOG_ERROR("cannot load root CI certificate ", path, ": ", e.what());
        }
    }
    LOG_ERROR("Certificate verification failed, no root certificate found");
    return std::nullopt;
}

// Verify the certificate chain root CI -> EUM -> eUICC.
//
// TODO: The certificate chain validation done here only performs a basic
// signature validation. A spec compliant certificate chain verification
// should also include expiration dates, CRLs, the EID scope of the EUM
// certificate and the key usage/basic constraint extensions (see the
// corresponding remark in the original crypto_utils.erl).
bool verify_euicc_cert(X509 *eum_cert, X509 *euicc_cert)
{
    std::optional<X509Ptr> root = get_root_cert(eum_cert);
    if (!root)
        return false;
    if (!verify_cert(root->get(), eum_cert))
        return false;
    return verify_cert(eum_cert, euicc_cert);
}

bool verify_signature(const Bytes &message, const Bytes &plain_signature,
                      const std::string &eid_hex)
{
    Bytes der_signature = plain_to_der(plain_signature);

    std::optional<db::Json> pubkey_hex = db::euicc_param_get(eid_hex, "signPubKey");
    std::optional<db::Json> sign_algo = db::euicc_param_get(eid_hex, "signAlgo");
    if (!pubkey_hex || !sign_algo || !pubkey_hex->is_string() || !sign_algo->is_string())
        return false;

    std::string curve = sign_algo->get<std::string>();
    if (curve != "prime256v1" && curve != "brainpoolP256r1") {
        LOG_ERROR("invalid SignAlgo configured for eID: ", eid_hex);
        return false;
    }

    try {
        Bytes point = hex_to_binary(pubkey_hex->get<std::string>());
        PkeyPtr pkey = pubkey_from_point(point, curve);
        if (digest_verify(pkey.get(), message, der_signature))
            return true;
    } catch (const std::exception &e) {
        LOG_ERROR("Signature verification failed for eID ", eid_hex, ": ", e.what());
        return false;
    }
    LOG_ERROR("Signature verification failed for eID ", eid_hex,
              ", Signature=", binary_to_hex(plain_signature), ", Message=", binary_to_hex(message));
    return false;
}

} // namespace

Bytes der_to_plain(const Bytes &der_signature)
{
    const unsigned char *p = der_signature.data();
    std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> sig(
        d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der_signature.size())), ECDSA_SIG_free);
    if (!sig)
        throw std::runtime_error("cannot parse DER signature");
    const BIGNUM *r = nullptr;
    const BIGNUM *s = nullptr;
    ECDSA_SIG_get0(sig.get(), &r, &s);
    Bytes out(64, 0);
    if (BN_bn2binpad(r, out.data(), 32) != 32 || BN_bn2binpad(s, out.data() + 32, 32) != 32)
        throw std::runtime_error("cannot convert signature to plain format");
    return out;
}

Bytes plain_to_der(const Bytes &plain_signature)
{
    if (plain_signature.size() != 64)
        throw std::runtime_error("plain signature must be 64 bytes");
    std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> sig(ECDSA_SIG_new(), ECDSA_SIG_free);
    BIGNUM *r = BN_bin2bn(plain_signature.data(), 32, nullptr);
    BIGNUM *s = BN_bin2bn(plain_signature.data() + 32, 32, nullptr);
    if (r == nullptr || s == nullptr || ECDSA_SIG_set0(sig.get(), r, s) != 1) {
        BN_free(r);
        BN_free(s);
        throw std::runtime_error("cannot build DER signature");
    }
    int len = i2d_ECDSA_SIG(sig.get(), nullptr);
    Bytes out(static_cast<size_t>(len));
    unsigned char *p = out.data();
    i2d_ECDSA_SIG(sig.get(), &p);
    return out;
}

Bytes enc_association_token(long association_token)
{
    return Tlv::make_integer(tag::CTX_4, association_token).encode();
}

Bytes sign_euiccPackageSigned(const Bytes &euicc_package_signed_der, const std::string &eid_hex)
{
    // Read the associationToken; the signature applies to the concatenation
    // of the encoded EuiccPackageSigned and the associationToken IE.
    std::optional<db::Json> token = db::euicc_param_get(eid_hex, "associationToken");
    if (!token || !token->is_number_integer())
        throw std::runtime_error("cannot read associationToken for eID " + eid_hex);

    Bytes message = euicc_package_signed_der;
    Bytes token_tlv = enc_association_token(token->get<long>());
    message.insert(message.end(), token_tlv.begin(), token_tlv.end());

    // Load the eIM private key
    std::string pem = read_file(config().eim_key);
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    PkeyPtr pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    if (!pkey)
        throw std::runtime_error("cannot load eIM private key: " + config().eim_key);

    // Sign the message. SHA-256 is used as signature digest, see also GSMA
    // SGP.22, section 2.6.5.
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) != 1)
        throw std::runtime_error("EVP_DigestSignInit failed");
    size_t siglen = 0;
    if (EVP_DigestSign(ctx.get(), nullptr, &siglen, message.data(), message.size()) != 1)
        throw std::runtime_error("EVP_DigestSign failed");
    Bytes der_sig(siglen);
    if (EVP_DigestSign(ctx.get(), der_sig.data(), &siglen, message.data(), message.size()) != 1)
        throw std::runtime_error("EVP_DigestSign failed");
    der_sig.resize(siglen);

    return der_to_plain(der_sig);
}

bool verify_euiccPackageResultSigned(const Tlv &euicc_package_result_alt,
                                     const std::string &eid_hex)
{
    std::optional<db::Json> consumer = db::euicc_param_get(eid_hex, "consumerEuicc");
    if (consumer && consumer->is_boolean() && consumer->get<bool>()) {
        LOG_INFO("omitting signature check for euiccPackageResultSigned from eID ", eid_hex,
                 " (consumer eUICC)");
        return true;
    }

    std::optional<db::Json> token = db::euicc_param_get(eid_hex, "associationToken");
    if (!token || !token->is_number_integer())
        return false;

    // "euiccSignEPR/euiccSignEPE SHALL apply on the concatenated data objects
    // euiccPackageResultDataSigned/euiccPackageErrorDataSigned and
    // eimSignature." (see also GSMA SGP.32, section 2.11.2.1)
    if (euicc_package_result_alt.tag == tag::CTX_C0 /* euiccPackageResultSigned */ ||
        euicc_package_result_alt.tag == tag::CTX_C1 /* euiccPackageErrorSigned */) {
        std::optional<Tlv> data = euicc_package_result_alt.find(tag::SEQUENCE);
        std::optional<Tlv> sign = euicc_package_result_alt.find(tag::APP_SIGNATURE);
        if (!data || !sign)
            return false;
        // The eUICC signed the bytes it sent - verify over the received
        // encoding, not a DER re-encode (a legal-BER-but-not-DER length
        // would otherwise fail as an invalid signature).
        Bytes message = data->raw_encoding();
        Bytes token_tlv = enc_association_token(token->get<long>());
        message.insert(message.end(), token_tlv.begin(), token_tlv.end());
        return verify_signature(message, sign->value, eid_hex);
    }
    if (euicc_package_result_alt.tag == tag::CTX_C2 /* euiccPackageErrorUnsigned */) {
        // This result has no signature
        return true;
    }
    return false;
}

bool store_euicc_pubkey(const Bytes &eum_cert_der, const Bytes &euicc_cert_der,
                        const std::string &eid_hex)
{
    std::optional<db::Json> stored = db::euicc_param_get(eid_hex, "signPubKey");
    if (!stored)
        return false;
    if (stored->is_string() && !stored->get<std::string>().empty()) {
        // There is already a public key stored for this eUICC
        return true;
    }

    try {
        X509Ptr eum_cert = x509_from_der(eum_cert_der);
        X509Ptr euicc_cert = x509_from_der(euicc_cert_der);
        if (!verify_euicc_cert(eum_cert.get(), euicc_cert.get()))
            return false;
        std::string curve = cert_curve_name(euicc_cert.get());
        if (curve.empty()) {
            LOG_ERROR("eUICC certificate with unsupported curve, eID=", eid_hex);
            return false;
        }
        Bytes point = cert_pubkey_point(euicc_cert.get());
        if (!db::euicc_param_set(eid_hex, "signPubKey", binary_to_hex(point)))
            return false;
        return db::euicc_param_set(eid_hex, "signAlgo", curve);
    } catch (const std::exception &e) {
        LOG_ERROR("cannot store eUICC public key, eID=", eid_hex, ": ", e.what());
        return false;
    }
}

Bytes spki_from_pem_cert_file(const std::string &path)
{
    X509Ptr cert = x509_from_pem_file(path);
    if (cert_curve_name(cert.get()).empty())
        throw std::runtime_error(
            "Incorrect eIM certificate, only BrainpoolP256r1 or Prime256v1 may be used!");
    X509_PUBKEY *pubkey = X509_get_X509_PUBKEY(cert.get());
    int len = i2d_X509_PUBKEY(pubkey, nullptr);
    if (len <= 0)
        throw std::runtime_error("cannot encode SubjectPublicKeyInfo");
    Bytes out(static_cast<size_t>(len));
    unsigned char *p = out.data();
    i2d_X509_PUBKEY(pubkey, &p);
    return out;
}

} // namespace crypto
} // namespace eim
