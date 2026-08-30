// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// ESipa TLS server tests (SGP.32 sections 2.6.3.2 and 2.6.5): ECDSA
// certificate selection via SNI, case-insensitive name matching, the
// strict-SNI fatal unrecognized_name(112) alert, the TLS 1.2 version floor
// and the mandated cipher suite pinning. Uses a raw OpenSSL client so the
// SNI value and offered versions/ciphers are fully controlled.

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <string>
#include <thread>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "config.hpp"
#include "esipa_server.hpp"
#include "logger.hpp"

#include "test_common.hpp"

using namespace eim;

namespace {

struct HandshakeResult {
    bool ok = false;
    int alert = 0;              // last fatal alert received (0 if none)
    std::string version;        // negotiated protocol version
    std::string cipher;         // negotiated cipher
    std::string peer_san_dns;   // first SAN dNSName of the presented cert
};

int last_alert = 0;

void info_callback(const SSL *, int where, int ret)
{
    if ((where & SSL_CB_READ_ALERT) && (ret & 0xff))
        last_alert = ret & 0xff;
}

// Connect to 127.0.0.1:port and run a TLS handshake with the given SNI
// value (empty = no server_name extension) and optional version/cipher
// restrictions. Returns the handshake outcome.
HandshakeResult tls_handshake(int port, const std::string &sni, int max_version = 0,
                              const char *ciphers12 = nullptr)
{
    HandshakeResult result;
    last_alert = 0;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        return result;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    SSL_CTX_set_info_callback(ctx, info_callback);
    if (max_version)
        SSL_CTX_set_max_proto_version(ctx, max_version);
    if (ciphers12)
        SSL_CTX_set_cipher_list(ctx, ciphers12);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
        close(fd);
        SSL_CTX_free(ctx);
        return result;
    }

    SSL *ssl = SSL_new(ctx);
    if (!sni.empty())
        SSL_set_tlsext_host_name(ssl, sni.c_str());
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) == 1) {
        result.ok = true;
        result.version = SSL_get_version(ssl);
        result.cipher = SSL_get_cipher_name(ssl);
        if (X509 *peer = SSL_get_peer_certificate(ssl)) {
            auto *names = static_cast<GENERAL_NAMES *>(
                X509_get_ext_d2i(peer, NID_subject_alt_name, nullptr, nullptr));
            if (names) {
                for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
                    GENERAL_NAME *gn = sk_GENERAL_NAME_value(names, i);
                    if (gn->type == GEN_DNS) {
                        const unsigned char *data = ASN1_STRING_get0_data(gn->d.dNSName);
                        result.peer_san_dns.assign(reinterpret_cast<const char *>(data),
                                                   ASN1_STRING_length(gn->d.dNSName));
                        break;
                    }
                }
                GENERAL_NAMES_free(names);
            }
            X509_free(peer);
        }
        SSL_shutdown(ssl);
    }
    result.alert = last_alert;
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return result;
}

// Runs one esipa::Server on an ephemeral port for the given config.
class ServerFixture {
public:
    explicit ServerFixture(const Config &cfg)
    {
        set_config(cfg);
        server_ = std::make_unique<esipa::Server>();
        port_ = server_->bind();
        thread_ = std::thread([this] { server_->listen_after_bind(); });
        // Give the accept loop a moment to start.
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ~ServerFixture()
    {
        server_->stop();
        thread_.join();
    }
    int port() const { return port_; }

private:
    std::unique_ptr<esipa::Server> server_;
    std::thread thread_;
    int port_ = -1;
};

Config tls_test_config()
{
    Config cfg;
    cfg.esipa_ip = "127.0.0.1";
    cfg.esipa_port = 0;
    cfg.esipa_ssl_disable = false;
    cfg.esipa_ssl_cert = "config/demo_eim_tls.crt";
    cfg.esipa_ssl_key = "config/demo_eim_tls.key";
    cfg.esipa_ssl_chain = "config/demo_eim_tls_chain.crt";
    cfg.eim_fqdn = "eim.local.des.com";
    cfg.db_path = ":memory:";
    cfg.log_level = "error";
    return cfg;
}

void test_default_handshake_and_pinning()
{
    ServerFixture server(tls_test_config());

    // Matching SNI: handshake succeeds, ECDSA-GCM cipher, TLS >= 1.2, and
    // the certificate carries the expected SAN dNSName.
    auto r = tls_handshake(server.port(), "eim.local.des.com");
    CHECK(r.ok);
    CHECK_EQ(r.peer_san_dns, std::string("eim.local.des.com"));
    CHECK(r.version == "TLSv1.2" || r.version == "TLSv1.3");
    CHECK(r.cipher.find("AES") != std::string::npos);

    // Case-insensitive match (SGP.22 v2.7 section 6.2 NOTE).
    r = tls_handshake(server.port(), "EIM.Local.DES.com");
    CHECK(r.ok);

    // Absent server_name: the default-domain certificate is served.
    r = tls_handshake(server.port(), "");
    CHECK(r.ok);
    CHECK_EQ(r.peer_san_dns, std::string("eim.local.des.com"));

    // Unknown name with strict SNI off (default): served, not rejected.
    r = tls_handshake(server.port(), "other.example.com");
    CHECK(r.ok);

    // A client offering ONLY the two mandated TLS 1.2 ECDHE-ECDSA suites
    // (what a conformant IPA offers) must complete the handshake - this is
    // exactly what an RSA server certificate would fail.
    r = tls_handshake(server.port(), "eim.local.des.com", TLS1_2_VERSION,
                      "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384");
    CHECK(r.ok);
    CHECK_EQ(r.version, std::string("TLSv1.2"));
    CHECK(r.cipher == "ECDHE-ECDSA-AES128-GCM-SHA256" ||
          r.cipher == "ECDHE-ECDSA-AES256-GCM-SHA384");

    // TLS 1.2 floor: a TLS 1.1 client must be rejected.
    r = tls_handshake(server.port(), "eim.local.des.com", TLS1_1_VERSION);
    CHECK(!r.ok);
}

void test_strict_sni()
{
    Config cfg = tls_test_config();
    cfg.esipa_ssl_strict_sni = true;
    ServerFixture server(cfg);

    // Known name still fine.
    auto r = tls_handshake(server.port(), "eim.local.des.com");
    CHECK(r.ok);

    // Unknown name: fatal unrecognized_name(112) alert per SGP.32 2.6.5.
    r = tls_handshake(server.port(), "unknown.example.com");
    CHECK(!r.ok);
    CHECK_EQ(r.alert, 112);

    // Absent server_name stays served (default-domain rule).
    r = tls_handshake(server.port(), "");
    CHECK(r.ok);
}

void test_sni_extra_certificate()
{
    // A second name backed by its own certificate: the sample eIM signing
    // cert is EC as well, so it can serve as the alternate identity.
    Config cfg = tls_test_config();
    Config::SniCert extra;
    extra.name = "Alt.Example.Com"; // mixed case on purpose
    extra.cert = "config/sample_eim_cert_nist.crt";
    extra.key = "config/sample_eim_cert_nist.key";
    cfg.esipa_sni_certs.push_back(extra);
    ServerFixture server(cfg);

    // The alternate name gets the alternate certificate (which has no SAN).
    auto r = tls_handshake(server.port(), "alt.example.com");
    CHECK(r.ok);
    CHECK_EQ(r.peer_san_dns, std::string(""));

    // The default name still gets the default certificate.
    r = tls_handshake(server.port(), "eim.local.des.com");
    CHECK(r.ok);
    CHECK_EQ(r.peer_san_dns, std::string("eim.local.des.com"));
}

} // namespace

int main()
{
    logger::set_level(LogLevel::Error);
    test_default_handshake_and_pinning();
    test_strict_sni();
    test_sni_extra_certificate();
    return test_result("test_tls");
}
