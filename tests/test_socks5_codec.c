#include "socks5.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static void test_method_selection(void) {
    s5_config_t cfg;
    s5_config_init_defaults(&cfg);

    uint8_t m1[] = {S5_METHOD_GSSAPI, S5_METHOD_NO_AUTH};
    assert(s5_select_method(&cfg, m1, sizeof(m1)) == S5_METHOD_NO_AUTH);

    uint8_t m2[] = {S5_METHOD_USERPASS};
    assert(s5_select_method(&cfg, m2, sizeof(m2)) == S5_METHOD_NONE);

    /* Configure a user; userpass should now be preferred */
    cfg.allow_no_auth = false;
    cfg.user_count = 1;
    memcpy(cfg.users[0].user, "alice", 6);
    cfg.users[0].user_len = 5;
    memcpy(cfg.users[0].pass, "secret", 7);
    cfg.users[0].pass_len = 6;

    uint8_t m3[] = {S5_METHOD_NO_AUTH, S5_METHOD_USERPASS};
    assert(s5_select_method(&cfg, m3, sizeof(m3)) == S5_METHOD_USERPASS);

    uint8_t m4[] = {S5_METHOD_NO_AUTH};
    assert(s5_select_method(&cfg, m4, sizeof(m4)) == S5_METHOD_NONE);

    assert(s5_verify_credentials(&cfg, (const uint8_t *)"alice", 5,
                                 (const uint8_t *)"secret", 6));
    assert(!s5_verify_credentials(&cfg, (const uint8_t *)"alice", 5,
                                  (const uint8_t *)"wrong!", 6));
    assert(!s5_verify_credentials(&cfg, (const uint8_t *)"bob", 3,
                                  (const uint8_t *)"secret", 6));
}

static void test_reply_encoding(void) {
    uint8_t buf[S5_MAX_REPLY_LEN];

    /* IPv4 reply */
    s5_addr_t a4 = {0};
    a4.atyp = S5_ATYP_IPV4;
    assert(inet_pton(AF_INET, "127.0.0.1", &a4.u.v4) == 1);
    a4.port = 1080;
    int n = s5_encode_reply(S5_REP_OK, &a4, buf, sizeof(buf));
    assert(n == 10);
    assert(buf[0] == 0x05 && buf[1] == 0x00 && buf[2] == 0x00 && buf[3] == 0x01);
    assert(buf[4] == 127 && buf[5] == 0 && buf[6] == 0 && buf[7] == 1);
    assert(buf[8] == 0x04 && buf[9] == 0x38); /* 1080 */

    /* IPv6 reply */
    s5_addr_t a6 = {0};
    a6.atyp = S5_ATYP_IPV6;
    assert(inet_pton(AF_INET6, "::1", &a6.u.v6) == 1);
    a6.port = 443;
    n = s5_encode_reply(S5_REP_CONN_REFUSED, &a6, buf, sizeof(buf));
    assert(n == 22);
    assert(buf[0] == 0x05 && buf[1] == S5_REP_CONN_REFUSED && buf[3] == S5_ATYP_IPV6);
    assert(buf[19] == 1 && buf[20] == 0x01 && buf[21] == 0xBB);

    /* Domain reply */
    s5_addr_t ad = {0};
    ad.atyp = S5_ATYP_DOMAIN;
    ad.domain_len = 11;
    memcpy(ad.u.domain, "example.com", 12);
    ad.port = 80;
    n = s5_encode_reply(S5_REP_OK, &ad, buf, sizeof(buf));
    assert(n == 4 + 1 + 11 + 2);
    assert(buf[3] == S5_ATYP_DOMAIN && buf[4] == 11);
    assert(memcmp(buf + 5, "example.com", 11) == 0);
}

static void test_udp_hdr_roundtrip(void) {
    uint8_t pkt[128];
    s5_addr_t src = {0};
    src.atyp = S5_ATYP_DOMAIN;
    src.domain_len = 10;
    memcpy(src.u.domain, "dns.google", 11);
    src.port = 53;

    int enc = s5_encode_udp_hdr(&src, 0, pkt, sizeof(pkt));
    assert(enc == 4 + 1 + 10 + 2);
    const char *payload = "hi";
    memcpy(pkt + enc, payload, 2);

    s5_udp_hdr_t dec;
    size_t hdr_len = 0;
    assert(s5_decode_udp_hdr(pkt, (size_t)enc + 2, &dec, &hdr_len) == 0);
    assert(hdr_len == (size_t)enc);
    assert(dec.frag == 0);
    assert(dec.addr.atyp == S5_ATYP_DOMAIN);
    assert(dec.addr.domain_len == 10);
    assert(strcmp(dec.addr.u.domain, "dns.google") == 0);
    assert(dec.addr.port == 53);

    /* Non-zero RSV must be rejected */
    pkt[0] = 0x01;
    assert(s5_decode_udp_hdr(pkt, (size_t)enc + 2, &dec, &hdr_len) == -1);
}

static void test_sockaddr_v4mapped(void) {
    struct sockaddr_in6 s6 = {0};
    s6.sin6_family = AF_INET6;
    assert(inet_pton(AF_INET6, "::ffff:192.0.2.1", &s6.sin6_addr) == 1);
    s6.sin6_port = htons(8080);

    s5_addr_t out;
    assert(s5_sockaddr_to_addr((const struct sockaddr *)&s6, &out) == 0);
    assert(out.atyp == S5_ATYP_IPV4);
    assert(out.port == 8080);
    char formatted[64];
    s5_addr_format(&out, formatted, sizeof(formatted));
    assert(strcmp(formatted, "192.0.2.1:8080") == 0);
}

static void test_errno_mapping(void) {
    assert(s5_errno_to_rep(ECONNREFUSED) == S5_REP_CONN_REFUSED);
    assert(s5_errno_to_rep(ENETUNREACH) == S5_REP_NET_UNREACH);
    assert(s5_errno_to_rep(EHOSTUNREACH) == S5_REP_HOST_UNREACH);
    assert(s5_errno_to_rep(ETIMEDOUT) == S5_REP_TTL_EXPIRED);
    assert(s5_errno_to_rep(EACCES) == S5_REP_NOT_ALLOWED);
    assert(s5_errno_to_rep(EAFNOSUPPORT) == S5_REP_ATYP_UNSUPP);
}

int main(void) {
    test_method_selection();
    test_reply_encoding();
    test_udp_hdr_roundtrip();
    test_sockaddr_v4mapped();
    test_errno_mapping();
    printf("all socks5 codec tests passed\n");
    return 0;
}
