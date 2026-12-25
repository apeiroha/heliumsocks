#ifndef UI_SOCKS5_PROTO_H
#define UI_SOCKS5_PROTO_H

#include "config.h"

#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

/* RFC 1928 constants */
enum {
    S5_VERSION           = 0x05,
    S5_AUTH_VERSION      = 0x01, /* RFC 1929 */

    /* Auth methods */
    S5_METHOD_NO_AUTH    = 0x00,
    S5_METHOD_GSSAPI     = 0x01,
    S5_METHOD_USERPASS   = 0x02,
    S5_METHOD_NONE       = 0xFF,

    /* Commands */
    S5_CMD_CONNECT       = 0x01,
    S5_CMD_BIND          = 0x02,
    S5_CMD_UDP_ASSOCIATE = 0x03,

    /* Address types */
    S5_ATYP_IPV4         = 0x01,
    S5_ATYP_DOMAIN       = 0x03,
    S5_ATYP_IPV6         = 0x04,

    /* Replies (RFC 1928 Section 6) */
    S5_REP_OK            = 0x00,
    S5_REP_GENERAL_FAIL  = 0x01,
    S5_REP_NOT_ALLOWED   = 0x02,
    S5_REP_NET_UNREACH   = 0x03,
    S5_REP_HOST_UNREACH  = 0x04,
    S5_REP_CONN_REFUSED  = 0x05,
    S5_REP_TTL_EXPIRED   = 0x06,
    S5_REP_CMD_UNSUPP    = 0x07,
    S5_REP_ATYP_UNSUPP   = 0x08,

    /* Maximum encoded SOCKS5 address header: VER(1)+CMD/REP(1)+RSV(1)+ATYP(1)+LEN(1)+DOMAIN(255)+PORT(2) */
    S5_MAX_REPLY_LEN     = 4 + 1 + 255 + 2,
    S5_MAX_UDP_HDR_LEN   = 4 + 1 + 255 + 2,
};

typedef struct {
    uint8_t  atyp;
    uint8_t  domain_len;
    union {
        struct in_addr  v4;
        struct in6_addr v6;
        char            domain[256]; /* NUL-terminated */
    } u;
    uint16_t port; /* Host byte order */
} s5_addr_t;

typedef struct {
    uint8_t   cmd;
    s5_addr_t dst;
} s5_request_t;

typedef struct {
    uint8_t   frag;
    s5_addr_t addr;
} s5_udp_hdr_t;

/* Pure codec functions (unit-testable without io_uring) */
S5_NODISCARD uint8_t s5_select_method(const s5_config_t *cfg,
                                      const uint8_t *methods, size_t nmethods);
S5_NODISCARD bool    s5_verify_credentials(const s5_config_t *cfg,
                                           const uint8_t *user, uint8_t ulen,
                                           const uint8_t *pass, uint8_t plen);
S5_NODISCARD uint8_t s5_errno_to_rep(int err);

/* Address conversion */
int  s5_sockaddr_to_addr(const struct sockaddr *sa, s5_addr_t *out);
void s5_addr_to_zero(s5_addr_t *out, int family);
void s5_addr_format(const s5_addr_t *addr, char *buf, size_t buflen);

/* Encode SOCKS5 TCP reply into buf (must be >= S5_MAX_REPLY_LEN). Returns encoded length or -1. */
S5_NODISCARD int s5_encode_reply(uint8_t rep, const s5_addr_t *bnd,
                                 uint8_t *buf, size_t buflen);

/* Decode / encode SOCKS5 UDP datagram header (RFC 1928 Section 7). */
S5_NODISCARD int s5_decode_udp_hdr(const uint8_t *pkt, size_t pkt_len,
                                   s5_udp_hdr_t *out, size_t *hdr_len_out);
S5_NODISCARD int s5_encode_udp_hdr(const s5_addr_t *src, uint8_t frag,
                                   uint8_t *buf, size_t buflen);

#ifndef UI_SOCKS5_STANDALONE_CODEC
/* Async I/O helpers backed by apeiroha/ui io_uring runtime */
S5_NODISCARD static inline int s5_io_err(ssize_t r) {
    return (r == -1) ? errno : (int)(-r);
}

S5_NODISCARD int s5_read_exact(int fd, void *buf, size_t len);
S5_NODISCARD int s5_write_all(int fd, const void *buf, size_t len);

/* Full control-plane handshake helpers */
S5_NODISCARD int s5_handshake_auth(int fd, const s5_config_t *cfg);
S5_NODISCARD int s5_read_request(int fd, s5_request_t *req, uint8_t *err_rep);
S5_NODISCARD int s5_send_reply(int fd, uint8_t rep, const s5_addr_t *bnd);
#endif

#endif /* UI_SOCKS5_PROTO_H */
