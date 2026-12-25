#include "socks5.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#ifndef UI_SOCKS5_STANDALONE_CODEC
#include "ui.h"
#endif

static bool const_time_eq(const uint8_t *a, size_t alen,
                          const uint8_t *b, size_t blen) {
    size_t max_len = (alen > blen) ? alen : blen;
    uint8_t diff = (uint8_t)(alen != blen);
    for (size_t i = 0; i < max_len; i++) {
        uint8_t ca = (i < alen) ? a[i] : 0;
        uint8_t cb = (i < blen) ? b[i] : 0;
        diff |= (uint8_t)(ca ^ cb);
    }
    return diff == 0;
}

uint8_t s5_select_method(const s5_config_t *cfg,
                         const uint8_t *methods, size_t nmethods) {
    bool client_has_no_auth   = false;
    bool client_has_userpass  = false;

    for (size_t i = 0; i < nmethods; i++) {
        if (methods[i] == S5_METHOD_NO_AUTH)   client_has_no_auth  = true;
        if (methods[i] == S5_METHOD_USERPASS)  client_has_userpass = true;
    }

    /* Prefer username/password auth when accounts are configured */
    if (cfg->user_count > 0 && client_has_userpass) {
        return S5_METHOD_USERPASS;
    }
    if (cfg->allow_no_auth && client_has_no_auth) {
        return S5_METHOD_NO_AUTH;
    }
    return S5_METHOD_NONE;
}

bool s5_verify_credentials(const s5_config_t *cfg,
                           const uint8_t *user, uint8_t ulen,
                           const uint8_t *pass, uint8_t plen) {
    bool matched = false;
    for (size_t i = 0; i < cfg->user_count; i++) {
        const s5_user_t *u = &cfg->users[i];
        bool u_ok = const_time_eq(user, ulen, (const uint8_t *)u->user, u->user_len);
        bool p_ok = const_time_eq(pass, plen, (const uint8_t *)u->pass, u->pass_len);
        matched |= (u_ok & p_ok);
    }
    return matched;
}

uint8_t s5_errno_to_rep(int err) {
    switch (err) {
    case 0:            return S5_REP_OK;
    case EACCES:
    case EPERM:        return S5_REP_NOT_ALLOWED;
    case ENETUNREACH:
    case ENETDOWN:     return S5_REP_NET_UNREACH;
    case EHOSTUNREACH:
    case EHOSTDOWN:
    case EADDRNOTAVAIL:return S5_REP_HOST_UNREACH;
    case ECONNREFUSED:
    case ECONNRESET:   return S5_REP_CONN_REFUSED;
    case ETIMEDOUT:    return S5_REP_TTL_EXPIRED;
    case EAFNOSUPPORT:
    case EPROTONOSUPPORT: return S5_REP_ATYP_UNSUPP;
    default:           return S5_REP_GENERAL_FAIL;
    }
}

int s5_sockaddr_to_addr(const struct sockaddr *sa, s5_addr_t *out) {
    if (!sa || !out) return -1;
    memset(out, 0, sizeof(*out));
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        out->atyp = S5_ATYP_IPV4;
        out->u.v4 = sin->sin_addr;
        out->port = ntohs(sin->sin_port);
        return 0;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        /* Unwrap IPv4-mapped IPv6 address (::ffff:a.b.c.d) for compact RFC 1928 replies */
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            out->atyp = S5_ATYP_IPV4;
            memcpy(&out->u.v4, &sin6->sin6_addr.s6_addr[12], 4);
        } else {
            out->atyp = S5_ATYP_IPV6;
            out->u.v6 = sin6->sin6_addr;
        }
        out->port = ntohs(sin6->sin6_port);
        return 0;
    }
    return -1;
}

void s5_addr_to_zero(s5_addr_t *out, int family) {
    memset(out, 0, sizeof(*out));
    out->atyp = (family == AF_INET6) ? S5_ATYP_IPV6 : S5_ATYP_IPV4;
}

void s5_addr_format(const s5_addr_t *addr, char *buf, size_t buflen) {
    if (!addr || !buf || buflen == 0) return;
    char host[INET6_ADDRSTRLEN] = {0};
    switch (addr->atyp) {
    case S5_ATYP_IPV4:
        inet_ntop(AF_INET, &addr->u.v4, host, sizeof(host));
        snprintf(buf, buflen, "%s:%u", host, addr->port);
        break;
    case S5_ATYP_IPV6:
        inet_ntop(AF_INET6, &addr->u.v6, host, sizeof(host));
        snprintf(buf, buflen, "[%s]:%u", host, addr->port);
        break;
    case S5_ATYP_DOMAIN:
        snprintf(buf, buflen, "%s:%u", addr->u.domain, addr->port);
        break;
    default:
        snprintf(buf, buflen, "<unknown>:%u", addr->port);
        break;
    }
}

static int encode_addr_body(const s5_addr_t *addr, uint8_t *buf, size_t buflen) {
    size_t pos = 0;
    switch (addr->atyp) {
    case S5_ATYP_IPV4:
        if (buflen < 1 + 4 + 2) return -1;
        buf[pos++] = S5_ATYP_IPV4;
        memcpy(buf + pos, &addr->u.v4, 4);
        pos += 4;
        break;
    case S5_ATYP_IPV6:
        if (buflen < 1 + 16 + 2) return -1;
        buf[pos++] = S5_ATYP_IPV6;
        memcpy(buf + pos, &addr->u.v6, 16);
        pos += 16;
        break;
    case S5_ATYP_DOMAIN:
        if (addr->domain_len == 0 || buflen < (size_t)(1 + 1 + addr->domain_len + 2)) {
            return -1;
        }
        buf[pos++] = S5_ATYP_DOMAIN;
        buf[pos++] = addr->domain_len;
        memcpy(buf + pos, addr->u.domain, addr->domain_len);
        pos += addr->domain_len;
        break;
    default:
        return -1;
    }
    uint16_t port_be = htons(addr->port);
    memcpy(buf + pos, &port_be, 2);
    pos += 2;
    return (int)pos;
}

int s5_encode_reply(uint8_t rep, const s5_addr_t *bnd,
                    uint8_t *buf, size_t buflen) {
    if (!buf || buflen < 10) return -1;
    s5_addr_t fallback;
    const s5_addr_t *addr = bnd;
    if (!addr) {
        s5_addr_to_zero(&fallback, AF_INET);
        addr = &fallback;
    }
    buf[0] = S5_VERSION;
    buf[1] = rep;
    buf[2] = 0x00; /* RSV */
    int n = encode_addr_body(addr, buf + 3, buflen - 3);
    if (n < 0) return -1;
    return 3 + n;
}

int s5_decode_udp_hdr(const uint8_t *pkt, size_t pkt_len,
                      s5_udp_hdr_t *out, size_t *hdr_len_out) {
    if (!pkt || !out || pkt_len < 10) return -1;
    /* RSV must be 0x0000 */
    if (pkt[0] != 0x00 || pkt[1] != 0x00) return -1;

    memset(out, 0, sizeof(*out));
    out->frag = pkt[2];
    uint8_t atyp = pkt[3];
    size_t pos = 4;

    switch (atyp) {
    case S5_ATYP_IPV4:
        if (pkt_len < pos + 4 + 2) return -1;
        out->addr.atyp = S5_ATYP_IPV4;
        memcpy(&out->addr.u.v4, pkt + pos, 4);
        pos += 4;
        break;
    case S5_ATYP_IPV6:
        if (pkt_len < pos + 16 + 2) return -1;
        out->addr.atyp = S5_ATYP_IPV6;
        memcpy(&out->addr.u.v6, pkt + pos, 16);
        pos += 16;
        break;
    case S5_ATYP_DOMAIN: {
        if (pkt_len < pos + 1) return -1;
        uint8_t dlen = pkt[pos++];
        if (dlen == 0 || pkt_len < pos + dlen + 2) return -1;
        out->addr.atyp = S5_ATYP_DOMAIN;
        out->addr.domain_len = dlen;
        memcpy(out->addr.u.domain, pkt + pos, dlen);
        out->addr.u.domain[dlen] = '\0';
        pos += dlen;
        break;
    }
    default:
        return -1;
    }

    uint16_t port_be = 0;
    memcpy(&port_be, pkt + pos, 2);
    out->addr.port = ntohs(port_be);
    pos += 2;

    if (hdr_len_out) *hdr_len_out = pos;
    return 0;
}

int s5_encode_udp_hdr(const s5_addr_t *src, uint8_t frag,
                      uint8_t *buf, size_t buflen) {
    if (!src || !buf || buflen < 10) return -1;
    buf[0] = 0x00;
    buf[1] = 0x00;
    buf[2] = frag;
    int n = encode_addr_body(src, buf + 3, buflen - 3);
    if (n < 0) return -1;
    return 3 + n;
}

#ifndef UI_SOCKS5_STANDALONE_CODEC

int s5_read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = ui_Recv(fd, p + got, len - got, 0);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0) {
            return -EPIPE;
        }
        int err = s5_io_err(n);
        if (err == EINTR) continue;
        return -err;
    }
    return 0;
}

int s5_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ui_Send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n == 0) {
            return -EPIPE;
        }
        int err = s5_io_err(n);
        if (err == EINTR) continue;
        return -err;
    }
    return 0;
}

static int s5_auth_userpass(int fd, const s5_config_t *cfg) {
    uint8_t hdr[2];
    int rc = s5_read_exact(fd, hdr, sizeof(hdr));
    if (rc != 0) return rc;
    if (hdr[0] != S5_AUTH_VERSION) {
        uint8_t fail[2] = {S5_AUTH_VERSION, 0x01};
        (void)s5_write_all(fd, fail, sizeof(fail));
        return -EPROTO;
    }

    uint8_t ulen = hdr[1];
    uint8_t user[256];
    if (ulen > 0) {
        rc = s5_read_exact(fd, user, ulen);
        if (rc != 0) return rc;
    }

    uint8_t plen = 0;
    rc = s5_read_exact(fd, &plen, 1);
    if (rc != 0) return rc;

    uint8_t pass[256];
    if (plen > 0) {
        rc = s5_read_exact(fd, pass, plen);
        if (rc != 0) return rc;
    }

    bool ok = s5_verify_credentials(cfg, user, ulen, pass, plen);
    uint8_t resp[2] = {S5_AUTH_VERSION, ok ? 0x00 : 0x01};
    rc = s5_write_all(fd, resp, sizeof(resp));
    if (rc != 0) return rc;
    return ok ? 0 : -EACCES;
}

int s5_handshake_auth(int fd, const s5_config_t *cfg) {
    uint8_t hdr[2];
    int rc = s5_read_exact(fd, hdr, sizeof(hdr));
    if (rc != 0) return rc;

    if (hdr[0] != S5_VERSION || hdr[1] == 0) {
        return -EPROTO;
    }

    uint8_t nmethods = hdr[1];
    uint8_t methods[255];
    rc = s5_read_exact(fd, methods, nmethods);
    if (rc != 0) return rc;

    uint8_t selected = s5_select_method(cfg, methods, nmethods);
    uint8_t reply[2] = {S5_VERSION, selected};
    rc = s5_write_all(fd, reply, sizeof(reply));
    if (rc != 0) return rc;

    if (selected == S5_METHOD_NONE) {
        return -EACCES;
    }
    if (selected == S5_METHOD_USERPASS) {
        return s5_auth_userpass(fd, cfg);
    }
    return 0;
}

int s5_read_request(int fd, s5_request_t *req, uint8_t *err_rep) {
    memset(req, 0, sizeof(*req));
    *err_rep = S5_REP_GENERAL_FAIL;

    uint8_t hdr[4];
    int rc = s5_read_exact(fd, hdr, sizeof(hdr));
    if (rc != 0) return rc;

    if (hdr[0] != S5_VERSION || hdr[2] != 0x00) {
        return -EPROTO;
    }

    req->cmd = hdr[1];
    uint8_t atyp = hdr[3];
    req->dst.atyp = atyp;

    switch (atyp) {
    case S5_ATYP_IPV4:
        rc = s5_read_exact(fd, &req->dst.u.v4, 4);
        if (rc != 0) return rc;
        break;
    case S5_ATYP_IPV6:
        rc = s5_read_exact(fd, &req->dst.u.v6, 16);
        if (rc != 0) return rc;
        break;
    case S5_ATYP_DOMAIN: {
        uint8_t dlen = 0;
        rc = s5_read_exact(fd, &dlen, 1);
        if (rc != 0) return rc;
        if (dlen == 0) {
            *err_rep = S5_REP_HOST_UNREACH;
            return -EINVAL;
        }
        req->dst.domain_len = dlen;
        rc = s5_read_exact(fd, req->dst.u.domain, dlen);
        if (rc != 0) return rc;
        req->dst.u.domain[dlen] = '\0';
        break;
    }
    default:
        *err_rep = S5_REP_ATYP_UNSUPP;
        return -EAFNOSUPPORT;
    }

    uint16_t port_be = 0;
    rc = s5_read_exact(fd, &port_be, 2);
    if (rc != 0) return rc;
    req->dst.port = ntohs(port_be);
    return 0;
}

int s5_send_reply(int fd, uint8_t rep, const s5_addr_t *bnd) {
    uint8_t buf[S5_MAX_REPLY_LEN];
    int n = s5_encode_reply(rep, bnd, buf, sizeof(buf));
    if (n < 0) return -EINVAL;
    return s5_write_all(fd, buf, (size_t)n);
}

#endif /* UI_SOCKS5_STANDALONE_CODEC */
