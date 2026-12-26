#include "freedom.h"
#include <stdatomic.h>
#include "ui.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static bool is_valid_ipv6_global(const struct in6_addr *a) {
    return !IN6_IS_ADDR_UNSPECIFIED(a) &&
           !IN6_IS_ADDR_LOOPBACK(a) &&
           !IN6_IS_ADDR_LINKLOCAL(a) &&
           !IN6_IS_ADDR_MULTICAST(a);
}

static int bind_to_iface_ip(int fd, int family, const char *iface) {
    struct ifaddrs *ifap = S5_NULL;
    if (getifaddrs(&ifap) != 0) {
        return -errno;
    }

    int rc = -EADDRNOTAVAIL;
    struct sockaddr_storage best;
    socklen_t best_len = 0;
    bool have_best = false;

    for (struct ifaddrs *ifa = ifap; ifa != S5_NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || !ifa->ifa_name) continue;
        if (strcmp(ifa->ifa_name, iface) != 0) continue;
        if (ifa->ifa_addr->sa_family != family) continue;

        if (family == AF_INET) {
            memcpy(&best, ifa->ifa_addr, sizeof(struct sockaddr_in));
            ((struct sockaddr_in *)&best)->sin_port = 0;
            best_len = sizeof(struct sockaddr_in);
            have_best = true;
            break;
        } else if (family == AF_INET6) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
            if (is_valid_ipv6_global(&sin6->sin6_addr)) {
                memcpy(&best, sin6, sizeof(struct sockaddr_in6));
                ((struct sockaddr_in6 *)&best)->sin6_port = 0;
                best_len = sizeof(struct sockaddr_in6);
                have_best = true;
                break;
            }
            if (!have_best) {
                memcpy(&best, sin6, sizeof(struct sockaddr_in6));
                ((struct sockaddr_in6 *)&best)->sin6_port = 0;
                best_len = sizeof(struct sockaddr_in6);
                have_best = true;
            }
        }
    }

    freeifaddrs(ifap);

    if (have_best) {
        if (bind(fd, (const struct sockaddr *)&best, best_len) == 0) {
            rc = 0;
        } else {
            rc = -errno;
        }
    }
    return rc;
}

static int bind_explicit_ip(int fd, int family, const s5_config_t *cfg) {
    if (family == AF_INET && cfg->bind_ip4[0] != '\0') {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        if (inet_pton(AF_INET, cfg->bind_ip4, &sin.sin_addr) != 1) {
            return -EINVAL;
        }
        if (bind(fd, (const struct sockaddr *)&sin, sizeof(sin)) != 0) {
            return -errno;
        }
        return 1; /* bound */
    }
    if (family == AF_INET6 && cfg->bind_ip6[0] != '\0') {
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        if (inet_pton(AF_INET6, cfg->bind_ip6, &sin6.sin6_addr) != 1) {
            return -EINVAL;
        }
        if (bind(fd, (const struct sockaddr *)&sin6, sizeof(sin6)) != 0) {
            return -errno;
        }
        return 1; /* bound */
    }
    return 0; /* not requested */
}

int freedom_apply_outbound(int fd, int family, int socktype,
                           const s5_config_t *cfg) {
    int one = 1;

    if (socktype == SOCK_STREAM) {
        if (cfg->tcp_nodelay) {
            (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        }
        if (cfg->tcp_keepalive) {
            (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
        }
    }

    if (cfg->fwmark != 0) {
        uint32_t mark = cfg->fwmark;
        if (setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) != 0) {
            int err = errno;
            S5_LOGW("SO_MARK(%u) failed: %s", mark, strerror(err));
            if (cfg->iface_strict) return -err;
        }
    }

    bool bound = false;
    int exp_rc = bind_explicit_ip(fd, family, cfg);
    if (exp_rc < 0) return exp_rc;
    if (exp_rc == 1) bound = true;

    if (cfg->out_iface[0] != '\0') {
        socklen_t iflen = (socklen_t)(strlen(cfg->out_iface) + 1);
        if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, cfg->out_iface, iflen) != 0) {
            int err = errno;
            if (cfg->iface_strict) {
                S5_LOGE("SO_BINDTODEVICE(%s) failed (strict): %s",
                        cfg->out_iface, strerror(err));
                return -err;
            }
            static _Atomic bool warned_once = false;
            if (!atomic_exchange_explicit(&warned_once, true, memory_order_relaxed)) {
                S5_LOGW("SO_BINDTODEVICE(%s) failed (%s); falling back to interface source IP bind",
                        cfg->out_iface, strerror(err));
            }
            if (!bound) {
                int fb = bind_to_iface_ip(fd, family, cfg->out_iface);
                if (fb != 0) {
                    S5_LOGE("fallback bind to interface %s IP failed: %s",
                            cfg->out_iface, strerror(-fb));
                    return fb;
                }
            }
        }
    }

    return 0;
}

int freedom_resolve_addr(const s5_addr_t *addr, int socktype,
                         struct sockaddr_storage *out,
                         socklen_t *out_len) {
    memset(out, 0, sizeof(*out));
    if (addr->atyp == S5_ATYP_IPV4) {
        struct sockaddr_in *sin = (struct sockaddr_in *)out;
        sin->sin_family = AF_INET;
        sin->sin_addr = addr->u.v4;
        sin->sin_port = htons(addr->port);
        *out_len = sizeof(struct sockaddr_in);
        return 0;
    }
    if (addr->atyp == S5_ATYP_IPV6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)out;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = addr->u.v6;
        sin6->sin6_port = htons(addr->port);
        *out_len = sizeof(struct sockaddr_in6);
        return 0;
    }
    if (addr->atyp == S5_ATYP_DOMAIN) {
        char port_str[8];
        snprintf(port_str, sizeof(port_str), "%u", addr->port);

        struct addrinfo hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family   = AF_UNSPEC;
        hints.ai_socktype = socktype;

        struct addrinfo *res = S5_NULL;
        int gai = getaddrinfo(addr->u.domain, port_str, &hints, &res);
        if (gai != 0 || !res) {
            return -EHOSTUNREACH;
        }
        memcpy(out, res->ai_addr, res->ai_addrlen);
        *out_len = (socklen_t)res->ai_addrlen;
        freeaddrinfo(res);
        return 0;
    }
    return -EAFNOSUPPORT;
}

static int try_connect_one(const struct sockaddr *sa, socklen_t salen,
                           const s5_config_t *cfg, s5_addr_t *local_bnd,
                           int *out_errno) {
    int fd = socket(sa->sa_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        *out_errno = errno;
        return -1;
    }

    int opt_rc = freedom_apply_outbound(fd, sa->sa_family, SOCK_STREAM, cfg);
    if (opt_rc < 0) {
        *out_errno = -opt_rc;
        (void)ui_Close(fd);
        return -1;
    }

    if (cfg->connect_timeout_ms > 0) {
        struct timeval tv = {
            .tv_sec  = (time_t)(cfg->connect_timeout_ms / 1000),
            .tv_usec = (suseconds_t)((cfg->connect_timeout_ms % 1000) * 1000),
        };
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    int64_t r = ui_Connect(fd, sa, salen);
    if (r < 0) {
        *out_errno = s5_io_err(r);
        (void)ui_Close(fd);
        return -1;
    }

    /* Reset socket timeouts so idle relay is managed cleanly */
    if (cfg->idle_timeout_ms > 0) {
        struct timeval tv = {
            .tv_sec  = (time_t)(cfg->idle_timeout_ms / 1000),
            .tv_usec = (suseconds_t)((cfg->idle_timeout_ms % 1000) * 1000),
        };
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    } else {
        struct timeval tv = {0, 0};
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    if (local_bnd) {
        struct sockaddr_storage ss;
        socklen_t sslen = sizeof(ss);
        if (getsockname(fd, (struct sockaddr *)&ss, &sslen) == 0) {
            (void)s5_sockaddr_to_addr((const struct sockaddr *)&ss, local_bnd);
        } else {
            s5_addr_to_zero(local_bnd, sa->sa_family);
        }
    }

    *out_errno = 0;
    return fd;
}

int freedom_connect_tcp(const s5_addr_t *dst, const s5_config_t *cfg,
                        s5_addr_t *local_bnd, uint8_t *err_rep) {
    int last_err = EHOSTUNREACH;

    if (dst->atyp == S5_ATYP_IPV4 || dst->atyp == S5_ATYP_IPV6) {
        struct sockaddr_storage ss;
        socklen_t salen = 0;
        if (freedom_resolve_addr(dst, SOCK_STREAM, &ss, &salen) != 0) {
            *err_rep = S5_REP_ATYP_UNSUPP;
            return -1;
        }
        int fd = try_connect_one((const struct sockaddr *)&ss, salen, cfg, local_bnd, &last_err);
        if (fd >= 0) {
            *err_rep = S5_REP_OK;
            return fd;
        }
        *err_rep = s5_errno_to_rep(last_err);
        return -1;
    }

    if (dst->atyp == S5_ATYP_DOMAIN) {
        char port_str[8];
        snprintf(port_str, sizeof(port_str), "%u", dst->port);

        struct addrinfo hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family   = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;

        struct addrinfo *res = S5_NULL;
        int gai = getaddrinfo(dst->u.domain, port_str, &hints, &res);
        if (gai != 0 || !res) {
            S5_LOGD("DNS resolve failed for %s: %s", dst->u.domain, gai_strerror(gai));
            *err_rep = S5_REP_HOST_UNREACH;
            return -1;
        }

        int fd = -1;
        for (struct addrinfo *p = res; p != S5_NULL; p = p->ai_next) {
            fd = try_connect_one(p->ai_addr, (socklen_t)p->ai_addrlen, cfg, local_bnd, &last_err);
            if (fd >= 0) break;
        }
        freeaddrinfo(res);

        if (fd >= 0) {
            *err_rep = S5_REP_OK;
            return fd;
        }
        *err_rep = s5_errno_to_rep(last_err);
        return -1;
    }

    *err_rep = S5_REP_ATYP_UNSUPP;
    return -1;
}

int freedom_bind_listen(int family, const s5_config_t *cfg,
                        s5_addr_t *bound_addr, uint8_t *err_rep) {
    int fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        *err_rep = s5_errno_to_rep(errno);
        return -1;
    }

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (family == AF_INET6) {
        int v6only = cfg->ipv6_only ? 1 : 0;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }

    int opt_rc = freedom_apply_outbound(fd, family, SOCK_STREAM, cfg);
    if (opt_rc < 0) {
        *err_rep = s5_errno_to_rep(-opt_rc);
        (void)ui_Close(fd);
        return -1;
    }

    /* Ensure the socket is bound to an ephemeral port if freedom_apply_outbound did not bind */
    struct sockaddr_storage ss;
    socklen_t sslen = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &sslen) != 0 ||
        (ss.ss_family == AF_INET && ((struct sockaddr_in *)&ss)->sin_port == 0) ||
        (ss.ss_family == AF_INET6 && ((struct sockaddr_in6 *)&ss)->sin6_port == 0)) {
        memset(&ss, 0, sizeof(ss));
        if (family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr = in6addr_any;
            sslen = sizeof(*sin6);
        } else {
            struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
            sin->sin_family = AF_INET;
            sin->sin_addr.s_addr = htonl(INADDR_ANY);
            sslen = sizeof(*sin);
        }
        if (bind(fd, (const struct sockaddr *)&ss, sslen) != 0) {
            *err_rep = s5_errno_to_rep(errno);
            (void)ui_Close(fd);
            return -1;
        }
    }

    if (listen(fd, 1) != 0) {
        *err_rep = s5_errno_to_rep(errno);
        (void)ui_Close(fd);
        return -1;
    }

    sslen = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &sslen) == 0) {
        (void)s5_sockaddr_to_addr((const struct sockaddr *)&ss, bound_addr);
    } else {
        s5_addr_to_zero(bound_addr, family);
    }

    *err_rep = S5_REP_OK;
    return fd;
}

int freedom_open_udp(int family, const s5_config_t *cfg, uint8_t *err_rep) {
    int fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        *err_rep = s5_errno_to_rep(errno);
        return -1;
    }

    if (family == AF_INET6) {
        /* Keep outbound IPv6 UDP socket strictly IPv6 so dual-socket
         * UDP ASSOCIATE handles IPv4 and IPv6 targets cleanly. */
        int v6only = 1;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }

    int opt_rc = freedom_apply_outbound(fd, family, SOCK_DGRAM, cfg);
    if (opt_rc < 0) {
        *err_rep = s5_errno_to_rep(-opt_rc);
        (void)ui_Close(fd);
        return -1;
    }

    /* Bind to ephemeral port if not yet bound */
    struct sockaddr_storage ss;
    socklen_t sslen = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &sslen) != 0 ||
        (ss.ss_family == AF_INET && ((struct sockaddr_in *)&ss)->sin_port == 0) ||
        (ss.ss_family == AF_INET6 && ((struct sockaddr_in6 *)&ss)->sin6_port == 0)) {
        memset(&ss, 0, sizeof(ss));
        if (family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr = in6addr_any;
            sslen = sizeof(*sin6);
        } else {
            struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
            sin->sin_family = AF_INET;
            sin->sin_addr.s_addr = htonl(INADDR_ANY);
            sslen = sizeof(*sin);
        }
        if (bind(fd, (const struct sockaddr *)&ss, sslen) != 0) {
            *err_rep = s5_errno_to_rep(errno);
            (void)ui_Close(fd);
            return -1;
        }
    }

    *err_rep = S5_REP_OK;
    return fd;
}

int freedom_open_listener(const s5_config_t *cfg, int *out_family) {
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", cfg->listen_port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags    = AI_PASSIVE;

    struct addrinfo *res = S5_NULL;
    int gai = getaddrinfo(cfg->listen_host, port_str, &hints, &res);
    if (gai != 0 || !res) {
        S5_LOGE("listen getaddrinfo(%s:%s) failed: %s",
                cfg->listen_host, port_str, gai_strerror(gai));
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *p = res; p != S5_NULL; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype | SOCK_CLOEXEC, p->ai_protocol);
        if (fd < 0) continue;

        int one = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (cfg->reuse_port) {
            (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
        }
        if (p->ai_family == AF_INET6) {
            int v6only = cfg->ipv6_only ? 1 : 0;
            (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        }

        if (bind(fd, p->ai_addr, p->ai_addrlen) == 0 &&
            listen(fd, cfg->backlog) == 0) {
            if (out_family) *out_family = p->ai_family;
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}
