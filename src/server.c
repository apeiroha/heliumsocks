#include "server.h"
#include <stdatomic.h>
#include "freedom.h"
#include "socks5.h"
#include "ui.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { S5_UDP_MAX_PKT = 65507 };

typedef struct {
    s5_server_t *srv;
    int          client_fd;
    struct sockaddr_storage client_addr;
    socklen_t    client_addr_len;
} conn_task_t;

static bool ip_matches(const struct sockaddr *a, const struct sockaddr *b) {
    struct in_addr v4a, v4b;
    struct in6_addr v6a, v6b;
    bool a_is_v4 = false, b_is_v4 = false;

    if (a->sa_family == AF_INET) {
        v4a = ((const struct sockaddr_in *)a)->sin_addr;
        a_is_v4 = true;
    } else if (a->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)a;
        if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
            memcpy(&v4a, &s6->sin6_addr.s6_addr[12], 4);
            a_is_v4 = true;
        } else {
            v6a = s6->sin6_addr;
        }
    } else {
        return false;
    }

    if (b->sa_family == AF_INET) {
        v4b = ((const struct sockaddr_in *)b)->sin_addr;
        b_is_v4 = true;
    } else if (b->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)b;
        if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
            memcpy(&v4b, &s6->sin6_addr.s6_addr[12], 4);
            b_is_v4 = true;
        } else {
            v6b = s6->sin6_addr;
        }
    } else {
        return false;
    }

    if (a_is_v4 != b_is_v4) return false;
    if (a_is_v4) return memcmp(&v4a, &v4b, sizeof(v4a)) == 0;
    return memcmp(&v6a, &v6b, sizeof(v6a)) == 0;
}

static bool is_unspecified_addr(const s5_addr_t *addr) {
    if (addr->atyp == S5_ATYP_IPV4) {
        return addr->u.v4.s_addr == 0;
    }
    if (addr->atyp == S5_ATYP_IPV6) {
        return IN6_IS_ADDR_UNSPECIFIED(&addr->u.v6);
    }
    return false;
}

static void handle_connect(s5_server_t *srv, int client_fd, const s5_request_t *req) {
    char dst_str[320];
    s5_addr_format(&req->dst, dst_str, sizeof(dst_str));

    s5_addr_t bnd;
    uint8_t err_rep = S5_REP_GENERAL_FAIL;
    int remote_fd = freedom_connect_tcp(&req->dst, srv->cfg, &bnd, &err_rep);
    if (remote_fd < 0) {
        S5_LOGD("CONNECT %s failed (rep=0x%02x)", dst_str, err_rep);
        (void)s5_send_reply(client_fd, err_rep, S5_NULL);
        return;
    }

    if (s5_send_reply(client_fd, S5_REP_OK, &bnd) != 0) {
        (void)ui_Close(remote_fd);
        return;
    }

    S5_LOGD("CONNECT %s established (iface=%s)",
            dst_str, srv->cfg->out_iface[0] ? srv->cfg->out_iface : "default");

    s5_relay_tcp(client_fd, remote_fd, &srv->pool);
    (void)ui_Close(remote_fd);
}

static void handle_bind(s5_server_t *srv, int client_fd, const s5_request_t *req) {
    if (!srv->cfg->allow_bind) {
        (void)s5_send_reply(client_fd, S5_REP_CMD_UNSUPP, S5_NULL);
        return;
    }

    int family = (req->dst.atyp == S5_ATYP_IPV6) ? AF_INET6 : AF_INET;
    s5_addr_t bnd;
    uint8_t err_rep = S5_REP_GENERAL_FAIL;
    int lfd = freedom_bind_listen(family, srv->cfg, &bnd, &err_rep);
    if (lfd < 0) {
        (void)s5_send_reply(client_fd, err_rep, S5_NULL);
        return;
    }

    /* First reply: listening address and port */
    if (s5_send_reply(client_fd, S5_REP_OK, &bnd) != 0) {
        (void)ui_Close(lfd);
        return;
    }

    if (srv->cfg->connect_timeout_ms > 0) {
        struct timeval tv = {
            .tv_sec  = (time_t)(srv->cfg->connect_timeout_ms / 1000),
            .tv_usec = (suseconds_t)((srv->cfg->connect_timeout_ms % 1000) * 1000),
        };
        (void)setsockopt(lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    struct sockaddr_storage peer_ss;
    socklen_t peer_len = sizeof(peer_ss);
    int64_t r = ui_Accept(lfd, (struct sockaddr *)&peer_ss, &peer_len);
    (void)ui_Close(lfd);

    if (r < 0) {
        int err = s5_io_err(r);
        (void)s5_send_reply(client_fd, s5_errno_to_rep(err), S5_NULL);
        return;
    }

    int remote_fd = (int)r;

    /* RFC 1928: if client specified a concrete target IP, verify incoming peer matches */
    if (!is_unspecified_addr(&req->dst) &&
        (req->dst.atyp == S5_ATYP_IPV4 || req->dst.atyp == S5_ATYP_IPV6)) {
        struct sockaddr_storage expect_ss;
        socklen_t expect_len = 0;
        if (freedom_resolve_addr(&req->dst, SOCK_STREAM, &expect_ss, &expect_len) == 0) {
            if (!ip_matches((const struct sockaddr *)&expect_ss,
                            (const struct sockaddr *)&peer_ss)) {
                (void)s5_send_reply(client_fd, S5_REP_NOT_ALLOWED, S5_NULL);
                (void)ui_Close(remote_fd);
                return;
            }
        }
    }

    s5_addr_t peer_addr;
    if (s5_sockaddr_to_addr((const struct sockaddr *)&peer_ss, &peer_addr) != 0) {
        s5_addr_to_zero(&peer_addr, family);
    }

    /* Second reply: accepted peer address and port */
    if (s5_send_reply(client_fd, S5_REP_OK, &peer_addr) != 0) {
        (void)ui_Close(remote_fd);
        return;
    }

    s5_relay_tcp(client_fd, remote_fd, &srv->pool);
    (void)ui_Close(remote_fd);
}

typedef struct {
    int                     client_udp_fd;
    int                     remote_udp4_fd;
    int                     remote_udp6_fd;
    struct sockaddr_storage ctrl_peer;
    uint16_t                expected_port; /* 0 = learn from first packet */
    _Atomic bool            have_client_ep;
    struct sockaddr_storage client_ep;
    socklen_t               client_ep_len;
    uint64_t                ep_lock;       /* ui_MutexNew() */
    _Atomic bool            stopped;
    uint64_t                done_ch;
} udp_assoc_ctx_t;

/* Heap-allocated per-spawn argument. Lives as long as the association ctx
 * (freed by the control path after all relay goroutines have acked via
 * done_ch), so relay goroutines never hold a pointer into a stack frame. */
typedef struct {
    udp_assoc_ctx_t *ctx;
    int              remote_fd;
} udp_rem_arg_t;

static void udp_client_to_remote(uintptr_t arg) {
    udp_assoc_ctx_t *ctx = (udp_assoc_ctx_t *)arg;
    uint8_t *buf = (uint8_t *)malloc(S5_UDP_MAX_PKT);
    if (!buf) {
        uint8_t sig = 1;
        ui_ChanSend(ctx->done_ch, &sig);
        return;
    }

    while (!atomic_load_explicit(&ctx->stopped, memory_order_acquire)) {
        struct sockaddr_storage from;
        struct iovec iov = {.iov_base = buf, .iov_len = S5_UDP_MAX_PKT};
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_name    = &from;
        msg.msg_namelen = sizeof(from);
        msg.msg_iov     = &iov;
        msg.msg_iovlen  = 1;

        ssize_t n = ui_RecvMsg(ctx->client_udp_fd, &msg, 0);
        if (n <= 0) {
            if (n < 0 && s5_io_err(n) == EINTR) continue;
            break;
        }

        /* Enforce client source IP matches TCP control peer (RFC 1928) */
        if (!ip_matches((const struct sockaddr *)&ctx->ctrl_peer,
                        (const struct sockaddr *)&from)) {
            continue;
        }

        uint16_t src_port = (from.ss_family == AF_INET)
            ? ntohs(((const struct sockaddr_in *)&from)->sin_port)
            : ntohs(((const struct sockaddr_in6 *)&from)->sin6_port);

        if (ctx->expected_port != 0 && src_port != ctx->expected_port) {
            continue;
        }

        /* Record/update client UDP endpoint for return packets */
        ui_MutexLock(ctx->ep_lock);
        memcpy(&ctx->client_ep, &from, msg.msg_namelen);
        ctx->client_ep_len = msg.msg_namelen;
        atomic_store_explicit(&ctx->have_client_ep, true, memory_order_release);
        ui_MutexUnlock(ctx->ep_lock);

        s5_udp_hdr_t hdr;
        size_t hdr_len = 0;
        if (s5_decode_udp_hdr(buf, (size_t)n, &hdr, &hdr_len) != 0) {
            continue;
        }
        /* RFC 1928: drop fragmented packets when reassembly is not enabled */
        if (hdr.frag != 0) {
            continue;
        }

        struct sockaddr_storage dst_ss;
        socklen_t dst_len = 0;
        if (freedom_resolve_addr(&hdr.addr, SOCK_DGRAM, &dst_ss, &dst_len) != 0) {
            continue;
        }

        int out_fd = -1;
        if (dst_ss.ss_family == AF_INET) {
            out_fd = ctx->remote_udp4_fd;
        } else if (dst_ss.ss_family == AF_INET6) {
            const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&dst_ss;
            if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr) && ctx->remote_udp4_fd >= 0) {
                struct sockaddr_in v4;
                memset(&v4, 0, sizeof(v4));
                v4.sin_family = AF_INET;
                memcpy(&v4.sin_addr, &s6->sin6_addr.s6_addr[12], 4);
                v4.sin_port = s6->sin6_port;
                memcpy(&dst_ss, &v4, sizeof(v4));
                dst_len = sizeof(v4);
                out_fd = ctx->remote_udp4_fd;
            } else {
                out_fd = ctx->remote_udp6_fd;
            }
        }
        if (out_fd < 0) {
            continue;
        }

        struct iovec out_iov = {
            .iov_base = buf + hdr_len,
            .iov_len  = (size_t)n - hdr_len,
        };
        struct msghdr out_msg;
        memset(&out_msg, 0, sizeof(out_msg));
        out_msg.msg_name    = &dst_ss;
        out_msg.msg_namelen = dst_len;
        out_msg.msg_iov     = &out_iov;
        out_msg.msg_iovlen  = 1;

        (void)ui_SendMsg(out_fd, &out_msg, MSG_NOSIGNAL);
    }

    free(buf);
    uint8_t sig = 1;
    ui_ChanSend(ctx->done_ch, &sig);
}

static void udp_remote_to_client(uintptr_t arg) {
    udp_rem_arg_t   *rarg = (udp_rem_arg_t *)arg;
    udp_assoc_ctx_t *ctx  = rarg->ctx;
    int remote_fd         = rarg->remote_fd;
    uint8_t *buf = (uint8_t *)malloc(S5_UDP_MAX_PKT);
    if (!buf) {
        uint8_t sig = 1;
        ui_ChanSend(ctx->done_ch, &sig);
        return;
    }

    uint8_t hdr_buf[S5_MAX_UDP_HDR_LEN];

    while (!atomic_load_explicit(&ctx->stopped, memory_order_acquire)) {
        struct sockaddr_storage from;
        struct iovec iov = {.iov_base = buf, .iov_len = S5_UDP_MAX_PKT};
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_name    = &from;
        msg.msg_namelen = sizeof(from);
        msg.msg_iov     = &iov;
        msg.msg_iovlen  = 1;

        ssize_t n = ui_RecvMsg(remote_fd, &msg, 0);
        if (n <= 0) {
            if (n < 0 && s5_io_err(n) == EINTR) continue;
            break;
        }

        if (!atomic_load_explicit(&ctx->have_client_ep, memory_order_acquire)) {
            continue;
        }

        s5_addr_t src_addr;
        if (s5_sockaddr_to_addr((const struct sockaddr *)&from, &src_addr) != 0) {
            continue;
        }

        int hlen = s5_encode_udp_hdr(&src_addr, 0, hdr_buf, sizeof(hdr_buf));
        if (hlen < 0) continue;

        struct sockaddr_storage cli_ep;
        socklen_t cli_len = 0;
        ui_MutexLock(ctx->ep_lock);
        memcpy(&cli_ep, &ctx->client_ep, ctx->client_ep_len);
        cli_len = ctx->client_ep_len;
        ui_MutexUnlock(ctx->ep_lock);

        struct iovec out_iov[2] = {
            {.iov_base = hdr_buf, .iov_len = (size_t)hlen},
            {.iov_base = buf,     .iov_len = (size_t)n},
        };
        struct msghdr out_msg;
        memset(&out_msg, 0, sizeof(out_msg));
        out_msg.msg_name    = &cli_ep;
        out_msg.msg_namelen = cli_len;
        out_msg.msg_iov     = out_iov;
        out_msg.msg_iovlen  = 2;

        (void)ui_SendMsg(ctx->client_udp_fd, &out_msg, MSG_NOSIGNAL);
    }

    free(buf);
    uint8_t sig = 1;
    ui_ChanSend(ctx->done_ch, &sig);
}

static void handle_udp_associate(s5_server_t *srv, int client_fd,
                                 const s5_request_t *req,
                                 const struct sockaddr_storage *ctrl_peer) {
    if (!srv->cfg->allow_udp) {
        (void)s5_send_reply(client_fd, S5_REP_CMD_UNSUPP, S5_NULL);
        return;
    }

    struct sockaddr_storage local_ss;
    socklen_t local_len = sizeof(local_ss);
    if (getsockname(client_fd, (struct sockaddr *)&local_ss, &local_len) != 0) {
        (void)s5_send_reply(client_fd, S5_REP_GENERAL_FAIL, S5_NULL);
        return;
    }

    int cli_family = local_ss.ss_family;
    int cli_udp_fd = socket(cli_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (cli_udp_fd < 0) {
        (void)s5_send_reply(client_fd, s5_errno_to_rep(errno), S5_NULL);
        return;
    }

    if (cli_family == AF_INET) {
        ((struct sockaddr_in *)&local_ss)->sin_port = 0;
    } else if (cli_family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&local_ss;
        s6->sin6_port = 0;
        int v6only = srv->cfg->ipv6_only ? 1 : 0;
        (void)setsockopt(cli_udp_fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }

    if (bind(cli_udp_fd, (const struct sockaddr *)&local_ss, local_len) != 0) {
        int err = errno;
        (void)ui_Close(cli_udp_fd);
        (void)s5_send_reply(client_fd, s5_errno_to_rep(err), S5_NULL);
        return;
    }

    struct sockaddr_storage bnd_ss;
    socklen_t bnd_len = sizeof(bnd_ss);
    s5_addr_t bnd_addr;
    if (getsockname(cli_udp_fd, (struct sockaddr *)&bnd_ss, &bnd_len) == 0) {
        (void)s5_sockaddr_to_addr((const struct sockaddr *)&bnd_ss, &bnd_addr);
    } else {
        s5_addr_to_zero(&bnd_addr, cli_family);
    }

    /* Open dual-family outbound UDP sockets so a single UDP ASSOCIATE
     * can transparently relay both IPv4 and IPv6 targets. */
    uint8_t err4 = S5_REP_GENERAL_FAIL;
    uint8_t err6 = S5_REP_GENERAL_FAIL;
    int rem_udp4_fd = freedom_open_udp(AF_INET, srv->cfg, &err4);
    int rem_udp6_fd = freedom_open_udp(AF_INET6, srv->cfg, &err6);

    if (rem_udp4_fd < 0 && rem_udp6_fd < 0) {
        uint8_t err_rep = (req->dst.atyp == S5_ATYP_IPV6) ? err6 : err4;
        (void)ui_Close(cli_udp_fd);
        (void)s5_send_reply(client_fd, err_rep, S5_NULL);
        return;
    }

    if (s5_send_reply(client_fd, S5_REP_OK, &bnd_addr) != 0) {
        (void)ui_Close(cli_udp_fd);
        if (rem_udp4_fd >= 0) (void)ui_Close(rem_udp4_fd);
        if (rem_udp6_fd >= 0) (void)ui_Close(rem_udp6_fd);
        return;
    }

    int expected_spawn = 1 + (rem_udp4_fd >= 0 ? 1 : 0) + (rem_udp6_fd >= 0 ? 1 : 0);

    /* Heap-allocate the shared association context: relay goroutines hold
     * pointers into it for the whole association lifetime, so a stack
     * frame is the wrong home (fragile against future control-flow edits
     * and invisible to lifetime reasoning). Freed below after the
     * ChanRecv barrier confirms every spawned goroutine has exited. */
    udp_assoc_ctx_t *ctx = malloc(sizeof(*ctx));
    if (!ctx) {
        (void)ui_Close(cli_udp_fd);
        if (rem_udp4_fd >= 0) (void)ui_Close(rem_udp4_fd);
        if (rem_udp6_fd >= 0) (void)ui_Close(rem_udp6_fd);
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->client_udp_fd  = cli_udp_fd;
    ctx->remote_udp4_fd = rem_udp4_fd;
    ctx->remote_udp6_fd = rem_udp6_fd;
    ctx->ctrl_peer      = *ctrl_peer;
    ctx->expected_port  = req->dst.port;
    ctx->ep_lock        = ui_MutexNew();
    ctx->done_ch        = ui_NewChan(sizeof(uint8_t), (size_t)expected_spawn);
    atomic_store_explicit(&ctx->stopped, false, memory_order_relaxed);
    atomic_store_explicit(&ctx->have_client_ep, false, memory_order_relaxed);

    if (ctx->ep_lock == 0 || ctx->done_ch == 0) {
        if (ctx->ep_lock) ui_MutexFree(ctx->ep_lock);
        if (ctx->done_ch) ui_ChanFree(ctx->done_ch);
        (void)ui_Close(cli_udp_fd);
        if (rem_udp4_fd >= 0) (void)ui_Close(rem_udp4_fd);
        if (rem_udp6_fd >= 0) (void)ui_Close(rem_udp6_fd);
        free(ctx);
        return;
    }

    udp_rem_arg_t rarg4 = {.ctx = ctx, .remote_fd = rem_udp4_fd};
    udp_rem_arg_t rarg6 = {.ctx = ctx, .remote_fd = rem_udp6_fd};

    int spawned = 0;
    uint64_t gid = 0;
    if (ui_TryGo1((void *)udp_client_to_remote, (uintptr_t)ctx, &gid) == 0) spawned++;
    if (rem_udp4_fd >= 0 &&
        ui_TryGo1((void *)udp_remote_to_client, (uintptr_t)&rarg4, &gid) == 0) spawned++;
    if (rem_udp6_fd >= 0 &&
        ui_TryGo1((void *)udp_remote_to_client, (uintptr_t)&rarg6, &gid) == 0) spawned++;

    if (spawned == expected_spawn) {
        /* RFC 1928: UDP association terminates when TCP control connection closes */
        uint8_t dummy[64];
        for (;;) {
            ssize_t n = ui_Recv(client_fd, dummy, sizeof(dummy), 0);
            if (n == 0) break;
            if (n < 0) {
                int err = s5_io_err(n);
                if (err == EINTR) continue;
                break;
            }
        }
    }

    atomic_store_explicit(&ctx->stopped, true, memory_order_release);
    (void)shutdown(cli_udp_fd, SHUT_RDWR);
    if (rem_udp4_fd >= 0) (void)shutdown(rem_udp4_fd, SHUT_RDWR);
    if (rem_udp6_fd >= 0) (void)shutdown(rem_udp6_fd, SHUT_RDWR);

    /* Barrier: every spawned goroutine acks via done_ch before exiting,
     * so after this loop nothing references ctx and it can be freed. */
    for (int i = 0; i < spawned; i++) {
        uint8_t sig = 0;
        ui_ChanRecv(ctx->done_ch, &sig);
    }

    (void)ui_Close(cli_udp_fd);
    if (rem_udp4_fd >= 0) (void)ui_Close(rem_udp4_fd);
    if (rem_udp6_fd >= 0) (void)ui_Close(rem_udp6_fd);
    ui_MutexFree(ctx->ep_lock);
    ui_ChanFree(ctx->done_ch);
    free(ctx);
}

/* ── Handshake timeout watchdog ──
 *
 * One global goroutine scans a fixed slot table every 200ms and
 * shutdown(2)s any connection still inside its SOCKS5 handshake past the
 * deadline. The client goroutine owns its fd throughout (the watchdog
 * only shutdowns, never closes) and unregisters its slot *before*
 * ui_Close, so a stale fd number can never be shutdown after reuse.
 * Slots are handed out from a mutex-guarded free stack: two lock ops per
 * connection, no per-connection goroutine or timer. */
#define S5_HS_TABLE     8192
#define S5_HS_SCAN_MS   200

typedef struct {
    int     fd;
    int64_t deadline_ms;
    int     used;
} s5_hs_slot_t;

static s5_hs_slot_t g_hs_slots[S5_HS_TABLE];
static int          g_hs_free_stack[S5_HS_TABLE];
static int          g_hs_free_top = -1;
static uint64_t     g_hs_lock; /* ui_MutexNew() */

static int64_t hs_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int hs_register(int fd, int64_t timeout_ms) {
    int idx = -1;
    ui_MutexLock(g_hs_lock);
    if (g_hs_free_top >= 0) {
        idx = g_hs_free_stack[g_hs_free_top--];
        g_hs_slots[idx].fd          = fd;
        g_hs_slots[idx].deadline_ms = hs_now_ms() + timeout_ms;
        g_hs_slots[idx].used        = 1;
    }
    ui_MutexUnlock(g_hs_lock);
    return idx; /* -1 = table full: connection runs without protection */
}

static void hs_unregister(int idx) {
    if (idx < 0) return;
    ui_MutexLock(g_hs_lock);
    g_hs_slots[idx].used = 0;
    g_hs_free_stack[++g_hs_free_top] = idx;
    ui_MutexUnlock(g_hs_lock);
}

static void hs_watchdog_goro(uintptr_t arg) {
    s5_server_t *srv = (s5_server_t *)arg;
    while (!atomic_load_explicit(&srv->stopping, memory_order_acquire)) {
        ui_Sleep(S5_HS_SCAN_MS);
        if (atomic_load_explicit(&srv->stopping, memory_order_acquire)) break;
        int64_t now = hs_now_ms();
        ui_MutexLock(g_hs_lock);
        for (int i = 0; i < S5_HS_TABLE; i++) {
            if (!g_hs_slots[i].used) continue;
            if (now >= g_hs_slots[i].deadline_ms)
                (void)shutdown(g_hs_slots[i].fd, SHUT_RDWR);
        }
        ui_MutexUnlock(g_hs_lock);
    }
}

static void handle_client_goro(uintptr_t arg) {
    conn_task_t *task = (conn_task_t *)arg;
    s5_server_t *srv  = task->srv;
    int fd            = task->client_fd;
    struct sockaddr_storage peer = task->client_addr;
    free(task);

    /* Register for the handshake watchdog: torn down in every exit path
     * below (unregister happens before ui_Close, see `done:`). */
    int hs_slot = -1;
    if (srv->cfg->handshake_timeout_ms > 0)
        hs_slot = hs_register(fd, srv->cfg->handshake_timeout_ms);

    if (srv->cfg->tcp_nodelay) {
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }

    if (s5_handshake_auth(fd, srv->cfg) != 0) {
        goto done;
    }

    s5_request_t req;
    uint8_t err_rep = S5_REP_GENERAL_FAIL;
    if (s5_read_request(fd, &req, &err_rep) != 0) {
        if (err_rep == S5_REP_ATYP_UNSUPP || err_rep == S5_REP_HOST_UNREACH) {
            (void)s5_send_reply(fd, err_rep, S5_NULL);
        }
        goto done;
    }

    /* Handshake over: command handling (relay/BIND/UDP) is not covered by
     * the handshake watchdog. */
    hs_unregister(hs_slot);
    hs_slot = -1;

    switch (req.cmd) {
    case S5_CMD_CONNECT:
        handle_connect(srv, fd, &req);
        break;
    case S5_CMD_BIND:
        handle_bind(srv, fd, &req);
        break;
    case S5_CMD_UDP_ASSOCIATE:
        handle_udp_associate(srv, fd, &req, &peer);
        break;
    default:
        (void)s5_send_reply(fd, S5_REP_CMD_UNSUPP, S5_NULL);
        break;
    }

done:
    /* Unregister BEFORE ui_Close: the watchdog only shutdowns fds it finds
     * registered, so a closed-and-reused fd number can never be hit. */
    hs_unregister(hs_slot);
    (void)ui_Close(fd);
    atomic_fetch_sub_explicit(&srv->active_conns, 1, memory_order_relaxed);
}

int s5_server_init(s5_server_t *srv, const s5_config_t *cfg) {
    memset(srv, 0, sizeof(*srv));
    srv->cfg = cfg;
    srv->listen_fd = -1;
    atomic_store_explicit(&srv->stopping, false, memory_order_relaxed);
    atomic_store_explicit(&srv->active_conns, 0, memory_order_relaxed);
    atomic_store_explicit(&srv->total_conns, 0, memory_order_relaxed);

    if (s5_bufpool_init(&srv->pool, cfg->buf_size, cfg->pool_max_bufs) != 0) {
        S5_LOGE("failed to initialize buffer pool");
        return -1;
    }

    /* Handshake watchdog state: slot freelist + mutex. */
    g_hs_lock = ui_MutexNew();
    g_hs_free_top = -1;
    for (int i = S5_HS_TABLE - 1; i >= 0; i--)
        g_hs_free_stack[++g_hs_free_top] = i;
    if (cfg->handshake_timeout_ms > 0 &&
        ui_TryGo1((void *)hs_watchdog_goro, (uintptr_t)srv, S5_NULL) != 0) {
        S5_LOGE("failed to spawn handshake watchdog");
        ui_MutexFree(g_hs_lock);
        s5_bufpool_fini(&srv->pool);
        return -1;
    }

    srv->listen_fd = freedom_open_listener(cfg, &srv->listen_family);
    if (srv->listen_fd < 0) {
        S5_LOGE("failed to bind/listen on %s:%u", cfg->listen_host, cfg->listen_port);
        s5_bufpool_fini(&srv->pool);
        return -1;
    }

    return 0;
}

void s5_server_request_stop(s5_server_t *srv) {
    if (!srv) return;
    atomic_store_explicit(&srv->stopping, true, memory_order_release);
    if (srv->listen_fd >= 0) {
        (void)shutdown(srv->listen_fd, SHUT_RDWR);
    }
}

void s5_server_run(s5_server_t *srv) {
    S5_LOGI("ui-socks5 listening on %s:%u (iface=%s, auth=%s, udp=%s, bind=%s, max_conns=%u)",
            srv->cfg->listen_host, srv->cfg->listen_port,
            srv->cfg->out_iface[0] ? srv->cfg->out_iface : "default",
            srv->cfg->user_count > 0 ? (srv->cfg->allow_no_auth ? "userpass+none" : "userpass") : "none",
            srv->cfg->allow_udp ? "on" : "off",
            srv->cfg->allow_bind ? "on" : "off",
            srv->cfg->max_conns);

    while (!atomic_load_explicit(&srv->stopping, memory_order_acquire)) {
        struct sockaddr_storage cli_ss;
        socklen_t cli_len = sizeof(cli_ss);
        int64_t r = ui_Accept(srv->listen_fd, (struct sockaddr *)&cli_ss, &cli_len);
        if (r < 0) {
            int err = s5_io_err(r);
            if (atomic_load_explicit(&srv->stopping, memory_order_acquire)) break;
            if (err == EINTR || err == EAGAIN || err == EWOULDBLOCK) continue;
            if (err == ECONNABORTED) continue;
            S5_LOGW("accept error: %s", strerror(err));
            continue;
        }

        int cli_fd = (int)r;
        uint32_t cur = atomic_fetch_add_explicit(&srv->active_conns, 1, memory_order_relaxed) + 1;
        if (cur > srv->cfg->max_conns) {
            atomic_fetch_sub_explicit(&srv->active_conns, 1, memory_order_relaxed);
            (void)ui_Close(cli_fd);
            continue;
        }

        conn_task_t *task = (conn_task_t *)malloc(sizeof(*task));
        if (!task) {
            atomic_fetch_sub_explicit(&srv->active_conns, 1, memory_order_relaxed);
            (void)ui_Close(cli_fd);
            continue;
        }
        task->srv             = srv;
        task->client_fd       = cli_fd;
        task->client_addr     = cli_ss;
        task->client_addr_len = cli_len;

        uint64_t gid = 0;
        if (ui_TryGo1((void *)handle_client_goro, (uintptr_t)task, &gid) != 0) {
            /* Graceful load shedding under goroutine/memory exhaustion */
            free(task);
            atomic_fetch_sub_explicit(&srv->active_conns, 1, memory_order_relaxed);
            (void)ui_Close(cli_fd);
            continue;
        }
        atomic_fetch_add_explicit(&srv->total_conns, 1, memory_order_relaxed);
    }

    S5_LOGI("listener stopped (total_conns=%llu, active=%u)",
            (unsigned long long)atomic_load_explicit(&srv->total_conns, memory_order_relaxed),
            atomic_load_explicit(&srv->active_conns, memory_order_relaxed));
}

void s5_server_fini(s5_server_t *srv) {
    if (!srv) return;
    if (srv->listen_fd >= 0) {
        (void)close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    /* Give in-flight relay goroutines a bounded grace period to return
     * their buffers before the pool (and its mutex) is freed. */
    s5_bufpool_drain(&srv->pool, 2000);
    s5_bufpool_fini(&srv->pool);
    ui_MutexFree(g_hs_lock);
}
