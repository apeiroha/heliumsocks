#include "config.h"
#include <stdatomic.h>

#include <errno.h>
#include <getopt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static _Atomic int g_log_level = (int)S5_LOG_INFO;

void s5_log_set_level(s5_log_level_t level) {
    atomic_store_explicit(&g_log_level, (int)level, memory_order_relaxed);
}

void s5_log(s5_log_level_t level, const char *fmt, ...) {
    if ((int)level > atomic_load_explicit(&g_log_level, memory_order_relaxed)) {
        return;
    }

    static const char *const k_tags[] = {"ERR", "WRN", "INF", "DBG"};
    const char *tag = ((unsigned)level < 4) ? k_tags[level] : "LOG";

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_buf;
    gmtime_r(&ts.tv_sec, &tm_buf);

    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (n < 0) return;

    fprintf(stderr, "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ [%s] %s\n",
            tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
            tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec,
            ts.tv_nsec / 1000000L, tag, msg);
}

void s5_config_init_defaults(s5_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->listen_host, sizeof(cfg->listen_host), "0.0.0.0");
    cfg->listen_port        = (uint16_t)UI_S5_DEFAULT_PORT;
    cfg->backlog            = 1024;
    cfg->reuse_port         = false;
    cfg->ipv6_only          = false;

    cfg->out_iface[0]       = '\0';
    cfg->iface_strict       = false;
    cfg->bind_ip4[0]        = '\0';
    cfg->bind_ip6[0]        = '\0';
    cfg->fwmark             = 0;
    cfg->tcp_nodelay        = true;
    cfg->tcp_keepalive      = true;

    cfg->allow_no_auth      = true;
    cfg->allow_udp          = true;
    cfg->allow_bind         = true;
    cfg->user_count         = 0;

    cfg->vcpus              = 0; /* auto */
    cfg->stack_limit_mb     = UI_S5_DEFAULT_STACK_LIMIT_MB;
    cfg->stack_trim         = S5_TRIM_DONTNEED;
    cfg->idle_wait_ms       = 100;
    cfg->io_spin_iters      = 64;
    cfg->yield_io_mask      = 255;

    cfg->buf_size           = UI_S5_DEFAULT_BUF;
    cfg->pool_max_bufs      = UI_S5_DEFAULT_POOL_CAP;
    cfg->max_conns          = UI_S5_DEFAULT_MAX_CONNS;
    cfg->connect_timeout_ms = 10000;
    cfg->idle_timeout_ms    = 300000;
    cfg->handshake_timeout_ms = 10000;

    cfg->log_level          = S5_LOG_INFO;
}

static int parse_u32(const char *s, uint32_t min_v, uint32_t max_v, uint32_t *out) {
    if (!s || !*s) return -1;
    errno = 0;
    char *end = S5_NULL;
    unsigned long val = strtoul(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || val < min_v || val > max_v) {
        return -1;
    }
    *out = (uint32_t)val;
    return 0;
}

static int add_user(s5_config_t *cfg, const char *spec) {
    if (cfg->user_count >= UI_S5_MAX_USERS) {
        fprintf(stderr, "error: max %d users exceeded\n", UI_S5_MAX_USERS);
        return -1;
    }
    const char *colon = strchr(spec, ':');
    if (!colon) {
        fprintf(stderr, "error: --user expects USER:PASS format\n");
        return -1;
    }
    size_t ulen = (size_t)(colon - spec);
    size_t plen = strlen(colon + 1);
    if (ulen == 0 || ulen > UI_S5_MAX_CRED_LEN || plen > UI_S5_MAX_CRED_LEN) {
        fprintf(stderr, "error: username/password length out of range (1..255 / 0..255)\n");
        return -1;
    }
    s5_user_t *u = &cfg->users[cfg->user_count++];
    memcpy(u->user, spec, ulen);
    u->user[ulen] = '\0';
    u->user_len = (uint8_t)ulen;
    memcpy(u->pass, colon + 1, plen);
    u->pass[plen] = '\0';
    u->pass_len = (uint8_t)plen;
    return 0;
}

void s5_config_print_usage(const char *prog) {
    printf(
        "Usage: %s [options]\n"
        "\n"
        "Listener:\n"
        "  -l, --listen HOST        Listen address (default: 0.0.0.0, use :: for dual-stack)\n"
        "  -p, --port PORT          Listen port (default: 1080)\n"
        "      --backlog N          Listen backlog (default: 1024)\n"
        "      --reuse-port         Enable SO_REUSEPORT on listener\n"
        "      --ipv6-only          Enable IPV6_V6ONLY for IPv6 listener\n"
        "\n"
        "Freedom-out (outbound):\n"
        "  -i, --interface IFACE    Bind outbound sockets to interface (SO_BINDTODEVICE)\n"
        "      --iface-strict       Fail if SO_BINDTODEVICE is unavailable (no src-IP fallback)\n"
        "      --bind-ip4 IP        Explicit outbound IPv4 source address\n"
        "      --bind-ip6 IP        Explicit outbound IPv6 source address\n"
        "      --fwmark MARK        Set SO_MARK on outbound sockets (decimal)\n"
        "      --no-nodelay         Disable TCP_NODELAY\n"
        "      --no-keepalive       Disable SO_KEEPALIVE\n"
        "\n"
        "SOCKS5 Auth & Commands:\n"
        "  -u, --user USER:PASS     Add RFC 1929 account (repeatable; disables NO_AUTH unless\n"
        "                           --allow-no-auth is explicitly given)\n"
        "      --allow-no-auth      Allow unauthenticated method 0x00 alongside auth users\n"
        "      --no-udp             Disable UDP ASSOCIATE command\n"
        "      --no-bind            Disable BIND command\n"
        "\n"
        "Runtime & Memory Tuning (apeiroha/ui):\n"
        "  -t, --vcpus N            Number of vCPU threads (1..64, default: auto)\n"
        "      --stack-limit-mb N   Goroutine stack pool cap in MiB (0 = unlimited, default: 8)\n"
        "      --stack-trim MODE    none | free | dontneed (default: dontneed)\n"
        "      --buf-size BYTES     Relay buffer size (4096..262144, default: 65536)\n"
        "      --pool-max N         Max cached relay buffers (default: 4096)\n"
        "      --max-conns N        Max concurrent client connections (default: 8192)\n"
        "      --idle-wait-ms N     Idle vCPU fallback wait in ms (default: 100)\n"
        "      --io-spin-iters N    Optimistic I/O completion spin count (default: 64)\n"
        "      --yield-io-mask N    Yield after N consecutive I/O completions (default: 255)\n"
        "      --connect-timeout N  Outbound connect timeout in ms (default: 10000)\n"
        "      --idle-timeout N     Idle timeout in ms (default: 300000)\n"
        "      --handshake-timeout N  Incomplete SOCKS5 handshake timeout in ms\n"
        "                            (0 = off, default: 10000)\n"
        "\n"
        "Logging:\n"
        "      --log-level LEVEL    error | warn | info | debug (default: info)\n"
        "  -h, --help               Show this help\n",
        prog ? prog : "ui-socks5");
}

enum {
    OPT_BACKLOG = 1000,
    OPT_REUSE_PORT,
    OPT_IPV6_ONLY,
    OPT_IFACE_STRICT,
    OPT_BIND_IP4,
    OPT_BIND_IP6,
    OPT_FWMARK,
    OPT_NO_NODELAY,
    OPT_NO_KEEPALIVE,
    OPT_ALLOW_NO_AUTH,
    OPT_NO_UDP,
    OPT_NO_BIND,
    OPT_STACK_LIMIT_MB,
    OPT_STACK_TRIM,
    OPT_BUF_SIZE,
    OPT_POOL_MAX,
    OPT_MAX_CONNS,
    OPT_IDLE_WAIT_MS,
    OPT_IO_SPIN_ITERS,
    OPT_YIELD_IO_MASK,
    OPT_CONNECT_TIMEOUT,
    OPT_IDLE_TIMEOUT,
    OPT_HANDSHAKE_TIMEOUT,
    OPT_LOG_LEVEL,
};

int s5_config_parse_args(s5_config_t *cfg, int argc, char **argv) {
    static const struct option long_opts[] = {
        {"listen",          required_argument, S5_NULL, 'l'},
        {"port",            required_argument, S5_NULL, 'p'},
        {"interface",       required_argument, S5_NULL, 'i'},
        {"user",            required_argument, S5_NULL, 'u'},
        {"vcpus",           required_argument, S5_NULL, 't'},
        {"help",            no_argument,       S5_NULL, 'h'},
        {"backlog",         required_argument, S5_NULL, OPT_BACKLOG},
        {"reuse-port",      no_argument,       S5_NULL, OPT_REUSE_PORT},
        {"ipv6-only",       no_argument,       S5_NULL, OPT_IPV6_ONLY},
        {"iface-strict",    no_argument,       S5_NULL, OPT_IFACE_STRICT},
        {"bind-ip4",        required_argument, S5_NULL, OPT_BIND_IP4},
        {"bind-ip6",        required_argument, S5_NULL, OPT_BIND_IP6},
        {"fwmark",          required_argument, S5_NULL, OPT_FWMARK},
        {"no-nodelay",      no_argument,       S5_NULL, OPT_NO_NODELAY},
        {"no-keepalive",    no_argument,       S5_NULL, OPT_NO_KEEPALIVE},
        {"allow-no-auth",   no_argument,       S5_NULL, OPT_ALLOW_NO_AUTH},
        {"no-udp",          no_argument,       S5_NULL, OPT_NO_UDP},
        {"no-bind",         no_argument,       S5_NULL, OPT_NO_BIND},
        {"stack-limit-mb",  required_argument, S5_NULL, OPT_STACK_LIMIT_MB},
        {"stack-trim",      required_argument, S5_NULL, OPT_STACK_TRIM},
        {"buf-size",        required_argument, S5_NULL, OPT_BUF_SIZE},
        {"pool-max",        required_argument, S5_NULL, OPT_POOL_MAX},
        {"max-conns",       required_argument, S5_NULL, OPT_MAX_CONNS},
        {"idle-wait-ms",    required_argument, S5_NULL, OPT_IDLE_WAIT_MS},
        {"io-spin-iters",   required_argument, S5_NULL, OPT_IO_SPIN_ITERS},
        {"yield-io-mask",   required_argument, S5_NULL, OPT_YIELD_IO_MASK},
        {"connect-timeout", required_argument, S5_NULL, OPT_CONNECT_TIMEOUT},
        {"idle-timeout",    required_argument, S5_NULL, OPT_IDLE_TIMEOUT},
        {"handshake-timeout", required_argument, S5_NULL, OPT_HANDSHAKE_TIMEOUT},
        {"log-level",       required_argument, S5_NULL, OPT_LOG_LEVEL},
        {S5_NULL, 0, S5_NULL, 0},
    };

    bool explicit_no_auth = false;
    uint32_t tmp = 0;
    int opt;
    while ((opt = getopt_long(argc, argv, "l:p:i:u:t:h", long_opts, S5_NULL)) != -1) {
        switch (opt) {
        case 'l':
            if (strlen(optarg) >= sizeof(cfg->listen_host)) {
                fprintf(stderr, "error: listen host too long\n");
                return -1;
            }
            snprintf(cfg->listen_host, sizeof(cfg->listen_host), "%s", optarg);
            break;
        case 'p':
            if (parse_u32(optarg, 1, 65535, &tmp) != 0) {
                fprintf(stderr, "error: invalid port: %s\n", optarg);
                return -1;
            }
            cfg->listen_port = (uint16_t)tmp;
            break;
        case 'i':
            if (strlen(optarg) == 0 || strlen(optarg) >= IFNAMSIZ) {
                fprintf(stderr, "error: invalid interface name: %s\n", optarg);
                return -1;
            }
            snprintf(cfg->out_iface, sizeof(cfg->out_iface), "%s", optarg);
            break;
        case 'u':
            if (add_user(cfg, optarg) != 0) return -1;
            break;
        case 't':
            if (parse_u32(optarg, 1, 64, &tmp) != 0) {
                fprintf(stderr, "error: vcpus must be 1..64\n");
                return -1;
            }
            cfg->vcpus = (int64_t)tmp;
            break;
        case 'h':
            s5_config_print_usage(argv[0]);
            return 1;
        case OPT_BACKLOG:
            if (parse_u32(optarg, 1, 65535, &tmp) != 0) return -1;
            cfg->backlog = (int)tmp;
            break;
        case OPT_REUSE_PORT:
            cfg->reuse_port = true;
            break;
        case OPT_IPV6_ONLY:
            cfg->ipv6_only = true;
            break;
        case OPT_IFACE_STRICT:
            cfg->iface_strict = true;
            break;
        case OPT_BIND_IP4:
            snprintf(cfg->bind_ip4, sizeof(cfg->bind_ip4), "%s", optarg);
            break;
        case OPT_BIND_IP6:
            snprintf(cfg->bind_ip6, sizeof(cfg->bind_ip6), "%s", optarg);
            break;
        case OPT_FWMARK:
            if (parse_u32(optarg, 0, UINT32_MAX, &cfg->fwmark) != 0) return -1;
            break;
        case OPT_NO_NODELAY:
            cfg->tcp_nodelay = false;
            break;
        case OPT_NO_KEEPALIVE:
            cfg->tcp_keepalive = false;
            break;
        case OPT_ALLOW_NO_AUTH:
            explicit_no_auth = true;
            cfg->allow_no_auth = true;
            break;
        case OPT_NO_UDP:
            cfg->allow_udp = false;
            break;
        case OPT_NO_BIND:
            cfg->allow_bind = false;
            break;
        case OPT_STACK_LIMIT_MB:
            if (parse_u32(optarg, 0, 65536, &cfg->stack_limit_mb) != 0) return -1;
            break;
        case OPT_STACK_TRIM:
            if (strcmp(optarg, "none") == 0) cfg->stack_trim = S5_TRIM_NONE;
            else if (strcmp(optarg, "free") == 0) cfg->stack_trim = S5_TRIM_FREE;
            else if (strcmp(optarg, "dontneed") == 0) cfg->stack_trim = S5_TRIM_DONTNEED;
            else {
                fprintf(stderr, "error: invalid stack-trim mode: %s\n", optarg);
                return -1;
            }
            break;
        case OPT_BUF_SIZE:
            if (parse_u32(optarg, (uint32_t)UI_S5_MIN_BUF, (uint32_t)UI_S5_MAX_BUF, &tmp) != 0) {
                fprintf(stderr, "error: buf-size must be %d..%d\n", UI_S5_MIN_BUF, UI_S5_MAX_BUF);
                return -1;
            }
            cfg->buf_size = (size_t)tmp;
            break;
        case OPT_POOL_MAX:
            if (parse_u32(optarg, 0, 1000000, &cfg->pool_max_bufs) != 0) return -1;
            break;
        case OPT_MAX_CONNS:
            if (parse_u32(optarg, 1, 1000000, &cfg->max_conns) != 0) return -1;
            break;
        case OPT_IDLE_WAIT_MS:
            if (parse_u32(optarg, 1, 60000, &cfg->idle_wait_ms) != 0) return -1;
            break;
        case OPT_IO_SPIN_ITERS:
            if (parse_u32(optarg, 0, 100000, &cfg->io_spin_iters) != 0) return -1;
            break;
        case OPT_YIELD_IO_MASK:
            if (parse_u32(optarg, 0, 65535, &cfg->yield_io_mask) != 0) return -1;
            break;
        case OPT_CONNECT_TIMEOUT:
            if (parse_u32(optarg, 100, 600000, &cfg->connect_timeout_ms) != 0) return -1;
            break;
        case OPT_IDLE_TIMEOUT:
            if (parse_u32(optarg, 0, 86400000, &cfg->idle_timeout_ms) != 0) return -1;
            break;
        case OPT_HANDSHAKE_TIMEOUT:
            if (parse_u32(optarg, 0, 3600000, &cfg->handshake_timeout_ms) != 0) return -1;
            break;
        case OPT_LOG_LEVEL:
            if (strcmp(optarg, "error") == 0) cfg->log_level = S5_LOG_ERROR;
            else if (strcmp(optarg, "warn") == 0) cfg->log_level = S5_LOG_WARN;
            else if (strcmp(optarg, "info") == 0) cfg->log_level = S5_LOG_INFO;
            else if (strcmp(optarg, "debug") == 0) cfg->log_level = S5_LOG_DEBUG;
            else {
                fprintf(stderr, "error: invalid log-level: %s\n", optarg);
                return -1;
            }
            break;
        default:
            return -1;
        }
    }

    if (cfg->user_count > 0 && !explicit_no_auth) {
        cfg->allow_no_auth = false;
    }
    return 0;
}
