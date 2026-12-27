#ifndef UI_SOCKS5_CONFIG_H
#define UI_SOCKS5_CONFIG_H

#include "compat.h"

#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    UI_S5_MAX_USERS              = 64,
    UI_S5_MAX_CRED_LEN           = 255,
    UI_S5_MAX_HOST_LEN           = 256,
    UI_S5_DEFAULT_BUF            = 65536,  /* 64 KiB relay buffer (tuned: p99 -70%, CPU/GB -35%, RSS +8KB/conn — see bench/results/helium_tune.json) */
    UI_S5_MIN_BUF                = 4096,
    UI_S5_MAX_BUF                = 262144, /* 256 KiB */
    UI_S5_DEFAULT_PORT           = 1080,
    UI_S5_DEFAULT_MAX_CONNS      = 8192,
    UI_S5_DEFAULT_POOL_CAP       = 4096,   /* max pooled relay buffers */
    UI_S5_DEFAULT_STACK_LIMIT_MB = 8,
};

typedef enum {
    S5_LOG_ERROR = 0,
    S5_LOG_WARN  = 1,
    S5_LOG_INFO  = 2,
    S5_LOG_DEBUG = 3,
} s5_log_level_t;

typedef enum {
    S5_TRIM_NONE     = 0,
    S5_TRIM_FREE     = 1,
    S5_TRIM_DONTNEED = 2,
} s5_stack_trim_t;

typedef struct {
    char user[UI_S5_MAX_CRED_LEN + 1];
    char pass[UI_S5_MAX_CRED_LEN + 1];
    uint8_t user_len;
    uint8_t pass_len;
} s5_user_t;

typedef struct {
    /* Listener */
    char     listen_host[UI_S5_MAX_HOST_LEN];
    uint16_t listen_port;
    int      backlog;
    bool     reuse_port;
    bool     ipv6_only;

    /* Freedom-out outbound settings */
    char     out_iface[IFNAMSIZ];          /* SO_BINDTODEVICE interface name, e.g. eth0 */
    bool     iface_strict;                 /* Fail instead of falling back to src IP bind */
    char     bind_ip4[64];                 /* Optional explicit outbound IPv4 */
    char     bind_ip6[64];                 /* Optional explicit outbound IPv6 */
    uint32_t fwmark;                       /* Optional SO_MARK (0 = disabled) */
    bool     tcp_nodelay;
    bool     tcp_keepalive;

    /* SOCKS5 protocol / auth options */
    bool      allow_no_auth;
    bool      allow_udp;
    bool      allow_bind;
    uint32_t  handshake_timeout_ms; /* Incomplete-handshake watchdog (0 = off) */
    s5_user_t users[UI_S5_MAX_USERS];
    size_t    user_count;

    /* Runtime / memory tuning */
    int64_t         vcpus;                 /* 0 = auto (CPU cores) */
    uint32_t        stack_limit_mb;        /* ui_SetStackMemoryLimit in MiB (0 = unlimited) */
    s5_stack_trim_t stack_trim;
    uint32_t        idle_wait_ms;          /* ui_SetIdleWaitMs */
    uint32_t        io_spin_iters;         /* ui_SetIOSpinIters */
    uint32_t        yield_io_mask;         /* ui_SetYieldIOMask */

    /* Buffer & connection limits */
    size_t   buf_size;
    uint32_t pool_max_bufs;
    uint32_t max_conns;
    uint32_t connect_timeout_ms;
    uint32_t idle_timeout_ms;

    /* Logging */
    s5_log_level_t log_level;
} s5_config_t;

void s5_config_init_defaults(s5_config_t *cfg);
int  s5_config_parse_args(s5_config_t *cfg, int argc, char **argv);
void s5_config_print_usage(const char *prog);

/* Logging helpers */
void s5_log_set_level(s5_log_level_t level);
void s5_log(s5_log_level_t level, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

#define S5_LOGE(...) s5_log(S5_LOG_ERROR, __VA_ARGS__)
#define S5_LOGW(...) s5_log(S5_LOG_WARN,  __VA_ARGS__)
#define S5_LOGI(...) s5_log(S5_LOG_INFO,  __VA_ARGS__)
#define S5_LOGD(...) s5_log(S5_LOG_DEBUG, __VA_ARGS__)

#endif /* UI_SOCKS5_CONFIG_H */
