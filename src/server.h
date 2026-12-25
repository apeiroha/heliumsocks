#ifndef UI_SOCKS5_SERVER_H
#define UI_SOCKS5_SERVER_H

#include "config.h"
#include "relay.h"

#include <stdint.h>

typedef struct {
    const s5_config_t *cfg;
    s5_bufpool_t       pool;
    int                listen_fd;
    int                listen_family;
    _Atomic bool       stopping;
    _Atomic uint32_t   active_conns;
    _Atomic uint64_t   total_conns;
} s5_server_t;

S5_NODISCARD int  s5_server_init(s5_server_t *srv, const s5_config_t *cfg);
void               s5_server_request_stop(s5_server_t *srv);
void               s5_server_run(s5_server_t *srv);
void               s5_server_fini(s5_server_t *srv);

#endif /* UI_SOCKS5_SERVER_H */
