#ifndef UI_SOCKS5_RELAY_H
#define UI_SOCKS5_RELAY_H

#include "compat.h"

#include <stddef.h>
#include <stdint.h>

typedef struct s5_bufpool_node {
    struct s5_bufpool_node *next;
} s5_bufpool_node_t;

typedef struct {
    size_t             buf_size;
    uint32_t           max_cached;
    _Atomic uint32_t   cached;
    _Atomic int32_t    in_use; /* buffers checked out right now (get..put) */
    uint64_t           lock; /* ui_MutexNew() handle */
    s5_bufpool_node_t *head;
} s5_bufpool_t;

S5_NODISCARD int   s5_bufpool_init(s5_bufpool_t *pool, size_t buf_size, uint32_t max_cached);
void               s5_bufpool_fini(s5_bufpool_t *pool);
/* Wait until every checked-out buffer has been returned (bounded), so that
 * fini never races an in-flight s5_bufpool_put/get from a still-draining
 * relay goroutine. */
void               s5_bufpool_drain(s5_bufpool_t *pool, uint32_t timeout_ms);
S5_NODISCARD void *s5_bufpool_get(s5_bufpool_t *pool);
void                s5_bufpool_put(s5_bufpool_t *pool, void *buf);

/* Bidirectional TCP relay using apeiroha/ui goroutines + io_uring.
 * Half-closes both sides cleanly before returning.
 * Only spawns 1 auxiliary goroutine; the other direction runs on the caller goroutine
 * to halve stack memory footprint per connection. */
void s5_relay_tcp(int client_fd, int remote_fd, s5_bufpool_t *pool);

#endif /* UI_SOCKS5_RELAY_H */
