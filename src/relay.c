#include "relay.h"
#include <stdatomic.h>
#include "socks5.h"
#include "ui.h"

#include <errno.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

int s5_bufpool_init(s5_bufpool_t *pool, size_t buf_size, uint32_t max_cached) {
    if (!pool || buf_size < sizeof(s5_bufpool_node_t)) return -1;
    pool->buf_size   = buf_size;
    pool->max_cached = max_cached;
    atomic_store_explicit(&pool->cached, 0, memory_order_relaxed);
    atomic_store_explicit(&pool->in_use, 0, memory_order_relaxed);
    pool->head = S5_NULL;
    pool->lock = ui_MutexNew();
    return (pool->lock != 0) ? 0 : -1;
}

/* Block until all checked-out buffers are back (bounded wait), so that
 * fini never frees the pool while a draining relay goroutine is still
 * about to s5_bufpool_put — that was the shutdown use-after-free. */
void s5_bufpool_drain(s5_bufpool_t *pool, uint32_t timeout_ms) {
    if (!pool) return;
    for (uint32_t waited = 0; waited < timeout_ms; waited += 10) {
        if (atomic_load_explicit(&pool->in_use, memory_order_acquire) == 0)
            return;
        ui_Sleep(10);
    }
    S5_LOGW("bufpool drain timeout with %d buffer(s) still checked out",
            atomic_load_explicit(&pool->in_use, memory_order_acquire));
}

void s5_bufpool_fini(s5_bufpool_t *pool) {
    if (!pool) return;
    if (pool->lock != 0) {
        ui_MutexLock(pool->lock);
        s5_bufpool_node_t *cur = pool->head;
        pool->head = S5_NULL;
        atomic_store_explicit(&pool->cached, 0, memory_order_relaxed);
        ui_MutexUnlock(pool->lock);

        while (cur) {
            s5_bufpool_node_t *next = cur->next;
            free(cur);
            cur = next;
        }
        ui_MutexFree(pool->lock);
        pool->lock = 0;
    }
}

void *s5_bufpool_get(s5_bufpool_t *pool) {
    if (pool && pool->lock != 0 && pool->max_cached > 0) {
        ui_MutexLock(pool->lock);
        s5_bufpool_node_t *node = pool->head;
        if (node) {
            pool->head = node->next;
            atomic_fetch_sub_explicit(&pool->cached, 1, memory_order_relaxed);
            ui_MutexUnlock(pool->lock);
            atomic_fetch_add_explicit(&pool->in_use, 1, memory_order_relaxed);
            return node;
        }
        ui_MutexUnlock(pool->lock);
    }
    void *fresh = malloc(pool->buf_size);
    if (fresh) atomic_fetch_add_explicit(&pool->in_use, 1, memory_order_relaxed);
    return fresh;
}

void s5_bufpool_put(s5_bufpool_t *pool, void *buf) {
    if (!buf) return;
    if (pool) {
        /* Return the data pages to the kernel before the buffer re-enters
         * the pool (or the heap). The buffer is pure scratch space: its
         * contents are fully rewritten on every s5_bufpool_get cycle, so
         * dropping the pages has no data semantics and the next user
         * just faults zero pages back in. Without this, the pool retains
         * every page ever touched for the lifetime of the process
         * (measured: 41MB idle RSS after 300x16MB of relay traffic).
         *
         * madvise requires a page-aligned address: malloc pointers are
         * 16B-aligned, so round the range inward to full pages belonging
         * to this buffer. Partial edge pages (and the malloc header) are
         * left alone. */
        uintptr_t start = (uintptr_t)buf;
        uintptr_t end   = start + pool->buf_size;
        uintptr_t page  = (uintptr_t)sysconf(_SC_PAGESIZE);
        uintptr_t a     = (start + page - 1) & ~(page - 1);
        uintptr_t b     = end & ~(page - 1);
        if (b > a) (void)madvise((void *)a, b - a, MADV_DONTNEED);
        atomic_fetch_sub_explicit(&pool->in_use, 1, memory_order_relaxed);
    }
    if (pool && pool->lock != 0 &&
        atomic_load_explicit(&pool->cached, memory_order_relaxed) < pool->max_cached) {
        s5_bufpool_node_t *node = (s5_bufpool_node_t *)buf;
        ui_MutexLock(pool->lock);
        if (atomic_load_explicit(&pool->cached, memory_order_relaxed) < pool->max_cached) {
            node->next = pool->head;
            pool->head = node;
            atomic_fetch_add_explicit(&pool->cached, 1, memory_order_relaxed);
            ui_MutexUnlock(pool->lock);
            return;
        }
        ui_MutexUnlock(pool->lock);
    }
    free(buf);
}

static void pump_one_way(int src_fd, int dst_fd, s5_bufpool_t *pool) {
    uint8_t *buf = (uint8_t *)s5_bufpool_get(pool);
    if (!buf) return;

    const size_t cap = pool->buf_size;
    for (;;) {
        ssize_t n = ui_Recv(src_fd, buf, cap, 0);
        if (n > 0) {
            if (s5_write_all(dst_fd, buf, (size_t)n) != 0) {
                break;
            }
            continue;
        }
        if (n == 0) {
            /* Clean EOF: propagate half-close.
             * Use POSIX shutdown() directly because apeiroha/ui's ui_Shutdown()
             * sets sqe->rw_flags instead of sqe->len for IORING_OP_SHUTDOWN. */
            (void)shutdown(dst_fd, SHUT_WR);
            break;
        }
        int err = s5_io_err(n);
        if (err == EINTR) continue;
        break;
    }

    s5_bufpool_put(pool, buf);
}

typedef struct {
    int           src_fd;
    int           dst_fd;
    s5_bufpool_t *pool;
    uint64_t      done_ch;
} relay_ctx_t;

static void relay_worker(uintptr_t arg) {
    relay_ctx_t *ctx = (relay_ctx_t *)arg;
    pump_one_way(ctx->src_fd, ctx->dst_fd, ctx->pool);
    uint8_t sig = 1;
    ui_ChanSend(ctx->done_ch, &sig);
}

void s5_relay_tcp(int client_fd, int remote_fd, s5_bufpool_t *pool) {
    uint64_t done_ch = ui_NewChan(sizeof(uint8_t), 1);
    if (done_ch == 0) {
        return;
    }

    relay_ctx_t ctx = {
        .src_fd  = remote_fd,
        .dst_fd  = client_fd,
        .pool    = pool,
        .done_ch = done_ch,
    };

    uint64_t gid = 0;
    if (ui_TryGo1((void *)relay_worker, (uintptr_t)&ctx, &gid) != 0) {
        /* Runtime exhausted: fail cleanly instead of aborting process */
        ui_ChanFree(done_ch);
        return;
    }

    /* Current goroutine pumps client -> remote (saves 1 goroutine stack) */
    pump_one_way(client_fd, remote_fd, pool);

    /* Wait for remote -> client goroutine to finish */
    uint8_t sig = 0;
    ui_ChanRecv(done_ch, &sig);
    ui_ChanFree(done_ch);
}
