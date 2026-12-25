#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static ssize_t read_full(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, p + got, n - got, 0);
        if (r > 0) { got += (size_t)r; continue; }
        if (r == 0) return (ssize_t)got;
        if (errno == EINTR) continue;
        return -1;
    }
    return (ssize_t)got;
}

static int write_full(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t r = send(fd, p + sent, n - sent, MSG_NOSIGNAL);
        if (r > 0) { sent += (size_t)r; continue; }
        if (r < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int tcp_connect_v4(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int socks5_connect(uint16_t proxy_port, uint16_t target_port) {
    int fd = tcp_connect_v4(proxy_port);
    if (fd < 0) return -1;

    uint8_t greet[3] = {0x05, 0x01, 0x00};
    if (write_full(fd, greet, 3) != 0) { close(fd); return -1; }
    uint8_t gresp[2];
    if (read_full(fd, gresp, 2) != 2 || gresp[0] != 0x05 || gresp[1] != 0x00) {
        close(fd); return -1;
    }

    uint8_t req[10] = {0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1,
                       (uint8_t)(target_port >> 8), (uint8_t)(target_port & 0xFF)};
    if (write_full(fd, req, 10) != 0) { close(fd); return -1; }
    uint8_t rresp[10];
    if (read_full(fd, rresp, 10) != 10 || rresp[0] != 0x05 || rresp[1] != 0x00) {
        close(fd); return -1;
    }
    return fd;
}

static int socks5_udp_assoc(uint16_t proxy_port, uint16_t *out_udp_port) {
    int fd = tcp_connect_v4(proxy_port);
    if (fd < 0) return -1;

    uint8_t greet[3] = {0x05, 0x01, 0x00};
    if (write_full(fd, greet, 3) != 0) { close(fd); return -1; }
    uint8_t gresp[2];
    if (read_full(fd, gresp, 2) != 2 || gresp[1] != 0x00) { close(fd); return -1; }

    uint8_t req[10] = {0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    if (write_full(fd, req, 10) != 0) { close(fd); return -1; }
    uint8_t rresp[10];
    if (read_full(fd, rresp, 10) != 10 || rresp[1] != 0x00) { close(fd); return -1; }
    *out_udp_port = (uint16_t)(((uint16_t)rresp[8] << 8) | rresp[9]);
    return fd;
}

/* ---- Built-in TCP echo/sink & UDP echo backend ---- */
static volatile int g_stop = 0;

static void *echo_conn_thread(void *arg) {
    int fd = *(int *)arg;
    free(arg);
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        if (write_full(fd, buf, (size_t)n) != 0) break;
    }
    close(fd);
    return NULL;
}

static void *sink_conn_thread(void *arg) {
    int fd = *(int *)arg;
    free(arg);
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
    }
    close(fd);
    return NULL;
}

typedef struct {
    int listen_fd;
    int is_sink;
} server_arg_t;

static void *tcp_backend_loop(void *arg) {
    server_arg_t *sa = (server_arg_t *)arg;
    while (!g_stop) {
        int cfd = accept(sa->listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (g_stop) break;
            continue;
        }
        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        int *p = malloc(sizeof(int));
        *p = cfd;
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&attr, 262144);
        pthread_create(&th, &attr, sa->is_sink ? sink_conn_thread : echo_conn_thread, p);
        pthread_attr_destroy(&attr);
    }
    return NULL;
}

static void *udp_echo_loop(void *arg) {
    int fd = *(int *)arg;
    uint8_t buf[4096];
    while (!g_stop) {
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) {
            if (g_stop) break;
            continue;
        }
        sendto(fd, buf, (size_t)n, 0, (struct sockaddr *)&from, flen);
    }
    return NULL;
}

static int make_tcp_listener(uint16_t *out_port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(fd, 1024) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof(sin);
    getsockname(fd, (struct sockaddr *)&sin, &sl);
    *out_port = ntohs(sin.sin_port);
    return fd;
}

static int make_udp_socket(uint16_t *out_port) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof(sin);
    getsockname(fd, (struct sockaddr *)&sin, &sl);
    if (out_port) *out_port = ntohs(sin.sin_port);
    return fd;
}

/* ---- Benchmarks ---- */
typedef struct {
    uint16_t proxy_port;
    uint16_t target_port;
    size_t   chunk_size;
    uint64_t bytes_per_thread;
    uint64_t bytes_done;
    int      ok;
} tput_arg_t;

static void *tput_worker(void *arg) {
    tput_arg_t *ta = (tput_arg_t *)arg;
    int fd = socks5_connect(ta->proxy_port, ta->target_port);
    if (fd < 0) return NULL;

    uint8_t *buf = malloc(ta->chunk_size);
    memset(buf, 0x5A, ta->chunk_size);
    uint64_t sent = 0;
    while (sent < ta->bytes_per_thread) {
        size_t chunk = ta->chunk_size;
        if (ta->bytes_per_thread - sent < chunk) chunk = (size_t)(ta->bytes_per_thread - sent);
        if (write_full(fd, buf, chunk) != 0) break;
        sent += chunk;
    }
    shutdown(fd, SHUT_WR);
    close(fd);
    free(buf);
    ta->bytes_done = sent;
    ta->ok = (sent == ta->bytes_per_thread);
    return NULL;
}

static void bench_throughput(uint16_t proxy_port, uint16_t sink_port,
                             int nstreams, size_t chunk_size, uint64_t total_mb) {
    uint64_t total_bytes = total_mb * 1024ULL * 1024ULL;
    uint64_t per_stream = total_bytes / (uint64_t)nstreams;
    tput_arg_t *args = calloc((size_t)nstreams, sizeof(*args));
    pthread_t *ths = calloc((size_t)nstreams, sizeof(*ths));

    uint64_t t0 = now_ns();
    for (int i = 0; i < nstreams; i++) {
        args[i].proxy_port = proxy_port;
        args[i].target_port = sink_port;
        args[i].chunk_size = chunk_size;
        args[i].bytes_per_thread = per_stream;
        pthread_create(&ths[i], NULL, tput_worker, &args[i]);
    }
    uint64_t sum = 0;
    int ok = 0;
    for (int i = 0; i < nstreams; i++) {
        pthread_join(ths[i], NULL);
        sum += args[i].bytes_done;
        ok += args[i].ok;
    }
    double sec = (double)(now_ns() - t0) / 1e9;
    double mib_s = ((double)sum / (1024.0 * 1024.0)) / sec;
    double gbps = ((double)sum * 8.0 / 1e9) / sec;
    printf("[TPUT] streams=%2d chunk=%5zuB total=%3lluMiB ok=%2d/%2d time=%.3fs -> %8.1f MiB/s (%.2f Gbps)\n",
           nstreams, chunk_size, (unsigned long long)total_mb, ok, nstreams, sec, mib_s, gbps);
    free(args);
    free(ths);
}

static void bench_echo_rtt(uint16_t proxy_port, uint16_t echo_port,
                           size_t msg_size, int iters) {
    int fd = socks5_connect(proxy_port, echo_port);
    if (fd < 0) { printf("[RTT] connect failed\n"); return; }

    uint8_t *tx = malloc(msg_size);
    uint8_t *rx = malloc(msg_size);
    memset(tx, 0xA5, msg_size);
    uint64_t *lats = calloc((size_t)iters, sizeof(uint64_t));

    /* Warmup */
    for (int i = 0; i < 64; i++) {
        write_full(fd, tx, msg_size);
        read_full(fd, rx, msg_size);
    }

    int ok = 0;
    uint64_t t_all = now_ns();
    for (int i = 0; i < iters; i++) {
        uint64_t t0 = now_ns();
        if (write_full(fd, tx, msg_size) != 0) break;
        if (read_full(fd, rx, msg_size) != (ssize_t)msg_size) break;
        lats[ok++] = now_ns() - t0;
    }
    double total_sec = (double)(now_ns() - t_all) / 1e9;
    close(fd);

    qsort(lats, (size_t)ok, sizeof(uint64_t), cmp_u64);
    double rps = (double)ok / total_sec;
    printf("[RTT ] size=%5zuB iters=%5d rps=%8.0f  p50=%6.1fus  p95=%6.1fus  p99=%6.1fus  max=%7.1fus\n",
           msg_size, ok, rps,
           (double)lats[(size_t)ok * 50 / 100] / 1000.0,
           (double)lats[(size_t)ok * 95 / 100] / 1000.0,
           (double)lats[(size_t)ok * 99 / 100] / 1000.0,
           (double)lats[ok - 1] / 1000.0);
    free(tx); free(rx); free(lats);
}

typedef struct {
    uint16_t  proxy_port;
    uint16_t  echo_port;
    int       iters;
    int       ok;
    uint64_t *lats;
} cps_arg_t;

static void *cps_worker(void *arg) {
    cps_arg_t *ca = (cps_arg_t *)arg;
    uint8_t ping[16] = "0123456789abcdef";
    uint8_t pong[16];
    for (int i = 0; i < ca->iters; i++) {
        uint64_t t0 = now_ns();
        int fd = socks5_connect(ca->proxy_port, ca->echo_port);
        if (fd < 0) continue;
        if (write_full(fd, ping, 16) == 0 && read_full(fd, pong, 16) == 16) {
            ca->lats[ca->ok++] = now_ns() - t0;
        }
        close(fd);
    }
    return NULL;
}

static void bench_cps(uint16_t proxy_port, uint16_t echo_port,
                      int nthreads, int per_thread) {
    cps_arg_t *args = calloc((size_t)nthreads, sizeof(*args));
    pthread_t *ths = calloc((size_t)nthreads, sizeof(*ths));
    uint64_t *all = calloc((size_t)(nthreads * per_thread), sizeof(uint64_t));

    uint64_t t0 = now_ns();
    for (int i = 0; i < nthreads; i++) {
        args[i].proxy_port = proxy_port;
        args[i].echo_port = echo_port;
        args[i].iters = per_thread;
        args[i].lats = all + (size_t)i * (size_t)per_thread;
        pthread_create(&ths[i], NULL, cps_worker, &args[i]);
    }
    int total_ok = 0;
    for (int i = 0; i < nthreads; i++) {
        pthread_join(ths[i], NULL);
        total_ok += args[i].ok;
    }
    double sec = (double)(now_ns() - t0) / 1e9;

    /* Compact valid latencies */
    uint64_t *flat = calloc((size_t)total_ok, sizeof(uint64_t));
    int k = 0;
    for (int i = 0; i < nthreads; i++) {
        memcpy(flat + k, args[i].lats, (size_t)args[i].ok * sizeof(uint64_t));
        k += args[i].ok;
    }
    qsort(flat, (size_t)total_ok, sizeof(uint64_t), cmp_u64);
    printf("[CPS ] threads=%2d conns=%5d ok=%5d time=%.3fs -> %7.0f conn/s  p50=%6.1fus  p95=%6.1fus  p99=%6.1fus\n",
           nthreads, nthreads * per_thread, total_ok, sec,
           (double)total_ok / sec,
           (double)flat[(size_t)total_ok * 50 / 100] / 1000.0,
           (double)flat[(size_t)total_ok * 95 / 100] / 1000.0,
           (double)flat[(size_t)total_ok * 99 / 100] / 1000.0);
    free(flat); free(all); free(args); free(ths);
}

static void bench_udp(uint16_t proxy_port, uint16_t udp_echo_port, int iters) {
    uint16_t relay_port = 0;
    int ctrl = socks5_udp_assoc(proxy_port, &relay_port);
    if (ctrl < 0) { printf("[UDP ] ASSOCIATE failed\n"); return; }

    int ufd = make_udp_socket(NULL);
    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(relay_port);

    uint8_t pkt[10 + 64] = {0, 0, 0, 0x01, 127, 0, 0, 1,
                            (uint8_t)(udp_echo_port >> 8),
                            (uint8_t)(udp_echo_port & 0xFF)};
    memset(pkt + 10, 0x7E, 64);
    uint8_t rx[256];
    uint64_t *lats = calloc((size_t)iters, sizeof(uint64_t));

    int ok = 0;
    uint64_t t_all = now_ns();
    for (int i = 0; i < iters; i++) {
        uint64_t t0 = now_ns();
        if (sendto(ufd, pkt, sizeof(pkt), 0, (struct sockaddr *)&dst, sizeof(dst)) != (ssize_t)sizeof(pkt))
            break;
        ssize_t n = recvfrom(ufd, rx, sizeof(rx), 0, NULL, NULL);
        if (n == (ssize_t)sizeof(pkt)) {
            lats[ok++] = now_ns() - t0;
        }
    }
    double sec = (double)(now_ns() - t_all) / 1e9;
    close(ufd);
    close(ctrl);

    if (ok == 0) { printf("[UDP ] 0 packets echoed\n"); free(lats); return; }
    qsort(lats, (size_t)ok, sizeof(uint64_t), cmp_u64);
    printf("[UDP ] payload=64B iters=%5d ok=%5d pps=%8.0f  p50=%6.1fus  p95=%6.1fus  p99=%6.1fus\n",
           iters, ok, (double)ok / sec,
           (double)lats[(size_t)ok * 50 / 100] / 1000.0,
           (double)lats[(size_t)ok * 95 / 100] / 1000.0,
           (double)lats[(size_t)ok * 99 / 100] / 1000.0);
    free(lats);
}

static void print_proc_mem(int pid, const char *tag) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[256];
    long vmrss = -1, vmhwm = -1, vmsize = -1, threads = -1;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "VmRSS: %ld kB", &vmrss) == 1) continue;
        if (sscanf(line, "VmHWM: %ld kB", &vmhwm) == 1) continue;
        if (sscanf(line, "VmSize: %ld kB", &vmsize) == 1) continue;
        if (sscanf(line, "Threads: %ld", &threads) == 1) continue;
    }
    fclose(f);
    printf("[MEM ] %-20s  VmRSS=%6ld KiB (%.2f MiB)  VmHWM=%6ld KiB  VmSize=%7ld KiB  Threads=%ld\n",
           tag, vmrss, (double)vmrss / 1024.0, vmhwm, vmsize, threads);
}

static void bench_idle_conns_rss(int proxy_pid, uint16_t proxy_port, uint16_t echo_port, int nconns) {
    int *fds = calloc((size_t)nconns, sizeof(int));
    int ok = 0;
    for (int i = 0; i < nconns; i++) {
        fds[i] = socks5_connect(proxy_port, echo_port);
        if (fds[i] >= 0) {
            uint8_t b = 0x42, r = 0;
            if (write_full(fds[i], &b, 1) == 0 && read_full(fds[i], &r, 1) == 1 && r == 0x42) {
                ok++;
            } else {
                close(fds[i]); fds[i] = -1;
            }
        }
    }
    char tag[64];
    snprintf(tag, sizeof(tag), "%d live tunnels", ok);
    print_proc_mem(proxy_pid, tag);

    for (int i = 0; i < nconns; i++) {
        if (fds[i] >= 0) close(fds[i]);
    }
    free(fds);
    usleep(300000);
    snprintf(tag, sizeof(tag), "after close %d", ok);
    print_proc_mem(proxy_pid, tag);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    if (argc < 3) {
        fprintf(stderr, "usage: %s <proxy_port> <proxy_pid>\n", argv[0]);
        return 1;
    }
    uint16_t proxy_port = (uint16_t)atoi(argv[1]);
    int proxy_pid = atoi(argv[2]);

    uint16_t echo_port = 0, sink_port = 0, udp_port = 0;
    int echo_lfd = make_tcp_listener(&echo_port);
    int sink_lfd = make_tcp_listener(&sink_port);
    int udp_fd   = make_udp_socket(&udp_port);

    server_arg_t ea = {echo_lfd, 0}, sa = {sink_lfd, 1};
    pthread_t t_echo, t_sink, t_udp;
    pthread_create(&t_echo, NULL, tcp_backend_loop, &ea);
    pthread_create(&t_sink, NULL, tcp_backend_loop, &sa);
    pthread_create(&t_udp,  NULL, udp_echo_loop, &udp_fd);

    printf("=== ui-socks5 Deep Performance Benchmark (proxy=127.0.0.1:%u, pid=%d) ===\n",
           proxy_port, proxy_pid);
    print_proc_mem(proxy_pid, "idle baseline");

    /* 1. Echo RTT & RPS */
    bench_echo_rtt(proxy_port, echo_port,    64, 2000);
    bench_echo_rtt(proxy_port, echo_port,  1024, 2000);
    bench_echo_rtt(proxy_port, echo_port, 16384, 1000);

    /* 2. TCP Throughput */
    bench_throughput(proxy_port, sink_port,  1, 16384, 128);
    bench_throughput(proxy_port, sink_port,  4, 16384, 128);
    bench_throughput(proxy_port, sink_port, 16, 16384, 128);
    bench_throughput(proxy_port, sink_port,  1, 65536, 128);
    bench_throughput(proxy_port, sink_port,  4, 65536, 128);

    /* 3. Short-lived connection CPS */
    bench_cps(proxy_port, echo_port, 1,  300);
    bench_cps(proxy_port, echo_port, 4,  300);
    bench_cps(proxy_port, echo_port, 8,  300);

    /* 4. UDP ASSOCIATE */
    bench_udp(proxy_port, udp_port, 1000);

    /* 5. Concurrent idle tunnels RSS */
    bench_idle_conns_rss(proxy_pid, proxy_port, echo_port, 64);
    bench_idle_conns_rss(proxy_pid, proxy_port, echo_port, 256);

    g_stop = 1;
    shutdown(echo_lfd, SHUT_RDWR);
    shutdown(sink_lfd, SHUT_RDWR);
    shutdown(udp_fd, SHUT_RDWR);
    close(echo_lfd); close(sink_lfd); close(udp_fd);
    pthread_join(t_echo, NULL);
    pthread_join(t_sink, NULL);
    pthread_join(t_udp, NULL);
    return 0;
}
