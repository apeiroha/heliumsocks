#ifndef UI_SOCKS5_FREEDOM_H
#define UI_SOCKS5_FREEDOM_H

#include "config.h"
#include "socks5.h"

#include <sys/socket.h>

/* Apply freedom-out options: SO_MARK, SO_BINDTODEVICE (with optional src-IP fallback),
 * explicit bind_ip4/bind_ip6, TCP_NODELAY / SO_KEEPALIVE. */
S5_NODISCARD int freedom_apply_outbound(int fd, int family, int socktype,
                                        const s5_config_t *cfg);

/* Resolve a SOCKS5 destination address (IPv4/IPv6/DOMAIN) into a sockaddr_storage. */
S5_NODISCARD int freedom_resolve_addr(const s5_addr_t *addr, int socktype,
                                      struct sockaddr_storage *out,
                                      socklen_t *out_len);

/* Connect outbound TCP socket to dst via freedom-out.
 * Returns connected fd >= 0 on success, or < 0 on failure with *err_rep set. */
S5_NODISCARD int freedom_connect_tcp(const s5_addr_t *dst,
                                     const s5_config_t *cfg,
                                     s5_addr_t *local_bnd,
                                     uint8_t *err_rep);

/* Open a listening TCP socket for SOCKS5 BIND command on the outbound interface.
 * Returns listening fd >= 0 on success, fills *bound_addr. */
S5_NODISCARD int freedom_bind_listen(int family, const s5_config_t *cfg,
                                     s5_addr_t *bound_addr,
                                     uint8_t *err_rep);

/* Open an outbound UDP socket for SOCKS5 UDP ASSOCIATE on the outbound interface.
 * Returns fd >= 0 on success. */
S5_NODISCARD int freedom_open_udp(int family, const s5_config_t *cfg,
                                  uint8_t *err_rep);

/* Open the server's primary TCP listener socket. */
S5_NODISCARD int freedom_open_listener(const s5_config_t *cfg,
                                       int *out_family);

#endif /* UI_SOCKS5_FREEDOM_H */
