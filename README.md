# ui-socks5

基于 **clang-23 / ISO C23 / glibc** 工具链与 [`apeiroha/ui`](https://github.com/apeiroha/ui) (`io_uring` M:N 协程运行时) 构建的低内存、高性能 SOCKS5 服务器。

## 特性

- **完整的 SOCKS5 服务端实现（RFC 1928 / RFC 1929）**
  - 认证协商：`0x00`（无认证）与 `0x02`（用户名/密码，常量时间比较防时序侧信道），支持多账号。
  - 全部命令：
    - `CONNECT` (`0x01`)：TCP 全双工代理，支持半关闭（`SHUT_WR`）。
    - `BIND` (`0x02`)：二次响应、入站对端 IP 校验（当客户端指定非零目标 IP 时）。
    - `UDP ASSOCIATE` (`0x03`)：双方向 UDP 报文封装/解封、控制连接 IP/端口绑定校验、控制 TCP 断开后自动回收关联资源。
  - 全部地址类型：IPv4 (`0x01`)、DOMAINNAME (`0x03`)、IPv6 (`0x04`)，自动解包 IPv4-mapped IPv6 (`::ffff:a.b.c.d`)。
  - 完整 REP 错误码映射（`0x00`–`0x08`）。
- **Freedom-out 出站端**
  - 支持 `-i / --interface <iface>` 通过 `SO_BINDTODEVICE` 绑定指定网卡（IPv4/IPv6 与 TCP/UDP 均生效）。
  - 无 `CAP_NET_RAW` / `root` 权限时，默认自动回退到通过 `getifaddrs()` 获取该网卡源 IP 并 `bind()`；加 `--iface-strict` 可强制要求 `SO_BINDTODEVICE`。
  - 支持 `--bind-ip4` / `--bind-ip6` 显式指定源 IP，以及 `--fwmark` (`SO_MARK`) 配合策略路由使用。
- **低内存与高性能设计**
  - 依托 `apeiroha/ui` 的 `io_uring` 异步 I/O 与 work-stealing 调度器。
  - 默认启用 `UI_STACK_TRIM_DONTNEED` 与 `--stack-limit-mb 8` 栈池上限，防止空闲 RSS 持续膨胀。
  - 有界中继缓冲池（默认 64 KiB × 4096 上限）复用意图缓冲，避免频繁 `malloc/free`。
  - TCP 中继每个连接只额外派生 1 个协程，另一方向复用当前协程栈，直接减半协程栈开销。
  - 使用 `ui_TryGo1` + `--max-conns` 实现优雅过载保护（load shedding）。

## 目录结构

```
Makefile                  # clang-23 + C23 + glibc 构建脚本
src/config.h, config.c    # CLI 参数解析与日志
src/socks5.h, socks5.c    # RFC 1928/1929 编解码与 ui_Recv/ui_Send 封装
src/freedom.h, freedom.c  # freedom-out 网卡绑定、源 IP 回退、双栈连接/监听/UDP
src/relay.h, relay.c      # 有界缓冲池与全双工 TCP 中继
src/server.h, server.c    # CONNECT / BIND / UDP ASSOCIATE 服务端状态机
src/main.c                # 运行时调优与信号退出入口
tests/test_socks5_codec.c # 独立协议编解码单元测试（无需 io_uring）
```

## 构建（clang-23 + C23 + glibc）

1. 拉取 `apeiroha/ui` 运行时源码到 `third_party/ui`：

```bash
make deps
```

2. 使用 `clang-23` 编译发布版：

```bash
make CC=clang-23 STD=c23 BUILD=release
```

如需指定本地已有的 `apeiroha/ui` 路径：

```bash
make CC=clang-23 STD=c23 BUILD=release UI_DIR=/path/to/ui
```

3. 运行独立协议单元测试：

```bash
make test-codec CC=clang-23
```

## 使用示例

监听 `0.0.0.0:1080`，所有出站流量（TCP/UDP）走 `eth1` 网卡：

```bash
sudo ./build/ui-socks5 -l 0.0.0.0 -p 1080 -i eth1
```

或者仅授予 `CAP_NET_RAW` 权限免 root 运行：

```bash
sudo setcap cap_net_raw+ep ./build/ui-socks5
./build/ui-socks5 -l :: -p 1080 -i eth1 --reuse-port
```

开启用户名/密码认证（RFC 1929）并限制低内存配置：

```bash
./build/ui-socks5 -l 0.0.0.0 -p 1080 -i eth1 \
  -u alice:s3cr3t -u bob:p4ss \
  --vcpus 2 --stack-trim dontneed --stack-limit-mb 4 \
  --buf-size 65536 --pool-max 1024 --max-conns 4096
```

无权限回退或显式源 IP 绑定：

```bash
./build/ui-socks5 -l 127.0.0.1 -p 1080 --bind-ip4 10.0.0.2 --bind-ip6 2001:db8::2
```

## 说明

- `apeiroha/ui` 的 `ui_switch.S` 面向 x86-64 Linux，且需要支持 `io_uring` 的内核。
- `UDP ASSOCIATE` 在 RFC 1928 中允许不实现分片重组，本实现会安全丢弃 `FRAG != 0` 的分片包。
- 域名解析当前使用 glibc `getaddrinfo()`，高并发 DNS 场景可配合本地缓存 DNS（如 `systemd-resolved` / `dnsmasq`）使用。
