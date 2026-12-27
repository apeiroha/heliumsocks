# heliumsocks

低内存、高性能 SOCKS5 服务器——基于 [apeiroha/ui](https://github.com/apeiroha/ui)（`io_uring` M:N 协程运行时）与 **clang-23 / ISO C11** / glibc 工具链构建。

| 指标（16 流 × 32MB，本机回环实测） | heliumsocks | hev-socks5 | go_socks5 |
|---|---|---|---|
| 聚合吞吐 | **567–679 MB/s** | 88–111 MB/s | 41–99 MB/s |
| 活跃 RSS / conn | 21 KB | **1.1 KB** | 38 KB |
| 关闭后水位 | **回到启动值（零残留）** | 全归还 | GC |
| fd / conn | **2.1** | 6.2 | 4.0 |
| CPU s/GB | 1.4–2.4 | 4.6 | 5.4 |
| 延迟 p50 | 50–60 µs | 45–55 µs | 50 µs |
| QPS（短连接） | **8974–10665** | 7671 | 6651 |

> 测试环境与复现脚本见 [`bench/`](bench/)（`run_bench.py` / `three_way_pool.py`）。

## 特性

- **完整的 SOCKS5 服务端实现（RFC 1928 / RFC 1929）**
  - 认证协商：`0x00`（无认证）与 `0x02`（用户名/密码，常量时间比较防时序侧信道），支持多账号。
  - 全部命令：
    - `CONNECT` (`0x01`)：TCP 全双工代理，支持半关闭（`SHUT_WR`）。
    - `BIND` (`0x02`)：二次响应、入站对端 IP 校验（当客户端指定非零目标 IP 时）。
    - `UDP ASSOCIATE` (`0x03`)：双方向 UDP 报文封装/解封、控制连接 IP/端口绑定校验、控制 TCP 断开后自动回收关联资源。
  - 全部地址类型：IPv4 (`0x01`)、DOMAINNAME (`0x03`)、IPv6 (`0x04`)，自动解包 IPv4-mapped IPv6。
  - 完整 REP 错误码映射（`0x00`–`0x08`）。
- **握手看门狗**：不完整的 SOCKS5 握手超时强制关闭（防 slowloris 类资源占用），`--handshake-timeout` 可调。
- **Freedom-out 出站端**
  - `-i / --interface <iface>` 通过 `SO_BINDTODEVICE` 绑定指定网卡（IPv4/IPv6 与 TCP/UDP 均生效）。
  - 无 `CAP_NET_RAW` / root 权限时，自动回退到 `getifaddrs()` 源 IP `bind()`；`--iface-strict` 强制要求 `SO_BINDTODEVICE`。
  - `--bind-ip4` / `--bind-ip6` 显式源 IP、`--fwmark` (`SO_MARK`) 策略路由。
- **低内存与高性能设计**
  - `apeiroha/ui` 的 `io_uring` 异步 I/O（DEFER_TASKRUN）、M:N work-stealing 协程调度。
  - 栈 arena 槽复用 + 回收时 `madvise(MADV_DONTNEED)` 归还页（可增长栈，guard page 防溢出）。
  - 64KB 池化中继缓冲（`bufpool`），方向结束时 `madvise` 归还数据页——空闲 RSS 不随历史流量增长。
  - 每连接仅 2 个 fd、2 个协程（反向协程复用调用方栈）。
  - `ui_TryGo1` 过载保护（goroutine/内存耗尽时优雅 shedding）。

## 构建

需要 Linux ≥ 5.19（io_uring DEFER_TASKRUN）、clang-23 与 glibc。

```bash
git clone --recursive https://github.com/apeiroha/heliumsocks.git
cd heliumsocks
make -j"$(nproc)" CC=clang-23 STD=c11 BUILD=release
```

> clang-23 安装：`wget -qO- https://apt.llvm.org/llvm.sh | sudo bash -s 23 clang lld`
>
> `third_party/ui` 为 git submodule；`--recursive` 会自动拉取。

## 运行

```bash
./build/ui-socks5 -l 0.0.0.0:1080            # 基本监听
./build/ui-socks5 -l 0.0.0.0:1080 -u alice:secret   # 用户名/密码认证
./build/ui-socks5 -l 0.0.0.0:1080 -i eth0    # 出站绑定网卡
```

常用参数（`--help` 查看全部）：

| 参数 | 说明 |
|---|---|
| `-l, --listen HOST` | 监听地址（默认 0.0.0.0:1080） |
| `-p, --port PORT` | 监听端口 |
| `-u, --user USER:PASS` | RFC 1929 账号（可重复） |
| `-i, --interface IFACE` | 出站绑定网卡（SO_BINDTODEVICE） |
| `--no-udp` / `--no-bind` | 关闭 UDP ASSOCIATE / BIND |
| `--vcpus N` | 协程调度线程数（默认 = CPU 核数） |
| `--stack-limit-mb N` | 栈池内存预算 MiB |
| `--stack-trim MODE` | 栈页回收策略：none / free / dontneed |
| `--buf-size BYTES` | 中继缓冲大小（4096–262144，默认 65536） |
| `--max-conns N` | 最大并发连接（默认 8192） |
| `--handshake-timeout N` | 握手超时 ms（0 = 关闭，默认 10000） |
| `--log-level LEVEL` | error / warn / info / debug |

## 测试

```bash
make test          # 协议编解码单元测试
```

CI（GitHub Actions）覆盖：release 构建 + codec 测试、Go e2e（协议/中继矩阵）、
ASAN 内存安全检查——均带 clang-23 工具链与 ccache 编译缓存。

## 许可证

[AGPL-3.0](LICENSE)
