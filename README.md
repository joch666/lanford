# 澜渡 · Lanford

**简体中文** · [English](README.en.md)

Lanford 是用 Rust 编写的 TCP 和 UDP 代理内核。它可以在同一端口接收 SOCKS5 和 HTTP CONNECT 请求，按域名、IP 网段或目标端口选择直连、拒绝、SOCKS5 或 Shadowsocks 上游。

SOCKS5 UDP、Shadowsocks 和文件节点列表从 `0.2.0-dev` 开始支持。使用这些功能请从源码构建，`v0.1.0-alpha.1` 发布包尚未包含它们。

## 快速开始

从 [GitHub Releases](https://github.com/joch666/lanford/releases) 下载适用于本机的压缩包，解压后在该目录执行以下命令。Windows PowerShell 下将 `./lanford` 换成 `.\lanford.exe`。

```sh
./lanford check -c examples/config.yaml
./lanford run -c examples/config.yaml
```

从源码运行时，安装 Rust 稳定版，在项目根目录执行以下命令。

```sh
cargo run --locked -- check -c examples/config.yaml
cargo run --locked --release -- run -c examples/config.yaml
```

将应用的 SOCKS5 或 HTTPS 隧道代理设为 `127.0.0.1:7890`。示例会拒绝 `blocked.test` 及其子域，其余请求直连。按 Ctrl+C 停止。

自用配置可保存为项目根目录下的 `config.yaml`，之后启动时可省略 `-c`。请勿提交含有密码或控制密钥的配置文件。

## 离线预演

应用新规则前，可以先比较同一目标在两份配置中的出口。

```sh
cargo run --locked -- preview -c examples/config.yaml api.example.org:443 --candidate examples/upstream.yaml
```

此例中，出口从 `DIRECT` 变为 `local-socks`。预演不会联网。若返回 `needs_dns`，可加 `--ip 192.0.2.1` 模拟解析结果。实际运行[上游示例](examples/upstream.yaml)时，需要先配置可用的 SOCKS5 服务。

## 配置

| 配置项 | 支持范围 |
| --- | --- |
| 入站 | `mixed-port`、`socks-port`、`port`，只监听 `127.0.0.1` |
| 出站 | `DIRECT`、`REJECT`、SOCKS5（可选用户名和密码）、Shadowsocks AEAD |
| 策略组 | `select`，支持无循环的嵌套分组。优先使用 `default-selected`，否则选第一个成员 |
| 规则 | `DOMAIN`、`DOMAIN-SUFFIX`、`IP-CIDR`、`IP-CIDR6`、单端口 `DST-PORT`、`MATCH` |

按配置顺序匹配，最后一条必须是 `MATCH`。目标 IP 规则支持 `no-resolve`。上游连接失败时不会自动直连。

## SOCKS5 UDP

使用支持 `UDP ASSOCIATE` 的客户端连接 `mixed-port` 或 `socks-port`，保持 TCP 控制连接打开，并将数据报发到握手返回的地址和端口。HTTP CONNECT 只传输 TCP。暂不支持 SOCKS5 分片、普通 HTTP 转发或 TUN。

UDP 与 TCP 共用规则和策略组。`DIRECT` 默认可用，SOCKS5 和 Shadowsocks 节点需在节点配置中显式添加 `udp: true`，并确保上游支持 UDP。参见 [SOCKS5 示例](examples/upstream.yaml) 和 [Shadowsocks 示例](examples/nodes.yaml)。命中 `REJECT` 或未启用 UDP 的节点时，内核丢弃数据报。

每个客户端关联最多同时访问 64 个目标。每个目标单独分流，空闲 60 秒后回收，下次发包时重新匹配规则。关闭 TCP 控制连接会回收该关联下的所有目标。控制接口以 `metadata.network = udp` 标识这些流，流量统计只计有效载荷。

## Shadowsocks 和节点列表

可直接在 `proxies` 下添加 `type: ss` 节点。支持 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`。请在自己的配置副本中填写服务地址、端口和密码。

[主配置示例](examples/provider.yaml) 通过 `proxy-providers` 引用[节点列表](examples/nodes.yaml)。文件路径相对于主配置，必须位于同一目录或子目录。策略组的 `use` 会按顺序把节点追加到显式成员之后。可离线运行以下命令确认出口。

```sh
cargo run --locked -- preview -c examples/provider.yaml example.org:443
```

目前由用户或客户端更新本地文件，内核不会自动下载订阅。通过控制接口校验、预演或重载时，请同时提交 `payload`（主配置 YAML 文本）和 `providers`（名称到节点列表 YAML 文本的映射）。例如示例配置对应的映射为 `{"local":"<nodes.yaml 文件内容>"}`。接口不读取请求中指定的本地路径。配置和节点列表合计上限为 16 MiB。更新失败时沿用原配置。

## 本地控制

控制接口默认关闭。在自用配置顶层添加 `external-controller: 127.0.0.1:9090` 和 `secret`，将 `secret` 设为自行生成的随机密钥。HTTP 请求和 WebSocket 握手均须携带 `Authorization: Bearer <密钥>` 请求头。

| 操作 | 接口 |
| --- | --- |
| 查询版本和可用功能 | `GET /version`、`GET /lanford/v1/capabilities` |
| 查询或切换策略组 | `GET /proxies`、`GET /proxies/{name}`、`PUT /proxies/{name}` |
| 查看规则、预演分流 | `GET /rules`、`POST /lanford/v1/routes/preview` |
| 校验、读取或重载配置 | `POST /lanford/v1/config/validate`、`GET /configs`、`PUT /configs` |
| 查询或关闭连接 | `GET /connections`、`GET /lanford/v1/connections/{id}/decision`、`DELETE /connections/{id}` |
| 订阅实时流量与日志 | `WS /traffic`、`WS /logs` |

写入请求使用 JSON。切换策略组时发送 `{"name":"成员名称"}`，重载时发送 `{"payload":"完整 YAML 文本"}`。将查询返回的 `ETag` 作为 `If-Match` 发送，可防止覆盖其他客户端的更新。

切换和重载只影响新连接，不会写回配置文件。更改监听端口或控制密钥需要重启。Windows 高并发场景下，频繁新建控制连接可能超时，建议复用 HTTP 连接。

## 本机性能测试

安装 Python 3.10 或更高版本与 `psutil` 后，在仓库根目录运行以下命令。

```sh
cargo build --release --locked --bin lanford --example loopback
python benches/compare.py --transport socks5 --rounds 3
```

脚本会对比裸 TCP 和 Lanford 的回环性能。可用 `--transport http` 测试 HTTP CONNECT，或用 `--mihomo <可执行文件路径>` 加入本地对照。可用 `--baseline <旧版 Lanford 路径>` 对照两个版本，加 `--controller` 测试启用连接统计时的性能。脚本仅使用临时配置。每行 JSON 记录一组参数或一次测量，包含接收端吞吐、进程 CPU 和内存、短连接延迟或失败数。出现端口不足时请等端口释放后重测。

要比较 UDP 转发，请指定本地 Mihomo 可执行文件的路径。以下命令会启动 512 个独立客户端。

```sh
python benches/compare.py --mode udp --connections 512 --rate 20000 --seconds 3 --rounds 3 --mihomo /path/to/mihomo
```

每个客户端先完成 SOCKS5 UDP 握手和一次回显。所有客户端合计每秒计划发送 20,000 个 512 字节数据报，接收端核对目标、序号和内容。`unsent` 表示压测端没能发出的包，`lost` 表示已发出但在收包截止前未收到的包。`rtt_p99_us` 从调用发送到收到回包计时，`p99_us` 还包含发包调度等待。`rss_at_start` 为预热后代理进程的常驻内存，单位为字节。

可加 `--udp-senders 2` 让两个线程分担发包，总速率保持不变。发包线程数可选 1 至 4，连接数须能被线程数整除。对比时使用相同线程数，先检查 `unsent`，再解读丢包。

Windows 下，`Proxy::run` 按可用逻辑处理器数量分配最多 6 个独立 I/O 工作线程。同一 TCP 隧道的两端、同一 SOCKS5 UDP 关联下的各个目标分别由所属线程处理。嵌入方直接调用 `Proxy::serve` 时沿用自己的运行时。

短连接测试的 `p99_us` 从计划发起时刻计到收到回显。`post_connect_p99_us` 从客户端 TCP 建连完成开始计时，包含代理协商和回显。使用 `--mode short --blocking-connect` 可以单独切换压测客户端的拨号方式。比较不同内核时，请使用相同的客户端模式。

## 许可证

[MIT](LICENSE)
