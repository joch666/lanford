# 澜渡 · Lanford

Lanford 是用 Rust 编写的 TCP 代理内核。它可以在同一端口接收 SOCKS5 和 HTTP CONNECT 请求，按域名、IP 网段或目标端口选择直连、拒绝或 SOCKS5 上游。

## 快速开始

安装 Rust 稳定版，在项目根目录检查示例配置并启动代理。

```sh
cargo run --locked -- check -c examples/config.yaml
cargo run --locked --release -- run -c examples/config.yaml
```

将应用的 SOCKS5 或 HTTPS 隧道代理设为 `127.0.0.1:7890`。示例会拒绝 `blocked.test` 及其子域，其余请求直连。按 Ctrl+C 停止。

自用配置可保存为项目根目录下的 `config.yaml`，之后启动时可省略 `-c`。请勿提交含有密码的配置文件。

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
| 出站 | `DIRECT`、`REJECT`、SOCKS5 上游，可选用户名和密码 |
| 策略组 | `select`，支持无循环的嵌套分组。优先使用 `default-selected`，否则选第一个成员 |
| 规则 | `DOMAIN`、`DOMAIN-SUFFIX`、`IP-CIDR`、`IP-CIDR6`、单端口 `DST-PORT`、`MATCH` |

按配置顺序匹配，最后一条必须是 `MATCH`。目标 IP 规则支持 `no-resolve`。上游连接失败时不会自动直连。

当前开发版仅支持 TCP 隧道，暂不支持普通 HTTP 转发、UDP 或 TUN。
