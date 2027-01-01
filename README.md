# 澜渡 · Lanford

**简体中文** · [English](README.en.md)

Lanford 是用 Rust 编写的 TCP 代理内核。它可以在同一端口接收 SOCKS5 和 HTTP CONNECT 请求，按域名、IP 网段或目标端口选择直连、拒绝或 SOCKS5 上游。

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
| 出站 | `DIRECT`、`REJECT`、SOCKS5 上游，可选用户名和密码 |
| 策略组 | `select`，支持无循环的嵌套分组。优先使用 `default-selected`，否则选第一个成员 |
| 规则 | `DOMAIN`、`DOMAIN-SUFFIX`、`IP-CIDR`、`IP-CIDR6`、单端口 `DST-PORT`、`MATCH` |

按配置顺序匹配，最后一条必须是 `MATCH`。目标 IP 规则支持 `no-resolve`。上游连接失败时不会自动直连。

当前开发版仅支持 TCP 隧道，暂不支持普通 HTTP 转发、UDP 或 TUN。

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

脚本会对比裸 TCP 和 Lanford 的回环性能。可用 `--transport http` 测试 HTTP CONNECT，或用 `--mihomo <可执行文件路径>` 加入本地对照。脚本仅使用临时配置。每行 JSON 记录一组参数或一次测量，包含接收端吞吐、进程 CPU 和内存、短连接延迟或失败数。出现端口不足时请等端口释放后重测。

## 许可证

[MIT](LICENSE)
