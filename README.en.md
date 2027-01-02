# Lanford

[简体中文](README.md) · **English**

Lanford is a TCP and UDP proxy core written in Rust. It accepts SOCKS5 and HTTP CONNECT requests on the same port. Based on the destination domain, IP range, or port, Lanford can connect directly, reject the request, or route it through a SOCKS5 or Shadowsocks proxy.

SOCKS5 UDP, Shadowsocks, and file providers are available in `0.2.0-dev`. Build from source to try them. The `v0.1.0-alpha.1` archives predate these features.

## Quick start

Download the archive for your platform from [GitHub Releases](https://github.com/joch666/lanford/releases). Extract it and run these commands from the extracted directory. In Windows PowerShell, use `.\lanford.exe` in place of `./lanford`.

```sh
./lanford check -c examples/config.yaml
./lanford run -c examples/config.yaml
```

To run from source, install the stable Rust toolchain. From the repository root, check the [sample configuration](examples/config.yaml) and start the proxy.

```sh
cargo run --locked -- check -c examples/config.yaml
cargo run --locked --release -- run -c examples/config.yaml
```

Set your application's SOCKS5 or HTTP CONNECT proxy to `127.0.0.1:7890`. The sample rejects connections to `blocked.test` and its subdomains. All other connections go directly to their destinations. Press Ctrl+C to stop Lanford.

To omit `-c`, save your configuration as `config.yaml` in the repository root. Keep passwords and controller secrets out of version control.

## Preview routing offline

Before applying new rules, compare how two configurations would route the same request.

```sh
cargo run --locked -- preview -c examples/config.yaml api.example.org:443 --candidate examples/upstream.yaml
```

In this example, the outbound changes from `DIRECT` to `local-socks`. The preview makes no network requests. If the result is `needs_dns`, add `--ip 192.0.2.1` to supply a simulated DNS answer.

To run the [upstream example](examples/upstream.yaml), start a SOCKS5 proxy at `127.0.0.1:1080` or change the node's `server` and `port` to match your upstream.

## Configuration

| Setting | Supported values and behavior |
| --- | --- |
| Listeners | `mixed-port` accepts both protocols. Use `socks-port` for SOCKS5 or `port` for HTTP CONNECT. All proxy listeners bind to `127.0.0.1`. |
| Outbounds | `DIRECT`, `REJECT`, SOCKS5 with optional username and password authentication, and Shadowsocks AEAD. |
| Proxy groups | `select` groups can contain other groups as long as there are no cycles. Lanford selects `default-selected` if set, otherwise the first member. |
| Rules | `DOMAIN`, `DOMAIN-SUFFIX`, `IP-CIDR`, `IP-CIDR6`, single-port `DST-PORT`, and `MATCH`. |

The first matching rule wins. The last rule must be `MATCH`. On destination IP rules, `no-resolve` prevents that rule from triggering a DNS lookup. It can still match an address obtained earlier. If an upstream fails, Lanford does not fall back to a direct connection.

## SOCKS5 UDP

Connect a client that supports `UDP ASSOCIATE` to `mixed-port` or `socks-port`. Keep the TCP control connection open and send datagrams to the address and port returned by the handshake. HTTP CONNECT carries TCP only. SOCKS5 fragmentation, plain HTTP forwarding, and TUN are unsupported.

UDP uses the same rules and groups as TCP. `DIRECT` supports UDP by default. For SOCKS5 and Shadowsocks nodes, set `udp: true` on each capable upstream. See the [SOCKS5 example](examples/upstream.yaml) and [Shadowsocks example](examples/nodes.yaml). Lanford drops datagrams routed to `REJECT` or a node with UDP disabled.

An association supports up to 64 concurrent destinations. Each destination keeps its route until it expires after 60 seconds of inactivity or is closed. The next datagram starts a new routing decision. Closing the TCP control connection releases all flows in the association. The control API reports `metadata.network = udp` and counts payload bytes only.

## Shadowsocks and file providers

Add a `type: ss` entry under `proxies`. Supported ciphers are `aes-128-gcm`, `aes-256-gcm`, and `chacha20-ietf-poly1305`. Set the server, port, and password in your own private copy.

The [provider example](examples/provider.yaml) loads a [node list](examples/nodes.yaml) through `proxy-providers`. Paths are relative to the main configuration file and must stay within its directory tree. A group's `use` list appends nodes in provider order after any explicit members. Check the selected route offline with this command.

```sh
cargo run --locked -- preview -c examples/provider.yaml example.org:443
```

Update the file yourself or through your client. Automatic subscription downloads are currently unsupported. For API validation, preview, or reload, submit the main YAML string as `payload` and a map of provider names to YAML strings as `providers`. The example uses `{"local":"<contents of nodes.yaml>"}`. The API never opens a path supplied in a request. The combined configuration and provider limit is 16 MiB. A failed update keeps the previous configuration active.

## Local control API

The controller is disabled by default. To enable it, add `external-controller: 127.0.0.1:9090` and a randomly generated `secret` at the top level of your configuration. Include the `Authorization: Bearer <secret>` header in every HTTP request and WebSocket handshake.

| Operation | Endpoints |
| --- | --- |
| Check version and capabilities | `GET /version`, `GET /lanford/v1/capabilities` |
| List proxies and select a group member | `GET /proxies`, `GET /proxies/{name}`, `PUT /proxies/{name}` |
| Inspect rules and preview routing | `GET /rules`, `POST /lanford/v1/routes/preview` |
| Validate, read, or reload configuration | `POST /lanford/v1/config/validate`, `GET /configs`, `PUT /configs` |
| List connections, inspect a routing decision, or close a connection | `GET /connections`, `GET /lanford/v1/connections/{id}/decision`, `DELETE /connections/{id}` |
| Stream traffic statistics and logs | `WS /traffic`, `WS /logs` |

Send request bodies as JSON. For example, with the upstream configuration, send `{"name":"DIRECT"}` to `PUT /proxies/select-exit` to switch the group to a direct connection. To reload the configuration, send `{"payload":"<complete YAML text>"}` to `PUT /configs`. Pass the `ETag` from the corresponding read request in the `If-Match` header to avoid overwriting another client's changes.

Group changes and reloads affect only new connections. They do not update the configuration file. Changing a listener port or the controller secret requires a restart.

On Windows under heavy load, opening a new controller connection for every request can time out. Reuse HTTP connections when possible.

## Local benchmarks

With Python 3.10 or later and `psutil` installed, run these commands from the repository root.

```sh
cargo build --release --locked --bin lanford --example loopback
python benches/compare.py --transport socks5 --rounds 3
```

The script compares raw TCP and Lanford on loopback using temporary configurations. Use `--transport http` for HTTP CONNECT or add `--mihomo <path-to-binary>` to include a local reference. Use `--baseline <earlier-lanford-binary>` for paired runs or `--controller` to include connection metering. Each JSON line contains the run settings or one measurement. The results cover receiver throughput, process CPU time and memory, short connection latency, and failures. If local ports run out, wait for them to become available before repeating the test.

For a UDP comparison, provide the path to a local Mihomo executable. This command runs 512 independent clients.

```sh
python benches/compare.py --mode udp --connections 512 --rate 20000 --seconds 3 --rounds 3 --mihomo /path/to/mihomo
```

Each proxied client completes a SOCKS5 UDP handshake and a warmup echo. The aggregate target is 20,000 datagrams per second with a 512-byte payload. The receiver checks the destination, sequence number and contents. `unsent` counts packets the generator could not send. `lost` counts sent packets with no reply by the receive deadline. `rtt_p99_us` measures from the send call to receipt. `p99_us` also includes dispatch delay. `rss_at_start` reports proxy resident memory in bytes after warmup.

For a second UDP sender, add `--udp-senders 2`. The aggregate rate stays fixed. Choose a connection count divisible by the number of senders (1–4). Compare the same sender count across all programs and check `unsent` before interpreting loss.

On Windows, `Proxy::run` assigns each session to one of up to six independent I/O workers. Both ends of a TCP tunnel and all destinations of a SOCKS5 UDP association stay on the same worker. `Proxy::serve` keeps using the embedding application's runtime.

For short TCP runs, `p99_us` covers the full interval from scheduled start to echo reply. `post_connect_p99_us` measures from the client's completed TCP connect through proxy negotiation and echo. Repeat `--mode short` with `--blocking-connect` to change only how the load generator connects. Compare results using the same client mode.

## License

[MIT](LICENSE)
