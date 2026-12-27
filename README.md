# pnproxy

**pnproxy** (Plug and Proxy) is a lightweight home proxy for managing Internet traffic by domain name.

pnproxy combines functionality found in several popular networking tools and services into a single lightweight application:

- **Squid / 3proxy / Tinyproxy** — HTTP/HTTPS forward proxy and upstream proxy chaining.
- **AdGuard Home / Pi-hole / dnsmasq** — DNS filtering, rewriting and encrypted DNS upstreams.
- **SNIProxy / HAProxy / NGINX / Envoy** — SNI routing, TLS passthrough, TLS termination and TCP proxy.
- **Caddy / Traefik / NGINX Proxy Manager** — HTTP reverse proxy and automatic TLS certificates.
- **ngrok / Cloudflare Tunnel / frp / Tailscale Funnel** — reverse tunnels and remote access to local services behind NAT.
- **Keenetic / OpenWrt / MikroTik RouterOS** — selective traffic routing (L4/L7).
- **tproxy-server** — Telegram WEB Proxy.

## Features

- DNS-based routing for devices on a local network, without installing a proxy client on each device.
- IPv4 DNS filtering and static answers, with DNS, DNS-over-TLS and DNS-over-HTTPS upstreams.
- HTTP forwarding, HTTPS redirects, domain-based access control and TLS/SNI routing without decrypting the original TLS connection.
- Independent domain-based routing policies for DNS-based and explicit proxy clients, with direct connections and HTTP/SOCKS5 upstream proxies.
- Automatic domain classification based on HTTPS availability, response codes and transfer performance, with ordered TLS fallback actions.
- TLS termination with automatic on-demand ACME certificates, HTTP reverse proxying and plaintext TCP forwarding.
- Multiplexed reverse tunnels for publishing local TLS services behind NAT, with end-to-end TLS passthrough.
- HTTP forward proxy, authenticated HTTPS, Trojan and VLESS forward proxies and Telegram MTProxy (Fake TLS and WEB proxy).
- Multiple services sharing a single TLS port through SNI-based routing.
- Diagnostic HTTP API, logging and local proxy-loop detection.

## Contents

- [Installation](#installation)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Configuration reference](#configuration-reference)
- [Practical scenarios](#practical-scenarios)
- [Deployment tips](#deployment-tips)
- [Limitations and security](#limitations-and-security)

## Installation

- Binary: [latest master build](https://nightly.link/AlexxIT/pnproxy/workflows/build/master)
- Docker: [alexxit/pnproxy](https://hub.docker.com/r/alexxit/pnproxy)
- Home Assistant add-on: [AlexxIT/hassio-addons](https://github.com/AlexxIT/hassio-addons)

Binaries are built for Linux, Windows, macOS and FreeBSD. Not every action is available on every platform (notably `bye_pass`). Docker uses `/config/pnproxy.yaml` and a persistent `/config` volume.

## How it works

```mermaid
flowchart LR
  C["LAN or proxy client<br/>LAN or local client"] -->|DNS UDP/53| D[DNS listener]
  D --> H[Hosts classifier]
  D -->|DNS 53 / DoT TCP/853 / DoH TCP/443| R["Upstream resolver<br/>Public IP"]
  C -->|HTTP TCP/80| W[HTTP router]
  C -->|TLS ClientHello TCP/443| T[SNI router]
  C -->|HTTP or CONNECT TCP/3128| P[Forward proxy]
  P -->|HTTP| W
  P -->|CONNECT then TLS| T
  W --> H
  T --> H
  W --> O["Origin or upstream proxy<br/>Public or private IP"]
  T --> O
  T --> B["Local service or MTProxy<br/>LAN or loopback IP"]
  A[Diagnostic API] --> W
  A --> T
```

There are two distinct ways to send traffic through pnproxy:

- **DNS-based:** clients use pnproxy as their DNS server. Selected A records point to pnproxy's LAN address. Clients subsequently connect to its HTTP/TLS listeners; non-selected domains can resolve and connect normally. This is not a packet-level transparent proxy.
- **Explicit proxy:** clients use an HTTP proxy address (or an HTTPS proxy endpoint). Ordinary HTTP requests enter the HTTP router; CONNECT tunnels must carry TLS and enter the SNI router. DNS interception is not required.

HTTP and TLS routing checks the exact hostname, then the host category, then the default action.

## Quick start

Example: block selected advertising domains, route selected sites through an existing HTTP proxy for the whole LAN, and let other domains resolve normally.

- pnproxy LAN address: `192.168.1.2`
- Existing upstream proxy: `192.168.1.3:18080`
- Router: configure DHCP to distribute pnproxy as the DNS server.

```mermaid
flowchart LR
  C["Home devices<br/>192.168.1.100"] -->|DNS UDP/53| D["pnproxy DNS<br/>192.168.1.2"]
  D -.->|Ads: 0.0.0.0| C
  D -.->|Selected A: 192.168.1.2| C
  D -->|DoH TCP/443| R["DNS provider<br/>Public IP"]
  C -->|HTTP TCP/80 or TLS TCP/443| P["pnproxy HTTP and TLS<br/>192.168.1.2"]
  P -->|HTTP CONNECT TCP/18080| U["Upstream HTTP proxy<br/>192.168.1.3"]
  U -->|TLS TCP/443| I["Internet<br/>Public IP"]
  C -->|Other sites TCP/80 or 443| I
```

Save as `pnproxy.yaml`:

```yaml
hosts:
  adblock: doubleclick.net googlesyndication.com
  tunnel: twitter.com twimg.com t.co x.com
dns:
  listen: "192.168.1.2:53"
  rules:
    - name: adblock
      action: static address 0.0.0.0
    - name: tunnel
      action: static address 192.168.1.2
  default:
    action: doh provider google
http:
  listen: "192.168.1.2:80"
  rules:
    - name: tunnel
      listen_action: redirect scheme https
      proxy_action: proxy_pass proxy http://192.168.1.3:18080
tls:
  listen: "192.168.1.2:443"
  rules:
    - name: tunnel
      action: proxy_pass proxy http://192.168.1.3:18080
proxy:
  listen: "192.168.1.2:3128"
api:
  listen: "127.0.0.1:8081"
log:
  level: info
```

Start pnproxy on the server:

```sh
pnproxy -config pnproxy.yaml
```

Check from a LAN device (requires `dig` and `curl`):

```sh
dig @192.168.1.2 doubleclick.net A +short
dig @192.168.1.2 x.com A +short
curl -I --resolve x.com:80:192.168.1.2 http://x.com/
curl -I --resolve x.com:443:192.168.1.2 https://x.com/
curl -I -x http://192.168.1.2:3128 https://x.com/
```

The first query should return `0.0.0.0`, the second the pnproxy LAN address, the HTTP request a 307 redirect, and the HTTPS requests should reach the upstream proxy (check its logs). Site availability and HTTP status depend on the origin. The explicit proxy does **not** apply the DNS ad-blocking rule.

Keep ports 53/UDP, 80/TCP, 443/TCP and optionally 3128/TCP available; low ports may require privileges. Restrict LAN listeners with a firewall. Do not expose the API or the plain forward proxy to the Internet.

## Configuration reference

### General conventions

The default configuration file is `pnproxy.yaml` in the working directory; use `-config PATH` to choose another. All top-level modules are optional and no listener is enabled by default. Configuration is read at startup; there is no hot reload or strict validation command.

| Key | Shape | Purpose |
| --- | --- | --- |
| `hosts` | map of name to string | Static domain groups and one optional availability checker |
| `dns.listen` | string | UDP DNS bind address |
| `dns.rules` | list of name/action mappings | Static IPv4 answers |
| `dns.default.action` | string | Process-wide upstream resolver |
| `http.listen` | string | Direct plaintext HTTP bind address |
| `http.rules` | list of mappings | HTTP routing |
| `http.default` | mapping | HTTP fallback (implicit `raw_pass`) |
| `tls.listen` | string | TCP TLS/SNI bind address |
| `tls.rules` | list of mappings | TLS routing |
| `tls.default` | mapping | TLS fallback (implicit `raw_pass`) |
| `tls.acme` | mapping | Certificate issuance/cache |
| `tunnel.url` | string | Outgoing reverse tunnel URL |
| `proxy.listen` | string | Plain HTTP forward proxy |
| `api.listen` | string | Diagnostic HTTP API |
| `log.level` | string | Logging; default `info` |

Bind examples: `127.0.0.1:3128` (local only), `192.168.1.2:3128` (one interface), `":3128"` (wildcard, use firewall). Rules and upstream DNS work even without the corresponding listening socket.

Actions are whitespace-separated strings: `action key value key value`. A rule's `name` can contain multiple space-separated names. Repeated parameters are meaningful where specified (e.g. `address`, `status_code`); other consumers normally read the first value. There is no inner shell-style quoting or environment-variable expansion. Unknown fields/parameters can be ignored; unmatched trailing tokens are ignored. Invalid config is logged rather than necessarily stopping startup. Inspect logs after changes.

Timeout parameters accept nonnegative Go durations (e.g. `250ms`, `5s`, `1m`), or positive integers interpreted as seconds. Invalid/negative values use the caller's default. Zero disables a deadline where explicitly checked by the handler; the checker uses a context timeout, so zero there expires immediately.

### Hosts

Static groups are strings, not YAML sequences. Use lower-case fully qualified names, without wildcards or trailing dots:

```yaml
hosts:
  media: example.org media.example.net
  local: >-
    app.home.arpa
    dashboard.home.arpa
```

Static lookup matches the full name first, then parent suffixes from the broadest matching suffix inward. An exact entry can override a parent; overlapping parent groups are not longest-suffix-first. The same exact name in multiple groups produces a warning and the lexicographically smaller group name wins. Static groups take precedence over dynamic checks. The first words `domain`, `subdomain` and `address` are reserved/unsupported, not group syntax.

#### Dynamic classifier: http_get

Configure at most one checker. The map key is arbitrary and does not become a routing category. The checker probes `https://HOST` and returns one of the fixed names below.

| Parameter | Default | Description |
| --- | --- | --- |
| `timeout` | `5s` | Direct probe deadline |
| `read_size` | `0` | Minimum received wire bytes, including TLS/HTTP overhead; 0 skips body threshold |
| `parallel` | `0` (one probe) | Values >1 run concurrent direct probes; first positive HTTP status wins |
| `proxy` | unset | Proxy URL for testing direct failures |
| `proxy_timeout` | direct timeout | Proxy probe deadline |
| `sni` | unset | Alternate SNI for diagnostic probe; certificate verification disabled for this probe only |
| `sni_timeout` | direct timeout | Alternate-SNI probe deadline |
| `status_code` | unset | Repeat to compare selected direct HTTP status codes |
| `status_proxy` | `proxy`, if set | Proxy URL for status comparison |
| `status_timeout` | direct timeout | Status comparison deadline |

| Routing name | Meaning |
| --- | --- |
| `direct_ok` | Positive HTTP status and byte threshold reached |
| `direct_no_body` | Positive HTTP status, below threshold without context deadline |
| `direct_throttled` | Positive HTTP status, below threshold when context expires |
| `direct_no_http` | Received bytes without an HTTP status |
| `direct_sni_blocked` | Direct probe received zero bytes; alternate SNI received bytes or EOF |
| `proxy_ok` | Failed direct probe; configured proxy returned a positive HTTP status |
| `proxy_status_ok` | Direct status matched configured list; status proxy returned a positive unlisted status |
| `proxy_error` | Proxy probe attempted without positive status |
| `direct_error` | Remaining direct failure |

Checks are heuristics, not proof of censorship or origin health; a positive status can be 4xx or 5xx. Direct connection and TLS handshake also have 5s and 1s limits. The checker disables compression, can repeat GET requests for the byte threshold and follows a limited chain of redirects only to the original hostname or its subdomains. Do not use very large `parallel` or read thresholds. Cache lifetime is one hour, with `www.` stripped from the cache key and possible reuse of cached parent entries; it has no configured size bound or periodic eviction. Inspect the cached status names (JSON strings) through the API. Old names such as `read_body`, `status` and user-defined result labels are not supported.

### DNS

The inbound listener implements UDP DNS A queries only. Other record types receive empty answers; TCP DNS is not served. Synthesized A records use TTL 3600 seconds. Lookups that fail return SERVFAIL. The query concurrency limit is 256 and the resolver lookup timeout is 30s.

| Location | Action | Parameters |
| --- | --- | --- |
| `dns.rules[].action` | `static` | Repeat `address IPv4` to return multiple A records |
| `dns.default.action` | `dns` | `server IP` or `provider NAME`; upstream port 53, UDP/TCP |
| `dns.default.action` | `dot` | `server IP` or `provider NAME`; upstream TCP 853, normal TLS verification |
| `dns.default.action` | `doh` | `server IP`, full DoH URL, or `provider NAME`; HTTPS POST |

| Provider | Address |
| --- | --- |
| `cloudflare` | 1.1.1.1 |
| `google` | 8.8.8.8 |
| `quad9` | 9.9.9.9 |
| `opendns` | 208.67.222.222 |
| `yandex` | 77.88.8.8 |

A provider overrides the server parameter. Not every provider necessarily exposes every protocol with a valid IP-address certificate; verify before deployment. An IP DoH endpoint becomes `https://IP/dns-query` (IPv6 bracketed); DoH requires a 2xx response with media type `application/dns-message` and a body no larger than 65535 bytes. Invalid or IPv6 static addresses are skipped; if none remain, the upstream resolver is used. Use IP addresses for DNS/DoT upstreams to avoid recursive lookups. DoH endpoint hostnames are resolved through a separate system resolver; there is no configurable bootstrap option. No DNS upstream timeout parameter is exposed; DNS/DoT dial timeout is 5s; DoH uses a supplied deadline or 5s default.

If no upstream action is configured, the Go system resolver is used. Internal lookups are **not** routed through static DNS rules. Never point pnproxy's system DNS back to its own DNS listener.

### HTTP and TLS rule fields

HTTP lookup lowercases the hostname and removes the port, brackets and trailing dot; the request Host is preserved. TLS lowercases the parsed SNI or CONNECT fallback hostname. DNS rules match host categories, not literal names directly. Hosts lookup is case-insensitive and removes one trailing dot from queries; HTTP/TLS exact rule names should be lowercase.

| Field | HTTP | TLS |
| --- | --- | --- |
| `name` | Exact name(s) or hosts category | Exact name(s) or hosts category |
| `action` | String | String or ordered list |
| `listen_action` | String | String or ordered list |
| `proxy_action` | String | String or ordered list |

Input-specific actions override the common action. HTTP overrides must be nonempty; TLS overrides must be non-null (an explicitly empty string or empty list clears the handler). These fields also work in the `default` mapping (without `name`). If a handler is missing or invalid, lookup can continue to a classification or default; this is not an explicit deny action. Later valid declarations of the same name replace earlier rule handlers rather than merging them. Use `reject` for an explicit deny. To deny by default in both HTTP modes use `http.default.action: reject`; for public TLS listeners use `tls.default.listen_action: reject` or an explicit empty listener default and configure only the intended listener rules.

### HTTP actions

| Action | Parameters | Behavior |
| --- | --- | --- |
| `redirect` | `scheme` (https), `code` (307) | Redirect preserving request Host, path and query; supported codes: 301, 302, 303, 307, 308 |
| `reject` | none | Return HTTP 403 without further rule lookup |
| `raw_pass` | none | Direct plaintext HTTP to the request Host; no backend rewrite |
| `proxy_pass` | upstream proxy parameters below | HTTP request through an upstream proxy |

Inbound requests have 5s header / 60s idle limits; HTTP forwarding uses a shared direct transport or per-rule proxy transport. Hop-by-hop headers (including Upgrade and proxy credentials) are stripped; this module does not support WebSocket upgrades. Errors reaching upstream return HTTP 502; missing handler returns 403. No per-rule HTTP timeout or fallback action list is exposed.

### TLS actions

| Action | Required parameters | Optional parameters |
| --- | --- | --- |
| `raw_pass` | none | `host`, `port` (443), `connect_timeout`, `response_timeout` |
| `bye_pass` | none | Same as raw_pass; Linux/Windows only |
| `reject` | none | none |
| `proxy_pass` | `proxy URL` or `host` and `port` | `type`, `username`, `password`, `connect_timeout`, `proxy_connect_timeout`, `response_timeout` |
| `tcp_pass` | `host`, `port`, ACME | `connect_timeout` |
| `http_pass` | `host`, ACME | `port` (80) |
| `https_proxy` | ACME | `username`, `password` |
| `trojan_proxy` | `password`, ACME | `connect_timeout` |
| `vless_proxy` | `uuid`, ACME | `connect_timeout` |
| `tunnel_server` | `secret`, ACME | none |
| `tunnel_raw_pass` | `name` | none |
| `faketls_pass` | `host`, `port`, `secret` (32 hex characters) | `connect_timeout` |
| `webproxy_pass` | `host`, `port`, `secret` (32 hex characters or 34 starting with dd), ACME | `connect_timeout` |

- `reject`: closes the connection without forwarding or trying subsequent actions.
- `raw_pass` / `bye_pass`: raw TLS; optional backend address override changes only the TCP destination, not the ClientHello or certificate.
- `proxy_pass`: sends the original ClientHello through HTTP CONNECT or SOCKS5. The destination is always the selected routing host on port 443; the upstream proxy host/port are not destination overrides.
- `tcp_pass`: terminates real TLS and forwards the decrypted stream to a fixed TCP backend.
- `http_pass`: terminates real TLS and forwards HTTP to a fixed plaintext HTTP backend, preserving Host and setting X-Forwarded-For, X-Forwarded-Host and X-Forwarded-Proto. Unlike HTTP `raw_pass`, it supports backend address rewriting.
- `https_proxy`: terminates outer TLS then uses the shared forward-proxy handler for HTTP or inner CONNECT TLS. Basic credentials are checked on each request; wrong/missing credentials return 407 when auth is enabled. Username alone means empty password; password alone is invalid. If neither is set, no authentication is performed.
- `trojan_proxy`: terminates TLS and authenticates a Trojan TCP CONNECT request using the lowercase SHA-224 hex digest of the required password. Connects directly to the requested IPv4, IPv6 or domain address and port with local loop detection. The destination is not routed through inner SNI/proxy rules; arbitrary TCP (including server-first protocols) is supported. Invalid requests close the connection; no UDP, HTTPS fallback or Trojan upstream is provided.
- `vless_proxy`: terminates TLS and authenticates a VLESS version 0 request using the required UUID. Connects directly to the requested IPv4, IPv6 or domain address and port (TCP or length-prefixed UDP) with local loop detection. UDP uses one destination per connection and a 2-minute idle timeout. No Vision, REALITY, Mux/XUDP or VLESS upstream is provided.
- `tunnel_raw_pass`: forwards the original TLS stream to a named tunnel.
- `tunnel_server`: accepts authenticated reverse tunnels over TLS + Yamux; see [Tunnel](#tunnel).
- `faketls_pass`: authenticates Fake TLS and forwards the unwrapped stream to an ordinary MTProxy backend with the same secret. It does not need ACME or a real certificate.
- `webproxy_pass`: terminates HTTPS, serves the authenticated Telegram WEB proxy bridge and multiplexes WebSocket streams to a fixed MTProxy backend. Requires a compatible Telegram client and ACME; no separate HTTP listener or reverse proxy is needed. See [Telegram WEB proxy](#telegram-web-proxy).

| Timeout | Default | Scope |
| --- | --- | --- |
| `connect_timeout` | 5s | TCP dial for raw/bye/tcp/Trojan/MTProxy/WEB proxy, TCP/UDP dial for VLESS; HTTP CONNECT negotiation or SOCKS5 dial for TLS proxy_pass |
| `proxy_connect_timeout` | 5s | TCP dial to the upstream proxy (TLS proxy_pass only) |
| `response_timeout` | 0 | raw/bye/proxy: sending ClientHello and waiting for first upstream response bytes |

Zero response timeout forwards the ClientHello without waiting for a response before entering relay. A positive timeout only checks early bytes, not a valid or successful TLS handshake. Do not apply these parameters to unsupported actions. Certificate acquisition may take up to 2 minutes.

TLS action lists attempt valid handlers in order on retryable errors. Once TLS termination/Fake TLS has consumed the stream, fallback stops. Relay completion is not a health probe; an application error, TLS alert or disconnect after relay starts does not trigger a retry.

#### Upstream proxy parameters

For HTTP and TLS `proxy_pass`, prefer a URL:

| Parameter | Description |
| --- | --- |
| `proxy http://HOST:PORT` | HTTP proxy, default URL port 80 |
| `proxy socks5://HOST:PORT` | SOCKS5 proxy, default URL port 1080 |
| `host HOST port PORT type http` | Equivalent legacy explicit proxy address |
| `host HOST port PORT type socks5` | Equivalent SOCKS5 address |
| `username USER password PASS` | Optional proxy credentials, or URL userinfo |

TLS requires both upstream host and port after parsing. URL userinfo should percent-encode special characters. The shared URL parser supports only `http://` and `socks5://`. With explicit `type`, HTTP accepts `http`, `https`, `socks5` and `socks5h`; TLS accepts `http`, `socks5` and `socks5h`. Both default to `http` and reject unknown types. No TLS encryption to the upstream HTTP proxy is supplied by the TLS action.

#### ACME

`tls.acme.cache` and `tls.acme.hosts` (a YAML sequence) are required to activate certificate-backed actions. `tls.acme.email` is optional. Use real public domain names, route public TCP 443 to pnproxy and persist the writable cache directory. Certificate issuance is restricted to configured names and occurs on demand using TLS-ALPN-01. No HTTP-01/DNS-01 handler or custom PEM configuration is provided.

The HTTP termination actions advertise HTTP/1.1 and ACME ALPN; `tcp_pass`, `trojan_proxy` and `vless_proxy` negotiate ALPN only for ACME validation. A successful ACME validation connection does not dial an application backend.

### Tunnel

A pnproxy instance behind NAT can publish TLS services through another pnproxy instance on public TCP 443. Point both public DNS names at the public server.

Configure `tunnel_server secret SECRET` on the public server and `tunnel_raw_pass name NAME` for each published hostname. On the private server, set `tunnel.url` to `tls://NAME:SECRET@HOST:443` and configure the TLS rules for the published services. No local TLS listener is required.

See [Publishing services behind NAT](#publishing-services-behind-nat) for complete configurations.

The public server routes connections to named sessions. The URL defaults to port 443 and verifies the server certificate. A new connection with the same name replaces the old session. The client reconnects after five seconds. Raw forwarding preserves TLS and ACME traffic. Clients sharing a secret can claim any name.

### Proxy

`proxy.listen` enables an unauthenticated plain HTTP forward proxy. The HTTP and TLS routes apply even without their own listeners. CONNECT returns 200 then expects a TLS ClientHello, not an arbitrary TCP stream; if there is no SNI, it uses the host part of the CONNECT authority. Direct TLS without a routing name is closed. CONNECT with SNI routes by that SNI even when it differs from the authority. Arbitrary destination ports, inbound SOCKS5 and UDP tunnels are not supported.

### API and logging

`api.listen` enables unauthenticated diagnostics. Bind to loopback; the API can expose internal data and perform requests to destinations reachable by the server.

| Method and path | Result |
| --- | --- |
| GET `/api` | JSON version and config_path |
| GET `/api/hosts` | Dynamic cache entries with status-name strings; null when inactive/uninitialized, not the static host groups |
| GET `/api/request?url=...` | JSON array of diagnostic GET results; repeat url to check concurrently |
| GET `/api/stack` | Filtered goroutine stack dump and total/skipped count |

Request diagnostics default to HTTPS for URLs without a scheme, use proxy-mode HTTP/SNI rules internally and resolve names through the process resolver; no actual listener connection or static DNS answer is tested. Results may include `url`, `dns_address`, `proto`, `status_code`, `location`, `error`. Redirects are not followed. Each request gets a 30s context, but synchronous classifier work is not bound to that context. The API server has 5s header and 60s idle limits. Large batches or HTTP responses can still consume resources; no built-in access control or rate limit.

`log.level`: `trace`, `debug`, `info` (default), `warn`, `error`, `fatal`, `panic`, `disabled`. Trace/debug show host classifications and route selections; inspect logs for startup errors, fallback, loop detection and upstream failures. Log timestamps use RFC3339Nano.

## Practical scenarios

In diagrams, `192.168.1.x` denotes example private LAN addresses, `127.0.0.1` denotes loopback on the same host, and `203.0.113.10` is a documentation-only example of a public-facing address (replace it with your real public IP). Public origin and resolver addresses vary.

Each complete YAML example is an independent `pnproxy.yaml`, unless explicitly marked as an action fragment. Apply one at a time, including alternatives within a scenario; don't concatenate duplicate module keys. Replace LAN addresses with your own; example.org/example.com are illustrative external sites and `your-domain.example` is a placeholder for a domain you own. Start pnproxy as shown in [Quick start](#quick-start), then run the checks from the indicated client/network.

**DNS and LAN routing**

- [Plain DNS, DoT and DoH](#plain-dns-dot-and-doh)
- [DNS filtering and local DNS](#dns-filtering-and-local-dns)
- [HTTP passthrough and HTTPS redirect](#http-passthrough-and-https-redirect)
- [TLS passthrough and backend port mapping](#tls-passthrough-and-backend-port-mapping)

**Forward proxy and access control**

- [Standalone HTTP forward proxy](#standalone-http-forward-proxy)
- [Forward proxy via upstream proxies](#forward-proxy-via-upstream-proxies)
- [Multiple upstream proxies by domain](#multiple-upstream-proxies-by-domain)
- [Domain-based access control](#domain-based-access-control)
- [Separate listener and proxy actions](#separate-listener-and-proxy-actions)

**Automatic classification and fallback**

- [Automatic classification and proxy routing](#automatic-classification-and-proxy-routing)
- [ByeDPI with explicit proxy and DNS routing](#byedpi-with-explicit-proxy-and-dns-routing)
- [TLS fallback and upstream failover](#tls-fallback-and-upstream-failover)

**TLS termination and reverse proxy**

- [TLS termination for a web application (ACME)](#tls-termination-for-a-web-application-acme)
- [TLS termination for a TCP service](#tls-termination-for-a-tcp-service)
- [Authenticated HTTPS forward proxy](#authenticated-https-forward-proxy)
- [Trojan over TLS](#trojan-over-tls)
- [VLESS over TLS](#vless-over-tls)

**Reverse tunnels**

- [Publishing services behind NAT](#publishing-services-behind-nat)
- [Multiple reverse tunnels on one server](#multiple-reverse-tunnels-on-one-server)

**Telegram proxies**

- [Telegram Fake TLS with MTProxy backend](#telegram-fake-tls-with-mtproxy-backend)
- [Telegram WEB proxy](#telegram-web-proxy)

**Combined deployment and diagnostics**

- [Multiple services on one public TLS port](#multiple-services-on-one-public-tls-port)
- [Monitoring and diagnostics](#monitoring-and-diagnostics)

### DNS and LAN routing

#### Plain DNS, DoT and DoH

Forward IPv4 DNS queries to an upstream resolver.

```mermaid
flowchart LR
  C["LAN client<br/>192.168.1.100"] -->|DNS UDP/53| P["pnproxy DNS<br/>192.168.1.2"]
  P -->|DNS UDP or TCP/53, DoT TCP/853, DoH TCP/443| D["DNS provider<br/>Public IP"]
```

```yaml
dns:
  listen: "192.168.1.2:53"
  default:
    action: doh provider cloudflare
```

To use a different upstream, replace `dns.default.action` with one of these values:

| Upstream | Action |
| --- | --- |
| Plain DNS | `dns server 8.8.8.8` |
| DNS over TLS | `dot provider quad9` |
| DNS over HTTPS (explicit URL) | `doh server https://1.1.1.1/dns-query` |

Verify after starting each configuration:

```sh
dig @192.168.1.2 example.org A
dig @192.168.1.2 example.org AAAA
dig +tcp @192.168.1.2 example.org A +time=2 +tries=1
```

Only the A query should resolve through this listener. AAAA has no forwarded answer; TCP DNS is not served by pnproxy. The precise TCP error depends on the network and any other service sharing that port.

**Notes:** Restart pnproxy after changing the default action.

#### DNS filtering and local DNS

Sinkhole a domain list; return multiple addresses for a local service.

```mermaid
flowchart LR
  C["LAN client<br/>192.168.1.100"] -->|DNS UDP/53| P["pnproxy DNS<br/>192.168.1.2"]
  P -.->|Ads A: 0.0.0.0| C
  P -.->|Local service A: 192.168.1.10, 192.168.1.11| C
  P -->|DoH TCP/443| D["DoH resolver<br/>Public IP"]
```

```yaml
hosts:
  ads: doubleclick.net googlesyndication.com
  local: app.home.arpa
dns:
  listen: "192.168.1.2:53"
  rules:
    - name: ads
      action: static address 0.0.0.0
    - name: local
      action: static address 192.168.1.10 address 192.168.1.11
  default:
    action: doh provider cloudflare
```

Verify:

```sh
dig @192.168.1.2 doubleclick.net A +short
dig @192.168.1.2 app.home.arpa A +short
```

**Notes:** Expect 0.0.0.0 and the two local IPs respectively.

##### Split-horizon DNS

Resolve a public application hostname to a private address on the LAN, avoiding NAT loopback. The local backend terminates TLS with its own valid certificate.

```mermaid
flowchart LR
  C["LAN client<br/>192.168.1.100"] -->|DNS UDP/53| P["pnproxy DNS<br/>192.168.1.2"]
  P -.->|A: 192.168.1.10| C
  C -->|HTTPS TCP/443| B["Local TLS backend<br/>192.168.1.10"]
  P -->|DoH TCP/443| D["DNS provider<br/>Public IP"]
```

```yaml
hosts:
  local: app.your-domain.example
dns:
  listen: "192.168.1.2:53"
  rules:
    - name: local
      action: static address 192.168.1.10
  default:
    action: doh provider cloudflare
```

Verify from the LAN:

```sh
dig @192.168.1.2 app.YOUR_REAL_DOMAIN A +short
curl --resolve app.YOUR_REAL_DOMAIN:443:192.168.1.10 -I https://app.YOUR_REAL_DOMAIN/
```

**Notes:** The local DNS answer is 192.168.1.10. Public DNS remains unchanged. The backend must present a certificate valid for the public hostname. Alternatively, point the static answer to pnproxy and use the TLS reverse proxy from [TLS termination for a web application (ACME)](#tls-termination-for-a-web-application-acme).

#### HTTP passthrough and HTTPS redirect

Select HTTP handling based on Host. This is not arbitrary backend rewriting.

```mermaid
flowchart LR
  C["HTTP client<br/>192.168.1.100"] -->|HTTP TCP/80| P["pnproxy<br/>192.168.1.2"]
  P -->|raw_pass TCP/80| W["HTTP origin<br/>Public IP"]
  P -.->|307 Location| C
```

```yaml
http:
  listen: "192.168.1.2:80"
  rules:
    - name: example.org
      action: redirect scheme https code 307
  default:
    action: raw_pass
```

Verify:

```sh
curl -I --resolve example.org:80:192.168.1.2 'http://example.org/path?q=1'
curl -I --resolve example.com:80:192.168.1.2 http://example.com/
```

**Notes:** First Location should preserve path and query. The client must be able to reach HTTPS separately. Do not direct DNS resolution on pnproxy back to its own listener; the local loop guard is not a substitute for correct DNS.

#### TLS passthrough and backend port mapping

Route by SNI without terminating the client's TLS.

```mermaid
flowchart LR
  C["Client<br/>192.168.1.100"] -->|TLS SNI TCP/443| P["pnproxy<br/>192.168.1.2"]
  P -->|app.example.org TCP/10443| A["Backend TLS<br/>192.168.1.10"]
  P -->|other.example.org TCP/20443| B["Backend TLS<br/>192.168.1.11"]
  P -->|Default TCP/443| W["Origin TLS<br/>Public IP"]
```

```yaml
tls:
  listen: "192.168.1.2:443"
  rules:
    - name: app.example.org
      action: raw_pass host 192.168.1.10 port 10443
    - name: other.example.org
      action: raw_pass host 192.168.1.11 port 20443
  default:
    action: raw_pass
```

Verify:

```sh
openssl s_client -connect 192.168.1.2:443 -servername app.example.org -verify_hostname app.example.org -verify_return_error </dev/null
curl --resolve app.example.org:443:192.168.1.2 https://app.example.org/
```

**Notes:** Backend must run TLS with a trusted matching certificate. Name/port rewriting does not change SNI.

### Forward proxy and access control

#### Standalone HTTP forward proxy

Use pnproxy with no DNS, HTTP or TLS listening sockets.

```mermaid
flowchart LR
  C["Browser<br/>Same host"] -->|HTTP or CONNECT TCP/3128| P["pnproxy<br/>127.0.0.1"]
  P -->|HTTP TCP/80 or TLS TCP/443| W["Origin<br/>Public IP"]
```

```yaml
proxy:
  listen: "127.0.0.1:3128"
```

Verify:

```sh
curl -x http://127.0.0.1:3128 -I http://example.org/
curl -x http://127.0.0.1:3128 -I https://example.org/
```

**Notes:** Both use implicit raw_pass. CONNECT expects a TLS ClientHello; SNI takes priority and the authority host is a fallback. It is not arbitrary TCP. No auth.

#### Forward proxy via upstream proxies

Use HTTP and TLS routing rules on the explicit proxy only.

```mermaid
flowchart LR
  C["Client<br/>Same host"] -->|HTTP or CONNECT TCP/3128| P["pnproxy<br/>127.0.0.1"]
  P -->|Selected names TCP/18080| U["HTTP upstream<br/>192.168.1.3"]
  U -->|HTTP TCP/80 or TLS TCP/443| W["Origin<br/>Public IP"]
  P -->|Other names TCP/80 or 443| W
```

```yaml
http:
  rules:
    - name: example.org
      action: proxy_pass proxy http://192.168.1.3:18080
tls:
  rules:
    - name: example.org
      action: proxy_pass proxy http://192.168.1.3:18080
proxy:
  listen: "127.0.0.1:3128"
```

Verify:

```sh
curl -x http://127.0.0.1:3128 -I https://example.org/
curl -x http://127.0.0.1:3128 -I http://example.org/
curl -x http://127.0.0.1:3128 -I https://example.com/
```

**Notes:** Observe upstream logs for selected requests.

##### SOCKS5 upstream

Expose HTTP proxy locally while using SOCKS5 outward.

```mermaid
flowchart LR
  C["HTTP proxy client<br/>Same host"] -->|HTTP or CONNECT TCP/3128| P["pnproxy<br/>127.0.0.1"]
  P -->|SOCKS5 TCP/1080| S["Upstream<br/>192.168.1.3"]
  S -->|HTTP TCP/80 or TLS TCP/443| W["Origin<br/>Public IP"]
```

```yaml
http:
  default:
    action: proxy_pass proxy socks5://192.168.1.3:1080
tls:
  default:
    action: proxy_pass proxy socks5://192.168.1.3:1080
proxy:
  listen: "127.0.0.1:3128"
```

Verify:

```sh
curl -x http://127.0.0.1:3128 -I http://example.org/
curl -x http://127.0.0.1:3128 -I https://example.org/
```

**Notes:** Requires working SOCKS5 server. Incoming SOCKS5 is not supported.

For either upstream type, authentication can use URL userinfo, for example `proxy http://USER:PASSWORD@192.168.1.3:18080` or `proxy socks5://USER:PASSWORD@192.168.1.3:1080`. Percent-encode special characters in credentials.

#### Multiple upstream proxies by domain

Choose different upstreams for different domain groups and connect directly to other sites.

```mermaid
flowchart LR
  C["Client<br/>Same host"] -->|HTTP or CONNECT TCP/3128| P["pnproxy<br/>127.0.0.1"]
  P -->|Group A TCP/18080| A["HTTP proxy<br/>192.168.1.3"]
  P -->|Group B TCP/1080| B["SOCKS5 proxy<br/>192.168.1.4"]
  P -->|Other sites TCP/80 or 443| I["Internet<br/>Public IP"]
  A --> I
  B --> I
```

```yaml
hosts:
  group_a: example.org
  group_b: example.net
http:
  rules:
    - name: group_a
      action: proxy_pass proxy http://192.168.1.3:18080
    - name: group_b
      action: proxy_pass proxy socks5://192.168.1.4:1080
  default:
    action: raw_pass
tls:
  rules:
    - name: group_a
      action: proxy_pass proxy http://192.168.1.3:18080
    - name: group_b
      action: proxy_pass proxy socks5://192.168.1.4:1080
  default:
    action: raw_pass
proxy:
  listen: "127.0.0.1:3128"
```

Verify:

```sh
for host in example.org example.net example.com; do
  curl -x http://127.0.0.1:3128 -I "https://$host/"
done
```

**Notes:** Check upstream logs to confirm each route. Both upstreams must be reachable.

#### Domain-based access control

Allow selected domains through an explicit proxy and reject other HTTP requests and TLS connections.

```mermaid
flowchart LR
  C["Client<br/>Same host"] -->|HTTP or CONNECT TCP/3128| P["pnproxy<br/>127.0.0.1"]
  P -->|Allowed TCP/80 or 443| I["Internet<br/>Public IP"]
  P -->|Other domains| R[Reject]
```

```yaml
hosts:
  allowed: example.org example.com
http:
  rules:
    - name: allowed
      action: raw_pass
  default:
    action: reject
tls:
  rules:
    - name: allowed
      action: raw_pass
  default:
    action: reject
proxy:
  listen: "127.0.0.1:3128"
```

Verify:

```sh
curl -x http://127.0.0.1:3128 -I https://example.org/
curl -x http://127.0.0.1:3128 -I http://example.net/
curl -x http://127.0.0.1:3128 -I https://example.net/
```

**Notes:** Allowed domains and their subdomains are forwarded; other HTTP requests receive 403 and other TLS connections are closed. This is a proxy routing policy, not a network firewall or a guarantee against client bypass.

#### Separate listener and proxy actions

Use one configuration with different policies for direct and explicit proxy inputs.

```mermaid
flowchart LR
  C["LAN client<br/>192.168.1.100"] -->|HTTP TCP/80 or TLS TCP/443| P["pnproxy listener<br/>192.168.1.2"]
  X["Proxy client<br/>192.168.1.101"] -->|HTTP or CONNECT TCP/3128| Q["pnproxy proxy<br/>192.168.1.2"]
  P -->|HTTP TCP/80 or TLS TCP/443| W["Origin<br/>Public IP"]
  Q -->|HTTP or CONNECT TCP/18080| U["Upstream proxy<br/>192.168.1.3"]
  U -->|HTTP TCP/80 or TLS TCP/443| W
```

```yaml
http:
  listen: "192.168.1.2:80"
  rules:
    - name: example.org
      action: raw_pass
      proxy_action: proxy_pass proxy http://192.168.1.3:18080
tls:
  listen: "192.168.1.2:443"
  rules:
    - name: example.org
      listen_action: raw_pass
      proxy_action: proxy_pass proxy http://192.168.1.3:18080
proxy:
  listen: "192.168.1.2:3128"
```

Verify:

```sh
curl -I --resolve example.org:443:192.168.1.2 https://example.org/
curl -I -x http://192.168.1.2:3128 https://example.org/
```

**Notes:** Compare upstream logs. Same hostname, different entry modes.

### Automatic classification and fallback

#### Automatic classification and proxy routing

Use actual http_get result labels to route only positive proxy tests.

```mermaid
flowchart TD
  C[Client DNS or proxy request] --> H[http_get classifier]
  H --> D["Direct HTTPS check<br/>Public IP"]
  D -->|Selected status| S["Compare via status proxy<br/>192.168.1.3"]
  D -->|Direct fails without bytes| P["Check via proxy<br/>192.168.1.3"]
  S -->|Positive unlisted status| M[proxy_status_ok]
  P -->|Positive HTTP status| N[proxy_ok]
  M --> R[Route via upstream]
  N --> R
```

```yaml
hosts:
  checks: http_get timeout 3s read_size 32000 parallel 2 proxy http://192.168.1.3:18080 proxy_timeout 4s status_code 403 status_code 451 status_timeout 4s
dns:
  listen: "192.168.1.2:53"
  rules:
    - name: proxy_ok proxy_status_ok
      action: static address 192.168.1.2
  default:
    action: doh provider cloudflare
http:
  listen: "192.168.1.2:80"
  rules:
    - name: proxy_ok proxy_status_ok
      action: proxy_pass proxy http://192.168.1.3:18080
tls:
  listen: "192.168.1.2:443"
  rules:
    - name: proxy_ok proxy_status_ok
      action: proxy_pass proxy http://192.168.1.3:18080
proxy:
  listen: "127.0.0.1:3128"
api:
  listen: "127.0.0.1:8081"
```

Verify:

```sh
dig @192.168.1.2 example.org A
curl -s http://127.0.0.1:8081/api/hosts
curl -x http://127.0.0.1:3128 -I https://example.org/
```

**Notes:** Use controlled test hosts to trigger exact statuses. Result depends on network; cache 1h. Optional status_proxy URL and sni/sni_timeout have different probe roles; sni changes diagnostics only, not forwarding.

##### Optional alternate SNI and separate status proxy

The alternate SNI is only a classifier probe, not a rewrite for the visitor's TLS connection. A separate status proxy can be used to compare selected HTTP response codes.

```yaml
hosts:
  check: >-
    http_get timeout 3s read_size 0
    sni alternate.example.org sni_timeout 1s
    proxy http://192.168.1.3:18080 proxy_timeout 4s
    status_code 403 status_code 451
    status_proxy socks5://192.168.1.3:1080 status_timeout 4s
tls:
  rules:
    - name: proxy_ok
      action: proxy_pass proxy http://192.168.1.3:18080
    - name: proxy_status_ok
      action: proxy_pass proxy socks5://192.168.1.3:1080
    - name: direct_sni_blocked
      action:
        - bye_pass response_timeout 2s
        - proxy_pass proxy http://192.168.1.3:18080
proxy:
  listen: "127.0.0.1:3128"
api:
  listen: "127.0.0.1:8081"
log:
  level: trace
```

```sh
curl -v -x http://127.0.0.1:3128 https://example.org/
curl -s http://127.0.0.1:8081/api/hosts
```

**Notes:** Replace the alternate SNI and test target with appropriate controlled endpoints and configure both upstreams. The returned status determines routing; no particular classification is guaranteed. The alternate-SNI probe does not verify its certificate, so never use its result as an identity/authentication decision.

##### Routing throttled websites

Use the classifier to send domains with insufficient direct transfer performance through an upstream proxy.

```mermaid
flowchart LR
  C["Client<br/>Same host"] -->|CONNECT TCP/3128| P["pnproxy<br/>127.0.0.1"]
  P -->|Direct HTTPS probe TCP/443| I["Origin<br/>Public IP"]
  P -->|Throttled or proxy reachable TCP/18080| U["Upstream proxy<br/>192.168.1.3"]
  U -->|TLS TCP/443| I
```

```yaml
hosts:
  direct_ok: example.org
  checks: http_get timeout 3s read_size 32000 proxy http://192.168.1.3:18080
tls:
  rules:
    - name: direct_throttled proxy_ok
      action: proxy_pass proxy http://192.168.1.3:18080
  default:
    action: raw_pass
proxy:
  listen: "127.0.0.1:3128"
api:
  listen: "127.0.0.1:8081"
```

Verify:

```sh
curl -x http://127.0.0.1:3128 -I https://example.com/
curl -s http://127.0.0.1:8081/api/hosts
```

**Notes:** Use a controlled slow HTTPS endpoint to test classification. `direct_throttled` indicates the byte threshold was not reached before the deadline. `direct_no_body` may simply indicate a small response; add it to the proxy rule only if desired. The static `direct_ok` group bypasses classification for example.org. Classification does not guarantee better performance through the proxy.

#### ByeDPI with explicit proxy and DNS routing

Apply the platform-specific TLS first-record handling to selected domains. Both variants require Linux or Windows; effectiveness depends on the kernel and network.

```mermaid
flowchart LR
  C["Browser<br/>Same host"] -->|CONNECT TCP/3128| P["pnproxy<br/>127.0.0.1"]
  P -->|bye_pass TCP/443| W["TLS origin<br/>Public IP"]
```

```yaml
tls:
  rules:
    - name: example.org
      action: bye_pass connect_timeout 5s response_timeout 3s
proxy:
  listen: "127.0.0.1:3128"
```

Verify:

```sh
curl -x http://127.0.0.1:3128 -I https://example.org/
```

##### DNS-based routing for the entire LAN

Apply ByeDPI to selected domains without configuring an explicit proxy on each device.

```mermaid
flowchart LR
  C["LAN client<br/>192.168.1.100"] -->|DNS UDP/53| D["pnproxy DNS<br/>192.168.1.2"]
  D -->|DoH TCP/443| R["DNS provider<br/>Public IP"]
  C -->|HTTP TCP/80 or TLS TCP/443| P["pnproxy<br/>192.168.1.2"]
  P -->|bye_pass TCP/443| I["Selected origin<br/>Public IP"]
  C -->|Other sites TCP/80 or 443| W["Internet<br/>Public IP"]
```

```yaml
hosts:
  selected: example.org
dns:
  listen: "192.168.1.2:53"
  rules:
    - name: selected
      action: static address 192.168.1.2
  default:
    action: doh provider cloudflare
http:
  listen: "192.168.1.2:80"
  rules:
    - name: selected
      action: redirect scheme https
  default:
    action: reject
tls:
  listen: "192.168.1.2:443"
  rules:
    - name: selected
      action: bye_pass response_timeout 3s
  default:
    action: reject
```

Verify from a LAN device:

```sh
dig @192.168.1.2 example.org A +short
curl --resolve example.org:443:192.168.1.2 -I https://example.org/
```

**Notes:** Distribute pnproxy DNS through DHCP and restrict listeners to the LAN. Client DoH, cached DNS and QUIC may bypass the policy.

#### TLS fallback and upstream failover

Try direct, then ByeDPI, then HTTP proxy. Both examples use ordered TLS actions: the next action is attempted only on a retryable early error, not after relay starts or TLS is consumed. This is not load balancing.

```mermaid
flowchart TD
  C["TLS client<br/>Same host"] --> A[raw_pass]
  A -->|Early error| B[bye_pass]
  B -->|Early error| P["proxy_pass via 192.168.1.3"]
  A -->|Relay| W["Origin<br/>Public IP"]
  B -->|Relay| W
  P --> W
```

```yaml
tls:
  rules:
    - name: example.org
      action:
        - raw_pass connect_timeout 2s response_timeout 2s
        - bye_pass connect_timeout 2s response_timeout 2s
        - proxy_pass proxy http://192.168.1.3:18080 proxy_connect_timeout 2s connect_timeout 3s response_timeout 3s
proxy:
  listen: "127.0.0.1:3128"
log:
  level: debug
```

Verify:

```sh
curl -v -x http://127.0.0.1:3128 https://example.org/
```

**Notes:** Use a controlled failure lab to verify order.

##### Upstream proxy failover

Try a secondary upstream when the primary fails before TLS relay begins.

```mermaid
flowchart LR
  C["Client<br/>Same host"] -->|CONNECT TCP/3128| P["pnproxy<br/>127.0.0.1"]
  P -->|First TCP/18080| A["HTTP proxy<br/>192.168.1.3"]
  P -->|Early failure TCP/1080| B["SOCKS5 proxy<br/>192.168.1.4"]
  A -->|TLS TCP/443| I["Origin<br/>Public IP"]
  B -->|TLS TCP/443| I
```

```yaml
tls:
  default:
    proxy_action:
      - proxy_pass proxy http://192.168.1.3:18080 proxy_connect_timeout 2s connect_timeout 3s response_timeout 3s
      - proxy_pass proxy socks5://192.168.1.4:1080 proxy_connect_timeout 2s connect_timeout 3s response_timeout 3s
proxy:
  listen: "127.0.0.1:3128"
log:
  level: debug
```

Verify with the primary upstream stopped:

```sh
curl -v -x http://127.0.0.1:3128 https://example.org/
```

### TLS termination and reverse proxy

#### TLS termination for a web application (ACME)

Accept HTTPS, obtain certificates, forward plaintext HTTP to an existing app.

```mermaid
flowchart LR
  C["Browser<br/>Public client IP"] -->|HTTPS TCP/443| P["pnproxy<br/>Public IP: 203.0.113.10"]
  P -->|HTTP TCP/8080| B["Web app<br/>127.0.0.1"]
  P -.->|ACME HTTPS TCP/443| A["Certificate authority<br/>Public IP"]
```

```yaml
tls:
  listen: ":443"
  acme:
    email: admin@your-domain.example
    cache: /config/acme
    hosts:
      - app.your-domain.example
  rules:
    - name: app.your-domain.example
      listen_action: http_pass host 127.0.0.1 port 8080
  default:
    listen_action: ""
    proxy_action: raw_pass
```

Verify:

```sh
# Replace the sample domain with a publicly resolvable domain first.
curl -I https://app.YOUR_REAL_DOMAIN/
openssl s_client -connect app.YOUR_REAL_DOMAIN:443 -servername app.YOUR_REAL_DOMAIN -verify_hostname app.YOUR_REAL_DOMAIN -verify_return_error </dev/null
```

**Notes:** Real public DNS/TCP 443, persist cache, launch app on 8080. Verify backend sees original Host and X-Forwarded headers.

#### TLS termination for a TCP service

Convert incoming TLS to a plaintext TCP stream; unlike raw_pass, backend needs no certificate.

```mermaid
flowchart LR
  C["TLS client<br/>Public client IP"] -->|TLS TCP/443| P["pnproxy<br/>Public IP: 203.0.113.10"]
  P -->|Plain TCP/9000| B["TCP service<br/>127.0.0.1"]
  P -.->|ACME HTTPS TCP/443| A["ACME CA<br/>Public IP"]
```

```yaml
tls:
  listen: ":443"
  acme:
    email: admin@your-domain.example
    cache: /config/acme
    hosts:
      - tcp.your-domain.example
  rules:
    - name: tcp.your-domain.example
      listen_action: tcp_pass host 127.0.0.1 port 9000 connect_timeout 5s
  default:
    listen_action: ""
    proxy_action: raw_pass
```

Verify:

```sh
# Start a controlled TCP echo backend on 127.0.0.1:9000 first.
printf 'hello\n' | openssl s_client -quiet -connect tcp.YOUR_REAL_DOMAIN:443 -servername tcp.YOUR_REAL_DOMAIN -verify_hostname tcp.YOUR_REAL_DOMAIN -verify_return_error
```

**Notes:** Use a real public DNS name. Verify cert and echoed data; stop the client with Ctrl+C if the backend keeps the connection open. Certificate acquisition has an extended deadline.

#### Authenticated HTTPS forward proxy

Encrypt the client-to-proxy connection and require Basic authentication.

```mermaid
flowchart LR
  C["Client<br/>Public client IP"] -->|HTTPS proxy auth TCP/443| P["pnproxy HTTPS proxy<br/>Public IP: 203.0.113.10"]
  P -->|HTTP TCP/80 or TLS TCP/443| W["Origin<br/>Public IP"]
  P -.->|ACME HTTPS TCP/443| A["ACME CA<br/>Public IP"]
```

```yaml
tls:
  listen: ":443"
  acme:
    email: admin@your-domain.example
    cache: /config/acme
    hosts:
      - proxy.your-domain.example
  rules:
    - name: proxy.your-domain.example
      listen_action: https_proxy username USER password REPLACE_WITH_STRONG_PASSWORD
  default:
    listen_action: ""
    proxy_action: raw_pass
```

Verify:

```sh
curl -v --proxy https://proxy.YOUR_REAL_DOMAIN:443 --proxy-user 'USER:YOUR_PASSWORD' https://example.org/
curl -v --proxy https://proxy.YOUR_REAL_DOMAIN:443 https://example.org/
```

**Notes:** Expect an authorized tunnel to the origin and a 407 for the unauthenticated CONNECT. Replace placeholders, avoid spaces in credentials, keep config private. Other direct SNI names have no default listener; do not turn public listener into open relay.

#### Trojan over TLS

Run an authenticated TCP proxy on the shared TLS listener:

```yaml
tls:
  listen: ":443"
  acme:
    email: admin@your-domain.example
    cache: /config/acme
    hosts:
      - trojan.your-domain.example
  rules:
    - name: trojan.your-domain.example
      listen_action: trojan_proxy password REPLACE_WITH_STRONG_PASSWORD
  default:
    listen_action: reject
    proxy_action: raw_pass
```

Client URL: `trojan://REPLACE_WITH_STRONG_PASSWORD@trojan.your-domain.example:443`.

Use a real public DNS name, enable TLS certificate verification on the client and configure SNI to match the server name. The password is mandatory; avoid spaces in the action and percent-encode special characters in the client URL. Trojan supports direct TCP connections to the requested ports, not UDP or HTTPS fallback. Restrict access to trusted clients, as authenticated users can reach destinations accessible from the server.

#### VLESS over TLS

Run an authenticated VLESS proxy on the shared TLS listener:

```yaml
tls:
  listen: ":443"
  acme:
    email: admin@your-domain.example
    cache: /config/acme
    hosts:
      - vless.your-domain.example
  rules:
    - name: vless.your-domain.example
      listen_action: vless_proxy uuid REPLACE_WITH_RANDOM_UUID
  default:
    listen_action: reject
    proxy_action: raw_pass
```

Client URL: `vless://REPLACE_WITH_RANDOM_UUID@vless.your-domain.example:443?encryption=none&security=tls&type=tcp&sni=vless.your-domain.example`.

Use a randomly generated UUID (canonical 36-character format), a real public DNS name and TLS certificate verification. Configure raw TCP transport, empty flow, no VLESS encryption and disable Mux/XUDP. TCP and ordinary UDP requests go directly to their destinations, not through inner proxy rules. Note: Xray 26.12.22 automatically uses XUDP for UDP destinations other than ports 53 and 443 even with multiplexing disabled; those requests are not supported by this basic server. Restrict access to trusted clients, as authenticated users can reach destinations accessible from the server.

### Reverse tunnels

#### Publishing services behind NAT

Publish Home Assistant through a public VPS without opening inbound ports at home.

```mermaid
flowchart LR
  C["Browser<br/>Public client IP"] -->|HTTPS TCP/443| V["Public pnproxy<br/>Public IP: 203.0.113.10"]
  H["Home pnproxy<br/>192.168.1.2"] -->|Outgoing TLS tunnel TCP/443| V
  V -.->|Application TLS over tunnel| H
  H -->|HTTP TCP/8123| A["Home Assistant<br/>127.0.0.1"]
```

Public server:

```yaml
tls:
  listen: ":443"
  acme:
    cache: /config/acme
    hosts:
      - tunnel.your-domain.example
  rules:
    - name: tunnel.your-domain.example
      action: tunnel_server secret REPLACE_WITH_STRONG_SECRET
    - name: home.your-domain.example
      action: tunnel_raw_pass name home
  default:
    action: reject
```

Home server (no inbound listener required):

```yaml
tunnel:
  url: tls://home:REPLACE_WITH_STRONG_SECRET@tunnel.your-domain.example:443
tls:
  acme:
    cache: /config/acme
    hosts:
      - home.your-domain.example
  rules:
    - name: home.your-domain.example
      action: http_pass host 127.0.0.1 port 8123
  default:
    listen_action: reject
```

Verify from outside the home network:

```sh
curl -I https://home.YOUR_REAL_DOMAIN/
```

**Notes:** Both public DNS names point to the VPS. Use the same strong URL-safe tunnel secret on both instances. TLS for the application terminates at home; persist both ACME caches. Configure Home Assistant to trust the actual reverse proxy address and accept forwarded headers. See [Tunnel](#tunnel).

##### Remote HTTPS proxy

Use a home Internet connection remotely through a public VPS, with HTTPS proxy authentication at home.

```mermaid
flowchart LR
  C["Proxy client<br/>Public client IP"] -->|HTTPS proxy TCP/443| V["Public pnproxy<br/>Public IP: 203.0.113.10"]
  H["Home pnproxy<br/>192.168.1.2"] -->|Outgoing TLS tunnel TCP/443| V
  V -.->|HTTPS proxy traffic over tunnel| H
  H -->|HTTP TCP/80 or TLS TCP/443| I["Internet<br/>Public IP"]
```

Reuse the public configuration above, replacing `home.your-domain.example` with `proxy.your-domain.example` in its routing rule. Use this home configuration:

```yaml
tunnel:
  url: tls://home:REPLACE_WITH_STRONG_SECRET@tunnel.your-domain.example:443
tls:
  acme:
    cache: /config/acme
    hosts:
      - proxy.your-domain.example
  rules:
    - name: proxy.your-domain.example
      listen_action: https_proxy username USER password REPLACE_WITH_STRONG_PASSWORD
  default:
    listen_action: reject
    proxy_action: raw_pass
```

Verify:

```sh
curl --proxy https://proxy.YOUR_REAL_DOMAIN:443 --proxy-user 'USER:YOUR_PASSWORD' https://example.org/
curl -v --proxy https://proxy.YOUR_REAL_DOMAIN:443 https://example.org/
```

**Notes:** Both names resolve to the VPS. Authenticated requests exit through the home connection; unauthenticated requests receive 407. Keep the tunnel secret and proxy credentials separate.

#### Multiple reverse tunnels on one server

Publish services from two private networks through one VPS. Use distinct tunnel names and secrets.

```mermaid
flowchart LR
  C["Clients<br/>Public client IP"] -->|HTTPS TCP/443| V["Public pnproxy<br/>Public IP: 203.0.113.10"]
  A["Home A<br/>192.168.1.2 (LAN A)"] -->|TLS tunnel TCP/443| V
  B["Home B<br/>192.168.1.2 (LAN B)"] -->|TLS tunnel TCP/443| V
  V -.->|Service A TLS| A
  V -.->|Service B TLS| B
  A -->|HTTP TCP/8123| X["App A<br/>127.0.0.1"]
  B -->|HTTP TCP/8123| Y["App B<br/>127.0.0.1"]
```

Public server:

```yaml
tls:
  listen: ":443"
  acme:
    cache: /config/acme
    hosts:
      - tunnel-a.your-domain.example
      - tunnel-b.your-domain.example
  rules:
    - name: tunnel-a.your-domain.example
      action: tunnel_server secret REPLACE_WITH_SECRET_A
    - name: tunnel-b.your-domain.example
      action: tunnel_server secret REPLACE_WITH_SECRET_B
    - name: app-a.your-domain.example
      action: tunnel_raw_pass name home-a
    - name: app-b.your-domain.example
      action: tunnel_raw_pass name home-b
  default:
    action: reject
```

Home A:

```yaml
tunnel:
  url: tls://home-a:REPLACE_WITH_SECRET_A@tunnel-a.your-domain.example:443
tls:
  acme:
    cache: /config/acme
    hosts:
      - app-a.your-domain.example
  rules:
    - name: app-a.your-domain.example
      action: http_pass host 127.0.0.1 port 8123
  default:
    action: reject
```

For Home B, use the same private configuration with `home-b`, `REPLACE_WITH_SECRET_B`, `tunnel-b` and `app-b` instead.

```sh
curl -I https://app-a.YOUR_REAL_DOMAIN/
curl -I https://app-b.YOUR_REAL_DOMAIN/
```

**Notes:** All four DNS names point to the VPS. Keep tunnel names unique. Separate secrets are not a guarantee of session-name isolation; use only trusted tunnel clients.

### Telegram proxies

Both scenarios can use the official MTProxy Docker image as a backend:

```yaml
services:
  mtproxy:
    image: telegrammessenger/proxy:latest
    restart: unless-stopped
    environment:
      - SECRET=REPLACE_WITH_32_HEX_CHARACTERS
    ports:
      - "127.0.0.1:8888:443"
```

Generate the secret with `openssl rand -hex 16` and use the same value in pnproxy and MTProxy. If both containers share a Docker network, omit `ports` and use `host mtproxy port 443` in the pnproxy action instead.

#### Telegram Fake TLS with MTProxy backend

Unwrap Fake TLS and relay to ordinary MTProxy; normal TLS falls back.

```mermaid
flowchart LR
  T["Telegram client<br/>Public client IP"] -->|Fake TLS TCP/443| P["pnproxy<br/>Public IP: 203.0.113.10"]
  P -->|Unwrapped MTProxy TCP/8888| M["MTProxy<br/>127.0.0.1"]
  M --> TG["Telegram<br/>Public IP"]
  B["Browser<br/>Public client IP"] -->|Normal TLS TCP/443| P
  P -->|raw_pass TCP/443| W["Website TLS<br/>Public IP"]
```

```yaml
tls:
  listen: ":443"
  rules:
    - name: www.microsoft.com
      listen_action:
        - faketls_pass host 127.0.0.1 port 8888 secret REPLACE_WITH_32_HEX_CHARACTERS
        - raw_pass
  default:
    listen_action: ""
    proxy_action: raw_pass
```

Verify:

```sh
SECRET=REPLACE_WITH_32_HEX_CHARACTERS
# Use the same secret as in pnproxy.yaml and the MTProxy backend.
DOMAIN=www.microsoft.com
DOMAIN_HEX=$(printf '%s' "$DOMAIN" | xxd -p -c 256)
printf 'tg://proxy?server=%s&port=443&secret=ee%s%s\n' YOUR_PUBLIC_IP "$SECRET" "$DOMAIN_HEX"
# Open the link in Telegram. Separately test ordinary TLS:
openssl s_client -connect YOUR_PUBLIC_IP:443 -servername "$DOMAIN" </dev/null
```

**Notes:** Choose a suitable reachable fallback domain and ensure clocks are synchronized. Verify compatibility with your backend image and Telegram client.

#### Telegram WEB proxy

Serve the Telegram WEB proxy bridge directly on the shared TLS listener and relay WebSocket streams to an ordinary MTProxy backend.

```mermaid
flowchart LR
  C["Compatible Telegram client<br/>Public client IP"] -->|HTTPS / WebSocket TCP/443| P["pnproxy<br/>Public IP: 203.0.113.10"]
  P -->|TCP/8888| M["MTProxy<br/>127.0.0.1"]
  M --> T["Telegram<br/>Public IP"]
  P -.->|ACME HTTPS TCP/443| A["ACME CA<br/>Public IP"]
```

```yaml
tls:
  listen: ":443"
  acme:
    cache: /config/acme
    hosts:
      - proxy.your-domain.example
  rules:
    - name: proxy.your-domain.example
      listen_action: webproxy_pass host 127.0.0.1 port 8888 secret REPLACE_WITH_32_HEX_CHARACTERS
  default:
    listen_action: reject
    proxy_action: raw_pass
```

The standard 32-hex-character secret and the `dd` random-padding variant (34 hex characters starting with `dd`) are accepted; Fake TLS `ee` secrets are not.

Use a compatible Telegram client configured for WEB proxy with the public HTTPS hostname and matching secret. The client authenticates the bridge using a hostname-bound capability, creates a session and opens an authenticated WebSocket. A normal browser request without the capability returns 404:

```sh
curl -i https://proxy.YOUR_REAL_DOMAIN/
```

**Notes:** Use a real public DNS name, reachable TCP 443, a persistent ACME cache and an ordinary MTProxy backend. Test actual connectivity using the compatible client. This is not a general-purpose HTTP forward proxy. The former top-level `webproxy` configuration is no longer used; migrate to the TLS action above. No additional port needs to be published for the bridge.

### Combined deployment and diagnostics

#### Multiple services on one public TLS port

Share one port using exact SNI rules: web reverse, authenticated HTTPS proxy and TLS pass-through.

```mermaid
flowchart LR
  B["Web browser<br/>Public client IP"] -->|app SNI TCP/443| P["pnproxy<br/>Public IP: 203.0.113.10"]
  C["Proxy client<br/>Public client IP"] -->|proxy SNI TCP/443| P
  D["TLS client<br/>Public client IP"] -->|legacy SNI TCP/443| P
  P -->|HTTP TCP/8080| A["Web app<br/>127.0.0.1"]
  P -->|HTTP TCP/80 or TLS TCP/443| W["Internet<br/>Public IP"]
  P -->|TLS passthrough TCP/10443| L["Legacy TLS<br/>192.168.1.10"]
```

```yaml
tls:
  listen: ":443"
  acme:
    email: admin@your-domain.example
    cache: /config/acme
    hosts:
      - app.your-domain.example
      - proxy.your-domain.example
  rules:
    - name: app.your-domain.example
      listen_action: http_pass host 127.0.0.1 port 8080
    - name: proxy.your-domain.example
      listen_action: https_proxy username USER password REPLACE_WITH_STRONG_PASSWORD
    - name: legacy.your-domain.example
      listen_action: raw_pass host 192.168.1.10 port 10443
  default:
    listen_action: ""
    proxy_action: raw_pass
```

Verify:

```sh
curl -I https://app.YOUR_REAL_DOMAIN/
curl -x https://proxy.YOUR_REAL_DOMAIN:443 --proxy-user 'USER:YOUR_PASSWORD' -I https://example.org/
openssl s_client -connect legacy.YOUR_REAL_DOMAIN:443 -servername legacy.YOUR_REAL_DOMAIN -verify_hostname legacy.YOUR_REAL_DOMAIN -verify_return_error </dev/null
```

**Notes:** All service names must resolve to pnproxy. Legacy backend supplies its own cert; ACME whitelist only terminating names. Do not configure a public catch-all raw_pass.

#### Monitoring and diagnostics

Run API on loopback; inspect routes through the same HTTP/TLS proxy-mode handlers.

```mermaid
flowchart LR
  A["Administrator<br/>Same host"] -->|HTTP loopback TCP/8081| P["pnproxy API<br/>127.0.0.1"]
  P --> H[Hosts cache]
  P --> R[HTTP and SNI router]
  R -->|HTTP TCP/80 or TLS TCP/443| W["Origin<br/>Public IP"]
```

```yaml
hosts:
  checks: http_get timeout 3s
api:
  listen: "127.0.0.1:8081"
log:
  level: debug
```

Verify:

```sh
curl -s http://127.0.0.1:8081/api
curl -sG http://127.0.0.1:8081/api/request --data-urlencode 'url=https://example.org/' --data-urlencode 'url=http://example.com/'
curl -s http://127.0.0.1:8081/api/hosts
curl -s http://127.0.0.1:8081/api/stack
```

**Notes:** No external listeners needed. API is unauthenticated and can issue requests to destinations reachable by the server; do not expose publicly.

## Deployment tips

### Router DNS configuration

Configure the router's DHCP server to distribute pnproxy's LAN address as the DNS server. Renew client DHCP leases or clear cached answers. Client-specific DoH, secondary DNS servers and cached answers can bypass the policy. Make sure pnproxy itself has an independent upstream resolver.

### MikroTik DNS failover script

Example RouterOS scheduler script (interval `00:01:00`). It chooses a public fallback DNS resolver if a test lookup through pnproxy fails and flushes the router DNS cache when switching. A fallback deliberately bypasses pnproxy's filtering/routing policy.

```
:global server "192.168.1.2"

:do {
  :resolve domain-name="google.com" server=$server type=ipv4
} on-error={
  :global server "8.8.8.8"
}

:if ([/ip dns get servers] != $server) do={
  /ip dns set servers=$server
  /ip dns cache flush
}
```

RouterOS version and DHCP/DNS settings matter; verify on your own router.

### Docker with published ports

```mermaid
flowchart LR
  C["LAN clients<br/>192.168.1.100"] --> P["Host ports 53 UDP / 80 TCP / 443 TCP / 3128 TCP<br/>192.168.1.2"]
  P --> D["pnproxy container<br/>Private container IP"]
  F[Persistent config and ACME cache] --> D
  D --> W["Origin or upstream<br/>Public or private IP"]
```

Example compose.yml for a configuration binding to container interfaces (e.g. :53, :80, :443, :3128); host mapping restricted to LAN address. Place the pnproxy.yaml from a relevant scenario in `./config/`, adapting listen addresses to container interfaces and backend names; for DNS redirection, advertise the published host LAN IP, not the private container IP.

```yaml
services:
  pnproxy:
    image: alexxit/pnproxy:master
    restart: unless-stopped
    volumes:
      - ./config:/config
    ports:
      - "192.168.1.2:53:53/udp"
      - "192.168.1.2:80:80/tcp"
      - "192.168.1.2:443:443/tcp"
      - "192.168.1.2:3128:3128/tcp"
```

```sh
docker compose config
docker compose up -d
docker compose logs -f pnproxy
```

Only publish ports for enabled modules; do not publish API blindly. For custom LAN IP use the [dedicated LAN address example](#docker-with-a-dedicated-lan-address), changing parent/subnet/gateway and container IP; host-to-container communication may need additional host networking. For public ACME, expose TCP 443 only, with appropriate firewall rules.

### Docker with a dedicated LAN address

If ports 53, 80 and 443 are already in use on the host, an ipvlan L2 network can put the container on its own LAN address. Adapt the parent interface, subnet and gateway, and reserve an unused address outside the DHCP allocation range.

```mermaid
flowchart LR
  C["LAN client<br/>192.168.1.100"] -->|DNS UDP/53, HTTP TCP/80, TLS TCP/443| D[pnproxy container 192.168.1.4]
  D -->|ipvlan L2| R[LAN router 192.168.1.1]
  R --> I["Internet<br/>Public IP"]
  H["Docker host<br/>192.168.1.2"] -.->|Host access may need extra setup| D
```

```yaml
services:
  pnproxy:
    image: alexxit/pnproxy:master
    restart: unless-stopped
    volumes:
      - ./config:/config
    networks:
      lan:
        ipv4_address: 192.168.1.4
networks:
  lan:
    driver: ipvlan
    driver_opts:
      parent: eno1
      ipvlan_mode: l2
    ipam:
      config:
        - subnet: 192.168.1.0/24
          gateway: 192.168.1.1
```

Place the chosen `pnproxy.yaml` in `./config/`, bind listeners to the container address or wildcard and update static DNS redirection targets to 192.168.1.4. Keep the API loopback-only unless you have an independent secure access path. Use container-reachable addresses for backends; container loopback is not the Docker host. Preserve `/config` for ACME certificates.

```sh
docker compose config
docker compose up -d
docker compose logs pnproxy
dig @192.168.1.4 example.org A
```

IPvlan L2 shares the parent interface’s MAC address. The container cannot communicate directly with the host through the parent interface by default. Test from another LAN device; do not assume ipvlan works on Docker Desktop or every network adapter. Use [Docker with published ports](#docker-with-published-ports) for ordinary bridge networking instead.

## Limitations and security

| Topic | What to expect |
| --- | --- |
| DNS scope | Only incoming UDP/A. Not a full recursive DNS server; no AAAA/TXT/MX forwarding, DNSSEC validation service or DNS TCP listener. Static addresses act as DNS sinkholes/redirections, not an HTTP/TLS firewall. |
| Client bypass | Client DoH/DoT, cached DNS, alternate resolvers, IPv6 routes and QUIC/HTTP3 can bypass DNS-based routing. |
| TLS inspection | Reads one handshake record of up to 16 KiB, not arbitrary multi-record ClientHello. TLS routing uses visible SNI (CONNECT host fallback only if empty); ECH hides the inner name. |
| HTTP/2 coalescing | A browser can reuse one TLS connection for another origin; per-SNI routing cannot see individual HTTP/2 requests. Explicit proxy mode may help but does not guarantee isolation. |
| CONNECT | HTTP/HTTPS proxy CONNECT expects inner TLS; the fixed target port is normally 443. Trojan and VLESS support direct arbitrary TCP destinations. |
| HTTP forwarding | Plain HTTP module removes hop-by-hop headers and does not tunnel WebSocket upgrades. TLS http_pass is a separate reverse-proxy implementation. |
| TLS relay | Pass-through preserves origin encryption. No application-level retry or guaranteed TCP half-close support. Fallback is limited to returned early errors. |
| ByeDPI | Linux/Windows implementations only; socket privileges, kernel/network support and actual effectiveness vary. |
| Fake TLS | Requires an actual compatible MTProxy backend with the same 16-byte secret; synchronized clocks. Invalid pre-handshake auth can fall back; later errors stop. |
| WEB proxy | Requires a compatible Telegram client and fixed MTProxy backend. Hostname-bound bridge authentication and session tokens are required. TLS termination uses HTTP/1.1 and WebSocket; not a general-purpose proxy. |
| ACME | Cache and hosts are required; email is optional; real reachable TCP 443 and certificate authority needed. HTTP termination uses HTTP/1.1. |
| Authentication | https_proxy offers built-in proxy Basic auth when username is configured; trojan_proxy requires a password; vless_proxy requires a UUID. Plain HTTP proxy and diagnostics have none. |
| Local loop guard | Guarded dials compare resolved address, protocol and registered local listener port. Cannot prevent all external or NAT loops. |
| Configuration | No strict schema validation, reload or explicit hosts-cache bound. Invalid actions may fall through. |
| Diagnostics | API can make internal requests and should never be publicly exposed. |

Keep secrets and ACME private keys out of version control; restrict file permissions and access to listeners. Public wildcard listeners combined with raw-pass defaults can expose an unintended relay. Use fixed named services, `reject` or explicit empty listener defaults where appropriate, firewalls, and independent access control. Use `0.0.0.0` for DNS ad blocking instead of `127.0.0.1`, which can reach a service on the client itself. Client behavior may vary.
