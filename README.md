# pnproxy

**pnproxy** - Plug and Proxy is a simple home proxy for managing Internet traffic.

Features:

- work on all devices in the local network without additional settings
- proxy settings for selected sites only
- ad blocking support (like AdGuard)
- Telegram MTProxy (Fake TLS) support

Types:

- DNS proxy
- Reverse proxy for HTTP and TLS (level 4 proxy)
- HTTP forward proxy (including HTTPS CONNECT)
- HTTPS forward proxy with Basic authentication

# Install

- Binary - [nightly.link](https://nightly.link/AlexxIT/pnproxy/workflows/build/master)
- Docker - [alexxit/pnproxy](https://hub.docker.com/r/alexxit/pnproxy)
- Home Assistant Add-on - [alexxit/hassio-addons](https://github.com/AlexxIT/hassio-addons)

# Setup

For example, you want to block ads and also forward all Twitter traffic through external proxy server.
And want it to work on all home devices without additional configuration on each device.

In the examples below, you installed pnproxy on your home server `192.168.1.2`. And you have an additional proxy server at `192.168.1.3:18080`.

1. Install pnproxy on any server in your home network.
   It is important that ports **53**, **80** and **443** be free on this server.
2. Create `pnproxy.yaml`
   ```yaml
   hosts:
     adblock: doubleclick.net googlesyndication.com
     tunnel: twitter.com twimg.com t.co x.com
   
   dns:
     listen: ":53"
     rules:
       - name: adblock                         # name from hosts block
         action: static address 127.0.0.1      # block these sites
       - name: tunnel                          # name from hosts block
         action: static address 192.168.1.2    # redirect these sites to pnproxy
     default:
       action: doh provider google             # resolve DNS for all other sites
   
   http:
     listen: ":80"
     rules:
       - name: tunnel                          # name from hosts block
         action: redirect scheme https         # redirect these sites from HTTP to TLS module
     default:
       action: raw_pass
   
   tls:
     listen: ":443"
     rules:
       - name: tunnel                          # name from hosts block
         action: proxy_pass proxy http://192.168.1.3:18080  # forward these sites to external HTTP proxy
     default:
       action: raw_pass
   
   proxy:
     listen: ":3128"                           # optionally run local HTTP proxy
   
   log:
     level: trace                              # optionally increase log level (default - info)
   ```
3. Setup DNS server for your home router to `192.168.1.2`.

DNS-based routing requires clients to use pnproxy for DNS and connect over TCP. Client-side DoH, cached addresses, QUIC (HTTP/3), and encrypted SNI (ECH) can prevent this routing from working as intended.

Optionally, instead of step 3, you can verify that everything works by configuring an HTTP proxy to `192.168.1.2:3128` on your PC or mobile device.

# Configuration

By default, the app looks for the `pnproxy.yaml` file in the current working directory.

```shell
pnproxy -config /config/pnproxy.yaml
```

By default, no module listens on a port. Rules and the upstream DNS resolver can still be configured without enabling listeners.

# Module: Hosts

Store lists of site domains for use in other modules.

- Name comparison includes all subdomains, you don't need to specify them separately!
- Names can be written with spaces or line breaks. Follow [YAML syntax](https://yaml-multiline.info/).

```yaml
hosts:
  list1: site1.com site2.com site3.net
  list2:
    site1.com static.site1.cc
    site2.com cdnsite2.com
    site3.in site3.com site3.co.uk
```

## hosts: http_get

Automatically classify websites by checking their HTTPS availability. Static host lists take precedence. Results are cached for one hour and can be reused for subdomains.

```yaml
hosts:
  check: http_get timeout 3s read_size 32000 status_code 403 status_code 451 proxy http://192.168.1.3:18080
```

Only one `http_get` checker is supported. Its configuration key is not a rule name; the following fixed status names are used in DNS, HTTP and TLS rules.

| Parameter | Description |
| --- | --- |
| `timeout` | Direct check timeout (default: `5s`) |
| `read_size` | Minimum received byte count, including protocol overhead (default: 0) |
| `parallel` | Number of parallel direct checks (default: one) |
| `proxy` | Proxy URL for checking failed direct connections |
| `proxy_timeout` | Proxy check timeout |
| `sni` | Alternative SNI for detecting SNI blocking |
| `sni_timeout` | Alternative SNI check timeout |
| `status_code` | HTTP status to compare via proxy; repeat for multiple codes |
| `status_proxy` | Proxy for status comparison (defaults to `proxy`) |
| `status_timeout` | Status comparison timeout |

The additional timeouts default to the direct check timeout.

| Rule name | Meaning |
| --- | --- |
| `direct_ok` | Direct HTTP response meets the read threshold |
| `direct_no_body` | Direct HTTP response below the read threshold |
| `direct_no_http` | Bytes received but no HTTP response |
| `direct_throttled` | Read threshold not reached before timeout |
| `direct_sni_blocked` | Alternative SNI probe suggests SNI blocking |
| `proxy_ok` | Failed direct check, successful proxy check |
| `proxy_status_ok` | Proxy returns a status outside the configured status list |
| `proxy_error` | Direct and proxy checks fail |
| `direct_error` | Direct check fails without a successful alternative check |

## hosts example

```yaml
hosts:
  adblock: doubleclick.net googlesyndication.com
  check: http_get timeout 3s read_size 32000 status_code 403 status_code 451 proxy http://192.168.1.3:18080  # change to proxy server

dns:
  listen: ":53"
  rules:
    - name: adblock
      action: static address 127.0.0.1
    - name: proxy_ok proxy_status_ok
      action: static address 192.168.1.2  # change to pnproxy server
  default:
    action: doh provider google

http:
  listen: ":80"
  rules:
    - name: proxy_ok proxy_status_ok
      action: redirect scheme https

tls:
  listen: ":443"
  rules:
    - name: proxy_ok proxy_status_ok
      action: proxy_pass proxy http://192.168.1.3:18080  # change to proxy server
```

# Module: DNS

Run a UDP DNS server for IPv4 (A) records. Other record types are not resolved by this listener. The default upstream action configures the application's DNS resolver even without `dns.listen`.

- Can protect from MITM DNS attack using [DNS over TLS](https://en.wikipedia.org/wiki/DNS_over_TLS) or [DNS over HTTPS](https://en.wikipedia.org/wiki/DNS_over_HTTPS) 
- Can work as AdBlock like [AdGuard](https://adguard.com/)

## dns listen

Enable server:

```yaml
dns:
  listen: ":53"
```

## dns action: static

Rules support `static address` only. Repeat `address` to return multiple IPv4 addresses:

- Useful for ad blocking.
- Useful for routing some sites traffic through pnproxy.

```yaml
dns:
  rules:
    - name: adblocklist
      action: static address 127.0.0.1
    - name: list1 list2
      action: static address 192.168.1.2
```

## dns action: dns

Default action supports [DNS](https://en.wikipedia.org/wiki/Domain_Name_System), [DOT](https://en.wikipedia.org/wiki/DNS_over_TLS) and [DOH](https://en.wikipedia.org/wiki/DNS_over_HTTPS) upstream:

- Important to use server IP-address, instead of a domain name

```yaml
dns:
  default:
    action: dns server 8.8.8.8
```

Support build-in providers - `cloudflare`, `google`, `quad9`, `opendns`, `yandex`:

```yaml
dns:
  default:
    action: dns provider google
```

## dns action: dot

```yaml
dns:
  default:
    action: dot provider google
```

## dns action: doh

```yaml
dns:
  default:
    action: doh provider google
```

## dns example

Total config:

```yaml
dns:
  listen: ":53"
  rules:
    - name: adblocklist
      action: static address 127.0.0.1
    - name: list1 list2
      action: static address 192.168.1.2
  default:
    action: doh provider cloudflare
```

# Module: HTTP

Run an HTTP server and forward requests. Rules also apply to ordinary HTTP requests received by the Proxy module.

Both `rules` and `default` support `action` (common), `listen_action` (direct listener), and `proxy_action` (forward proxy). The input-specific action overrides the common action.

```yaml
http:
  rules:
    - name: tunnel
      listen_action: redirect scheme https
      proxy_action: proxy_pass proxy http://192.168.1.3:18080
```

Enable server:

```yaml
http:
  listen: ":80"
```

## http action: redirect

Rules action supports setting `redirect scheme https` with optional code:

- Useful for redirect all sites traffic to TLS module.

```yaml
http:
  rules:
    - name: list1 list2
      # code - any number (default - 307)
      action: redirect scheme https
```

## http action: raw_pass

Rules action supports setting `raw_pass`:

```yaml
http:
  rules:
    - name: list1 list2
      action: raw_pass
```

## http action: proxy_pass

Rules action supports setting `proxy_pass`:

- Useful for passing all sites traffic to additional local or remote proxy.

```yaml
http:
  rules:
    - name: list1 list2
      action: proxy_pass proxy socks5://user1:pasw1@123.123.123.123:3128
```

## http default action

Default action support all rules actions:

```yaml
http:
  default:
    action: raw_pass
```

# Module: TLS

Run a TCP server and route TLS connections by SNI. Like HTTP, both `rules` and `default` support `action`, `listen_action` and `proxy_action`. Each TLS action field also supports a list of actions.

## tls listen

Enable server:

```yaml
tls:
  listen: ":443"
```

## tls action: raw_pass

Rules action supports setting `raw_pass`:

- Useful for forward HTTPS traffic to another reverse proxies with custom port.

```yaml
tls:
  rules:
    - name: list1 list2
      # host - optional rewrite connection IP-address
      # port - optional rewrite connection port
      action: raw_pass host 123.123.123.123 port 10443
```

## tls action: bye_pass

Forwards traffic using [byedpi](https://github.com/hufrea/byedpi) logic for Linux and Windows.

```yaml
tls:
  rules:
    - name: list1 list2
      action: bye_pass
```

## tls action: proxy_pass

Rules action supports setting `proxy_pass`:

- Useful for passing all sites traffic to additional local or remote proxy.

```yaml
tls:
  rules:
    - name: list1 list2
      action: proxy_pass proxy http://user1:pasw1@123.123.123.123:3128
```

## tls action: mtproxy_pass

Accepts Telegram MTProxy connections using Fake TLS and forwards the unwrapped stream to an ordinary MTProxy server.

```yaml
tls:
  listen: ":443"
  rules:
    - name: www.microsoft.com
      action:
        - mtproxy_pass host 127.0.0.1 port 8888 secret YOUR_SECRET
        - raw_pass
```

- `secret` - 16-byte secret in HEX, shared with the backend MTProxy.
- `connect_timeout` - backend connection timeout (default - `5s`).
- `raw_pass` - optional fallback for ordinary TLS connections.

Generate a secret and run [MTProxy](https://github.com/TelegramMessenger/MTProxy) on the same host:

```shell
SECRET=$(openssl rand -hex 16)
echo "$SECRET"
docker run -d --name mtproxy -p 127.0.0.1:8888:443 -e SECRET="$SECRET" telegrammessenger/proxy:latest
```

Replace `YOUR_SECRET` in the configuration with the generated secret.
Generate a Telegram proxy link using the public address of pnproxy:

```shell
HOST=YOUR_SERVER_IP
DOMAIN=www.microsoft.com
DOMAIN_HEX=$(printf '%s' "$DOMAIN" | xxd -p -c 256)
echo "tg://proxy?server=$HOST&port=443&secret=ee${SECRET}${DOMAIN_HEX}"
```

The domain in the client secret must match the TLS rule. No TLS certificate is required for this action.
If pnproxy runs in Docker, use the backend container address and port instead of the host loopback address.

## TLS termination and ACME

The following actions terminate TLS using certificates obtained through ACME TLS-ALPN-01. Configure all three ACME fields, allow incoming TCP connections on port 443, and point the public domain to pnproxy. The cache directory must be writable and should persist across restarts.

```yaml
tls:
  listen: ":443"
  acme:
    email: user@example.com
    cache: /config/certs
    domains:
      - tcp.example.com
      - web.example.com
      - proxy.example.com
  rules:
    - name: tcp.example.com
      action: tcp_pass host 127.0.0.1 port 8080
    - name: web.example.com
      action: http_pass host 127.0.0.1 port 8123
    - name: proxy.example.com
      action: https_proxy username USER password PASSWORD
```

- `tcp_pass` forwards decrypted TCP traffic; requires `host` and `port`, supports `connect_timeout` (default: `5s`).
- `http_pass` forwards HTTP to a plaintext HTTP backend; requires `host`, defaults to port 80, preserves Host and sets forwarded headers.
- `https_proxy` provides an HTTPS forward proxy with optional HTTP Basic proxy authentication. Set `username` to enable authentication; `password` may be omitted (empty password). Without either parameter, authentication is disabled. Only expose unauthenticated proxies to trusted clients.

The HTTP-based termination actions use HTTP/1.1.

## tls default action

Default action support all rules actions:

```yaml
tls:
  default:
    action: raw_pass
```

## tls action timeouts

The `raw_pass`, `bye_pass`, and `proxy_pass` actions support these timeout parameters:

- `connect_timeout` limits connecting to the destination or establishing the upstream proxy tunnel. The default is `5s`.
- `proxy_connect_timeout` limits connecting to the upstream proxy for `proxy_pass`. The default is `5s`.
- `response_timeout` limits waiting for the first response from the destination after forwarding the ClientHello. The default is `0`.

Values use Go duration syntax, such as `250ms`, `3s`, or `1m`. Use `0` to disable the timeout. Positive integer values without a unit are interpreted as seconds.

```yaml
tls:
  rules:
    - name: example.org
      action: raw_pass connect_timeout 3s response_timeout 2s
```

## tls action list

The `action` value can have multiple actions. The next action is used if the previous one returns a retryable error. Fallback stops after a TLS termination action has consumed the connection.

```yaml
tls:
  rules:
    - name: example.org
      action:
        - bye_pass connect_timeout 1s response_timeout 1s
        - bye_pass connect_timeout 1s response_timeout 1s
        - bye_pass connect_timeout 1s response_timeout 1s
        - proxy_pass proxy http://192.168.1.123:1080
```

# Module: Proxy

Run an unauthenticated HTTP forward proxy. Ordinary HTTP requests use HTTP rules; CONNECT requests use TLS rules and route by the ClientHello SNI, not the CONNECT authority. Arbitrary TCP tunnels are not supported. The `proxy_action` override applies to both inputs.

Only expose this listener to trusted clients.
You can choose not to run DNS, HTTP, and TLS servers and use pnproxy only as HTTP proxy server.

## proxy listen

Enable server:

```yaml
proxy:
  listen: ":3128"
```

# Module: API

Enable the diagnostic HTTP API:

```yaml
api:
  listen: "127.0.0.1:1984"
```

- `GET /api` - application information.
- `GET /api/hosts` - cached host check results.
- `GET /api/request` - request diagnostics.
- `GET /api/stack` - stack diagnostics.

The API has no built-in authentication. Bind it to loopback or restrict access to trusted clients.

# Example

```yaml
log:
  level: info

hosts:
  # list of sites to block
  adblock: doubleclick.net googlesyndication.com
  # forward some sites to proxy
  proxy: twitter.com twimg.com t.co x.com
  # auto-detect blocked sites via proxy server
  check: http_get timeout 3s read_size 32000 status_code 403 status_code 451 proxy http://192.168.1.3:18080

dns:
  listen: ":53"
  rules:
    # block these sites
    - name: adblock
      action: static address 127.0.0.1
    # forward these sites to pnproxy server IP
    - name: proxy proxy_ok proxy_status_ok
      action: static address 192.168.1.2
  default:
    action: doh provider google

http:
  listen: ":80"
  rules:
    # redirect HTTP requests to HTTPS
    - name: proxy proxy_ok proxy_status_ok
      action: redirect scheme https

tls:
  listen: ":443"
  rules:
    # forward these sites to proxy server
    - name: proxy proxy_ok proxy_status_ok
      action: proxy_pass proxy http://192.168.1.3:18080

proxy:
  # use pnproxy as proxy server for testing purposes
  listen: ":3128"
```

# Tips and Tricks

## Mikrotik DNS fail over script

- Add as System > Scheduler > Interval `00:01:00`

```
:global server "192.168.1.2"

:do {
  :resolve google.com server $server
} on-error={
  :global server "8.8.8.8"
}

:if ([/ip dns get servers] != $server) do={
  /ip dns set servers=$server
  /ip dns cache flush
}
```

## Docker custom IP-address

In case ports 53, 80, 443 are occupied on your server, you can run pnproxy on an custom local IP address using docker.

**compose.yml**

```yaml
services:
  pnproxy:
    image: alexxit/pnproxy:master
    restart: unless-stopped
    environment:
      - TZ=Atlantic/Bermuda
    volumes:
      - ~/pnproxy.yaml:/config/pnproxy.yaml
    networks:
      vlan: {ipv4_address: 192.168.1.4}

networks:
  vlan:
    driver: macvlan
    driver_opts:
      parent: eno1                # change to your adapter name `ip a`
    ipam:
      config:
        - subnet: 192.168.1.0/24  # change to your network
          gateway: 192.168.1.1    # change to your network
```

# Known bugs

In rare cases, due to [HTTP/2 connection coalescing](https://blog.cloudflare.com/connection-coalescing-experiments) technology, some site may not work properly when using a TCP/TLS Layer 4 proxy. HTTP proxy mode may help, but does not guarantee that all routing issues are avoided. In Firefox, connection coalescing can be disabled using `network.http.http2.coalesce-hostnames` where supported.
