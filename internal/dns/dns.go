package dns

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/AlexxIT/pnproxy/internal/hosts"
	"github.com/miekg/dns"
	"github.com/rs/zerolog/log"
)

func Init() {
	var cfg struct {
		DNS struct {
			Listen string `yaml:"listen"`
			Rules  []struct {
				Name   string `yaml:"name"`
				Action string `yaml:"action"`
			} `yaml:"rules"`
			Default struct {
				Action string `yaml:"action"`
			} `yaml:"default"`
		} `yaml:"dns"`
	}

	app.LoadConfig(&cfg)

	for _, rule := range cfg.DNS.Rules {
		fields, params := app.ParseAction(rule.Action)
		if len(fields) == 0 {
			log.Warn().Msgf("[dns] empty action for rule: %s", rule.Name)
			continue
		}

		switch fields[0] {
		case "static":
			names := strings.Fields(rule.Name)
			log.Debug().Msgf("[dns] static address for %s", names)
			for _, name := range names {
				var ips []net.IP
				for _, address := range params["address"] {
					ip := net.ParseIP(address).To4()
					if ip == nil {
						log.Warn().Msgf("[dns] invalid IPv4 address: %s", address)
						continue
					}

					ips = append(ips, ip)
				}
				static[name] = ips
			}
		default:
			log.Warn().Msgf("[dns] unknown action: %s", fields)
		}
	}

	if dial := parseDefaultAction(cfg.DNS.Default.Action); dial != nil {
		net.DefaultResolver.PreferGo = true
		net.DefaultResolver.Dial = dial
	}

	if cfg.DNS.Listen != "" {
		go serve(cfg.DNS.Listen)
	}
}

// static key is a rule name
var static = map[string][]net.IP{}

const defaultMaxConcurrent = 256

func serve(address string) {
	var active atomic.Int32

	log.Info().Msgf("[dns] listen=%s", address)

	server := &dns.Server{Addr: address, Net: "udp"}
	server.Handler = dns.HandlerFunc(func(wr dns.ResponseWriter, msg *dns.Msg) {
		m := &dns.Msg{}
		m.SetReply(msg)

		if msg.Opcode == dns.OpcodeQuery {
			defer active.Add(-1)
			if active.Add(1) <= defaultMaxConcurrent {
				parseQuery(m, wr.RemoteAddr())
			} else {
				m.Rcode = dns.RcodeServerFailure
			}
		}

		_ = wr.WriteMsg(m)
	})

	server.NotifyStartedFunc = func() {
		app.RegisterListener(server.PacketConn.LocalAddr())
	}

	if err := server.ListenAndServe(); err != nil {
		log.Error().Err(err).Caller().Send()
	}
}

func parseQuery(query *dns.Msg, remoteAddr net.Addr) {
	for _, question := range query.Question {
		if question.Qtype == dns.TypeA {
			rule := hosts.Resolve(question.Name)
			ips := static[rule]

			if ips == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				var err error
				ips, err = net.DefaultResolver.LookupIP(ctx, "ip4", question.Name)
				cancel()

				// Report resolution failures instead of returning an empty successful answer.
				if err != nil {
					query.Rcode = dns.RcodeServerFailure
					return
				}
			}

			log.Debug().Msgf("[dns] query remote_addr=%s name=%s rule=%s ips=%s", remoteAddr, question.Name, rule, ips)

			for _, ip := range ips {
				if ip.To4() != nil {
					rr := &dns.A{
						Hdr: dns.RR_Header{
							Name:   question.Name,
							Rrtype: question.Qtype,
							Class:  question.Qclass,
							Ttl:    3600,
						},
						A: ip,
					}
					query.Answer = append(query.Answer, rr)
				}
			}
		}
	}
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func parseDefaultAction(raw string) dialFunc {
	if strings.TrimSpace(raw) != "" {
		fields, params := app.ParseAction(raw)
		if server(params) == "" {
			log.Warn().Msg("[dns] missing or unknown upstream server")
			return nil
		}

		switch fields[0] {
		case "dns":
			return dialDNS(params)
		case "doh":
			return dialDOH(params)
		case "dot":
			return dialDOT(params)
		}
	}
	return nil
}

func dialDNS(params url.Values) dialFunc {
	dialer := app.NewDialer(5 * time.Second)
	address := net.JoinHostPort(server(params), "53")
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		// Allow the resolver to retry truncated UDP responses over TCP.
		return dialer.DialContext(ctx, network, address)
	}
}

func dialDOT(params url.Values) dialFunc {
	dialer := tls.Dialer{
		NetDialer: app.NewDialer(5 * time.Second),
		Config: &tls.Config{
			ClientSessionCache: tls.NewLRUClientSessionCache(1),
		},
	}
	address := net.JoinHostPort(server(params), "853")
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", address)
	}
}

func dialDOH(params url.Values) dialFunc {
	address := server(params)

	// Build the DoH URL once during initialization.
	if ip := net.ParseIP(address); ip != nil {
		address = ip.String()
		if ip.To4() == nil {
			address = "[" + address + "]"
		}
		address = "https://" + address + "/dns-query"
	}

	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return newDoHConn(ctx, address), nil
	}
}
