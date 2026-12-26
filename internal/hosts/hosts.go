package hosts

import (
	"strings"

	"github.com/AlexxIT/pnproxy/internal/app"
	"github.com/rs/zerolog/log"
)

func Init() {
	var cfg struct {
		Hosts map[string]string `yaml:"hosts"`
	}

	app.LoadConfig(&cfg)

	for name, items := range cfg.Hosts {
		fields, params := app.ParseAction(items)
		if len(fields) == 0 {
			log.Warn().Msgf("[hosts] empty rule: %s", name)
			continue
		}

		switch fields[0] {
		case "domain", "subdomain", "address":
			log.Warn().Msgf("[hosts] unsupported action: %s", fields[0])
		case "http_get":
			httpGet = &HostChecker{Handler: handleHttpGet(params)}
		default:
			for _, host := range fields {
				host = strings.ToLower(host)

				if previous, ok := static[host]; ok && previous != name {
					log.Warn().Msgf("[hosts] conflicting names for host %s: %s and %s", host, previous, name)
					if previous < name {
						continue
					}
				}

				static[host] = name
			}
		}
	}
}

func Resolve(host string) string {
	host, _ = strings.CutSuffix(host, ".")
	host = strings.ToLower(host)

	if name, ok := lookupDomain(static, host); ok {
		return name
	}

	// Check dynamic host status.
	if httpGet != nil {
		name := statusName(httpGet.CheckHost(host))
		log.Trace().Msgf("[hosts] http_get host=%s status=%s", host, name)
		return name
	}

	return ""
}

var static = map[string]string{}
var httpGet *HostChecker

func Hosts() any {
	return httpGet
}
