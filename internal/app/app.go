package app

import (
	"flag"
	"runtime/debug"

	"github.com/rs/zerolog/log"
)

var (
	Version string
	Info    = make(map[string]any)
)

func Init() {
	var configPath string

	flag.StringVar(&configPath, "config", "pnproxy.yaml", "Path to config file")
	flag.Parse()

	initConfig(configPath)
	initLog()
	initVersion()

	Info["version"] = Version
	Info["config_path"] = configPath

	log.Info().Str("version", Version).Msg("pnproxy")
}

func initVersion() {
	if info, ok := debug.ReadBuildInfo(); ok {
		var revision string

		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				if len(setting.Value) > 7 {
					revision = setting.Value[:7]
				} else {
					revision = setting.Value
				}
			case "vcs.modified":
				if setting.Value == "true" {
					revision += ".dirty"
				}
			}
		}

		if info.Main.Version != "v"+Version {
			Version += "+dev." + revision
		}
	}
}
