package netboot

import (
	"neutrino/androidapp/appstate"
	"neutrino/androidapp/chat"
	"neutrino/androidapp/knock"
	"neutrino/androidapp/securewindow"
	"neutrino/androidapp/security"
	"neutrino/internal/config"
	"neutrino/internal/transport"
)

// LoadSettings reads the settings of the session's file from the
// keystore's encrypted settings section, lang from the app preferences,
// and applies them (ApplySettings). An unreadable section falls back to
// the defaults.
func LoadSettings(st *appstate.State, lang string) {
	raw, err := st.Session.Settings()
	if err != nil {
		raw = nil
	}
	cfg, err := config.Unmarshal(raw, lang)
	if err != nil {
		cfg = security.AndroidDefaultConfig()
		cfg.Lang = lang
	}
	ApplySettings(st, cfg)
}

// SaveSettings writes cfg into the keystore's encrypted settings section
// and applies it.
func SaveSettings(st *appstate.State, cfg config.Config) error {
	raw, err := config.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := st.Session.SaveSettings(st.KsPath, raw); err != nil {
		return err
	}
	ApplySettings(st, cfg)
	return nil
}

// ApplySettings makes cfg the session's settings: the loops that read
// them at start (probe, file transfer, knock), and the interface lock and
// timed nuke thresholds and the window's FLAG_SECURE, which take effect
// immediately.
func ApplySettings(st *appstate.State, cfg config.Config) {
	st.Config = cfg
	security.SetProbeConfig(cfg)
	chat.SetFileTransferConfig(cfg)
	knock.SetKnockConfig(cfg)
	st.SetLockTimeout(cfg.InterfaceLockTimeoutDuration())
	st.SetNukeTimeout(cfg.TimeNukeTimeoutDuration())
	st.SetConsoleMaxLines(cfg.ConsoleMaxLines)
	_ = securewindow.Set(cfg.SecureWindow)
}

// NetKind is the transport network chosen in cfg, Tor when unset or
// unknown.
func NetKind(cfg config.Config) transport.Kind {
	k, err := transport.ParseKind(cfg.Net)
	if err != nil {
		return transport.KindTor
	}
	return k
}
