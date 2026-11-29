package knock

import "neutrino/internal/config"

// knockCfg holds Send's network parameters (HTTP timeout per attempt,
// first retry delay). SetKnockConfig applies the session's settings at
// network start and whenever they change; config.Default() otherwise.
var knockCfg = config.Default()

// SetKnockConfig applies the session's settings (keystore encrypted
// settings section, netboot.ApplySettings) to Send's network parameters.
func SetKnockConfig(cfg config.Config) {
	knockCfg = cfg
}
