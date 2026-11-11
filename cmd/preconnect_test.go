// Copyright (C) 2026 Neutrino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"neutrino/internal/config"
)

// runPreConnect feeds input to preConnect, with the settings in cfg and
// the bridges file next to a keystore in a temporary directory, and
// returns the bridges file path.
func runPreConnect(t *testing.T, cfg *config.Config, bridges string, input string) string {
	t.Helper()
	ksPath := filepath.Join(t.TempDir(), "keystore")
	bPath := bridgesPath(ksPath)
	if bridges != "" {
		if err := os.WriteFile(bPath, []byte(bridges), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	saved := stdinReader
	stdinReader = bufio.NewReader(strings.NewReader(input))
	t.Cleanup(func() { stdinReader = saved })
	preConnect(ksPath, func() config.Config { return *cfg }, func(change func(*config.Config) error) error {
		next := *cfg
		if err := change(&next); err != nil {
			return err
		}
		*cfg = next
		return nil
	})
	return bPath
}

func TestPreConnectNetwork(t *testing.T) {
	cfg := config.Default()
	runPreConnect(t, &cfg, "", "r\ni2p\n\n")
	if cfg.Net != "i2p" {
		t.Fatalf("Net = %q, want i2p", cfg.Net)
	}
	runPreConnect(t, &cfg, "", "r\nbogus\n\n")
	if cfg.Net != "i2p" {
		t.Fatalf("an invalid network changed Net to %q", cfg.Net)
	}
	runPreConnect(t, &cfg, "", "r\n\n\n")
	if cfg.Net != "i2p" {
		t.Fatalf("Enter at the network prompt changed Net to %q", cfg.Net)
	}
}

func TestPreConnectBridges(t *testing.T) {
	const lines = "obfs4 1.2.3.4:443 FP cert=x iat-mode=0\nwebtunnel 5.6.7.8:443 FP url=https://x\n"
	cfg := config.Default()

	runPreConnect(t, &cfg, "", "b\n\n")
	if cfg.BridgesEnabled {
		t.Fatal("b turned bridges on with no saved bridges")
	}

	runPreConnect(t, &cfg, lines, "b\nwebtunnel\nobfs4\n\n")
	if !cfg.BridgesEnabled || cfg.BridgeDefault != "webtunnel" || cfg.BridgeFallback != "obfs4" {
		t.Fatalf("after b: enabled=%v default=%q fallback=%q", cfg.BridgesEnabled, cfg.BridgeDefault, cfg.BridgeFallback)
	}

	runPreConnect(t, &cfg, lines, "b\n\n")
	if cfg.BridgesEnabled {
		t.Fatal("b did not turn bridges off")
	}

	runPreConnect(t, &cfg, lines, "b\nmeek\n\n")
	if cfg.BridgesEnabled || cfg.BridgeDefault != "webtunnel" {
		t.Fatalf("an unknown bridge type was accepted: enabled=%v default=%q", cfg.BridgesEnabled, cfg.BridgeDefault)
	}

	cfg.BridgesEnabled = true
	bPath := runPreConnect(t, &cfg, lines, "x\ny\n\n")
	if _, err := os.Stat(bPath); !os.IsNotExist(err) {
		t.Fatalf("x did not remove the saved bridges: %v", err)
	}
	if cfg.BridgesEnabled {
		t.Fatal("removing the saved bridges left them in use")
	}
}

// TestPreConnectNoBridgeChoicesOnI2P: on I2P only the network can be
// changed.
func TestPreConnectNoBridgeChoicesOnI2P(t *testing.T) {
	cfg := config.Default()
	cfg.Net = "i2p"
	bPath := runPreConnect(t, &cfg, "obfs4 1.2.3.4:443 FP cert=x iat-mode=0\n", "b\nx\ny\n\n")
	if cfg.BridgesEnabled {
		t.Fatal("b accepted on I2P")
	}
	if _, err := os.Stat(bPath); err != nil {
		t.Fatalf("x accepted on I2P: %v", err)
	}
}

// TestPreConnectEndOfInput: without a terminal answer the step connects
// with what is saved.
func TestPreConnectEndOfInput(t *testing.T) {
	cfg := config.Default()
	runPreConnect(t, &cfg, "", "")
	if cfg != config.Default() {
		t.Fatal("end of input changed the settings")
	}
}
