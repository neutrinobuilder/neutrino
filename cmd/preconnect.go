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
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"neutrino/internal/client/tui"
	"neutrino/internal/config"
	"neutrino/internal/i18n"
	"neutrino/internal/qrscan"
	"neutrino/internal/transport"
)

// bridgeTransports are the bridge types Neutrino runs in-process.
var bridgeTransports = []string{"obfs4", "webtunnel"}

// savedBridgeCount returns how many bridge lines the file at path holds,
// zero when it doesn't exist.
func savedBridgeCount(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// preConnect runs between login and the start of Tor/I2P: it shows the
// network and the bridge state and lets the user change them, download
// or add bridges, or remove the saved ones, before connecting. Every
// choice is saved into the settings section and applies to the
// connection about to start.
func preConnect(ksPath string, currentCfg func() config.Config, updateCfg func(func(*config.Config) error) error) {
	bPath := bridgesPath(ksPath)
	for {
		cfg := currentCfg()
		isTor := cfg.Net != string(transport.KindI2P)
		saved := savedBridgeCount(bPath)

		netName := "Tor"
		if !isTor {
			netName = "I2P"
		}
		state := i18n.T("cli.preconnect_bridges_off")
		switch {
		case saved == 0:
			state = i18n.T("cli.preconnect_bridges_none")
		case cfg.BridgesEnabled:
			state = i18n.T("cli.preconnect_bridges_on", cfg.BridgeDefault, cfg.BridgeFallback)
		}
		if isTor {
			fmt.Print(i18n.T("cli.preconnect_status", netName, state))
		} else {
			fmt.Print(i18n.T("cli.preconnect_status_i2p", netName))
		}

		opts := []string{i18n.T("cli.preconnect_opt_net")}
		if isTor {
			if saved > 0 {
				opts = append(opts, i18n.T("cli.preconnect_opt_bridges"))
			}
			opts = append(opts, i18n.T("cli.preconnect_opt_get"), i18n.T("cli.preconnect_opt_add"))
			if saved > 0 {
				opts = append(opts, i18n.T("cli.preconnect_opt_remove"))
			}
		}
		opts = append(opts, i18n.T("cli.preconnect_opt_connect"))
		fmt.Println(strings.Join(opts, "\n"))
		fmt.Print(i18n.T("cli.preconnect_choice"))

		choice := strings.ToLower(strings.TrimSpace(readLine()))
		var err error
		switch {
		case choice == "":
			return
		case choice == "r":
			err = preConnectNet(cfg, updateCfg)
		case choice == "b" && isTor && saved > 0:
			err = preConnectBridges(cfg, updateCfg)
		case choice == "g" && isTor:
			err = downloadBridges(bPath)
		case choice == "a" && isTor:
			err = addBridgesFromQR(bPath)
		case choice == "x" && isTor && saved > 0:
			err = removeSavedBridges(bPath, updateCfg)
		default:
			err = errors.New(i18n.T("cli.preconnect_invalid_choice", choice))
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}
}

// preConnectNet asks for the transport network.
func preConnectNet(cfg config.Config, updateCfg func(func(*config.Config) error) error) error {
	fmt.Print(i18n.T("cli.preconnect_net_prompt", cfg.Net))
	answer := strings.ToLower(strings.TrimSpace(readLine()))
	if answer == "" {
		return nil
	}
	if answer != string(transport.KindTor) && answer != string(transport.KindI2P) {
		return errors.New(i18n.T("cli.net_invalid", answer))
	}
	return updateCfg(func(c *config.Config) error {
		c.Net = answer
		return nil
	})
}

// preConnectBridges turns the bridges off when they are on; otherwise
// asks for the main and fallback bridge types and turns them on.
func preConnectBridges(cfg config.Config, updateCfg func(func(*config.Config) error) error) error {
	if cfg.BridgesEnabled {
		return updateCfg(func(c *config.Config) error {
			c.BridgesEnabled = false
			return nil
		})
	}
	ask := func(prompt, current string) (string, error) {
		fmt.Print(i18n.T(prompt, current))
		answer := strings.ToLower(strings.TrimSpace(readLine()))
		if answer == "" {
			return current, nil
		}
		if !slices.Contains(bridgeTransports, answer) {
			return "", errors.New(i18n.T("cli.preconnect_invalid_transport", answer))
		}
		return answer, nil
	}
	primary, err := ask("cli.preconnect_bridge_default_prompt", cfg.BridgeDefault)
	if err != nil {
		return err
	}
	fallback, err := ask("cli.preconnect_bridge_fallback_prompt", cfg.BridgeFallback)
	if err != nil {
		return err
	}
	return updateCfg(func(c *config.Config) error {
		c.BridgesEnabled = true
		c.BridgeDefault = primary
		c.BridgeFallback = fallback
		return nil
	})
}

// downloadBridges fetches the bridges of every supported type from
// bridges.torproject.org and saves them to path, replacing its content.
func downloadBridges(path string) error {
	var all []string
	for _, transport := range bridgeTransports {
		fmt.Print(i18n.T("bridges.downloading", transport))
		bridges, err := fetchBridges(transport)
		if err != nil {
			fmt.Fprintln(os.Stderr, i18n.T("bridges.warn_transport", transport, err))
			continue
		}
		fmt.Print(i18n.T("bridges.found_count", len(bridges)))
		all = append(all, bridges...)
	}
	if len(all) == 0 {
		return errors.New(i18n.T("bridges.err_none_found"))
	}
	if err := os.WriteFile(path, []byte(strings.Join(all, "\n")+"\n"), 0o600); err != nil {
		return errors.New(i18n.T("bridges.err_save", err))
	}
	fmt.Print(i18n.T("bridges.saved_count", len(all), path))
	return nil
}

// addBridgesFromQR reads bridge lines from a QR, an image file picked in
// the filesystem browser or the camera, and adds them to path, dropping
// exact duplicates.
func addBridgesFromQR(path string) error {
	fmt.Print(i18n.T("cli.preconnect_add_source"))
	var text string
	switch strings.ToLower(strings.TrimSpace(readLine())) {
	case "f":
		files, err := tui.PickFiles("")
		if err != nil {
			return err
		}
		if len(files) == 0 {
			fmt.Println(i18n.T("common.cancelled"))
			return nil
		}
		for _, f := range files {
			t, err := qrscan.DecodeQRFile(f)
			if err != nil {
				return errors.New(i18n.T("bridges.err_qr_decode", err))
			}
			text += t + "\n"
		}
	case "c":
		fmt.Print(i18n.T("bridges.camera_wait"))
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		t, err := qrscan.ScanCamera(ctx, nil)
		if err != nil {
			return errors.New(i18n.T("bridges.err_camera_scan", err))
		}
		text = t
	default:
		fmt.Println(i18n.T("common.cancelled"))
		return nil
	}

	existing, _ := os.ReadFile(path)
	seen := map[string]bool{}
	var merged []string
	for line := range strings.SplitSeq(string(existing), "\n") {
		if line = strings.TrimSpace(line); line != "" && !seen[line] {
			seen[line] = true
			merged = append(merged, line)
		}
	}
	added := 0
	for line := range strings.SplitSeq(text, "\n") {
		if line = strings.TrimSpace(line); line != "" && !seen[line] {
			seen[line] = true
			merged = append(merged, line)
			added++
		}
	}
	if len(merged) == 0 {
		return errors.New(i18n.T("bridges.err_qr_no_lines"))
	}
	if err := os.WriteFile(path, []byte(strings.Join(merged, "\n")+"\n"), 0o600); err != nil {
		return errors.New(i18n.T("bridges.err_save", err))
	}
	fmt.Print(i18n.T("bridges.added_from_qr", added, len(merged), path))
	return nil
}

// removeSavedBridges deletes the saved bridges after confirmation and
// turns their use off.
func removeSavedBridges(path string, updateCfg func(func(*config.Config) error) error) error {
	fmt.Print(i18n.T("bridges.remove_all_prompt", path))
	if !strings.EqualFold(strings.TrimSpace(readLine()), i18n.T("common.yes")) {
		fmt.Println(i18n.T("common.cancelled"))
		return nil
	}
	if err := os.Remove(path); err != nil {
		return errors.New(i18n.T("bridges.err_remove", err))
	}
	fmt.Println(i18n.T("bridges.removed"))
	return updateCfg(func(c *config.Config) error {
		c.BridgesEnabled = false
		return nil
	})
}
