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

package tornode

import (
	"bufio"
	"context"
	"errors"
	"html"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"

	"neutrino/internal/i18n"
)

// BridgeTransports are the bridge types Neutrino runs in-process.
var BridgeTransports = []string{"obfs4", "webtunnel"}

// bridgesBaseURL is the page listing bridges of the transport appended.
const bridgesBaseURL = "https://bridges.torproject.org/bridges/en?transport="

var reHTMLTag = regexp.MustCompile(`<[^>]+>`)

// FetchBridges downloads from bridges.torproject.org, through cli, the
// bridge lines of transport.
func FetchBridges(ctx context.Context, cli *http.Client, transport string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, bridgesBaseURL+transport, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(i18n.T("cli.err_unexpected_response", resp.Status))
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return parseBridgesPage(string(body), transport), nil
}

// parseBridgesPage extracts the bridge lines of transport from the HTML
// of a bridges.torproject.org page.
func parseBridgesPage(page, transport string) []string {
	text := html.UnescapeString(reHTMLTag.ReplaceAllString(page, " "))
	prefix := transport + " "
	var bridges []string
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if strings.HasPrefix(line, prefix) {
			bridges = append(bridges, line)
		}
	}
	return bridges
}

// CountBridgeLines returns how many bridge lines the file at path holds,
// zero when it doesn't exist.
func CountBridgeLines(path string) int {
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

// SaveBridgeLines replaces the content of the file at path with lines.
func SaveBridgeLines(path string, lines []string) error {
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
}

// MergeBridgeLines adds the lines of text to the file at path, dropping
// exact duplicates, and returns how many were added and how many the
// file now holds.
func MergeBridgeLines(path, text string) (added, total int, err error) {
	existing, _ := os.ReadFile(path)
	seen := map[string]bool{}
	var merged []string
	for line := range strings.SplitSeq(string(existing), "\n") {
		if line = strings.TrimSpace(line); line != "" && !seen[line] {
			seen[line] = true
			merged = append(merged, line)
		}
	}
	for line := range strings.SplitSeq(text, "\n") {
		if line = strings.TrimSpace(line); line != "" && !seen[line] {
			seen[line] = true
			merged = append(merged, line)
			added++
		}
	}
	if len(merged) == 0 {
		return 0, 0, errors.New(i18n.T("bridges.err_qr_no_lines"))
	}
	if err := SaveBridgeLines(path, merged); err != nil {
		return 0, 0, errors.New(i18n.T("bridges.err_save", err))
	}
	return added, len(merged), nil
}

// LoadBridgeFile reads a bridge lines file (tor_bridges format: one
// line per bridge, blank lines and "#" comments ignored), the file
// saved before connecting (downloaded or read from a QR).
func LoadBridgeFile(path string) (*BridgeConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		// Entities are decoded so a line saved still HTML-encoded (e.g.
		// "&#43;" for "+" in an obfs4 cert) works anyway: a bridge line
		// never contains a literal "&".
		line := strings.TrimSpace(html.UnescapeString(scanner.Text()))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, errors.New(i18n.T("cli.err_no_bridges_in_file", path))
	}
	return &BridgeConfig{Lines: lines}, nil
}

// FilterBridgesByTransport keeps only the lines whose first field equals
// transport (e.g. "obfs4" or "webtunnel", the same value saved in
// bridge_default/bridge_fallback).
func FilterBridgesByTransport(bc *BridgeConfig, transport string) *BridgeConfig {
	var kept []string
	for _, line := range bc.Lines {
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] == transport {
			kept = append(kept, line)
		}
	}
	return &BridgeConfig{Lines: kept}
}
