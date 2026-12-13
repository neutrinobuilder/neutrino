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

package config

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"time"

	"neutrino/internal/i18n"
)

// ParamKind is the value type of an editable parameter, which decides
// how its input is validated.
type ParamKind int

const (
	// KindDuration is a Go duration greater than zero.
	KindDuration ParamKind = iota
	// KindDurationOrZero is a Go duration, zero (disabled) included.
	KindDurationOrZero
	// KindInt is an integer greater than zero.
	KindInt
	// KindPercent is an integer from 0 to 100.
	KindPercent
	// KindBool is a switch, toggled rather than typed.
	KindBool
	// KindLangs is a comma-separated list of supported language codes,
	// empty included.
	KindLangs
	// KindLang is one supported language code.
	KindLang
)

// Parameter groups, in display order.
const (
	GroupInterface = "interface"
	GroupNetwork   = "network"
	GroupMessages  = "messages"
	GroupFiles     = "files"
	GroupPrivacy   = "privacy"
	GroupNuke      = "nuke"
	GroupDevices   = "devices"
	GroupDecoy     = "decoy"
	GroupQR        = "qr"
)

// Param describes one parameter editable from the settings screen. Name
// is its key in the settings section (the Config field's json tag); its
// one-line description is the i18n key "settings.<Name>", its group's
// title "settings.group_<Group>".
type Param struct {
	Name  string
	Kind  ParamKind
	Group string
}

// durationMax holds the longest value accepted for the durations that have
// one.
var durationMax = map[string]time.Duration{
	"invite_queue_timeout": MaxInviteQueueTimeout,
}

// DescKey is the i18n key of p's one-line description.
func (p Param) DescKey() string { return "settings." + p.Name }

// HelpKey is the i18n key of the parameter's full explanation: what it
// does and when to change it, shown on request next to the one-line
// description.
func (p Param) HelpKey() string { return "settings." + p.Name + "_help" }

// GroupKey is the i18n key of a group's title.
func GroupKey(group string) string { return "settings.group_" + group }

// Params lists every parameter editable from the settings screen, by
// group. lang, net and the bridge settings are not in it: lang has its
// own command, net and bridges take effect only at startup and are set
// from the command line.
var Params = []Param{
	{"lang", KindLang, GroupInterface},
	{"room_max_lines", KindInt, GroupInterface},
	{"console_max_lines", KindInt, GroupInterface},

	{"ping_interval", KindDuration, GroupNetwork},
	{"cleanup_interval", KindDuration, GroupNetwork},
	{"active_interval", KindDuration, GroupNetwork},
	{"active_initial_delay", KindDuration, GroupNetwork},
	{"probe_contacts_timeout", KindDuration, GroupNetwork},
	{"probe_retry_count", KindInt, GroupNetwork},
	{"probe_retry_delay", KindDuration, GroupNetwork},
	{"tor_probe_interval", KindDuration, GroupNetwork},
	{"tor_probe_initial_delay", KindDuration, GroupNetwork},
	{"self_probe_interval", KindDuration, GroupNetwork},
	{"warmup_interval", KindDuration, GroupNetwork},
	{"warmup_initial_delay", KindDuration, GroupNetwork},
	{"warmup_timeout", KindDuration, GroupNetwork},
	{"self_knock_timeout", KindDuration, GroupNetwork},
	{"sibling_heartbeat_interval", KindDuration, GroupNetwork},
	{"knock_http_timeout", KindDuration, GroupNetwork},
	{"knock_retry_delay", KindDuration, GroupNetwork},
	{"invite_timeout", KindDuration, GroupNetwork},
	{"invite_queue_timeout", KindDuration, GroupNetwork},

	{"sender_key_interval", KindDuration, GroupMessages},
	{"sender_key_message_budget", KindInt, GroupMessages},
	{"pending_slot_limit", KindInt, GroupMessages},
	{"pending_escalation_age", KindDuration, GroupMessages},
	{"message_retry_delay", KindDuration, GroupMessages},
	{"message_ttl", KindDuration, GroupMessages},

	{"file_warp_chunk_size_kib", KindInt, GroupFiles},
	{"file_warp_max_inflight_chunks", KindInt, GroupFiles},
	{"file_slow_chunk_size_kib", KindInt, GroupFiles},
	{"file_slow_max_inflight_chunks", KindInt, GroupFiles},
	{"file_slow_delay_ms", KindInt, GroupFiles},
	{"file_transfer_max_size_mib", KindInt, GroupFiles},
	{"file_transfer_reconnect_timeout", KindDuration, GroupFiles},
	{"file_accept_retry_interval", KindDuration, GroupFiles},
	{"file_transfer_offer_timeout", KindDuration, GroupFiles},
	{"file_offer_batch_window", KindDuration, GroupFiles},
	{"strong_compression_enabled", KindBool, GroupFiles},

	{"interface_lock_timeout", KindDurationOrZero, GroupPrivacy},
	{"secure_window", KindBool, GroupPrivacy},
	{"usb_nuke_enabled", KindBool, GroupNuke},
	{"time_nuke_timeout", KindDurationOrZero, GroupNuke},
	{"revoke_retry_limit", KindDuration, GroupNuke},
	{"sibling_detach_after", KindDuration, GroupDevices},
	{"sibling_update_expiry", KindDuration, GroupDevices},
	{"sibling_update_envelopes", KindInt, GroupDevices},

	{"decoy_secondary_langs", KindLangs, GroupDecoy},
	{"decoy_secondary_lang_pct", KindPercent, GroupDecoy},
	{"decoy_intl_pct", KindPercent, GroupDecoy},
	{"decoy_initial_pct", KindPercent, GroupDecoy},

	{"qr_fountain_display_timeout", KindDuration, GroupQR},
	{"qr_scan_timeout", KindDuration, GroupQR},
	{"qr_frame_delay", KindDuration, GroupQR},
	{"qr_max_block_size", KindInt, GroupQR},
}

// ParamByName returns the editable parameter called name.
func ParamByName(name string) (Param, bool) {
	for _, p := range Params {
		if p.Name == name {
			return p, true
		}
	}
	return Param{}, false
}

// field returns the Config field whose json tag is name.
func (c *Config) field(name string) (reflect.Value, bool) {
	v := reflect.ValueOf(c).Elem()
	t := v.Type()
	for i := range t.NumField() {
		if strings.Split(t.Field(i).Tag.Get("json"), ",")[0] == name {
			return v.Field(i), true
		}
	}
	return reflect.Value{}, false
}

// ParamValue returns the stored value of the parameter called name, as
// text.
func (c Config) ParamValue(name string) string {
	f, ok := c.field(name)
	if !ok {
		return ""
	}
	switch f.Kind() {
	case reflect.String:
		if p, ok := ParamByName(name); ok && (p.Kind == KindDuration || p.Kind == KindDurationOrZero) {
			if d, err := time.ParseDuration(f.String()); err == nil {
				return FormatDuration(d)
			}
		}
		return f.String()
	case reflect.Int:
		return strconv.FormatInt(f.Int(), 10)
	case reflect.Bool:
		return strconv.FormatBool(f.Bool())
	}
	return ""
}

// ParamDisplay renders a stored value for the user: switches as on/off,
// an empty list as "none".
func ParamDisplay(p Param, value string) string {
	switch {
	case p.Kind == KindBool && value == "true":
		return i18n.T("settings.value_on")
	case p.Kind == KindBool:
		return i18n.T("settings.value_off")
	case value == "":
		return i18n.T("settings.value_none")
	}
	return value
}

// FormatDuration returns d in Go's duration syntax without trailing zero
// units: "720h" instead of "720h0m0s", "5m" instead of "5m0s". The result
// parses back to d with time.ParseDuration.
func FormatDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}

// NormalizeParam validates input for p and returns the value to store:
// a duration as FormatDuration writes it, an integer, "true"/"false", or a
// list of language codes without spaces or repetitions.
func NormalizeParam(p Param, input string) (string, error) {
	input = strings.TrimSpace(input)
	switch p.Kind {
	case KindDuration, KindDurationOrZero:
		if input == "0" {
			input = "0s"
		}
		d, err := time.ParseDuration(input)
		if err != nil || d < 0 || (d == 0 && p.Kind == KindDuration) {
			if p.Kind == KindDuration {
				return "", errors.New(i18n.T("settings.err_duration"))
			}
			return "", errors.New(i18n.T("settings.err_duration_or_zero"))
		}
		if limit, ok := durationMax[p.Name]; ok && d > limit {
			return "", errors.New(i18n.T("settings.err_duration_max", FormatDuration(limit)))
		}
		return FormatDuration(d), nil
	case KindInt:
		n, err := strconv.Atoi(input)
		if err != nil || n <= 0 {
			return "", errors.New(i18n.T("settings.err_int"))
		}
		return strconv.Itoa(n), nil
	case KindPercent:
		n, err := strconv.Atoi(input)
		if err != nil || n < 0 || n > 100 {
			return "", errors.New(i18n.T("settings.err_percent"))
		}
		return strconv.Itoa(n), nil
	case KindBool:
		b, err := strconv.ParseBool(input)
		if err != nil {
			return "", errors.New(i18n.T("settings.err_bool"))
		}
		return strconv.FormatBool(b), nil
	case KindLang:
		code := strings.ToLower(input)
		if string(i18n.ParseLang(code)) != code {
			return "", errors.New(i18n.T("settings.err_lang"))
		}
		return code, nil
	case KindLangs:
		var out []string
		seen := map[string]bool{}
		for code := range strings.SplitSeq(input, ",") {
			code = strings.ToLower(strings.TrimSpace(code))
			if code == "" {
				continue
			}
			if string(i18n.ParseLang(code)) != code {
				return "", errors.New(i18n.T("settings.err_langs"))
			}
			if !seen[code] {
				seen[code] = true
				out = append(out, code)
			}
		}
		return strings.Join(out, ","), nil
	}
	return "", errors.New(i18n.T("settings.err_unknown", p.Name))
}

// SetParam validates input for the parameter called name and stores it.
func (c *Config) SetParam(name, input string) error {
	p, ok := ParamByName(name)
	if !ok {
		return errors.New(i18n.T("settings.err_unknown", name))
	}
	value, err := NormalizeParam(p, input)
	if err != nil {
		return err
	}
	f, ok := c.field(name)
	if !ok {
		return errors.New(i18n.T("settings.err_unknown", name))
	}
	switch f.Kind() {
	case reflect.String:
		f.SetString(value)
	case reflect.Int:
		n, _ := strconv.Atoi(value)
		f.SetInt(int64(n))
	case reflect.Bool:
		f.SetBool(value == "true")
	}
	return nil
}
