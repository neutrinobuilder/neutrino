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

package client

import (
	"sort"

	"neutrino/internal/i18n"
)

// CmdID is a TUI slash command's canonical identifier. The command name
// recognized by the parser is always in English (e.g. "/grp-invite"),
// regardless of the interface's active language, only the argument and
// description stay localized (see i18n.SetActive).
type CmdID = i18n.CmdID

const (
	// cmdNone is the zero value: no command resolved/no choice made yet
	// (used as the default for fields like model.contactPickerCmd before first use).
	cmdNone CmdID = iota
	CmdHelp
	CmdAddContact
	CmdActive
	CmdBackup
	CmdDelContact
	CmdDebug
	CmdCompact
	CmdConsoleExport
	CmdDelGroup
	CmdEdit
	CmdClose
	CmdSave
	CmdHealth
	CmdIgnore
	CmdSendContact
	CmdInfo
	CmdRoomInfo
	CmdInvite
	CmdNukex
	CmdPasswd
	CmdPing
	CmdQuit
	CmdReconnect
	CmdReinvite
	CmdAddMember
	CmdRecall
	CmdSafety
	CmdVerifySafety
	CmdSaveGroup
	CmdSendFile
	CmdShowQR
	CmdReadQR
	CmdInfoApp
	CmdBan
	CmdRemoteNuke
	CmdIndoorSync
	CmdNetShowCard
	CmdNetAddDevice
	CmdNetLeave
	CmdDevices
	CmdDeviceLabel
	CmdMsgAcks
	CmdPromote
	CmdRotateKey
	CmdLock
	CmdLockPIN
	CmdLockTimeout
	CmdNukeTimeout
	CmdMsg
	CmdClearAll
	CmdUnverifySafety
	CmdCfgSettings
	CmdCfgReset
	CmdAlertDone
	CmdDeviceConfirm
	CmdDeviceRemove
	CmdDeviceCosign
	CmdDeviceDetach
	CmdNetTorRestart
	CmdDelLocalIdentity
	CmdNetConnect
	CmdNetDisconnect
)

// cmdDef describes a command: name (with slash, always English), and
// the i18n catalog keys for the argument placeholder and the
// help/palette description, resolved in the active language by
// i18n.T().
type cmdDef struct {
	id              CmdID
	name            string
	argKey, descKey string
}

var commandDefs = []cmdDef{
	{CmdHelp, "/help", "tui.help_help_arg", "tui.help_help_desc"},
	{CmdAddContact, "/cnt-add", "tui.help_cnt_add_arg", "tui.help_cnt_add_desc"},
	{CmdActive, "/cnt-active", "tui.help_cnt_active_arg", "tui.help_cnt_active_desc"},
	{CmdBackup, "/sec-backup", "tui.help_sec_backup_arg", "tui.help_sec_backup_desc"},
	{CmdDelContact, "/cnt-del", "tui.help_cnt_del_arg", "tui.help_cnt_del_desc"},
	{CmdDebug, "/pgm-debug", "tui.help_pgm_debug_arg", "tui.help_pgm_debug_desc"},
	{CmdCompact, "/pgm-compact", "tui.help_pgm_compact_arg", "tui.help_pgm_compact_desc"},
	{CmdConsoleExport, "/pgm-console-export", "tui.help_pgm_console_export_arg", "tui.help_pgm_console_export_desc"},
	{CmdDelGroup, "/grp-del", "tui.help_grp_del_arg", "tui.help_grp_del_desc"},
	{CmdEdit, "/cnt-edit", "tui.help_cnt_edit_arg", "tui.help_cnt_edit_desc"},
	{CmdClose, "/grp-exit", "tui.help_grp_exit_arg", "tui.help_grp_exit_desc"},
	{CmdSave, "/cnt-save", "tui.help_cnt_save_arg", "tui.help_cnt_save_desc"},
	{CmdHealth, "/grp-health", "tui.help_grp_health_arg", "tui.help_grp_health_desc"},
	{CmdIgnore, "/cnt-ignore", "tui.help_cnt_ignore_arg", "tui.help_cnt_ignore_desc"},
	{CmdSendContact, "/grp-contact-send", "tui.help_grp_contact_send_arg", "tui.help_grp_contact_send_desc"},
	{CmdInfo, "/cnt-info", "tui.help_cnt_info_arg", "tui.help_cnt_info_desc"},
	{CmdRoomInfo, "/grp-info", "tui.help_grp_info_arg", "tui.help_grp_info_desc"},
	{CmdInvite, "/grp-invite", "tui.help_grp_invite_arg", "tui.help_grp_invite_desc"},
	{CmdNukex, "/sec-nukex", "tui.help_sec_nukex_arg", "tui.help_sec_nukex_desc"},
	{CmdPasswd, "/sec-passwd", "tui.help_sec_passwd_arg", "tui.help_sec_passwd_desc"},
	{CmdPing, "/grp-ping", "tui.help_grp_ping_arg", "tui.help_grp_ping_desc"},
	{CmdQuit, "/quit", "tui.help_quit_arg", "tui.help_quit_desc"},
	{CmdReconnect, "/grp-reconnect", "tui.help_grp_reconnect_arg", "tui.help_grp_reconnect_desc"},
	{CmdReinvite, "/grp-reinvite", "tui.help_grp_reinvite_arg", "tui.help_grp_reinvite_desc"},
	{CmdAddMember, "/grp-add-member", "tui.help_grp_add_member_arg", "tui.help_grp_add_member_desc"},
	{CmdRecall, "/grp-recall", "tui.help_grp_recall_arg", "tui.help_grp_recall_desc"},
	{CmdSafety, "/sec-safety", "tui.help_sec_safety_arg", "tui.help_sec_safety_desc"},
	{CmdVerifySafety, "/sec-verify", "tui.help_sec_verify_arg", "tui.help_sec_verify_desc"},
	{CmdUnverifySafety, "/sec-unverify", "tui.help_sec_unverify_arg", "tui.help_sec_unverify_desc"},
	{CmdSaveGroup, "/grp-save", "tui.help_grp_save_arg", "tui.help_grp_save_desc"},
	{CmdSendFile, "/grp-file-send", "tui.help_grp_file_send_arg", "tui.help_grp_file_send_desc"},
	{CmdShowQR, "/cnt-show-qr", "tui.help_cnt_show_qr_arg", "tui.help_cnt_show_qr_desc"},
	{CmdReadQR, "/cnt-read-qrcode", "tui.help_cnt_read_qrcode_arg", "tui.help_cnt_read_qrcode_desc"},
	{CmdInfoApp, "/info", "tui.help_info_arg", "tui.help_info_desc"},
	{CmdBan, "/grp-ban", "tui.help_grp_ban_arg", "tui.help_grp_ban_desc"},
	{CmdRemoteNuke, "/sec-remote-nuke", "tui.help_sec_remote_nuke_arg", "tui.help_sec_remote_nuke_desc"},
	{CmdAlertDone, "/sec-alert-done", "tui.help_sec_alert_done_arg", "tui.help_sec_alert_done_desc"},
	{CmdDeviceConfirm, "/dev-confirm", "tui.help_dev_confirm_arg", "tui.help_dev_confirm_desc"},
	{CmdDeviceRemove, "/dev-remove", "tui.help_dev_remove_arg", "tui.help_dev_remove_desc"},
	{CmdDeviceCosign, "/dev-cosign", "tui.help_dev_cosign_arg", "tui.help_dev_cosign_desc"},
	{CmdDeviceDetach, "/dev-detach", "tui.help_dev_detach_arg", "tui.help_dev_detach_desc"},
	{CmdIndoorSync, "/net-indoor-sync", "tui.help_net_indoor_sync_arg", "tui.help_net_indoor_sync_desc"},
	{CmdNetShowCard, "/net-show-card", "tui.help_net_show_card_arg", "tui.help_net_show_card_desc"},
	{CmdNetAddDevice, "/net-add-device", "tui.help_net_add_device_arg", "tui.help_net_add_device_desc"},
	{CmdNetLeave, "/net-leave", "tui.help_net_leave_arg", "tui.help_net_leave_desc"},
	{CmdDevices, "/dev-list", "tui.help_dev_list_arg", "tui.help_dev_list_desc"},
	{CmdDeviceLabel, "/dev-label", "tui.help_dev_label_arg", "tui.help_dev_label_desc"},
	{CmdNetTorRestart, "/net-tor-restart", "tui.help_net_tor_restart_arg", "tui.help_net_tor_restart_desc"},
	{CmdNetConnect, "/net-connect", "tui.help_net_connect_arg", "tui.help_net_connect_desc"},
	{CmdNetDisconnect, "/net-disconnect", "tui.help_net_disconnect_arg", "tui.help_net_disconnect_desc"},
	{CmdMsgAcks, "/grp-msg-acks", "tui.help_grp_msg_acks_arg", "tui.help_grp_msg_acks_desc"},
	{CmdPromote, "/grp-promote", "tui.help_grp_promote_arg", "tui.help_grp_promote_desc"},
	{CmdRotateKey, "/sec-rotate-key", "tui.help_sec_rotate_key_arg", "tui.help_sec_rotate_key_desc"},
	{CmdLock, "/sec-lock", "tui.help_sec_lock_arg", "tui.help_sec_lock_desc"},
	{CmdLockPIN, "/sec-lock-pin", "tui.help_sec_lock_pin_arg", "tui.help_sec_lock_pin_desc"},
	{CmdLockTimeout, "/sec-lock-timeout", "tui.help_sec_lock_timeout_arg", "tui.help_sec_lock_timeout_desc"},
	{CmdNukeTimeout, "/sec-nuke-timeout", "tui.help_sec_nuke_timeout_arg", "tui.help_sec_nuke_timeout_desc"},
	{CmdClearAll, "/sec-clear-all", "tui.help_sec_clear_all_arg", "tui.help_sec_clear_all_desc"},
	{CmdDelLocalIdentity, "/sec-del-local-identity", "tui.help_sec_del_local_identity_arg", "tui.help_sec_del_local_identity_desc"},
	{CmdMsg, "/grp-msg", "tui.help_grp_msg_arg", "tui.help_grp_msg_desc"},
	{CmdCfgSettings, "/cfg-settings", "tui.help_cfg_settings_arg", "tui.help_cfg_settings_desc"},
	{CmdCfgReset, "/cfg-reset", "tui.help_cfg_reset_arg", "tui.help_cfg_reset_desc"},
}

// PaletteItem is a command resolved for the active language, name,
// argument and description. The single source of truth for the command
// table, shared by every user interface (the tui package's palette and
// /help).
type PaletteItem struct {
	ID   CmdID
	Cmd  string
	Arg  string
	Desc string
}

func init() {
	names := make(map[CmdID]string, len(commandDefs))
	for _, d := range commandDefs {
		names[d.id] = d.name
	}
	i18n.RegisterCommands(names)
}

// CommandList builds the command table (name, argument, description):
// name always in English, argument/description in the active language.
// /help always first, the rest in alphabetical order by name. Used by
// the TUI's palette and /help (tui package).
func CommandList() []PaletteItem {
	out := make([]PaletteItem, 0, len(commandDefs))
	for _, d := range commandDefs {
		out = append(out, PaletteItem{ID: d.id, Cmd: d.name, Arg: i18n.T(d.argKey), Desc: i18n.T(d.descKey)})
	}
	helpName := i18n.CommandName(CmdHelp)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Cmd == helpName {
			return true
		}
		if out[j].Cmd == helpName {
			return false
		}
		return out[i].Cmd < out[j].Cmd
	})
	return out
}

// NeedsNetwork lists the commands that reach other devices at once and
// so work only while connected.
func NeedsNetwork(id CmdID) bool {
	switch id {
	case CmdInvite, CmdRecall, CmdReinvite, CmdAddMember,
		CmdHealth, CmdPing, CmdReconnect, CmdBan,
		CmdSendFile, CmdSendContact, CmdMsg, CmdMsgAcks,
		CmdPromote, CmdSaveGroup, CmdRoomInfo, CmdClose,
		CmdActive, CmdNetTorRestart,
		CmdRemoteNuke, CmdAlertDone, CmdDeviceConfirm,
		CmdDeviceCosign, CmdDeviceDetach, CmdNetLeave,
		CmdNetAddDevice, CmdRotateKey:
		return true
	}
	return false
}
