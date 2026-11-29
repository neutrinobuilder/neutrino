package screens

import (
	"fmt"
	"testing"

	"neutrino/internal/i18n"
)

// TestRoomInputSlashError verifies that a line starting with "/" in a
// room's message field never goes to the room: a known command points
// to the room menu, anything else is an unknown command, while ordinary
// text does.
func TestRoomInputSlashError(t *testing.T) {
	cases := []struct{ text, want string }{
		{"hello", ""},
		{"see you at 10/11", ""},
		{"/grp-save team", fmt.Sprintf(i18n.T("android.err_room_command_menu"), "/grp-save")},
		{"/sec-backup", fmt.Sprintf(i18n.T("android.err_room_command_menu"), "/sec-backup")},
		{"/whatever", fmt.Sprintf(i18n.T("tui.err_unknown_command"), "/whatever")},
	}
	for _, c := range cases {
		if got := roomInputSlashError(c.text); got != c.want {
			t.Errorf("roomInputSlashError(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}
