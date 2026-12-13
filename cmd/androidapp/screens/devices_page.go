package screens

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/i18n"
)

// BuildDevices is the "Your devices" page: this device's name, the
// "indoor" LAN sync with another device of the same identity, the list of
// known devices, the remote wipe of a sibling, the network alerts and the
// confirmation, removal, co-signature and detachment of a device.
func BuildDevices(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_devices"))
	title := widget.NewLabel(i18n.T("android.devices_page_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	back := widget.NewButton("<", func() { st.Nav.Pop() })

	// ── Devices (device name, "indoor" LAN sync, known devices, remote
	// wipe) ──
	deviceLabelEntry := widget.NewEntry()
	deviceLabelEntry.SetText(st.KS.DeviceLabel)
	deviceLabelEntry.SetPlaceHolder(i18n.T("android.device_label_prompt"))
	deviceLabelStatus := newAutoHideLabel()
	deviceLabelStatus.Wrapping = fyne.TextWrapWord
	saveDeviceLabelBtn := widget.NewButton(wb(st.Win, i18n.T("android.device_label_save")), func() {
		if err := security.SetDeviceLabel(st, deviceLabelEntry.Text); err != nil {
			ShowCopyableError(err, st)
			return
		}
		deviceLabelEntry.SetText(strings.TrimSpace(deviceLabelEntry.Text))
		deviceLabelStatus.SetText(i18n.T("android.device_label_saved"))
		st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.device_label_set"), deviceLabelEntry.Text))
	})

	knownDevicesBtn := widget.NewButton(wb(st.Win, i18n.T("android.known_devices_button")), func() {
		showDevicesList(st)
	})
	remoteNukeBtn := widget.NewButton(wb(st.Win, i18n.T("android.remote_nuke_button")), func() {
		startRemoteNuke(st)
	})
	alertDoneBtn := widget.NewButton(wb(st.Win, i18n.T("android.alert_done_button")), func() {
		startAlertDone(st)
	})
	confirmDeviceBtn := widget.NewButton(wb(st.Win, i18n.T("android.confirm_title")), func() {
		startDeviceConfirm(st)
	})
	removeDeviceBtn := widget.NewButton(wb(st.Win, i18n.T("android.remove_title")), func() {
		startDeviceRemove(st)
	})
	cosignBtn := widget.NewButton(wb(st.Win, i18n.T("android.cosign_title")), func() {
		startDeviceCosign(st)
	})
	detachBtn := widget.NewButton(wb(st.Win, i18n.T("android.detach_title")), func() {
		startDetach(st)
	})
	netShowCardBtn := widget.NewButton(wb(st.Win, i18n.T("android.net_show_card_button")), func() {
		startNetShowCard(a, st)
	})
	netAddDeviceBtn := widget.NewButton(wb(st.Win, i18n.T("android.net_add_device_button")), func() {
		startNetAddDevice(st)
	})
	netLeaveBtn := widget.NewButton(wb(st.Win, i18n.T("android.net_leave_button")), func() {
		startNetLeave(st)
	})

	return container.NewVScroll(container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(st)), hug(back)),
		title,
		deviceLabelEntry, hug(saveDeviceLabelBtn), deviceLabelStatus,
		indoorSyncControls(st),
		hug(knownDevicesBtn),
		hug(remoteNukeBtn),
		hug(alertDoneBtn),
		hug(confirmDeviceBtn),
		hug(removeDeviceBtn),
		hug(cosignBtn),
		hug(detachBtn),
		hug(netShowCardBtn),
		hug(netAddDeviceBtn),
		hug(netLeaveBtn),
	))
}
