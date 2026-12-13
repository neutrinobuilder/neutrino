package netboot

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"neutrino/internal/transport"
	"time"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/devicenet"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
)

// startDeviceChannel publishes the device hidden service of the file
// (its device key) on st.Transport and starts this device's side of the
// sibling network on it, in ctx (the network's lifetime). Only for a
// real identity and only once per network: st.Device stays set until a
// nuke trigger stops it or the network stops.
func startDeviceChannel(ctx context.Context, st *appstate.State) {
	if st.Device != nil || st.Session == nil || st.KS.IsDuress {
		return
	}
	d, ok := st.Session.Devices()
	if !ok {
		return
	}
	node := st.Transport
	// Published in the background: the network start waits only for the
	// main hidden service.
	publish := func(pctx context.Context, priv ed25519.PrivateKey) (net.Listener, devicenet.DialFunc) {
		return devicenet.PublishInBackground(pctx, func(pctx context.Context) (net.Listener, devicenet.DialFunc, error) {
			ln, _, _, dial, err := node.AddIsolatedHiddenService(pctx, transport.DerivedServiceKey(priv))
			return ln, dial, err
		}, func(err error) { st.AppendConsoleError(i18n.T("cli.err_device_service", err)) })
	}
	ln, dial := publish(ctx, d.DevicePrivKey())
	session, ksPath := st.Session, st.KsPath
	dc := &devicenet.Channel{Session: session, KsPath: ksPath, Dial: dial, Publish: publish, AddressFromPub: st.DerivedAddressFromPub, ServiceAddress: func(pub ed25519.PublicKey, x []byte) string {
		return transport.AddressOf(st.NetKind(), pub, x)
	}}
	dc.OnNuke = func() {
		st.AppendConsoleError(i18n.T("tui.remote_nuke_received"))
		if st.OnRemoteNuke != nil {
			st.OnRemoteNuke()
		}
	}
	dc.OnNukeAck = func(label string) {
		st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.remote_nuke_ack_received"), label))
	}
	dc.OnAlertClosed = func(label string) {
		st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.alert_closed"), label))
	}
	dc.OnSilent = func(label string, since time.Time) { st.AppendConsoleEvent(devicenet.SilentLine(label, since)) }
	dc.OnBack = func(label string) { st.AppendConsoleEvent(devicenet.BackLine(label)) }
	st.KS.OnForwarded = func(items []keystore.Forwarded) {
		for _, f := range items {
			st.AppendConsoleEvent(devicenet.ForwardedLine(f))
		}
	}
	st.KS.OnContactRoot = func(c keystore.ContactRootChange) {
		security.ApplyContactRoot(st, c)
	}
	dc.AdoptRoot = func(r keystore.RootRotation) error {
		if err := security.AdoptRootRotation(st, r); err != nil {
			return err
		}
		st.AppendConsoleEvent(i18n.T("tui.device_sync_rotation_adopted"))
		st.AppendConsoleEvent(i18n.T("tui.root_rotation_backup_warning"))
		return nil
	}
	dc.OnOwnGraphChanged = func() {
		if st.Transport != nil {
			devicenet.PushGraphNews(ctx, st.KS, st.Transport.DialContext, st.Config.RevokeRetryLimitDuration())
		}
	}
	dc.OnDetached = func(line string) { st.AppendConsoleEvent(line) }
	dc.OnSiblingJoined = func(j keystore.SiblingJoin) { st.AppendConsoleEvent(devicenet.SiblingJoinedLine(j)) }
	dc.OnSiblingsSigned = func(labels []string) { st.AppendConsoleEvent(devicenet.SiblingsSignedLine(labels)) }
	dc.OnConfirmCode = func(from, code string) {
		if st.OnConfirmCode != nil {
			st.OnConfirmCode(from, code)
		}
	}
	dc.OnSelfConfirmed = func() {
		if st.OnSelfConfirmed != nil {
			st.OnSelfConfirmed()
		}
	}
	dc.OnConfirmHint = func(label string) {
		if st.OnConfirmHint != nil {
			st.OnConfirmHint(label)
		}
	}
	dc.DetachAfter = func() time.Duration { return st.Config.SiblingDetachAfterDuration() }
	dc.UpdateExpiry = func() time.Duration { return st.Config.SiblingUpdateExpiryDuration() }
	dc.UpdateEnvelopes = func() int { return st.Config.SiblingUpdateEnvelopesOrDefault() }
	dc.OnEnvelopesShort = func(recipients, envelopes int) {
		st.AppendConsoleError(devicenet.EnvelopesShortLine(recipients, envelopes))
	}
	dc.UpdateState = func() ([]byte, bool) {
		data, err := devicenet.IdentityUpdateData(session)
		return data, err == nil
	}
	dc.ApplyUpdates = func(ups []keystore.Update) {
		devicenet.ApplyIdentityUpdates(ctx, session, ksPath, st.Config, ups, node.DialContext, st.Config.KnockHttpTimeoutDuration(), st.AppendConsoleEvent)
		st.FireContactsTick()
	}
	dc.OnAlertOpened = func(targetID []byte) {
		if info, ok := devicenet.AlertInfoFor(session, targetID); ok {
			st.AppendConsoleError(devicenet.AlertWhatLine(info))
		}
		if st.ShowAlerts != nil {
			st.ShowAlerts()
		}
	}
	dc.Introduce = func(id []byte) {
		devicenet.IntroduceToSibling(ctx, session, node.DialContext, id, st.Config.KnockHttpTimeoutDuration())
	}
	st.Device = dc
	dc.Start(ctx, ln, func() time.Duration { return st.Config.SiblingHeartbeatIntervalDuration() })
	if len(devicenet.PopupAlerts(devicenet.OpenAlerts(session))) > 0 && st.ShowAlerts != nil {
		st.ShowAlerts()
	}
}
