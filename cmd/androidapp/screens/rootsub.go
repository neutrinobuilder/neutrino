package screens

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/security"
	"neutrino/internal/i18n"
	"neutrino/internal/keymodel"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// rootSubFlow is one run of the substitution of the identity's key (the
// touch equivalent of /sec-rotate-key).
type rootSubFlow struct {
	st      *appstate.State
	seed    []byte
	words   []string
	ask     []int
	devices []keystore.OwnDevice
	inUse   []keymodel.KeyID
}

// startRootSubstitution shows the new words, asks three of them again,
// asks the state of each other device of the identity (the code of a
// device in use) and replaces the identity's key.
func startRootSubstitution(st *appstate.State) {
	startRootSubstitutionWith(st, true)
}

// startRootSubstitutionWith is startRootSubstitution; askDevices false
// skips the state of the other devices, none in use (after a restore
// with no other device left).
func startRootSubstitutionWith(st *appstate.State, askDevices bool) {
	seed, words, err := keystore.NewRootWords()
	if err != nil {
		ShowCopyableError(err, st)
		return
	}
	f := &rootSubFlow{st: st, seed: seed, words: words, ask: rand.Perm(len(words))[:3]}
	if askDevices {
		for _, d := range st.KS.OwnDevices() {
			if d.State != keymodel.Revoked {
				f.devices = append(f.devices, d)
			}
		}
	}
	f.showWords()
}

func (f *rootSubFlow) cancelled() {
	f.st.AppendConsoleEvent(i18n.T("tui.root_sub_cancelled"))
}

func (f *rootSubFlow) showWords() {
	var sb strings.Builder
	for i, w := range f.words {
		fmt.Fprintf(&sb, "%2d. %s\n", i+1, w)
	}
	words := widget.NewLabel(strings.TrimSuffix(sb.String(), "\n"))
	words.TextStyle = fyne.TextStyle{Monospace: true}
	intro := widget.NewLabel(i18n.T("tui.root_sub_words_title"))
	intro.Wrapping = fyne.TextWrapWord
	dialog.NewCustomConfirm(i18n.T("android.rotate_key_button"), i18n.T("android.ok"), i18n.T("android.cancel"),
		container.NewVScroll(container.NewVBox(intro, words)), func(ok bool) {
			if !ok {
				f.cancelled()
				return
			}
			f.askWord(0)
		}, f.st.Win).Show()
}

func (f *rootSubFlow) askWord(i int) {
	if i == len(f.ask) {
		f.askDevice(0)
		return
	}
	prompt := widget.NewLabel(fmt.Sprintf(i18n.T("tui.root_sub_check_prompt"), f.ask[i]+1))
	entry := widget.NewEntry()
	dialog.NewCustomConfirm(i18n.T("android.rotate_key_button"), i18n.T("android.ok"), i18n.T("android.cancel"),
		container.NewVBox(prompt, entry), func(ok bool) {
			if !ok {
				f.cancelled()
				return
			}
			if !strings.EqualFold(strings.TrimSpace(entry.Text), f.words[f.ask[i]]) {
				f.st.AppendConsoleError(i18n.T("tui.err_root_sub_word_wrong"))
				f.askWord(i)
				return
			}
			f.askWord(i + 1)
		}, f.st.Win).Show()
}

func (f *rootSubFlow) askDevice(i int) {
	if i == len(f.devices) {
		f.commit()
		return
	}
	dev := f.devices[i]
	name := ownDeviceLabel(dev)
	options := []string{i18n.T("tui.root_sub_in_use"), i18n.T("tui.cosign_kind_dismissed"), i18n.T("tui.cosign_kind_seized")}
	pickerPopup(f.st, fmt.Sprintf(i18n.T("tui.root_sub_state_title"), name), options, func(choice int) {
		if choice != 0 {
			f.askDevice(i + 1)
			return
		}
		if len(dev.Sibling) == 0 || f.st.Device == nil {
			f.st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.err_root_sub_no_sibling"), name))
			f.askDevice(i)
			return
		}
		go func() {
			err := f.st.Device.RequestRequesterCode(context.Background(), dev.Sibling)
			fyne.Do(func() {
				if err != nil {
					f.st.AppendConsoleError(fmt.Sprintf(i18n.T("tui.err_cosign_request"), name, err))
					f.askDevice(i)
					return
				}
				f.askCode(i)
			})
		}()
	})
}

func (f *rootSubFlow) askCode(i int) {
	dev := f.devices[i]
	prompt := widget.NewLabel(fmt.Sprintf(i18n.T("tui.root_sub_code_prompt"), ownDeviceLabel(dev)))
	prompt.Wrapping = fyne.TextWrapWord
	entry := widget.NewEntry()
	dialog.NewCustomConfirm(i18n.T("android.rotate_key_button"), i18n.T("android.ok"), i18n.T("android.cancel"),
		container.NewVBox(prompt, entry), func(ok bool) {
			if !ok {
				f.cancelled()
				return
			}
			if err := f.st.Session.CheckRequesterCode(dev.Sibling, strings.TrimSpace(entry.Text)); err != nil {
				if errors.Is(err, keystore.ErrConfirmCode) {
					f.st.AppendConsoleError(i18n.T("tui.err_confirm_code_wrong"))
					f.askCode(i)
					return
				}
				f.st.AppendConsoleError(err.Error())
				f.askDevice(i)
				return
			}
			f.inUse = append(f.inUse, dev.ID)
			f.askDevice(i + 1)
		}, f.st.Win).Show()
}

func (f *rootSubFlow) commit() {
	st := f.st
	go func() {
		err := security.StartRootSubstitution(st, f.seed, f.inUse)
		fyne.Do(func() {
			if err != nil {
				ShowCopyableError(err, st)
				return
			}
			st.AppendConsoleEvent(i18n.T("tui.root_sub_started"))
			st.AppendConsoleEvent(i18n.T("tui.root_rotation_backup_warning"))
		})
		if err == nil && st.TryStartProbing() {
			security.Once(st.Ctx, st)
			st.StopProbing()
		}
	}()
}

// ownDeviceLabel is how a device of the own graph is named.
func ownDeviceLabel(d keystore.OwnDevice) string {
	if d.Label != "" {
		return d.Label
	}
	return d.Fingerprint
}

// startRootChoice shows the security codes of contact pub's new identity
// keys waiting and applies the one the user picks after the out-of-band
// verification, or none (the touch equivalent of /sec-verify on such a
// contact).
func startRootChoice(st *appstate.State, pub []byte, name string, done func()) {
	subs := st.KS.ContactSubstitutions(pub)
	if len(subs) == 0 {
		return
	}
	intro := widget.NewLabel(fmt.Sprintf(i18n.T("tui.root_choice_title"), name, name))
	intro.Wrapping = fyne.TextWrapWord
	list := container.NewVBox(intro)
	var d dialog.Dialog
	choose := func(id *keymodel.KeyID) {
		d.Hide()
		change, err := st.KS.ChooseContactSubstitution(pub, id)
		if err != nil {
			ShowCopyableError(err, st)
			return
		}
		if change == nil {
			_ = st.SaveKS()
			st.AppendConsoleEvent(fmt.Sprintf(i18n.T("tui.root_choice_none"), name))
		} else {
			security.ApplyContactRoot(st, *change)
		}
		if done != nil {
			done()
		}
	}
	for i, s := range subs {
		code := widget.NewLabel(fmt.Sprintf(i18n.T("tui.root_choice_code"), i+1, shared.SafetyCode(st.KS.IdentityPubKey(), ed25519.PublicKey(s.Identity.Identity))))
		code.Wrapping = fyne.TextWrapWord
		code.TextStyle = fyne.TextStyle{Monospace: true}
		id := s.ID()
		btn := widget.NewButton(wb(st.Win, fmt.Sprintf(i18n.T("tui.root_choice_option"), i+1)), func() { choose(&id) })
		list.Add(code)
		list.Add(hug(btn))
	}
	list.Add(hug(widget.NewButton(wb(st.Win, i18n.T("tui.root_choice_none_option")), func() { choose(nil) })))
	scroll := container.NewVScroll(list)
	winSize := st.Win.Canvas().Size()
	scroll.SetMinSize(fyne.NewSize(winSize.Width*0.95, winSize.Height*0.6))
	d = dialog.NewCustom(i18n.T("android.root_choice_title"), i18n.T("android.cancel"), scroll, st.Win)
	d.Show()
}
