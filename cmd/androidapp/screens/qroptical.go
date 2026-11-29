package screens

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"io"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/crypto/argon2"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/camera"
	"neutrino/internal/config"
	"neutrino/internal/i18n"
	"neutrino/internal/qroptical"
	"neutrino/internal/qrscan"
	"neutrino/internal/shared"
)

// Animated QR optical transfer (fountain coding, internal/qroptical): file
// exchange out of band, with no network. Reachable from Settings
// (BuildAppSettings), so also before connecting (screens/preconnect.go).
// Desktop equivalent: `neutrino qr send|receive` (cmd/main.go).
//
// Encrypted with a password (Argon2id + AES-256-GCM, the keystore's
// parameters, duplicated here because internal/keystore.deriveKey is not
// exported: Argon2id constants, no shared state) because the channel is
// visible to anyone looking at the screen during the transmission, not
// only to the intended recipient.
const (
	qrOpticalArgonTime    = 3
	qrOpticalArgonMemory  = 64 * 1024
	qrOpticalArgonThreads = 4
	qrOpticalKeyLen       = 32
	qrOpticalSaltLen      = 16
	qrOpticalImageSize    = 320
	// qrMaxModules is the side of the largest QR code (version 40, 177
	// modules) plus its quiet zone.
	qrMaxModules = 177 + 8
)

// qrSendOpts are the settings of an animated QR shown: the most bytes per
// frame (qr_max_block_size), the interval between two frames
// (qr_frame_delay) and how long it stays on screen
// (qr_fountain_display_timeout), as on desktop.
type qrSendOpts struct {
	maxBlock       int
	frameDelay     time.Duration
	displayTimeout time.Duration
}

func qrSendOptsFrom(cfg config.Config) qrSendOpts {
	return qrSendOpts{
		maxBlock:       cfg.QRMaxBlockSizeOrDefault(),
		frameDelay:     cfg.QRFrameDelayDuration(),
		displayTimeout: cfg.QRFountainDisplayTimeoutDuration(),
	}
}

func qrOpticalDeriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, qrOpticalArgonTime, qrOpticalArgonMemory, qrOpticalArgonThreads, qrOpticalKeyLen)
}

// ── send ─────────────────────────────────────────────────────────────────────

// BuildQRSend is the file and password form; on start it pushes
// buildQRSendAnimation, which does the actual work.
func BuildQRSend(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_qr_send"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T("android.qr_send_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	var chosenData []byte
	var chosenName string
	fileLabel := widget.NewLabel(i18n.T("android.qr_send_no_file_chosen"))
	fileLabel.Wrapping = fyne.TextWrapWord
	pickBtn := widget.NewButton(wb(st.Win, i18n.T("android.qr_send_pick_file")), func() {
		pickFileToOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil || reader == nil {
				return
			}
			defer reader.Close()
			data, readErr := io.ReadAll(reader)
			name := reader.URI().Name()
			fyne.Do(func() {
				if readErr != nil {
					ShowCopyableError(readErr, st)
					return
				}
				chosenData = data
				chosenName = name
				fileLabel.SetText(fmt.Sprintf(i18n.T("android.qr_send_file_chosen"), chosenName, len(data)))
			})
		}, st.Win)
	})

	pwdEntry := widget.NewPasswordEntry()
	pwdEntry.SetPlaceHolder(i18n.T("android.qr_send_password_placeholder"))
	pwdConfirmEntry := widget.NewPasswordEntry()
	pwdConfirmEntry.SetPlaceHolder(i18n.T("android.qr_send_password_confirm_placeholder"))
	errLabel := newAutoHideLabel()
	errLabel.Wrapping = fyne.TextWrapWord

	// compressCheck: the same flag and default (on) as /grp-file-send
	// (filetransfer.go). On desktop the default follows
	// strong_compression_enabled in config.json; here the default is this
	// constant.
	compressCheck := widget.NewCheck("", nil)
	compressCheck.SetChecked(true)
	compressCheckRow := newWrappingCheck(i18n.T("android.send_file_compress_label"), compressCheck)

	startBtn := widget.NewButton(wb(st.Win, i18n.T("android.qr_send_start")), func() {
		errLabel.SetText("")
		if chosenData == nil {
			errLabel.SetText(i18n.T("android.err_qr_send_no_file"))
			return
		}
		if pwdEntry.Text == "" || pwdEntry.Text != pwdConfirmEntry.Text {
			errLabel.SetText(i18n.T("android.err_password_mismatch"))
			return
		}
		data, password, strongCompression := chosenData, pwdEntry.Text, compressCheck.Checked
		st.Nav.Push(func() fyne.CanvasObject { return buildQRSendAnimation(a, st, data, password, strongCompression) })
	})

	helpSendLabel := widget.NewLabel(i18n.T("android.help_qr_send"))
	helpSendLabel.Wrapping = fyne.TextWrapWord

	return container.NewVScroll(container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)),
		title,
		helpSendLabel,
		hug(pickBtn), fileLabel,
		pwdEntry, pwdConfirmEntry,
		compressCheckRow,
		errLabel,
		hug(startBtn),
	))
}

// buildQRSendAnimation encrypts data in the background (encryption and
// fountain packing are not trivial work, never on the thread building the
// UI) and shows the resulting animated QR stream until the user goes back:
// the protocol has no "end" signal, the user stops after an out-of-band
// confirmation from the recipient.
func buildQRSendAnimation(a fyne.App, st *appstate.State, data []byte, password string, strongCompression bool) fyne.CanvasObject {
	ctx, cancel := context.WithCancel(context.Background())

	back := widget.NewButton("<", func() {
		cancel()
		st.Nav.Pop()
	})
	title := widget.NewLabel(i18n.T("android.qr_send_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	statusLabel := widget.NewLabel(i18n.T("android.qr_send_preparing"))
	statusLabel.Wrapping = fyne.TextWrapWord
	qrImg := canvas.NewImageFromImage(image.NewGray(image.Rect(0, 0, 1, 1)))
	// ImageFillContain, not ImageFillOriginal: the latter recomputes MinSize
	// from the image pixels divided by the canvas Scale() at every Refresh()
	// (one per fountain frame), shrinking the QR code to about 1 cm on
	// high-density phones and silently overriding the SetMinSize below.
	qrImg.FillMode = canvas.ImageFillContain
	qrImg.SetMinSize(fyne.NewSize(qrOpticalImageSize, qrOpticalImageSize))

	go runQRSendAnimation(ctx, data, password, strongCompression, qrImg, statusLabel, qrSendOptsFrom(st.Config))

	return container.NewVScroll(container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)),
		title,
		statusLabel,
		qrImg,
	))
}

func runQRSendAnimation(ctx context.Context, data []byte, password string, strongCompression bool, qrImg *canvas.Image, statusLabel *widget.Label, opts qrSendOpts) {
	// Same strong pack (LZMA2/XZ, one-byte marker) as the file and contact
	// card transfer, here before the symmetric password encryption: the
	// generic optical channel has no recipients with a known device.
	packed, err := shared.PackData(data, strongCompression)
	if err != nil {
		fyne.Do(func() { statusLabel.SetText(err.Error()) })
		return
	}
	data = packed
	salt := make([]byte, qrOpticalSaltLen)
	if _, err := rand.Read(salt); err != nil {
		fyne.Do(func() { statusLabel.SetText(err.Error()) })
		return
	}
	key := qrOpticalDeriveKey(password, salt)
	encoded, err := shared.Encrypt(key, data, nil)
	if err != nil {
		fyne.Do(func() { statusLabel.SetText(err.Error()) })
		return
	}
	cipherRaw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		fyne.Do(func() { statusLabel.SetText(err.Error()) })
		return
	}
	payload := append(append([]byte(nil), salt...), cipherRaw...)
	runQRSendAnimationRaw(ctx, payload, qrImg, statusLabel, opts)
}

// runQRSendAnimationRaw shows the animated QR stream for a payload already
// encrypted by the caller: the core shared by runQRSendAnimation (which
// encrypts with the password first) and the animated backup/sync variants
// (already encrypted by the keystore or mnemonic, no extra password).
// Frames carry opts.maxBlock bytes each, capped to what the largest QR
// version holds: the phone's screen shows a QR of that density at a size
// any camera reads. After opts.displayTimeout the QR is taken off the
// screen, so it never stays visible unattended, as on desktop.
func runQRSendAnimationRaw(ctx context.Context, payload []byte, qrImg *canvas.Image, statusLabel *widget.Label, opts qrSendOpts) {
	sender, err := qroptical.NewSender(payload, qroptical.BlockSizeFor(qrMaxModules, qrcode.Medium, opts.maxBlock))
	if err != nil {
		fyne.Do(func() { statusLabel.SetText(err.Error()) })
		return
	}

	ticker := time.NewTicker(opts.frameDelay)
	defer ticker.Stop()
	expired := time.After(opts.displayTimeout)
	frames := 0
	for {
		text := sender.NextFrame()
		frames++
		q, qerr := qrscan.EncodeVerified(text, qrcode.Medium)
		if qerr == nil {
			img := q.Image(qrscan.PixelsPerModule)
			fyne.Do(func() {
				qrImg.Image = img
				qrImg.Refresh()
				statusLabel.SetText(fmt.Sprintf(i18n.T("android.qr_send_status"), frames, sender.K()))
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-expired:
			fyne.Do(func() {
				qrImg.Hide()
				statusLabel.SetText(i18n.T("android.qr_send_expired"))
			})
			return
		case <-ticker.C:
		}
	}
}

// buildQRSendAnimationRaw shows the animated QR stream for a payload
// already encrypted by the caller (e.g. backup/sync): the same UI as
// buildQRSendAnimation without the password step; title is the page title
// (set by the caller).
func buildQRSendAnimationRaw(a fyne.App, st *appstate.State, title string, payload []byte) fyne.CanvasObject {
	ctx, cancel := context.WithCancel(context.Background())

	back := widget.NewButton("<", func() {
		cancel()
		st.Nav.Pop()
	})
	titleLabel := widget.NewLabel(title)
	titleLabel.Wrapping = fyne.TextWrapWord
	titleLabel.TextStyle = fyne.TextStyle{Bold: true}

	statusLabel := widget.NewLabel(i18n.T("android.qr_send_preparing"))
	statusLabel.Wrapping = fyne.TextWrapWord
	qrImg := canvas.NewImageFromImage(image.NewGray(image.Rect(0, 0, 1, 1)))
	// See the twin comment in buildQRSendAnimation above.
	qrImg.FillMode = canvas.ImageFillContain
	qrImg.SetMinSize(fyne.NewSize(qrOpticalImageSize, qrOpticalImageSize))

	go runQRSendAnimationRaw(ctx, payload, qrImg, statusLabel, qrSendOptsFrom(st.Config))

	return container.NewVScroll(container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)),
		titleLabel,
		statusLabel,
		qrImg,
	))
}

// ── receive ──────────────────────────────────────────────────────────────────

// BuildQRReceive is the password form; on start it launches
// camera.ScanContinuous and stays on this page (the camera is a separate
// Android Activity, not a Fyne screen: nothing to show here while it is
// open).
func BuildQRReceive(a fyne.App, st *appstate.State) fyne.CanvasObject {
	st.SetPageHelp(i18n.T("android.help_qr_receive"))
	back := widget.NewButton("<", func() { st.Nav.Pop() })
	title := widget.NewLabel(i18n.T("android.qr_receive_title"))
	title.Wrapping = fyne.TextWrapWord
	title.TextStyle = fyne.TextStyle{Bold: true}

	pwdEntry := widget.NewPasswordEntry()
	pwdEntry.SetPlaceHolder(i18n.T("android.qr_receive_password_placeholder"))
	errLabel := newAutoHideLabel()
	errLabel.Wrapping = fyne.TextWrapWord

	startBtn := widget.NewButton(wb(st.Win, i18n.T("android.qr_receive_start")), func() {
		errLabel.SetText("")
		if pwdEntry.Text == "" {
			errLabel.SetText(i18n.T("android.err_qr_receive_no_password"))
			return
		}
		startQRReceive(st, pwdEntry.Text)
	})

	helpReceiveLabel := widget.NewLabel(i18n.T("android.help_qr_receive"))
	helpReceiveLabel.Wrapping = fyne.TextWrapWord

	return container.NewVScroll(container.NewVBox(
		container.NewHBox(hug(generalPageMenuButton(a, st)), hug(back)),
		title,
		helpReceiveLabel,
		pwdEntry,
		errLabel,
		hug(startBtn),
	))
}

// startQRReceive starts CameraQrActivity in continuous mode (see
// camera.ScanContinuous). onFrame runs on the camera thread (never Fyne's):
// it feeds the Receiver and, once complete, returns true to close the
// Activity automatically, without the user tapping "Done". onDone comes
// when the Activity closes, for any reason.
func startQRReceive(st *appstate.State, password string) {
	startQRReceiveRaw(st.Config.QRScanTimeoutDuration(), func(recv *qroptical.Receiver, scanErr error) {
		finishQRReceive(st, recv, password, scanErr)
	})
}

// startQRReceiveRaw is the scan core shared by startQRReceive (which then
// decrypts with the password) and the animated restore variant (which
// decrypts with the 24 mnemonic words instead, no extra password): the raw bytes go to the caller through onDone.
func startQRReceiveRaw(timeout time.Duration, onDone func(recv *qroptical.Receiver, scanErr error)) {
	recv := qroptical.NewReceiver()
	// Timeout (qr_scan_timeout, as on desktop): without it the scan would
	// stay open forever unless the user taps "Done". camera.RequestFinish is the
	// same forced close used when enough frames have been collected: the
	// Activity closes by itself instead of staying open forever. timer.Stop()
	// in onDone: if the Activity closes earlier for another reason (user,
	// completion, camera error), the pending timer must not send a needless
	// close request.
	timer := time.AfterFunc(timeout, camera.RequestFinish)
	// lastFrames, as the desktop terminal (cmd/main.go, receiveAnimatedQR):
	// camera.UpdateLabel (a full JNI round trip) is called only when a new
	// distinct frame is read, not at every repeat of a frame already read.
	// The label shows the two counters (frames read, blocks reconstructed
	// N/M) as on desktop.
	lastFrames := -1
	camera.ScanContinuous(i18n.T("android.qr_receive_scanning_label"), i18n.T("android.qr_scan_done"),
		func(text string) bool {
			recv.AddFrameText(text)
			known, total := recv.Progress()
			if frames := recv.Frames(); total > 0 && frames != lastFrames {
				lastFrames = frames
				camera.UpdateLabel(fmt.Sprintf(i18n.T("android.qr_receive_progress"), frames, known, total))
			}
			return recv.Done()
		},
		func(err error) {
			timer.Stop()
			fyne.Do(func() { onDone(recv, err) })
		})
}

func finishQRReceive(st *appstate.State, recv *qroptical.Receiver, password string, scanErr error) {
	if !recv.Done() {
		if errors.Is(scanErr, camera.ErrCancelled) {
			return // closed by the user before completion: no error to show
		}
		ShowCopyableError(fmt.Errorf("%s", i18n.T("android.err_qr_receive_incomplete")), st)
		return
	}

	payload := recv.Bytes()
	if len(payload) < qrOpticalSaltLen {
		ShowCopyableError(fmt.Errorf("%s", i18n.T("android.err_qr_receive_incomplete")), st)
		return
	}
	salt, cipherRaw := payload[:qrOpticalSaltLen], payload[qrOpticalSaltLen:]
	key := qrOpticalDeriveKey(password, salt)
	plain, err := shared.Decrypt(key, base64.StdEncoding.EncodeToString(cipherRaw), nil)
	if err != nil {
		ShowCopyableError(fmt.Errorf("%s", i18n.T("android.err_qr_receive_decrypt")), st)
		return
	}
	// One-byte marker written by shared.PackData: correct whatever compression
	// setting the sender used.
	plain, err = shared.UnpackData(plain)
	if err != nil {
		ShowCopyableError(fmt.Errorf("%s", i18n.T("android.err_qr_receive_decrypt")), st)
		return
	}
	receiveFile(st, "received", "QR", plain)
}
