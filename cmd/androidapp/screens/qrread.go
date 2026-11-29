package screens

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
	"neutrino/androidapp/camera"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/qroptical"
	"neutrino/internal/qrscan"
)

// showQrSourceDialog asks whether to read the QR code from a file (native
// file picker) or from the camera, then calls onURI with the decoded text
// (expected: a nu://username/key[/mlkemPub[/mldsaPub]] URI). Called by
// contacts.go ("Read QR code").
//
// The file branch also handles static multi-QR (the URI with all three PQC
// segments exceeds the capacity of a single frame): if the decoded text is
// an NTR3 chunk (keystore.IsMultiQRChunk, same format as backup/sync)
// instead of a full nu:// URI, it collects it and asks for the next part
// until all have arrived, then reassembles (keystore.AssembleQRMulti) and
// calls onURI once with the result. The camera branch (readQrFromCamera)
// recognizes every format in a single continuous scan, fountain code
// included (see the comment there).
func showQrSourceDialog(a fyne.App, st *appstate.State, onURI func(uri string)) {
	chunks := make(map[int][]byte)
	total := 0

	var scanNext func()
	handleDecoded := func(text string) {
		if !keystore.IsMultiQRChunk([]byte(text)) {
			onURI(text)
			return
		}
		part, tot, ok := keystore.QRMultiPartTotal([]byte(text))
		if !ok || tot <= 0 {
			ShowCopyableError(fmt.Errorf("%s", i18n.T("android.err_qr_multi_chunk")), st)
			return
		}
		if total != 0 && total != tot {
			chunks = make(map[int][]byte)
		}
		total = tot
		chunks[part] = []byte(text)

		if len(chunks) < total {
			dialog.NewInformation(i18n.T("android.read_qr"),
				fmt.Sprintf(i18n.T("android.qr_multi_progress"), len(chunks), total), st.Win).Show()
			scanNext()
			return
		}
		ordered := make([][]byte, 0, total)
		for i := range total {
			ordered = append(ordered, chunks[i])
		}
		reassembled, err := keystore.AssembleQRMulti(ordered)
		if err != nil {
			ShowCopyableError(err, st)
			return
		}
		onURI(string(reassembled))
	}

	scanNext = func() {
		var d dialog.Dialog

		fileBtn := widget.NewButton(wb(st.Win, i18n.T("android.read_qr_source_file")), func() {
			d.Hide()
			readQrFromFile(st, handleDecoded)
		})
		cameraBtn := widget.NewButton(wb(st.Win, i18n.T("android.read_qr_source_camera")), func() {
			d.Hide()
			readQrFromCamera(st, onURI)
		})

		content := container.NewVBox(hug(fileBtn), hug(cameraBtn))
		d = dialog.NewCustom(i18n.T("android.read_qr"), i18n.T("android.cancel"), content, st.Win)
		d.Show()
	}
	scanNext()
}

// readQrFromFile opens the native file picker and decodes the QR code from
// the chosen image, reading straight from the picker's reader (not
// reader.URI().Path()): on Android a URI chosen through the Storage Access
// Framework may be a content://, not a path os.Open can open;
// qrscan.DecodeQRImage works on any io.Reader.
func readQrFromFile(st *appstate.State, onURI func(uri string)) {
	fd := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			ShowCopyableError(err, st)
			return
		}
		if reader == nil {
			return // cancelled by the user
		}
		defer reader.Close()
		// Read once into memory (identity and backup are small) so it can be tried
		// both as a QR image and, if that fails, as raw text: an io.Reader can be
		// consumed only once, a []byte can be retried.
		data, readErr := io.ReadAll(reader)
		if readErr != nil {
			ShowCopyableError(readErr, st)
			return
		}
		text, decErr := qrscan.DecodeQRImage(bytes.NewReader(data))
		if decErr != nil {
			// Not a decodable QR image: try it as raw text (the whole URI on one line,
			// e.g. the .txt file written by "Save to file" on the Share page,
			// share.go), so a file with the URI written by Neutrino can be read back
			// here.
			trimmed := strings.TrimSpace(string(data))
			if trimmed == "" {
				ShowCopyableError(decErr, st)
				return
			}
			onURI(trimmed)
			return
		}
		onURI(text)
	}, st.Win)
	fd.Show()
}

// readQrFromCamera starts CameraQrActivity in continuous mode (Camera2 +
// zxing-core through JNI, camera.ScanContinuous, see
// cmd/androidapp/camera_java/) and recognizes by itself, frame by frame,
// which of three formats it is looking at:
//  1. a fountain code frame (qroptical, /cnt-show-qr;
//     qroptical.Receiver.AddFrameText silently drops any text outside the
//     protocol, so every frame can be fed to it): the scan stays open until
//     the Receiver has rebuilt the whole payload, from any number of frames
//     in any order;
//  2. a static multi-page chunk (NTR3, keystore.IsMultiQRChunk, same format
//     as backup/sync): the next pages are framed in the same session,
//     without reopening the dialog between pages (unlike the file branch,
//     where each chunk needs a new file);
//  3. a complete single-frame static QR code (the common case).
//
// onFrame runs on the camera thread, never the Fyne one (same constraint
// as startQRReceiveRaw, qroptical.go): no Fyne UI call in there, only state
// collected in `result`. onURI/ShowCopyableError always come from onDone,
// wrapped in fyne.Do.
func readQrFromCamera(st *appstate.State, onURI func(uri string)) {
	recv := qroptical.NewReceiver()
	chunks := make(map[int][]byte)
	total := 0
	var result string
	// lastFrames, as startQRReceiveRaw (qroptical.go) and the desktop
	// terminal (receiveAnimatedQR, cmd/main.go): the progress label is
	// updated only when a new distinct frame is read, not at every repeat.
	lastFrames := -1

	camera.ScanContinuous(i18n.T("android.qr_receive_scanning_label"), i18n.T("android.qr_scan_done"), func(text string) bool {
		recv.AddFrameText(text)
		if recv.Started() {
			if known, fountainTotal := recv.Progress(); fountainTotal > 0 && recv.Frames() != lastFrames {
				lastFrames = recv.Frames()
				camera.UpdateLabel(fmt.Sprintf(i18n.T("android.qr_receive_progress"), lastFrames, known, fountainTotal))
			}
			if !recv.Done() {
				return false
			}
			result = string(recv.Bytes())
			return true
		}
		if keystore.IsMultiQRChunk([]byte(text)) {
			part, tot, ok := keystore.QRMultiPartTotal([]byte(text))
			if !ok || tot <= 0 {
				return false
			}
			if total != 0 && total != tot {
				chunks = make(map[int][]byte)
			}
			total = tot
			chunks[part] = []byte(text)
			if len(chunks) < total {
				return false
			}
			ordered := make([][]byte, 0, total)
			for i := range total {
				ordered = append(ordered, chunks[i])
			}
			reassembled, err := keystore.AssembleQRMulti(ordered)
			if err != nil {
				return false
			}
			result = string(reassembled)
			return true
		}
		result = text
		return true
	}, func(err error) {
		fyne.Do(func() {
			if errors.Is(err, camera.ErrCancelled) {
				return // cancelled by the user, silent as in readQrFromFile
			}
			if err != nil {
				ShowCopyableError(err, st)
				return
			}
			if result == "" {
				return
			}
			onURI(result)
		})
	})
}
