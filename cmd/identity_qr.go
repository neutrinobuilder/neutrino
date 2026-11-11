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
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"image/png"

	"github.com/go-pdf/fpdf"
	qrcode "github.com/skip2/go-qrcode"

	"neutrino/internal/client/tui"
	"neutrino/internal/i18n"
	"neutrino/internal/keystore"
	"neutrino/internal/qrscan"
)

// identityQRFiles builds this identity's QR as in-memory files, for
// /cnt-show-qr's file choices. Nothing is written here: the TUI saves the
// result only into a folder the user picks. format is one of
// tui.ShowQRFormatPNG (one image per part), tui.ShowQRFormatPDF (a page
// with the plain URI, then one page per part) or tui.ShowQRFormatTXT
// (the plain URI). Suffix of each file is appended to the base name the
// user confirms.
func identityQRFiles(username string, pub ed25519.PublicKey, mlkemPub, mldsaPub []byte, format string) ([]tui.SavedFile, error) {
	content := identityQRContent(username, pub, mlkemPub, mldsaPub)
	if format == tui.ShowQRFormatTXT {
		return []tui.SavedFile{{Suffix: ".txt", Data: []byte(content)}}, nil
	}
	parts, err := identityQRPartImages(username, content)
	if err != nil {
		return nil, err
	}
	switch format {
	case tui.ShowQRFormatPNG:
		files := make([]tui.SavedFile, len(parts))
		for i, p := range parts {
			files[i] = tui.SavedFile{Suffix: fmt.Sprintf("-part%d.png", i+1), Data: p}
		}
		return files, nil
	case tui.ShowQRFormatPDF:
		pdf, err := identityQRPDF(username, content, parts)
		if err != nil {
			return nil, err
		}
		return []tui.SavedFile{{Suffix: ".pdf", Data: pdf}}, nil
	}
	return nil, errors.New(i18n.T("tui.err_show_qr_format", format))
}

// identityQRPartImages renders content as a multi-part QR, one PNG per
// part, each verified to decode back (qrscan.EncodeVerified) and drawn
// at an exact pixels-per-module size (qrscan.PixelsPerModule). The
// personal overlay (qrPersonalOverlay), when it applies to username,
// replaces the plain render of every part.
func identityQRPartImages(username, content string) ([][]byte, error) {
	chunks, err := keystore.ChunkBlob([]byte(content))
	if err != nil {
		return nil, fmt.Errorf(i18n.T("cli.err_multi_qr")+": %w", err)
	}
	parts := make([][]byte, 0, len(chunks))
	for i, chunk := range chunks {
		if qrPersonalOverlay != nil {
			if img, ok := qrPersonalOverlay(username, chunk, -qrscan.PixelsPerModule*2); ok {
				var buf bytes.Buffer
				if err := png.Encode(&buf, img); err != nil {
					return nil, errors.New(i18n.T("cli.err_qr_gen_n", i+1, err))
				}
				parts = append(parts, buf.Bytes())
				continue
			}
		}
		q, err := qrscan.EncodeVerified(string(chunk), qrcode.Medium)
		if err != nil {
			return nil, errors.New(i18n.T("cli.err_qr_gen_n", i+1, err))
		}
		data, err := q.PNG(qrscan.PixelsPerModule)
		if err != nil {
			return nil, errors.New(i18n.T("cli.err_qr_gen_n", i+1, err))
		}
		parts = append(parts, data)
	}
	return parts, nil
}

// identityQRPDF collects the identity into a single PDF: a first page
// with the plain nu:// URI as selectable/printable text, then one page
// per QR part image, built from the in-memory images, never from files.
func identityQRPDF(username, textContent string, parts [][]byte) ([]byte, error) {
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetAutoPageBreak(false, 0)
	pageW, _ := pdf.GetPageSize()
	const margin = 15.0
	const imgSize = 150.0 // mm, square
	const githubURL = "https://github.com/neutrinobuilder/neutrino"

	tr := pdf.UnicodeTranslatorFromDescriptor("")

	header := func() float64 {
		pdf.SetFont("Helvetica", "B", 26)
		pdf.SetXY(0, margin)
		pdf.CellFormat(pageW, 12, "Neutrino", "", 1, "C", false, 0, "")
		pdf.SetFont("Helvetica", "", 12)
		pdf.SetXY(0, margin+13)
		pdf.CellFormat(pageW, 7, githubURL, "", 1, "C", false, 0, "")
		return margin + 38
	}

	pdf.AddPage()
	y := header()
	pdf.SetFont("Helvetica", "B", 20)
	pdf.SetXY(0, y)
	pdf.CellFormat(pageW, 12, tr(username), "", 1, "C", false, 0, "")
	pdf.SetFont("Courier", "", 7)
	pdf.SetXY(margin, y+16)
	pdf.MultiCell(pageW-2*margin, 3.6, textContent, "", "L", false)

	x := (pageW - imgSize) / 2
	for i, part := range parts {
		name := fmt.Sprintf("part%d", i+1)
		pdf.RegisterImageOptionsReader(name, fpdf.ImageOptions{ImageType: "PNG"}, bytes.NewReader(part))
		pdf.AddPage()
		y := header()
		pdf.SetFont("Helvetica", "", 20)
		pdf.SetXY(0, y)
		pdf.CellFormat(pageW, 12, tr(fmt.Sprintf("%s - %d/%d", username, i+1, len(parts))), "", 1, "C", false, 0, "")
		pdf.ImageOptions(name, x, y+12, imgSize, imgSize, false, fpdf.ImageOptions{ImageType: "PNG"}, 0, "")
	}
	if pdf.Err() {
		return nil, pdf.Error()
	}
	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
