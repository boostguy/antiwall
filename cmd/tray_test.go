//go:build windows || darwin

package main

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"os"
	"testing"
)

func TestTrayIconsAndURLValidation(t *testing.T) {
	pngSig := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}

	// Validate macOS monochrome template PNG icon file (transparent background).
	pngBytes, err := os.ReadFile("tray_icon.png")
	if err != nil {
		t.Fatalf("read tray_icon.png: %v", err)
	}
	if !bytes.HasPrefix(pngBytes, pngSig) {
		t.Fatalf("tray_icon.png missing PNG signature")
	}
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("decode tray_icon.png: %v", err)
	}
	b := img.Bounds()
	if b.Dx() < 32 || b.Dy() < 32 {
		t.Fatalf("tray_icon.png too small: %dx%d", b.Dx(), b.Dy())
	}
	_, _, _, cornerAlpha := img.At(b.Min.X, b.Min.Y).RGBA()
	if cornerAlpha != 0 {
		t.Fatalf("tray_icon.png corner pixel alpha = %d, want 0 (transparent template icon)", cornerAlpha)
	}

	// Validate Windows ICO container (header + directory + embedded PNG payloads).
	icoBytes, err := os.ReadFile("tray_icon.ico")
	if err != nil {
		t.Fatalf("read tray_icon.ico: %v", err)
	}
	if len(icoBytes) < 22 {
		t.Fatalf("tray_icon.ico too short: %d", len(icoBytes))
	}
	reserved := binary.LittleEndian.Uint16(icoBytes[0:2])
	typ := binary.LittleEndian.Uint16(icoBytes[2:4])
	count := int(binary.LittleEndian.Uint16(icoBytes[4:6]))
	if reserved != 0 || typ != 1 || count < 1 {
		t.Fatalf("invalid ICO header: reserved=%d type=%d count=%d", reserved, typ, count)
	}
	for i := 0; i < count; i++ {
		off := 6 + i*16
		size := int(binary.LittleEndian.Uint32(icoBytes[off+8 : off+12]))
		imgOff := int(binary.LittleEndian.Uint32(icoBytes[off+12 : off+16]))
		if imgOff+size > len(icoBytes) || size < len(pngSig) {
			t.Fatalf("ICO entry %d out of bounds (off=%d size=%d total=%d)", i, imgOff, size, len(icoBytes))
		}
		if !bytes.HasPrefix(icoBytes[imgOff:imgOff+size], pngSig) {
			t.Fatalf("ICO entry %d payload is not PNG", i)
		}
	}

	// Validate embedded icon bytes returned for the current OS.
	if len(trayIconBytes()) == 0 {
		t.Fatalf("trayIconBytes() returned empty slice")
	}

	if !isAllowedBrowserURL("http://127.0.0.1:1080/") || !isAllowedBrowserURL("https://example.com/") {
		t.Fatalf("expected http/https URLs to be allowed")
	}
	if isAllowedBrowserURL("cmd.exe") || isAllowedBrowserURL("file:///etc/passwd") {
		t.Fatalf("non-http URL should be rejected")
	}
}
