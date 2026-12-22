package mimeproc

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/color/palette"
	"image/gif"
	"image/png"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// pngChunk encodes one PNG chunk with its CRC.
func pngChunk(typ string, data []byte) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, uint32(len(data)))
	b.WriteString(typ)
	b.Write(data)
	binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte(typ), data...)))
	return b.Bytes()
}

// hugePNG declares a w x h, 16-bit RGBA picture in a few hundred bytes (the
// pixel data is a short stream: a full decode allocates the whole image
// before it finds out).
func hugePNG(w, h uint32) []byte {
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr, w)
	binary.BigEndian.PutUint32(ihdr[4:], h)
	ihdr[8], ihdr[9] = 16, 6 // bit depth, RGBA
	b := []byte("\x89PNG\r\n\x1a\n")
	b = append(b, pngChunk("IHDR", ihdr)...)
	b = append(b, pngChunk("IDAT", []byte{0x78, 0x9c, 0x63, 0x60, 0, 0, 0, 2, 0, 1})...)
	return append(b, pngChunk("IEND", nil)...)
}

func inlinePart(ct string, body []byte) []byte {
	return crlf("Content-Type: multipart/related; boundary=\"R\"\n\n--R\nContent-Type: text/html\n\n<img src=\"cid:x\">\n" +
		"--R\nContent-Type: " + ct + "\nContent-ID: <x>\nContent-Transfer-Encoding: base64\n\n" +
		base64.StdEncoding.EncodeToString(body) + "\n--R--\n")
}

// M3: keepInlineImage decoded every inline picture of up to 40 megapixels
// in full, so a few hundred bytes declaring a 6400x6400 16-bit PNG made the
// gateway allocate hundreds of MiB. Pictures are now validated by their
// structure without decoding, within 16 megapixels.
func TestInlineImageNotDecoded(t *testing.T) {
	measure := func(raw []byte) (*Result, uint64, time.Duration) {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		res, _ := rewrite(t, raw, Options{KeepInlineImages: true})
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		return res, after.TotalAlloc - before.TotalAlloc, took
	}
	// Over the pixel limit: extracted like any attachment, cheaply.
	res, alloc, took := measure(inlinePart("image/png", hugePNG(6400, 6400)))
	if len(res.Attachments) != 1 {
		t.Errorf("6400x6400 PNG kept inline: %v", names(res))
	}
	if alloc > 8<<20 || took > 2*time.Second {
		t.Errorf("6400x6400 PNG: allocated %d KiB in %v", alloc>>10, took)
	}
	// Within the limit, structurally complete: kept without a decode (a
	// full decode would allocate 4000*4000*8 bytes and fail on the short
	// pixel stream).
	res, alloc, _ = measure(inlinePart("image/png", hugePNG(4000, 4000)))
	if len(res.Attachments) != 0 {
		t.Errorf("4000x4000 PNG extracted: %v", names(res))
	}
	if alloc > 8<<20 {
		t.Errorf("4000x4000 PNG: allocated %d KiB (decoded?)", alloc>>10)
	}
	// Structure errors are extracted.
	good := hugePNG(16, 16)
	badCRC := append([]byte{}, good...)
	badCRC[len(badCRC)-20] ^= 1
	for name, b := range map[string][]byte{
		"bad crc":        badCRC,
		"no IEND":        good[:len(good)-12],
		"data after end": append(append([]byte{}, good...), []byte("<script>alert(1)</script>")...),
	} {
		if res, _ := rewrite(t, inlinePart("image/png", b), Options{KeepInlineImages: true}); len(res.Attachments) != 1 {
			t.Errorf("%s: kept inline", name)
		}
	}
}

// Real inline pictures are kept: progressive and CMYK JPEGs, animated GIFs,
// PNGs with text chunks, BMP and WebP headers that fit.
func TestInlineImageRealPicturesKept(t *testing.T) {
	read := func(n string) []byte {
		b, err := os.ReadFile("testdata/" + n)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	img := image.NewRGBA(image.Rect(0, 0, 20, 10))
	for i := range img.Pix {
		img.Pix[i] = byte(i * 7)
	}
	var pngBuf bytes.Buffer
	png.Encode(&pngBuf, img)
	p := pngBuf.Bytes()
	// tEXt and iTXt chunks right after IHDR.
	ihdrEnd := 8 + 25
	withText := append(append(append([]byte{}, p[:ihdrEnd]...),
		append(pngChunk("tEXt", []byte("Software\x00secmail test")), pngChunk("iTXt", []byte("Comment\x00\x00\x00\x00\x00설명"))...)...), p[ihdrEnd:]...)
	anim := &gif.GIF{LoopCount: 0}
	for i := 0; i < 3; i++ {
		fr := image.NewPaletted(image.Rect(0, 0, 8, 8), palette.Plan9)
		fr.Set(i, i, color.RGBA{255, 0, 0, 255})
		anim.Image = append(anim.Image, fr)
		anim.Delay = append(anim.Delay, 10)
	}
	var gifBuf bytes.Buffer
	if err := gif.EncodeAll(&gifBuf, anim); err != nil {
		t.Fatal(err)
	}
	gifData, _ := base64.StdEncoding.DecodeString(gifB64)
	jpegTrailer := append(read("inline-progressive.jpg"), []byte("trailing camera data")...)
	for name, c := range map[string]struct {
		ct   string
		data []byte
	}{
		"progressive jpeg":  {"image/jpeg", read("inline-progressive.jpg")},
		"cmyk jpeg":         {"image/jpeg", read("inline-cmyk.jpg")},
		"jpeg with trailer": {"image/jpeg", jpegTrailer},
		"animated gif":      {"image/gif", gifBuf.Bytes()},
		"small gif":         {"image/gif", gifData},
		"png with text":     {"image/png", withText},
		"plain png":         {"image/png", p},
	} {
		if !validImage(c.data, rasterFormat[c.ct]) {
			t.Errorf("%s: not valid", name)
			continue
		}
		if res, _ := rewrite(t, inlinePart(c.ct, c.data), Options{KeepInlineImages: true}); len(res.Attachments) != 0 {
			t.Errorf("%s: extracted, want kept", name)
		}
	}
	// Truncated pictures are not.
	for name, c := range map[string]struct {
		ct   string
		data []byte
	}{
		"truncated jpeg": {"image/jpeg", read("inline-progressive.jpg")[:300]},
		"truncated gif":  {"image/gif", gifBuf.Bytes()[:gifBuf.Len()-5]},
		"gif then text":  {"image/gif", append(append([]byte{}, gifData...), []byte("//alert(1)")...)},
	} {
		if validImage(c.data, rasterFormat[c.ct]) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The bytes validated per message are bounded: past the allowance inline
// pictures are extracted.
func TestInlineImageMessageBudget(t *testing.T) {
	var b strings.Builder
	b.WriteString("Content-Type: multipart/related; boundary=\"R\"\n\n--R\nContent-Type: text/html\n\n<img src=\"cid:x\">\n")
	big := hugePNG(16, 16)
	big = append(big[:len(big)-12], append(pngChunk("zTXt", make([]byte, 6<<20)), pngChunk("IEND", nil)...)...)
	if !validImage(big, "png") {
		t.Fatal("padded PNG not valid")
	}
	enc := base64.StdEncoding.EncodeToString(big)
	for i := 0; i < 8; i++ {
		b.WriteString("--R\nContent-Type: image/png\nContent-ID: <x" + string(rune('0'+i)) + ">\nContent-Transfer-Encoding: base64\n\n" + enc + "\n")
	}
	b.WriteString("--R--\n")
	res, _ := rewrite(t, crlf(b.String()), Options{KeepInlineImages: true})
	if n := len(res.Attachments); n < 2 || n > 4 {
		t.Fatalf("8 x 6 MiB inline pictures: %d extracted, want those past the 32 MiB allowance", n)
	}
}

// An inline picture with a uuencode transfer encoding is validated as the
// file DecodeBody returns, its first block: a body with any other file in
// it is extracted like any attachment, so that file is quarantined too.
func TestInlineImageUUTransferExtraBlocks(t *testing.T) {
	var buf bytes.Buffer
	png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 4, 4)))
	pic := uuencode("pic.png", buf.Bytes())
	raw := func(body string) []byte {
		return crlf("From: a@b.c\nContent-Type: multipart/related; boundary=\"R\"\n\n--R\nContent-Type: text/html\n\n<img src=\"cid:x\">\n" +
			"--R\nContent-Type: image/png\nContent-ID: <x>\nContent-Transfer-Encoding: x-uuencode\n\n" + body + "--R--\n")
	}
	if res, _ := rewrite(t, raw(pic), Options{KeepInlineImages: true}); len(res.Attachments) != 0 {
		t.Fatalf("single-block picture extracted: %v", names(res))
	}
	for what, body := range map[string]string{
		"after":  pic + uuencode("evil.exe", testExe),
		"before": "begin 644 empty\n`\nend\n" + pic + uuencode("evil.exe", testExe),
	} {
		res, out := rewrite(t, raw(body), Options{KeepInlineImages: true})
		if attachmentWith(res, testExe) == nil || attachmentWith(res, buf.Bytes()) == nil {
			t.Errorf("%s: %v\n%s", what, names(res), out)
		}
		if strings.Contains(out, "Content-ID: <x>") {
			t.Errorf("%s: picture kept:\n%s", what, out)
		}
	}
}
