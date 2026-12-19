package clientapp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/png"

	xdraw "golang.org/x/image/draw"
)

// icnsPNG is the largest picture an .icns holds as a PNG of size pixels
// across, for an app's icon shown at a small size. (From upstream's
// internal/desktopiso, which this fork doesn't carry.)
func icnsPNG(b []byte, size int) ([]byte, error) {
	img, err := largestPNG(b)
	if err != nil {
		return nil, err
	}
	if s := img.Bounds().Size(); s.X > size || s.Y > size {
		img = scaled(img, size)
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// largestPNG is the largest PNG picture an .icns holds.
func largestPNG(b []byte) (image.Image, error) {
	if len(b) < 8 || string(b[:4]) != "icns" {
		return nil, errors.New("not an icns file")
	}
	var best image.Image
	area := 0
	for i := 8; i+8 <= len(b); {
		n := int(binary.BigEndian.Uint32(b[i+4 : i+8]))
		if n < 8 || i+n > len(b) {
			break
		}
		data := b[i+8 : i+n]
		if bytes.HasPrefix(data, []byte("\x89PNG")) {
			if img, err := png.Decode(bytes.NewReader(data)); err == nil {
				if s := img.Bounds().Size(); s.X*s.Y > area {
					best, area = img, s.X*s.Y
				}
			}
		}
		i += n
	}
	if best == nil {
		return nil, errors.New("no PNG picture in the icns")
	}
	return best, nil
}

func scaled(src image.Image, size int) *image.NRGBA {
	dst := image.NewNRGBA(image.Rect(0, 0, size, size))
	xdraw.CatmullRom.Scale(dst, dst.Bounds(), src, src.Bounds(), xdraw.Over, nil)
	return dst
}
