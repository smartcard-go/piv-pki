package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"math"
	"time"

	"github.com/smartcard-go/jpeg2000"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

// The containers' sizes, SP 800-73-5 part 1 Appendix A: what a card holds
// of each, its tags included. A card may hold less: a YubiKey holds 3,052
// bytes of any object.
const (
	facialImageMax  = 12704 // Cardholder Facial Image
	fingerprintsMax = 4006  // Cardholder Fingerprints
)

// facialImageLeast is the smallest budget a facial image is tried in, and
// facialLeastWidth the narrowest it is made: less, and a face is no longer
// one.
const (
	facialImageLeast = 1500
	facialLeastWidth = 160
)

// errTooLarge is an object the card has no room for.
var errTooLarge = errors.New("pki: the card has no room for it")

// A card's facial image is at most 480 by 640 pixels: larger photographs are
// scaled down to it, and compressed until the object fits its container.
// SP 800-76-2 has the face at least 420 pixels wide.
const (
	facialMaxWidth  = 480
	facialMaxHeight = 640
	facialMinWidth  = 420
)

// What the CBEFF header of SP 800-76-2 table 14 says of a record the PKI
// makes: how processed its data is (CBEFF 5.2.1.7, in the top three bits),
// that no quality score was measured, and who made it.
const (
	dataTypeRaw          = 0x20
	dataTypeProcessed    = 0x80
	qualityNotSupported  = -2
	biometricCreator     = "piv-pki"
	imageTypeFullFrontal = 1 // INCITS 385 5.7.1
	colorSpaceRGB24      = 1 // INCITS 385 5.7.4
	colorSpaceGray8      = 3
	sourceDigitalStill   = 2 // INCITS 385 5.7.5: a digital still-image camera
)

// FacialImageInfo is how a facial image went on the card.
type FacialImageInfo struct {
	Format        FacialFormat
	Width, Height int // in pixels
	Quality       int // the encoder's quality, 1 to 100
	Bytes         int // the object, of the container's facialImageMax
}

// facialImage is the Cardholder Facial Image of img for the card of chuid,
// signed with the content signing key, in format, taking at most budget
// bytes: img scaled down to 480 by 640 at most, at the best quality that
// fits; where even the least quality does not, scaled down further, to
// facialLeastWidth at the least.
func facialImage(img image.Image, format FacialFormat, budget int, chuid *piv.CHUID, cert *x509.Certificate, key crypto.Signer, h crypto.Hash, now time.Time) (piv.FacialImage, FacialImageInfo, error) {
	encode, dataType, err := facialEncoder(format)
	if err != nil {
		return piv.FacialImage{}, FacialImageInfo{Format: format}, err
	}
	w, hh := facialMaxWidth, facialMaxHeight
	for {
		scaled := fit(img, w, hh)
		f, info, smallest, err := bestQuality(scaled, format, encode, dataType, budget, chuid, cert, key, h, now)
		if err != nil || info.Quality > 0 {
			return f, info, err
		}
		// Even the least quality takes smallest bytes: as many fewer pixels
		// as the budget is short of it, give or take.
		scale := math.Sqrt(float64(budget)/float64(smallest)) * 0.95
		nw := int(float64(info.Width) * scale)
		if nw < facialLeastWidth {
			return piv.FacialImage{}, info, fmt.Errorf("%w: the facial image takes %d bytes at %dx%d and the least quality, and the card holds %d",
				errTooLarge, smallest, info.Width, info.Height, budget)
		}
		w, hh = nw, int(float64(info.Height)*scale)
	}
}

// bestQuality is img, which fits a card's facial image already, at the best
// quality whose signed object takes at most budget bytes, by bisection, as
// the object's size falls with the quality; or, where none does, a zero
// Quality and what the least quality takes.
func bestQuality(img image.Image, format FacialFormat, encode func(io.Writer, image.Image, int) error, dataType byte, budget int,
	chuid *piv.CHUID, cert *x509.Certificate, key crypto.Signer, h crypto.Hash, now time.Time,
) (best piv.FacialImage, info FacialImageInfo, smallest int, err error) {
	b := img.Bounds()
	info = FacialImageInfo{Format: format, Width: b.Dx(), Height: b.Dy()}
	space := byte(colorSpaceRGB24)
	if img.ColorModel() == color.GrayModel || img.ColorModel() == color.Gray16Model {
		space = colorSpaceGray8
	}
	try := func(quality int) (piv.FacialImage, int, error) {
		var encoded bytes.Buffer
		if err := encode(&encoded, img, quality); err != nil {
			return piv.FacialImage{}, 0, err
		}
		data, err := (&biometric.Facial{Images: []biometric.FacialImage{{
			ImageType:  imageTypeFullFrontal,
			DataType:   dataType,
			Width:      uint16(info.Width),  //nolint:gosec // at most 480
			Height:     uint16(info.Height), //nolint:gosec // at most 640
			ColorSpace: space,
			SourceType: sourceDigitalStill,
			Image:      encoded.Bytes(),
		}}}).MarshalBinary()
		if err != nil {
			return piv.FacialImage{}, 0, err
		}
		obj, err := signedBiometric(data, biometric.TypeFacial, biometric.FormatFacial, dataTypeRaw, chuid, cert, key, h, now)
		if err != nil {
			return piv.FacialImage{}, 0, err
		}
		f := piv.FacialImage{Record: obj}
		v, err := f.MarshalBinary()
		return f, len(v), err
	}
	lo, hi := 1, 100
	for lo <= hi {
		q := (lo + hi) / 2
		f, size, err := try(q)
		if err != nil {
			return piv.FacialImage{}, info, 0, fmt.Errorf("pki: the facial image: %w", err)
		}
		if size <= budget {
			best, info.Quality, info.Bytes = f, q, size
			lo = q + 1
		} else {
			if q == 1 {
				smallest = size
			}
			hi = q - 1
		}
	}
	return best, info, smallest, nil
}

// facialEncoder encodes a facial image in format, at a quality of 1 to 100,
// and is the INCITS 385 image data type that says so.
func facialEncoder(format FacialFormat) (encode func(io.Writer, image.Image, int) error, dataType byte, err error) {
	switch format {
	case FacialJPEG2000:
		return func(w io.Writer, img image.Image, q int) error {
			return jpeg2000.Encode(w, img, &jpeg2000.Options{Quality: q})
		}, biometric.ImageJPEG2000, nil
	case FacialJPEG:
		return func(w io.Writer, img image.Image, q int) error {
			return jpeg.Encode(w, img, &jpeg.Options{Quality: q})
		}, biometric.ImageJPEG, nil
	}
	return nil, 0, fmt.Errorf("pki: a facial image stored as %v: a card holds JPEG 2000 or JPEG", format)
}

// fingerprints is the Cardholder Fingerprints of minutiae, an INCITS 378
// record, for the card of chuid, signed with the content signing key.
func fingerprints(minutiae []byte, chuid *piv.CHUID, cert *x509.Certificate, key crypto.Signer, h crypto.Hash, now time.Time) (piv.Fingerprints, error) {
	if _, err := biometric.ParseMinutiae(minutiae); err != nil {
		return piv.Fingerprints{}, fmt.Errorf("pki: the fingerprints are no INCITS 378 record: %w", err)
	}
	obj, err := signedBiometric(minutiae, biometric.TypeFingerprint, biometric.FormatMinutiae, dataTypeProcessed, chuid, cert, key, h, now)
	if err != nil {
		return piv.Fingerprints{}, err
	}
	f := piv.Fingerprints{Record: obj}
	v, err := f.MarshalBinary()
	if err != nil {
		return piv.Fingerprints{}, err
	}
	if len(v) > fingerprintsMax {
		return piv.Fingerprints{}, fmt.Errorf("pki: the fingerprints take %d bytes, and the card holds %d", len(v), fingerprintsMax)
	}
	return f, nil
}

// signedBiometric is data, a biometric data block of format, in a CBEFF
// record of SP 800-76-2, valid until the card expires and signed with the
// content signing key: piv.SignBiometric binds it to the card's FASC-N and
// Card UUID, and settles the signature block's length, which the header it
// signs holds.
func signedBiometric(data []byte, typ biometric.Type, format uint16, dataType byte, chuid *piv.CHUID, cert *x509.Certificate, key crypto.Signer, h crypto.Hash, now time.Time) ([]byte, error) {
	r := &biometric.Record{
		Header: biometric.Header{
			SecurityOptions: biometric.SecuritySigned,
			FormatOwner:     biometric.OwnerINCITS,
			FormatType:      format,
			Created:         now.UTC(),
			ValidFrom:       now.UTC(),
			ValidUntil:      chuid.Expiry,
			Type:            typ,
			DataType:        dataType,
			Quality:         qualityNotSupported,
			Creator:         biometricCreator,
		},
		Data: data,
	}
	if err := piv.SignBiometric(r, *chuid, cert, key, h); err != nil {
		return nil, err
	}
	return r.MarshalBinary()
}

// fit is img scaled down, by the mean of each pixel's area, to fit maxW by
// maxH, keeping its proportions; img where it fits already. It never scales
// up: that would add pixels, not detail.
func fit(img image.Image, maxW, maxH int) image.Image {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= maxW && h <= maxH {
		return img
	}
	scale := min(float64(maxW)/float64(w), float64(maxH)/float64(h))
	nw, nh := max(1, int(float64(w)*scale)), max(1, int(float64(h)*scale))
	if img.ColorModel() == color.GrayModel || img.ColorModel() == color.Gray16Model {
		dst := image.NewGray(image.Rect(0, 0, nw, nh))
		for y := range nh {
			y0, y1 := b.Min.Y+y*h/nh, b.Min.Y+(y+1)*h/nh
			for x := range nw {
				x0, x1 := b.Min.X+x*w/nw, b.Min.X+(x+1)*w/nw
				var sum, n uint64
				for sy := y0; sy < max(y1, y0+1); sy++ {
					for sx := x0; sx < max(x1, x0+1); sx++ {
						cy, _, _, _ := img.At(sx, sy).RGBA()
						sum, n = sum+uint64(cy), n+1
					}
				}
				dst.SetGray(x, y, color.Gray{Y: uint8((sum / n) >> 8)}) //nolint:gosec // mean of 16-bit values shifted to 8-bit
			}
		}
		return dst
	}
	dst := image.NewNRGBA(image.Rect(0, 0, nw, nh))
	for y := range nh {
		y0, y1 := b.Min.Y+y*h/nh, b.Min.Y+(y+1)*h/nh
		for x := range nw {
			x0, x1 := b.Min.X+x*w/nw, b.Min.X+(x+1)*w/nw
			var r, g, bl, a, n uint64
			for sy := y0; sy < max(y1, y0+1); sy++ {
				for sx := x0; sx < max(x1, x0+1); sx++ {
					cr, cg, cb, ca := img.At(sx, sy).RGBA()
					r, g, bl, a, n = r+uint64(cr), g+uint64(cg), bl+uint64(cb), a+uint64(ca), n+1
				}
			}
			// RGBA is alpha-premultiplied, as is the mean of it.
			dst.Set(x, y, color.RGBA64{R: uint16(r / n), G: uint16(g / n), B: uint16(bl / n), A: uint16(a / n)}) //nolint:gosec // means of 16-bit values
		}
	}
	return dst
}

// hashFor is the hash a key signs with: SHA-384 for P-384, as SP 800-78-5
// pairs them, and SHA-256 otherwise.
func hashFor(cert *x509.Certificate) crypto.Hash {
	if k, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P384() {
		return crypto.SHA384
	}
	return crypto.SHA256
}

// SyntheticFingerprints is a fingerprint minutiae record in the profile of
// SP 800-76-2 table 6 whose minutiae are made up: two index fingers, right
// then left, scanned at 500 ppi as live plain impressions. It is for test
// cards, which have fingerprints as every PIV card does, but no finger: it
// matches no one's.
func SyntheticFingerprints() ([]byte, error) {
	const size, perCM = 500, 197 // 500 by 500 pixels at 500 ppi
	view := func(position byte) biometric.FingerView {
		v := biometric.FingerView{Position: position, Impression: 0, Quality: 80}
		for range 40 {
			var b [7]byte
			_, _ = rand.Read(b[:])
			typ := biometric.MinutiaRidgeEnding
			if b[0]&1 == 1 {
				typ = biometric.MinutiaBifurcation
			}
			v.Minutiae = append(v.Minutiae, biometric.Minutia{
				Type:    typ,
				X:       50 + binary.BigEndian.Uint16(b[1:3])%(size-100),
				Y:       50 + binary.BigEndian.Uint16(b[3:5])%(size-100),
				Angle:   binary.BigEndian.Uint16(b[5:7]) % 180 * 2,
				Quality: 60 + b[0]%40,
			})
		}
		return v
	}
	return (&biometric.Minutiae{
		Width: size, Height: size, ResolutionX: perCM, ResolutionY: perCM,
		Views: []biometric.FingerView{view(fingerRightIndex), view(fingerLeftIndex)},
	}).MarshalBinary()
}

// The finger positions of SP 800-76-2 table 8 column A that a card's two
// fingerprints are of by default.
const (
	fingerRightIndex = 2
	fingerLeftIndex  = 7
)
