package pki

import (
	"crypto/x509"
	"errors"
	"image"
	"image/color"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func TestEnrollRejectsNilEnrollmentOrPIN(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	if _, err := p.Enroll(t.Context(), nil, nil); err == nil {
		t.Fatal("Enroll accepted nil *Enrollment")
	}
	if _, err := p.Enroll(t.Context(), nil, &Enrollment{Cardholder: testHolder(t)}); err == nil {
		t.Fatal("Enroll accepted nil Enrollment.PIN")
	}
}

func TestOCSPNonPositiveSerialAndResponderExpiry(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	issuing := authority(t, p, p.config.IssuingCA)
	respName := p.config.OCSPResponders[p.config.IssuingCA]
	respAuth := authority(t, p, respName)
	base := server(t, p)

	// Non-positive serial (0) must yield a signed Unknown response, not InternalError.
	zeroReq, err := ocsp.CreateRequest(&x509.Certificate{SerialNumber: big.NewInt(0)}, issuing.Certificate, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ocsp.ParseResponse(askOCSP(t, base, zeroReq), issuing.Certificate)
	if err != nil {
		t.Fatalf("ParseResponse for serial 0: %v", err)
	}
	if parsed.Status != ocsp.Unknown {
		t.Errorf("status for serial 0 = %v, want Unknown", parsed.Status)
	}

	// Near responder expiry, NextUpdate must be clamped to responder NotAfter.
	nearExpiry := respAuth.Certificate.NotAfter.Add(-2 * time.Hour).UTC()
	p.Now = func() time.Time { return nearExpiry }
	parsed, err = ocsp.ParseResponse(askOCSP(t, base, zeroReq), issuing.Certificate)
	if err != nil {
		t.Fatalf("ParseResponse near expiry: %v", err)
	}
	if parsed.NextUpdate.After(respAuth.Certificate.NotAfter) {
		t.Errorf("NextUpdate %v exceeds responder NotAfter %v", parsed.NextUpdate, respAuth.Certificate.NotAfter)
	}

	// Once responder certificate has expired, refuse to sign with TryLater.
	afterExpiry := respAuth.Certificate.NotAfter.Add(time.Minute).UTC()
	p.Now = func() time.Time { return afterExpiry }
	_, err = ocsp.ParseResponse(askOCSP(t, base, zeroReq), issuing.Certificate)
	var respErr ocsp.ResponseError
	if !errors.As(err, &respErr) || respErr.Status != ocsp.TryLater {
		t.Fatalf("expired responder returned err = %v, want ocsp.ResponseError{Status: TryLater}", err)
	}
}

func TestFitPreservesGrayscale(t *testing.T) {
	src := image.NewGray(image.Rect(0, 0, 1000, 800))
	for y := range 800 {
		for x := range 1000 {
			src.SetGray(x, y, color.Gray{Y: 128})
		}
	}
	scaled := fit(src, facialMaxWidth, facialMaxHeight)
	if scaled.ColorModel() != color.GrayModel {
		t.Fatalf("fit returned color model %T, want color.GrayModel", scaled.ColorModel())
	}
	if _, ok := scaled.(*image.Gray); !ok {
		t.Fatalf("fit returned %T, want *image.Gray", scaled)
	}
	if got := scaled.At(0, 0).(color.Gray).Y; got != 128 {
		t.Errorf("scaled pixel luminance = %d, want 128", got)
	}
}

func TestConfigValidateDeterministicOrder(t *testing.T) {
	c := DefaultConfig(ProfilePIVI, "Example")
	c.Policies = Policies{}
	first := c.Validate().Error()
	for range 20 {
		if got := c.Validate().Error(); got != first {
			t.Fatalf("non-deterministic Config.Validate error:\nfirst: %q\ngot:   %q", first, got)
		}
	}
	if !strings.Contains(first, "no authentication policy\nno card_auth policy\nno hardware policy\nno content_signing policy") {
		t.Errorf("unexpected policy error ordering: %q", first)
	}
}

func TestPKIConcurrentReadsAndConfig(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 10 {
				cfg := p.Config()
				if cfg.Organization == "" {
					t.Error("empty organization")
				}
				if _, err := p.Records(); err != nil {
					t.Errorf("Records: %v", err)
				}
				if _, err := p.Authorities(); err != nil {
					t.Errorf("Authorities: %v", err)
				}
			}
		})
	}
	wg.Wait()
}
