package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
)

type jwsMessage struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type jwsHeader struct {
	Alg   string          `json:"alg"`
	Nonce string          `json:"nonce"`
	URL   string          `json:"url"`
	JWK   json.RawMessage `json:"jwk,omitempty"`
	KID   string          `json:"kid,omitempty"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

func parseJWK(raw json.RawMessage) (crypto.PublicKey, string, error) {
	var k jwkKey
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, "", fmt.Errorf("invalid JWK: %w", err)
	}
	pub, canonical, err := decodeJWK(&k)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256([]byte(canonical))
	return pub, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func decodeJWK(k *jwkKey) (crypto.PublicKey, string, error) {
	switch k.Kty {
	case "EC":
		curve, curveBytes, err := ecCurve(k.Crv)
		if err != nil {
			return nil, "", err
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xb) > curveBytes {
			return nil, "", errors.New("invalid EC JWK x")
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil || len(yb) > curveBytes {
			return nil, "", errors.New("invalid EC JWK y")
		}
		uncompressed := make([]byte, 1+2*curveBytes)
		uncompressed[0] = 0x04
		copy(uncompressed[1+curveBytes-len(xb):1+curveBytes], xb)
		copy(uncompressed[1+2*curveBytes-len(yb):], yb)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return nil, "", fmt.Errorf("invalid EC JWK point: %w", err)
		}
		canon := fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, k.Crv, k.X, k.Y)
		return pub, canon, nil
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, "", errors.New("invalid RSA JWK n")
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, "", errors.New("invalid RSA JWK e")
		}
		eVal := int(new(big.Int).SetBytes(eb).Int64())
		if eVal < 3 {
			return nil, "", errors.New("invalid RSA JWK exponent")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: eVal}
		canon := fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, k.E, k.N)
		return pub, canon, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, "", fmt.Errorf("unsupported OKP curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, "", errors.New("invalid Ed25519 JWK x")
		}
		canon := fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, k.X)
		return ed25519.PublicKey(xb), canon, nil
	default:
		return nil, "", fmt.Errorf("unsupported JWK kty %q", k.Kty)
	}
}

func ecCurve(name string) (elliptic.Curve, int, error) {
	switch name {
	case "P-256":
		return elliptic.P256(), 32, nil
	case "P-384":
		return elliptic.P384(), 48, nil
	case "P-521":
		return elliptic.P521(), 66, nil
	default:
		return nil, 0, fmt.Errorf("unsupported EC curve %q", name)
	}
}

func verifyJWSSignature(alg, protectedB64, payloadB64, sigB64 string, pub crypto.PublicKey) error {
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return errors.New("invalid base64url signature")
	}
	signingInput := []byte(protectedB64 + "." + payloadB64)

	switch alg {
	case "ES256", "ES384", "ES512":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("JWS alg/key mismatch")
		}
		h, keyBytes := ecAlgParams(alg)
		if len(sig) != 2*keyBytes {
			return errors.New("invalid ECDSA JWS signature length")
		}
		h.Write(signingInput)
		r := new(big.Int).SetBytes(sig[:keyBytes])
		s := new(big.Int).SetBytes(sig[keyBytes:])
		if !ecdsa.Verify(ecPub, h.Sum(nil), r, s) {
			return errors.New("invalid ECDSA JWS signature")
		}
		return nil
	case "RS256":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("JWS alg/key mismatch")
		}
		sum := sha256.Sum256(signingInput)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, sum[:], sig); err != nil {
			return errors.New("invalid RSA JWS signature")
		}
		return nil
	case "EdDSA":
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("JWS alg/key mismatch")
		}
		if !ed25519.Verify(edPub, signingInput, sig) {
			return errors.New("invalid EdDSA JWS signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported JWS algorithm %q", alg)
	}
}

func ecAlgParams(alg string) (h hash.Hash, keyBytes int) {
	switch alg {
	case "ES384":
		return sha512.New384(), 48
	case "ES512":
		return sha512.New(), 66
	default:
		return sha256.New(), 32
	}
}

// verifyEAB verifies an RFC 8555 §7.3.4 External Account Binding JWS (HS256)
// over the account JWK and returns the validated kid.
func verifyEAB(ctx context.Context, raw json.RawMessage, expectedURL string, accountJWK json.RawMessage, lookupSecret func(ctx context.Context, kid string) ([]byte, error)) (string, error) {
	var msg jwsMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return "", errors.New("invalid externalAccountBinding JWS")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(msg.Protected)
	if err != nil {
		return "", errors.New("invalid EAB protected header")
	}
	var hdr jwsHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return "", errors.New("invalid EAB protected JSON")
	}
	if hdr.Alg != "HS256" || hdr.KID == "" {
		return "", errors.New("EAB must use HS256 with a kid")
	}
	if hdr.URL != expectedURL {
		return "", errors.New("EAB protected url mismatch")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(msg.Payload)
	if err != nil {
		return "", errors.New("invalid EAB payload")
	}
	_, wantThumb, err := parseJWK(accountJWK)
	if err != nil {
		return "", err
	}
	_, gotThumb, err := parseJWK(payloadBytes)
	if err != nil || gotThumb != wantThumb {
		return "", errors.New("EAB payload does not match account JWK")
	}
	secret, err := lookupSecret(ctx, hdr.KID)
	if err != nil {
		return "", err
	}
	sig, err := base64.RawURLEncoding.DecodeString(msg.Signature)
	if err != nil {
		return "", errors.New("invalid EAB signature encoding")
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(msg.Protected + "." + msg.Payload))
	if !hmac.Equal(mac.Sum(nil), sig) {
		return "", errors.New("invalid EAB HMAC signature")
	}
	return hdr.KID, nil
}
