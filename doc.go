// Package pki implements a self-contained FIPS 201-3 / PIV-I public key
// infrastructure for personalizing and verifying PIV smart cards.
//
// # Directory Layout
//
// A [PKI] stores all state atomically inside a single directory:
//
//	pki.json                 PKI configuration ([Config])
//	ca/<name>/authority.json authority metadata, role, and CRL counter
//	ca/<name>/certificate.pem
//	ca/<name>/key.pem        PBES2-encrypted PKCS #8 private key
//	issued/<serial>.json     record and revocation status of every issued cert
//	enrolled/<Card UUID>.json resumable card enrollment journal ([Journal])
//	publish/                 public CRLs (.crl) and CMS cert bundles (.p7c)
//
// # Workflow
//
//   - [Init] creates a root CA, issuing CA, content signing key, delegated
//     OCSP responder, initial CRLs, and published certificate bundles.
//   - [Open] opens an existing PKI directory. A [PKI] is safe for concurrent
//     use once initialized or opened.
//   - [PKI.Enroll] generates and certifies keys in 9A, 9C, 9D, and 9E (with
//     proof-of-possession), writes signed CHUID, Printed Information, facial
//     image, fingerprints, and Security Object, and journals every step so an
//     interrupted enrollment can resume cleanly on the same card.
//   - [PKI.Verify] checks a card's CHUID, certificates, revocation status,
//     key possession, Security Object, and biometric signatures.
//   - [PKI.Revoke], [PKI.RevokeCard], [PKI.CRL], and [PKI.Handler] manage
//     revocation, CRL publication, and HTTP OCSP / repository serving.
package pki
