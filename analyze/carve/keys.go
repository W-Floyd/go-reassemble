package carve

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
)

// Certificates and keys are told by their ASN.1 shape, not by crypto/x509, which
// refuses real ones: curves it lacks, negative serials, short RSA keys.

const (
	pemBegin = "-----BEGIN "
	// maxPEM bounds the search for an END line, which a BEGIN in a program's
	// strings never has.
	maxPEM = 256 << 10

	derSequence = 0x30
	// minModulus, in bits, tells an RSA key from any other sequence of integers.
	minModulus = 512
)

// pemExtent is the length of the PEM certificate or key that b starts with, its
// last line's end included, as in a file of its own.
func pemExtent(b []byte) (int64, string, bool) {
	b = b[:min(len(b), maxPEM)]
	// Up to the next BEGIN: pem.Decode skips a malformed block for a good one
	// after it, which is not the one b starts with.
	if n := bytes.Index(b[len(pemBegin):], []byte(pemBegin)); n >= 0 {
		b = b[:len(pemBegin)+n]
	}
	label, _, ok := bytes.Cut(b[len(pemBegin):min(len(b), len(pemBegin)+64)], []byte("-----"))
	if !ok {
		return 0, "", false
	}
	var ext string
	switch l := string(label); {
	case l == "CERTIFICATE", l == "TRUSTED CERTIFICATE", l == "X509 CERTIFICATE":
		ext = "crt.pem"
	case strings.HasSuffix(l, "PUBLIC KEY"):
		ext = "pub.pem"
	case strings.HasSuffix(l, "PRIVATE KEY"):
		ext = "key.pem"
	default:
		return 0, "", false
	}
	last := "-----END " + string(label) + "-----"
	n := bytes.Index(b, []byte(last))
	if n < 0 {
		return 0, "", false
	}
	n += len(last)
	block, rest := pem.Decode(b[:n])
	if block == nil || len(block.Bytes) == 0 || len(rest) > 0 {
		return 0, "", false
	}
	if bytes.HasPrefix(b[n:], []byte("\r\n")) {
		n += 2
	} else if bytes.HasPrefix(b[n:], []byte("\n")) {
		n++
	}
	return int64(n), ext, true
}

// derExtent is the length of the DER certificate or key that b starts with.
func derExtent(b []byte) (int64, string, bool) {
	// Nearly every candidate is a stray byte: turn it away before parsing. None
	// of these is over 64 KiB, so a length has two bytes at most.
	if len(b) < 4 {
		return 0, "", false
	}
	head, size := 2, int(b[1])
	switch {
	case b[1] == 0x81:
		head, size = 3, int(b[2])
	case b[1] == 0x82:
		head, size = 4, int(b[2])<<8|int(b[3])
	case b[1] >= 0x80:
		return 0, "", false
	}
	n := head + size
	if size < 2 || n > len(b) || b[head] != derSequence && b[head] != asn1.TagInteger {
		return 0, "", false
	}
	if l := int(b[head+1]); l < 0x80 && l > size-2 {
		return 0, "", false // text, such as a run of "0": its first element does not fit
	}
	v, ok := sequence(b[:n])
	if !ok {
		return 0, "", false
	}
	switch {
	case isCertificate(v):
		return int64(n), "crt.der", true
	case isPublicKeyInfo(v), isRSAPublicKey(v):
		return int64(n), "pub.der", true
	case isPrivateKeyInfo(v), isEncryptedKey(v), isRSAPrivateKey(v), isECPrivateKey(v):
		return int64(n), "key.der", true
	}
	return 0, "", false
}

// sequence is the elements of the SEQUENCE that all of b is.
func sequence(b []byte) ([]asn1.RawValue, bool) {
	var s asn1.RawValue
	if rest, err := asn1.Unmarshal(b, &s); err != nil || len(rest) > 0 || !is(s, asn1.TagSequence) {
		return nil, false
	}
	var out []asn1.RawValue
	for p := s.Bytes; len(p) > 0; {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(p, &v)
		if err != nil {
			return nil, false
		}
		out, p = append(out, v), rest
	}
	return out, true
}

func is(v asn1.RawValue, tag int) bool {
	return v.Class == asn1.ClassUniversal && v.Tag == tag && v.IsCompound == (tag == asn1.TagSequence)
}

func isContext(v asn1.RawValue, tag int) bool {
	return v.Class == asn1.ClassContextSpecific && v.Tag == tag
}

// are reports whether v is elements of just these tags.
func are(v []asn1.RawValue, tags ...int) bool {
	if len(v) != len(tags) {
		return false
	}
	for i, t := range tags {
		if !is(v[i], t) {
			return false
		}
	}
	return true
}

// algorithm is the OID of the AlgorithmIdentifier v.
func algorithm(v asn1.RawValue) (asn1.ObjectIdentifier, bool) {
	s, ok := sequence(v.FullBytes)
	if !ok || len(s) < 1 || len(s) > 2 {
		return nil, false
	}
	var id asn1.ObjectIdentifier
	_, err := asn1.Unmarshal(s[0].FullBytes, &id)
	return id, err == nil
}

func isInt(v asn1.RawValue, want ...byte) bool {
	return is(v, asn1.TagInteger) && len(v.Bytes) == 1 && bytes.IndexByte(want, v.Bytes[0]) >= 0
}

func isModulus(v asn1.RawValue) bool {
	return is(v, asn1.TagInteger) && len(v.Bytes) > 0 && v.Bytes[0] < 0x80 &&
		new(big.Int).SetBytes(v.Bytes).BitLen() >= minModulus
}

// isCertificate: RFC 5280, 4.1.
func isCertificate(v []asn1.RawValue) bool {
	if !are(v, asn1.TagSequence, asn1.TagSequence, asn1.TagBitString) {
		return false
	}
	tbs, ok := sequence(v[0].FullBytes)
	if ok && len(tbs) > 0 && isContext(tbs[0], 0) { // the version, 1 if left out
		tbs = tbs[1:]
	}
	// Serial, algorithm, issuer, validity, subject, key, then extensions.
	if !ok || len(tbs) < 6 || !are(tbs[:6], asn1.TagInteger, asn1.TagSequence, asn1.TagSequence,
		asn1.TagSequence, asn1.TagSequence, asn1.TagSequence) {
		return false
	}
	if _, ok := algorithm(v[1]); !ok || !bytes.Equal(v[1].FullBytes, tbs[1].FullBytes) {
		return false
	}
	key, ok := sequence(tbs[5].FullBytes)
	return ok && isPublicKeyInfo(key)
}

// isPublicKeyInfo: RFC 5280, 4.1.2.7.
func isPublicKeyInfo(v []asn1.RawValue) bool {
	if !are(v, asn1.TagSequence, asn1.TagBitString) || len(v[1].Bytes) < 2 || v[1].Bytes[0] != 0 {
		return false
	}
	_, ok := algorithm(v[0])
	return ok
}

// isRSAPublicKey: RFC 8017, A.1.1. An ECDSA signature is two integers as well,
// but both are long.
func isRSAPublicKey(v []asn1.RawValue) bool {
	return are(v, asn1.TagInteger, asn1.TagInteger) && isModulus(v[0]) &&
		len(v[1].Bytes) > 0 && len(v[1].Bytes) <= 5 && v[1].Bytes[len(v[1].Bytes)-1]&1 == 1
}

// isRSAPrivateKey: RFC 8017, A.1.2, of two primes.
func isRSAPrivateKey(v []asn1.RawValue) bool {
	if len(v) != 9 || !isInt(v[0], 0) || !isModulus(v[1]) {
		return false
	}
	for _, x := range v {
		if !is(x, asn1.TagInteger) {
			return false
		}
	}
	return true
}

// isPrivateKeyInfo: RFC 5958 (PKCS #8), attributes and public key optional.
func isPrivateKeyInfo(v []asn1.RawValue) bool {
	if len(v) < 3 || len(v) > 5 || !isInt(v[0], 0, 1) || !are(v[1:3], asn1.TagSequence, asn1.TagOctetString) {
		return false
	}
	for _, x := range v[3:] {
		if !isContext(x, 0) && !isContext(x, 1) {
			return false
		}
	}
	_, ok := algorithm(v[1])
	return ok
}

// isEncryptedKey: RFC 5958, 3. A signature's DigestInfo has the same shape, and
// is told by its algorithm, which is not one of PKCS #5 or #12.
func isEncryptedKey(v []asn1.RawValue) bool {
	if !are(v, asn1.TagSequence, asn1.TagOctetString) {
		return false
	}
	id, ok := algorithm(v[0])
	s := id.String()
	return ok && (strings.HasPrefix(s, "1.2.840.113549.1.5.") || strings.HasPrefix(s, "1.2.840.113549.1.12.1."))
}

// isECPrivateKey: RFC 5915, with a curve or public key, without which it is just
// a number and some bytes.
func isECPrivateKey(v []asn1.RawValue) bool {
	if len(v) < 3 || len(v) > 4 || !isInt(v[0], 1) || !is(v[1], asn1.TagOctetString) {
		return false
	}
	for _, x := range v[2:] {
		if !isContext(x, 0) && !isContext(x, 1) {
			return false
		}
	}
	return true
}
