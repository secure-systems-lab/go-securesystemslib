package dsse

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strconv"
)

const (
	// paePrefix is the fixed prefix of the DSSE Pre-Authentic Encoding.
	paePrefix = "DSSEv1 "
	// maxDecimalLen is the maximum number of decimal digits of a
	// non-negative int on any platform: len("9223372036854775807").
	maxDecimalLen = 19
)

/*
Envelope captures an envelope as described by the DSSE specification. See here:
https://github.com/dsse-lf/dsse/blob/master/envelope.md
*/
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

/*
DecodeB64Payload returns the serialized body, decoded from the envelope's
payload field. A flexible decoder is used, first trying standard base64, then
URL-encoded base64.
*/
func (e *Envelope) DecodeB64Payload() ([]byte, error) {
	return b64Decode(e.Payload)
}

/*
Signature represents a generic in-toto signature that contains the identifier
of the key which was used to create the signature.
The used signature scheme has to be agreed upon by the signer and verifer
out of band.
The signature is a base64 encoding of the raw bytes from the signature
algorithm.
*/
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

/*
PAE implements the DSSE Pre-Authentic Encoding
https://github.com/dsse-lf/dsse/blob/master/protocol.md#signature-definition
*/
func PAE(payloadType string, payload []byte) []byte {
	// Pre-size to avoid reallocation. Previously fmt.Sprintf copied payload
	// into a string and []byte(...) copied it again.
	const sep = " "
	// Grow is a hint, so reserving maxDecimalLen digits per length is a
	// harmless overestimate.
	var b bytes.Buffer
	b.Grow(len(paePrefix) +
		maxDecimalLen + len(sep) + len(payloadType) + len(sep) +
		maxDecimalLen + len(sep) + len(payload))
	b.WriteString(paePrefix)
	b.WriteString(strconv.Itoa(len(payloadType)))
	b.WriteByte(' ')
	b.WriteString(payloadType)
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(len(payload)))
	b.WriteByte(' ')
	b.Write(payload)
	return b.Bytes()
}

/*
Both standard and url encoding are allowed:
https://github.com/secure-systems-lab/dsse/blob/master/envelope.md
*/
func b64Decode(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.URLEncoding.DecodeString(s)
		if err != nil {
			return nil, errB64Decode
		}
	}

	return b, nil
}

var errB64Decode = errors.New("unable to base64 decode payload (is payload in the right format?)")

/*
decodePAE base64-decodes payload (standard or URL encoding, as in b64Decode)
and returns PAE(payloadType, body) along with the decoded body. The result is
identical to calling b64Decode followed by PAE, but the payload is decoded
directly into its final position inside the PAE buffer, avoiding a second
payload-sized allocation and copy. body aliases the tail of pae.
*/
func decodePAE(payloadType, payload string) (pae, body []byte, err error) {
	var typeLenBuf, bodyLenBuf [maxDecimalLen]byte
	typeLen := strconv.AppendInt(typeLenBuf[:0], int64(len(payloadType)), 10)

	// The decoded length is only known after decoding, so reserve room for
	// its maximum width in front of the payload and right-align the header.
	off := len(paePrefix) + len(typeLen) + 1 + len(payloadType) + 1 + maxDecimalLen + 1
	buf := make([]byte, off+base64.StdEncoding.DecodedLen(len(payload)))

	src := []byte(payload)
	n, err := base64.StdEncoding.Decode(buf[off:], src)
	if err != nil {
		n, err = base64.URLEncoding.Decode(buf[off:], src)
		if err != nil {
			return nil, nil, errB64Decode
		}
	}

	bodyLen := strconv.AppendInt(bodyLenBuf[:0], int64(n), 10)
	start := maxDecimalLen - len(bodyLen)
	w := buf[start:off]
	w = w[copy(w, paePrefix):]
	w = w[copy(w, typeLen):]
	w[0] = ' '
	w = w[1+copy(w[1:], payloadType):]
	w[0] = ' '
	w = w[1+copy(w[1:], bodyLen):]
	w[0] = ' '

	end := off + n
	return buf[start:end:end], buf[off:end:end], nil
}
