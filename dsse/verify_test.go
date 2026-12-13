package dsse

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEnvelopeVerifier_Verify_HandlesNil(t *testing.T) {
	verifier, err := NewEnvelopeVerifier(&mockVerifier{})
	assert.NoError(t, err)

	acceptedKeys, err := verifier.Verify(t.Context(), nil)
	assert.Empty(t, acceptedKeys)
	assert.EqualError(t, err, "cannot verify a nil envelope")
}

type mockVerifier struct {
	returnErr error
}

func (m *mockVerifier) Verify(_ context.Context, _, _ []byte) error {
	if m.returnErr != nil {
		return m.returnErr
	}
	return nil
}

func (m *mockVerifier) KeyID() (string, error) {
	return "mock", errors.New("Unsupported keyid")
}

func (m *mockVerifier) Public() crypto.PublicKey {
	return "mock-public"
}

// Test against the example in the protocol specification:
// https://github.com/dsse-lf/dsse/blob/master/protocol.md
func TestVerify(t *testing.T) {
	var keyID = "test key 123"
	var payloadType = "http://example.com/HelloWorld"

	e := Envelope{
		Payload:     "aGVsbG8gd29ybGQ=",
		PayloadType: payloadType,
		Signatures: []Signature{
			{
				KeyID: keyID,
				Sig:   "Cc3RkvYsLhlaFVd+d6FPx4ZClhqW4ZT0rnCYAfv6/ckoGdwT7g/blWNpOBuL/tZhRiVFaglOGTU8GEjm4aEaNA==",
			},
		},
	}

	ev, err := NewEnvelopeVerifier(&mockVerifier{})
	assert.Nil(t, err, "unexpected error")
	acceptedKeys, err := ev.Verify(t.Context(), &e)

	// Now verify
	assert.Nil(t, err, "unexpected error")
	assert.Len(t, acceptedKeys, 1, "unexpected keys")
	assert.Equal(t, acceptedKeys[0].KeyID, "", "unexpected keyid")

	// Now try an error
	ev, err = NewEnvelopeVerifier(&mockVerifier{returnErr: errors.New("uh oh")})
	assert.Nil(t, err, "unexpected error")
	_, err = ev.Verify(t.Context(), &e)

	// Now verify
	assert.Error(t, err)
}

func TestVerifyOneProvider(t *testing.T) {
	var payloadType = "http://example.com/HelloWorld"
	var payload = "hello world"

	var ns nilSignerVerifier
	signer, err := NewEnvelopeSigner(ns)
	assert.Nil(t, err, "unexpected error")

	env, err := signer.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	verifier, err := NewEnvelopeVerifier(ns)
	assert.Nil(t, err, "unexpected error")
	acceptedKeys, err := verifier.Verify(t.Context(), env)
	assert.Nil(t, err, "unexpected error")
	assert.Len(t, acceptedKeys, 1, "unexpected keys")
	assert.Equal(t, acceptedKeys[0].KeyID, "nil", "unexpected keyid")
}

func TestVerifyAndDecode(t *testing.T) {
	var payloadType = "http://example.com/HelloWorld"
	var payload = "hello world"

	var ns nilSignerVerifier
	signer, err := NewEnvelopeSigner(ns)
	assert.Nil(t, err, "unexpected error")

	env, err := signer.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	verifier, err := NewEnvelopeVerifier(ns)
	assert.Nil(t, err, "unexpected error")
	acceptedKeys, body, err := verifier.VerifyAndDecode(t.Context(), env)
	assert.Nil(t, err, "unexpected error")
	assert.Len(t, acceptedKeys, 1, "unexpected keys")
	assert.Equal(t, acceptedKeys[0].KeyID, "nil", "unexpected keyid")

	// Returned body must match a fresh DecodeB64Payload on the same envelope.
	want, err := env.DecodeB64Payload()
	assert.Nil(t, err, "unexpected error")
	assert.Equal(t, want, body, "decoded body mismatch")
	assert.Equal(t, []byte(payload), body, "decoded body does not match original payload")
}

func TestVerifyMultipleProvider(t *testing.T) {
	var payloadType = "http://example.com/HelloWorld"
	var payload = "hello world"

	var ns nilSignerVerifier
	var null nullSignerVerifier
	signer, err := NewEnvelopeSigner(ns, null)
	assert.Nil(t, err, "unexpected error")

	env, err := signer.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	verifier, err := NewEnvelopeVerifier(ns, null)
	assert.Nil(t, err, "unexpected error")
	acceptedKeys, err := verifier.Verify(t.Context(), env)
	assert.Nil(t, err, "unexpected error")
	assert.Len(t, acceptedKeys, 2, "unexpected keys")
}

func TestVerifyMultipleProviderThreshold(t *testing.T) {
	var payloadType = "http://example.com/HelloWorld"
	var payload = "hello world"

	var ns nilSignerVerifier
	var null nullSignerVerifier
	signer, err := NewEnvelopeSigner(ns, null)
	assert.Nil(t, err)
	env, err := signer.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	verifier, err := NewMultiEnvelopeVerifier(2, ns, null)
	assert.Nil(t, err, "unexpected error")
	acceptedKeys, err := verifier.Verify(t.Context(), env)
	assert.Nil(t, err, "unexpected error")
	assert.Len(t, acceptedKeys, 2, "unexpected keys")
}

func TestVerifyMultipleProviderThresholdErr(t *testing.T) {
	var ns nilSignerVerifier
	var null nullSignerVerifier
	_, err := NewMultiEnvelopeVerifier(3, ns, null)
	assert.Equal(t, errThreshold, err, "wrong error")
	_, err = NewMultiEnvelopeVerifier(0, ns, null)
	assert.Equal(t, errThreshold, err, "wrong error")
}

func TestVerifyErr(t *testing.T) {
	var payloadType = "http://example.com/HelloWorld"
	var payload = "hello world"

	var errsv errSignerVerifier
	signer, err := NewEnvelopeSigner(errsv)
	assert.Nil(t, err, "unexpected error")

	env, err := signer.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	verifier, err := NewEnvelopeVerifier(errsv)
	assert.Nil(t, err, "unexpected error")
	_, err = verifier.Verify(t.Context(), env)
	assert.Equal(t, errVerify, err, "wrong error")
}

func TestBadVerifier(t *testing.T) {
	var payloadType = "http://example.com/HelloWorld"
	var payload = "hello world"

	var badv badverifier
	signer, err := NewEnvelopeSigner(badv)
	assert.Nil(t, err, "unexpected error")

	env, err := signer.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	verifier, err := NewEnvelopeVerifier(badv)
	assert.Nil(t, err, "unexpected error")
	_, err = verifier.Verify(t.Context(), env)
	assert.NotNil(t, err, "expected error")
}

func TestVerifyNoSig(t *testing.T) {
	var badv badverifier
	verifier, err := NewEnvelopeVerifier(badv)
	assert.Nil(t, err, "unexpected error")

	env := &Envelope{}

	_, err = verifier.Verify(t.Context(), env)
	assert.Equal(t, ErrNoSignature, err, "wrong error")
}

func TestVerifyBadBase64(t *testing.T) {
	var badv badverifier
	verifier, err := NewEnvelopeVerifier(badv)
	assert.Nil(t, err, "unexpected error")

	expectedErr := fmt.Errorf("unable to base64 decode payload (is payload in the right format?)")

	t.Run("Payload", func(t *testing.T) {
		env := &Envelope{
			Payload: "Not base 64",
			Signatures: []Signature{
				{},
			},
		}

		_, err := verifier.Verify(t.Context(), env)
		assert.IsType(t, expectedErr, err, "wrong error")
	})

	t.Run("Signature", func(t *testing.T) {
		env := &Envelope{
			Payload: "cGF5bG9hZAo=",
			Signatures: []Signature{
				{
					Sig: "not base 64",
				},
			},
		}

		_, err := verifier.Verify(t.Context(), env)
		assert.IsType(t, expectedErr, err, "wrong error")
	})
}

func TestVerifyNoMatch(t *testing.T) {
	var payloadType = "http://example.com/HelloWorld"

	var ns nilSignerVerifier
	var null nullSignerVerifier
	verifier, err := NewEnvelopeVerifier(ns, null)
	assert.Nil(t, err, "unexpected error")

	env := &Envelope{
		PayloadType: payloadType,
		Payload:     "cGF5bG9hZAo=",
		Signatures: []Signature{
			{
				KeyID: "not found",
				Sig:   "cGF5bG9hZAo=",
			},
		},
	}

	_, err = verifier.Verify(t.Context(), env)
	assert.NotNil(t, err, "expected error")
}

// ed25519SignerVerifier is a real Ed25519 signer/verifier with a fixed key ID.
type ed25519SignerVerifier struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newED25519SignerVerifier(tb testing.TB) *ed25519SignerVerifier {
	tb.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return &ed25519SignerVerifier{priv: priv, pub: pub}
}

func (e *ed25519SignerVerifier) Sign(_ context.Context, data []byte) ([]byte, error) {
	return ed25519.Sign(e.priv, data), nil
}

func (e *ed25519SignerVerifier) Verify(_ context.Context, data, sig []byte) error {
	if !ed25519.Verify(e.pub, data, sig) {
		return errVerify
	}
	return nil
}

func (e *ed25519SignerVerifier) KeyID() (string, error) {
	return "ed25519-test-key", nil
}

func (e *ed25519SignerVerifier) Public() crypto.PublicKey {
	return e.pub
}

func BenchmarkEnvelopeVerifierVerify(b *testing.B) {
	const payloadType = "application/vnd.in-toto+json"
	for _, size := range []int{1 << 10, 64 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("payload=%dKiB", size>>10), func(b *testing.B) {
			sv := newED25519SignerVerifier(b)
			payload := make([]byte, size)
			if _, err := rand.Read(payload); err != nil {
				b.Fatal(err)
			}
			es, err := NewEnvelopeSigner(sv)
			if err != nil {
				b.Fatal(err)
			}
			env, err := es.SignPayload(b.Context(), payloadType, payload)
			if err != nil {
				b.Fatal(err)
			}
			ev, err := NewEnvelopeVerifier(sv)
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ev.Verify(b.Context(), env); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestDecodePAE(t *testing.T) {
	payloadTypes := []string{"", "http://example.com/HelloWorld", string(make([]byte, 300))}
	sizes := []int{0, 1, 2, 3, 4, 1000, 1 << 16}
	payloads := make([][]byte, 0, len(sizes)+2)
	for _, n := range sizes {
		p := make([]byte, n)
		_, err := rand.Read(p)
		assert.Nil(t, err)
		payloads = append(payloads, p)
	}
	// {0xfb, 0xff} encodes to "+/8=" (std) and "-_8=" (url). With the
	// {1, 2, 3} prefix ("AQID"), standard decoding of the URL form writes 3
	// bytes before failing, so the URL fallback must overwrite a partial result.
	payloads = append(payloads, []byte{0xfb, 0xff}, []byte{1, 2, 3, 0xfb, 0xff})

	for _, pt := range payloadTypes {
		for _, p := range payloads {
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
				pae, body, err := decodePAE(pt, enc.EncodeToString(p))
				assert.Nil(t, err)
				assert.Equal(t, PAE(pt, p), pae)
				assert.Equal(t, p, body)
			}
		}
	}

	_, _, err := decodePAE("type", "not base 64")
	assert.ErrorIs(t, err, errB64Decode)
}

func FuzzDecodePAE(f *testing.F) {
	seeds := []struct{ payloadType, payload string }{
		{"", ""},
		{"http://example.com/HelloWorld", "aGVsbG8gd29ybGQ="},
		{"t", "aGVsbG8gd29ybGQ"},          // unpadded
		{"t", "AQID-_8="},                 // URL alphabet
		{"t", "AQID+/8="},                 // std alphabet
		{"t", "AQID+_8="},                 // mixed alphabets
		{"t", "aGVs\r\nbG8g\nd29y\rbGQ="}, // embedded newlines
		{"t", "\r\n\r\n"},
		{"t", "AAAAA"},
		{"t", "===="},
		{"t", "!@#$"},
		{strings.Repeat("x", 1<<12), "AA=="},
		{"\x00\xff", "AA==\n"},
	}
	for _, s := range seeds {
		f.Add(s.payloadType, s.payload)
	}

	f.Fuzz(func(t *testing.T, payloadType, payload string) {
		pae, body, err := decodePAE(payloadType, payload)
		wantBody, wantErr := b64Decode(payload)
		if (err != nil) != (wantErr != nil) {
			t.Fatalf("decodePAE err = %v, b64Decode err = %v", err, wantErr)
		}
		if err != nil {
			if err.Error() != wantErr.Error() || pae != nil || body != nil {
				t.Fatalf("decodePAE = (%q, %q, %v), want (nil, nil, %v)", pae, body, err, wantErr)
			}
			return
		}
		if !bytes.Equal(body, wantBody) {
			t.Fatalf("body = %q, want %q", body, wantBody)
		}
		if want := PAE(payloadType, wantBody); !bytes.Equal(pae, want) {
			t.Fatalf("pae = %q, want %q", pae, want)
		}
		if cap(pae) != len(pae) || cap(body) != len(body) {
			t.Fatalf("len/cap mismatch: pae %d/%d, body %d/%d", len(pae), cap(pae), len(body), cap(body))
		}
		if len(body) > 0 && &pae[len(pae)-len(body)] != &body[0] {
			t.Fatal("body does not alias the tail of pae")
		}
	})
}

type interceptSignerVerifier struct {
	keyID        string
	verifyRes    bool
	verifyCalled bool
}

func (i *interceptSignerVerifier) Sign(_ context.Context, data []byte) ([]byte, error) {
	return data, nil
}

func (i *interceptSignerVerifier) Verify(_ context.Context, _, _ []byte) error {
	i.verifyCalled = true

	if i.verifyRes {
		return nil
	}
	return errVerify
}

func (i *interceptSignerVerifier) KeyID() (string, error) {
	return i.keyID, nil
}

func (i *interceptSignerVerifier) Public() crypto.PublicKey {
	return "intercept-public"
}

func TestVerifyOneFail(t *testing.T) {
	var payloadType = "http://example.com/HelloWorld"
	var payload = "hello world"

	var s1 = &interceptSignerVerifier{
		keyID:     "i1",
		verifyRes: true,
	}
	var s2 = &interceptSignerVerifier{
		keyID:     "i2",
		verifyRes: false,
	}
	signer, err := NewEnvelopeSigner(s1, s2)
	assert.Nil(t, err, "unexpected error")

	env, err := signer.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	verifier, err := NewEnvelopeVerifier(s1, s2)
	assert.Nil(t, err, "unexpected error")
	acceptedKeys, err := verifier.Verify(t.Context(), env)
	assert.Nil(t, err, "expected error")
	assert.True(t, s1.verifyCalled, "verify not called")
	assert.True(t, s2.verifyCalled, "verify not called")
	assert.Len(t, acceptedKeys, 1, "unexpected keys")
	assert.Equal(t, acceptedKeys[0].KeyID, "i1", "unexpected keyid")
}

func TestVerifySameKeyID(t *testing.T) {
	var payloadType = "http://example.com/HelloWorld"
	var payload = "hello world"

	var s1 = &interceptSignerVerifier{
		keyID:     "i1",
		verifyRes: true,
	}
	var s2 = &interceptSignerVerifier{
		keyID:     "i1",
		verifyRes: true,
	}
	signer, err := NewEnvelopeSigner(s1, s2)
	assert.Nil(t, err, "unexpected error")

	env, err := signer.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	verifier, err := NewEnvelopeVerifier(s1, s2)
	assert.Nil(t, err, "unexpected error")
	acceptedKeys, err := verifier.Verify(t.Context(), env)
	assert.Nil(t, err, "expected error")
	assert.True(t, s1.verifyCalled, "verify not called")
	assert.True(t, s2.verifyCalled, "verify not called")
	assert.Len(t, acceptedKeys, 1, "unexpected keys")
	assert.Equal(t, acceptedKeys[0].KeyID, "i1", "unexpected keyid")
}

func TestVerifyEmptyKeyID(t *testing.T) {
	var payloadType = "http://example.com/HelloWorld"
	var payload = "hello world"

	var s1 = &interceptSignerVerifier{
		keyID:     "",
		verifyRes: true,
	}

	var s2 = &interceptSignerVerifier{
		keyID:     "",
		verifyRes: true,
	}

	signer, err := NewEnvelopeSigner(s1, s2)
	assert.Nil(t, err, "unexpected error")

	env, err := signer.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	verifier, err := NewEnvelopeVerifier(s1, s2)
	assert.Nil(t, err, "unexpected error")
	acceptedKeys, err := verifier.Verify(t.Context(), env)
	assert.Nil(t, err, "expected error")
	assert.Len(t, acceptedKeys, 1, "unexpected keys")
	assert.Equal(t, acceptedKeys[0].KeyID, "", "unexpected keyid")
}

func TestVerifyPublicKeyID(t *testing.T) {
	var payloadType = "http://example.com/HelloWorld"
	var payload = "hello world"
	var keyID = "SHA256:f4AuBLdH4Lj/dIuwAUXXebzoI9B/cJ4iSQ3/qByIl4M"

	var s1 = &ecdsaSignerVerifier{
		keyID: "",
		key:   newEcdsaKey(),
	}

	var s2 = &ecdsaSignerVerifier{
		keyID: "",
		key:   newEcdsaKey(),
	}

	signer, err := NewEnvelopeSigner(s1, s2)
	assert.Nil(t, err, "unexpected error")

	env, err := signer.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	verifier, err := NewEnvelopeVerifier(s1, s2)
	assert.Nil(t, err, "unexpected error")
	acceptedKeys, err := verifier.Verify(t.Context(), env)
	assert.Nil(t, err, "expected error")
	assert.Len(t, acceptedKeys, 1, "unexpected keys")
	assert.Equal(t, acceptedKeys[0].KeyID, keyID, "unexpected keyid")
}

func TestVerifyMultipleProviderAndEnvelopes(t *testing.T) {
	const payloadType = "http://example.com/HelloWorld"
	const payload = "hello world"

	var ns nilSignerVerifier
	var null nullSignerVerifier

	signerNil, err := NewEnvelopeSigner(ns)
	assert.Nil(t, err, "unexpected error")

	signerNull, err := NewEnvelopeSigner(null)
	assert.Nil(t, err, "unexpected error")

	envNil1, err := signerNil.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	envNil2, err := signerNil.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	envNull, err := signerNull.SignPayload(t.Context(), payloadType, []byte(payload))
	assert.Nil(t, err, "sign failed")

	verifier, err := NewEnvelopeVerifier(ns, null)
	assert.Nil(t, err, "unexpected error")

	acceptedKeysNil1, err := verifier.Verify(t.Context(), envNil1)
	assert.Nil(t, err, "unexpected error")
	assert.Len(t, acceptedKeysNil1, 1, "unexpected keys")
	assert.Equal(t, "nil", acceptedKeysNil1[0].KeyID, "unexpected keyid")

	acceptedKeysNil2, err := verifier.Verify(t.Context(), envNil2)
	assert.Nil(t, err, "unexpected error")
	assert.Len(t, acceptedKeysNil2, 1, "unexpected keys")
	assert.Equal(t, "nil", acceptedKeysNil2[0].KeyID, "unexpected keyid")

	acceptedKeysNull, err := verifier.Verify(t.Context(), envNull)
	assert.Nil(t, err, "unexpected error")
	assert.Len(t, acceptedKeysNull, 1, "unexpected keys")
	assert.Equal(t, "null", acceptedKeysNull[0].KeyID, "unexpected keyid")
}
