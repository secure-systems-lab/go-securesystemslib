package signerverifier

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"fmt"
)

const (
	MLDSAKeyType   = "mldsa"
	MLDSAKeyScheme = "mldsa-nist-fips204"
)

// MLDSASignerVerifier is a dsse.SignerVerifier compliant interface to sign and
// verify signatures using ML-DSA keys.
type MLDSASignerVerifier struct {
	keyID   string
	private *mldsa.PrivateKey
	public  *mldsa.PublicKey
}

// NewMLDSASignerVerifieFromSSLibKey creates an MLDSASignerVerifier from an
// SSLibKey.
func NewMLDSASignerVerifierFromSSLibKey(key *SSLibKey) (*MLDSASignerVerifier, error) {
	if len(key.KeyVal.Public) == 0 {
		return nil, ErrInvalidKey
	}

	_, publicParsedKey, err := decodeAndParsePEM([]byte(key.KeyVal.Public))
	if err != nil {
		return nil, fmt.Errorf("unable to create ML-DSA signerverifier: %w", err)
	}

	publicKey, ok := publicParsedKey.(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unable to create ML-DSA signerverifier: %w", ErrNotMLDSAKey)
	}

	sv := &MLDSASignerVerifier{
		keyID:   key.KeyID,
		public:  publicKey,
		private: nil,
	}

	if len(key.KeyVal.Private) > 0 {
		_, privateParsedKey, err := decodeAndParsePEM([]byte(key.KeyVal.Private))
		if err != nil {
			return nil, fmt.Errorf("unable to create ML-DSA signerverifier: %w", err)
		}

		privateKey, ok := privateParsedKey.(*mldsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("unable to create ML-DSA signerverifier: %w", ErrNotMLDSAKey)
		}

		sv.private = privateKey
	}

	return sv, nil
}

// Sign creates a signature for `data`.
func (sv *MLDSASignerVerifier) Sign(_ context.Context, data []byte) ([]byte, error) {
	if sv.private == nil {
		return nil, ErrNotPrivateKey
	}

	return sv.private.Sign(nil, data, nil)
}

// Verify verifies the `sig` value passed in against `data`
func (sv *MLDSASignerVerifier) Verify(_ context.Context, data []byte, sig []byte) error {
	if err := mldsa.Verify(sv.public, data, sig, nil); err != nil {
		return ErrSignatureVerificationFailed
	}

	return nil
}

// KeyID returns the identifier of the key used to create the
// MLDSASignerVerifier instance.
func (sv *MLDSASignerVerifier) KeyID() (string, error) {
	return sv.keyID, nil
}

// Public returns the public portion of the key used to create the
// MLDSASignerVerifier instance.
func (sv *MLDSASignerVerifier) Public() crypto.PublicKey {
	return sv.public
}
