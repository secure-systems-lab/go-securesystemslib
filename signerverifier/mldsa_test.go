package signerverifier

import (
	"crypto/mldsa"
	"os"
	"path/filepath"
	"testing"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/stretchr/testify/assert"
)

func TestNewMLDSASignerVerifier(t *testing.T) {
	key, err := LoadKey(mldsaPublicKey)
	if err != nil {
		t.Error(err)
	}

	sv, err := NewMLDSASignerVerifierFromSSLibKey(key)
	if err != nil {
		t.Error(err)
	}

	expectedPublicString := "-----BEGIN PUBLIC KEY-----\nMIIFMjALBglghkgBZQMEAxEDggUhAMOeVDEbAbd4ujopEihJmOeEkc13y4gMRJjE\nncH1q0z2cNNFJh4rBaWzjidHE1kNqoqzMa5ZufBI0abaYFATqjtya2IYxoxPWjfE\n2P3qgLpSaHz+O9Fa0J6MAtKllf+rkMrqrqyt0mHxR8ovM71XlVlkl+OL/8j7gd3W\nH7OaMFGPiduaR6ErXahnIxp7aU8PmUjn2a/PLkV6NE/6KeGZFOeBYOwGw26GGK7k\nCYH1gpwhOyr/hJazZV1vLGCy6IdDVjqBVUqQgiXYB2KpyXB0Jw8Je2jrXVnplGf2\nS1LtLiuDVJnyO/D2ezF3W1BCYtCk6AtqK8hEVBdeKI8A5AuvJqJtLq7SqlFZtRFJ\ne+5PiFL6gEnUFW/teJ2KznWs9DgTcDyKFRRHUFgivVO0ohnjobCd6gXQ9laHVLq9\n2h2zFMOBJ+Neg6OV/pYp52n0X7BGqzYUNUjsyQ2/3OtCXaSR028VZKFRSJp0OWgn\nlsvHQIGhunkvbTASvPRUNlJ0o8+OiIlYFR1yNuwB/uuxfvkymmyZf7XaYPOz4eCp\nOJLUUABrgPqbtlhJkc1IQIkpqudcVrwIvfEWrO/tOcDMv2Uc7jxVWqtkl9svRxfc\n1BKUGVhC0jR4SIRGHRNwn2iQZJHl3fsMdGx0kKm0kVQpsTB6NdA+TMNwE+ojOYrJ\nHbnnkTjRV6d25tErjHlcUPh8cNRuMxG6OOzrckVXEPf5Ey6LVxVmjn7Fp9fynN+i\naiWeC1aUHk9D3/oOIaDv4607yuTTG8pvscKVjolNIdXqdlQEM/8MnRQVWazhglfC\n1nVM887vXOehp8urkehl0+5ruXkr1kT4aoExobvUpnFX9eNauHdI4EhRtaQtp/Jo\nv+x4B4/L1nCjCuJelJZUNPM7lLprb4iKqQOtDzfFmKqmFCbYHI3YGnsIrVSv51lt\nxVIom955yDLqYtzTHwwMlAFXMSFcIK+61IKyQ/qMSCg/UsYrjEWDfkjA+aoVV8MA\nE5oQDOv/exbEnnDTNKq+vpz77tO7h79MQ4JzfbORWFX/RLlDmXq3rYcILjIPh2XE\nxISI2Ix8DlHjzu9QFNSydvSAQ0cBCYWbdC+jPEPaHEd6WS+e81AzDLPqtpjMFiQV\nS3A+cWEciuYPwB7TIe2bdV8p46muPyE936DHwtzhxL79Xr5nVUGZRWZ1uvp53p67\nMFGc4BJjQFAUK+/jslx6Ydp7j0Ncs97Fanr6ZOPXgSvPDZV4nBevYCTV9L6cGSu4\neFWRGdRrIl1MJsSaoR8YRTpMSXdcCJmgOWx3UtPi3DySsODyvREcosQqpIPQarcb\n8crYTHiSbRU4SDJ+9vLa3GEC+BwME5BejoHIU2ZBNdNf8QPafXtvrGMTNvVmwcCI\nPPWqXigfPcIEbf/nEDmt1BYKK2DRsuxaNRHm8dHgEgVYkMgJf8AruW/7TA3sn7f2\nLUZXxSrOXvU1JrGfSyXheWlJ6QSF+eu47AuzN6oZchsnux++2wGKkCHIkMKDkG2T\nrjeiK5Al2aGQd6yhRNCRFBASVWWPPeqY1dL8UfgCMRaf1xKjRnFn3yvDV3BlqY9a\nHe7VSemmjvmHm6rps+mrTiDSTEolc3gXAqYaVGnZbeedui2h8wZ1m2EX4CYdY9eI\n0muDUL3WaGhj3azQdI5yPQbzerv0kpENFLjyKZtZXF6YgAJEXAYX11Jc4iWRnjgQ\nmwaR2MzfqyAWZ7Q25aaOoEaYa+uuwDaAc7Y8yjo2DGWvLt8oKzY=\n-----END PUBLIC KEY-----"
	_, expectedPublicKey, err := decodeAndParsePEM([]byte(expectedPublicString))
	assert.Nil(t, err)

	assert.Equal(t, "d458a1be38a7f5edec69960bbd0ea32f850c11316aafe8cb00ad50616946abc0", sv.keyID)
	assert.Equal(t, expectedPublicKey.(*mldsa.PublicKey), sv.public)
	assert.Nil(t, sv.private)
}

func TestNewMLDSASignerVerifierFromSSLibKeyWithNonMLDSAKey(t *testing.T) {
	pemBytes, err := os.ReadFile(filepath.Join("test-data", "ecdsa-test-key-pem.pub"))
	if err != nil {
		t.Fatal(err)
	}

	key := &SSLibKey{
		KeyID:   "test",
		KeyType: MLDSAKeyType,
		Scheme:  MLDSAKeyScheme,
		KeyVal:  KeyVal{Public: string(pemBytes)},
	}

	sv, err := NewMLDSASignerVerifierFromSSLibKey(key)
	assert.Nil(t, sv)
	assert.ErrorIs(t, err, ErrNotMLDSAKey)
}

func TestMLDSASignerVerifierSignAndVerify(t *testing.T) {
	t.Run("using valid key", func(t *testing.T) {
		key, err := LoadKey(mldsaPrivateKey)
		if err != nil {
			t.Error(err)
		}

		sv, err := NewMLDSASignerVerifierFromSSLibKey(key)
		if err != nil {
			t.Error(err)
		}

		message := []byte("test message")

		signature, err := sv.Sign(t.Context(), message)
		assert.NoError(t, err)

		err = sv.Verify(t.Context(), message, signature)
		assert.NoError(t, err)
	})

	t.Run("using invalid key", func(t *testing.T) {
		key, err := LoadKey(mldsaPublicKey)
		if err != nil {
			t.Error(err)
		}

		sv, err := NewMLDSASignerVerifierFromSSLibKey(key)
		if err != nil {
			t.Error(err)
		}

		message := []byte("test message")

		_, err = sv.Sign(t.Context(), message)
		assert.ErrorIs(t, err, ErrNotPrivateKey)
	})
}

func TestMLDSASignerVerifierWithDSSEEnvelopeAndPEMKey(t *testing.T) {
	key, err := LoadKey(mldsaPrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	sv, err := NewMLDSASignerVerifierFromSSLibKey(key)
	if err != nil {
		t.Fatal(err)
	}

	payloadType := "application/vnd.dsee+json"
	payload := []byte("test message")

	es, err := dsse.NewEnvelopeSigner(sv)
	if err != nil {
		t.Error(err)
	}

	env, err := es.SignPayload(t.Context(), payloadType, payload)
	if err != nil {
		t.Error(err)
	}

	envPayload, err := env.DecodeB64Payload()
	assert.Equal(t, payload, envPayload)
	assert.NoError(t, err)

	key, err = LoadKey(mldsaPublicKey)
	if err != nil {
		t.Fatal(err)
	}

	sv, err = NewMLDSASignerVerifierFromSSLibKey(key)
	if err != nil {
		t.Fatal(err)
	}

	ev, err := dsse.NewEnvelopeVerifier(sv)
	if err != nil {
		t.Error(err)
	}

	acceptedKeys, err := ev.Verify(t.Context(), env)
	assert.NoError(t, err)
	assert.Equal(t, "d458a1be38a7f5edec69960bbd0ea32f850c11316aafe8cb00ad50616946abc0", acceptedKeys[0].KeyID)
}
