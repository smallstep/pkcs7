//go:build go1.18
// +build go1.18

package pkcs7

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
)

// decryptOutcome classifies the result of decrypting. Errors that are not a
// *DecryptError depend only on the message, and are compared by their text.
func decryptOutcome(t *testing.T, err error) string {
	t.Helper()

	if err == nil {
		return "ok"
	}
	var decryptErr *DecryptError
	if errors.As(err, &decryptErr) {
		if err.Error() != "pkcs7: decryption failed" {
			t.Fatalf("unexpected *DecryptError text %q", err.Error())
		}
		return "decryption failed"
	}
	return "public error: " + err.Error()
}

// checkKeyIndependent checks that a decryption failure that isn't a
// *DecryptError doesn't depend on the key: decrypting with a different key
// must result in the same error.
func checkKeyIndependent(t *testing.T, name string, errA, errB error) {
	t.Helper()

	a, b := decryptOutcome(t, errA), decryptOutcome(t, errB)
	if a == b {
		return
	}
	var decryptErr *DecryptError
	if (errA != nil && !errors.As(errA, &decryptErr)) || (errB != nil && !errors.As(errB, &decryptErr)) {
		t.Fatalf("%s: public error depends on the key: %q vs %q", name, a, b)
	}
}

func FuzzDecrypt(f *testing.F) {
	recipient := UnmarshalTestFixture(openSSLRecipientFixture)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatal(err)
	}
	pskA := []byte("0123456789abcdef0123456789abcdef")
	pskB := []byte("fedcba9876543210fedcba9876543210")

	// seed with content encrypted by OpenSSL and by this package, for every
	// supported content encryption algorithm
	for _, fixture := range []string{
		openSSLDESCBCFixture,
		openSSLDESEDE3CBCFixture,
		openSSLAES128CBCFixture,
		openSSLAES256CBCFixture,
		openSSLOAEPSHA384Fixture,
		openSSLOAEPSHA512Fixture,
		openSSLStreamedFixture,
		openSSLAES192CBCFixture,
	} {
		block, _ := pem.Decode([]byte(fixture))
		f.Add(block.Bytes)
	}
	previous := ContentEncryptionAlgorithm
	defer func() {
		ContentEncryptionAlgorithm = previous
	}()
	for alg, keyLen := range map[int]int{
		EncryptionAlgorithmDESCBC:    8,
		EncryptionAlgorithmAES128CBC: 16,
		EncryptionAlgorithmAES256CBC: 32,
		EncryptionAlgorithmAES128GCM: 16,
		EncryptionAlgorithmAES256GCM: 32,
	} {
		ContentEncryptionAlgorithm = alg
		der, err := Encrypt([]byte(openSSLTestMessage), []*x509.Certificate{recipient.Certificate})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(der)
		der, err = EncryptUsingPSK([]byte(openSSLTestMessage), pskA[:keyLen])
		if errors.Is(err, ErrUnsupportedEncryptionAlgorithm) {
			// EncryptUsingPSK doesn't support AES-CBC
			continue
		}
		if err != nil {
			f.Fatal(err)
		}
		f.Add(der)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		p7, err := Parse(data)
		if err != nil {
			return
		}

		keys := []crypto.PrivateKey{recipient.PrivateKey, otherKey}
		_, errA := p7.Decrypt(recipient.Certificate, keys[0])
		_, errB := p7.Decrypt(recipient.Certificate, keys[1])
		checkKeyIndependent(t, "Decrypt", errA, errB)

		for _, keyLen := range []int{8, 16, 24, 32} {
			_, errA := p7.DecryptUsingPSK(pskA[:keyLen])
			_, errB := p7.DecryptUsingPSK(pskB[:keyLen])
			checkKeyIndependent(t, "DecryptUsingPSK", errA, errB)
		}
	})
}
