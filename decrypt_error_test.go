package pkcs7

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// encryptForTest encrypts content for cert using the content encryption
// algorithm alg, and parses the result.
func encryptForTest(t *testing.T, alg int, content []byte, cert *x509.Certificate) *PKCS7 {
	t.Helper()

	previous := ContentEncryptionAlgorithm
	ContentEncryptionAlgorithm = alg
	defer func() {
		ContentEncryptionAlgorithm = previous
	}()

	der, err := Encrypt(content, []*x509.Certificate{cert})
	if err != nil {
		t.Fatal(err)
	}
	p7, err := Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	return p7
}

// modifyEnvelope applies fn to the parsed envelopedData of p7.
func modifyEnvelope(t *testing.T, p7 *PKCS7, fn func(ed *envelopedData)) {
	t.Helper()

	ed, ok := p7.raw.(envelopedData)
	if !ok {
		t.Fatalf("expected envelopedData, got %T", p7.raw)
	}
	fn(&ed)
	p7.raw = ed
}

// corruptEncryptedKey changes the last byte of the encrypted content key. The
// last byte is changed so that the result stays smaller than the RSA modulus.
func corruptEncryptedKey(ed *envelopedData) {
	key := ed.RecipientInfos[0].EncryptedKey
	key[len(key)-1] ^= 0x01
}

// sessionKeyLenIgnoringDecrypter is a crypto.Decrypter that ignores the
// SessionKeyLen option, like some HSM and KMS backed implementations do.
type sessionKeyLenIgnoringDecrypter struct {
	key *rsa.PrivateKey
}

func (d *sessionKeyLenIgnoringDecrypter) Public() crypto.PublicKey {
	return d.key.Public()
}

func (d *sessionKeyLenIgnoringDecrypter) Decrypt(rand io.Reader, ciphertext []byte, _ crypto.DecrypterOpts) ([]byte, error) {
	return d.key.Decrypt(rand, ciphertext, nil)
}

func TestDecryptErrorIsOpaque(t *testing.T) {
	fixture := UnmarshalTestFixture(EncryptedTestFixture)
	content := bytes.Repeat([]byte{'A'}, 31)

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		p7         func(t *testing.T) *PKCS7
		key        crypto.PrivateKey
		diagnostic string
	}{
		{
			// with SessionKeyLen set, a corrupted key results in a random
			// content key; GCM is used so that decryption fails reliably
			name: "corrupted encrypted key",
			p7: func(t *testing.T) *PKCS7 {
				p7 := encryptForTest(t, EncryptionAlgorithmAES128GCM, content, fixture.Certificate)
				modifyEnvelope(t, p7, corruptEncryptedKey)
				return p7
			},
			key:        fixture.PrivateKey,
			diagnostic: "cipher: message authentication failed",
		},
		{
			name: "wrong private key",
			p7: func(t *testing.T) *PKCS7 {
				return encryptForTest(t, EncryptionAlgorithmAES128GCM, content, fixture.Certificate)
			},
			key:        otherKey,
			diagnostic: "cipher: message authentication failed",
		},
		{
			// a content length of 31 results in a single padding byte (0x01);
			// changing the previous ciphertext block changes it to 0x02,
			// while the byte before it is 'A'
			name: "invalid CBC padding",
			p7: func(t *testing.T) *PKCS7 {
				p7 := encryptForTest(t, EncryptionAlgorithmAES128CBC, content, fixture.Certificate)
				modifyEnvelope(t, p7, func(ed *envelopedData) {
					ciphertext := ed.EncryptedContentInfo.EncryptedContent.Bytes
					ciphertext[len(ciphertext)-17] ^= 0x01 ^ 0x02
				})
				return p7
			},
			key:        fixture.PrivateKey,
			diagnostic: "pkcs7: invalid padding",
		},
		{
			name: "GCM authentication failure",
			p7: func(t *testing.T) *PKCS7 {
				p7 := encryptForTest(t, EncryptionAlgorithmAES128GCM, content, fixture.Certificate)
				modifyEnvelope(t, p7, func(ed *envelopedData) {
					ciphertext := ed.EncryptedContentInfo.EncryptedContent.Bytes
					ciphertext[len(ciphertext)-1] ^= 0x01
				})
				return p7
			},
			key:        fixture.PrivateKey,
			diagnostic: "cipher: message authentication failed",
		},
		{
			// a 32 byte key, while AES-128 requires 16 bytes
			name: "content key size does not match algorithm",
			p7: func(t *testing.T) *PKCS7 {
				p7 := encryptForTest(t, EncryptionAlgorithmAES256GCM, content, fixture.Certificate)
				modifyEnvelope(t, p7, func(ed *envelopedData) {
					ed.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm = OIDEncryptionAlgorithmAES128GCM
				})
				return p7
			},
			key:        fixture.PrivateKey,
			diagnostic: "cipher: message authentication failed",
		},
		{
			name: "content key size does not match algorithm, SessionKeyLen ignored",
			p7: func(t *testing.T) *PKCS7 {
				p7 := encryptForTest(t, EncryptionAlgorithmAES256GCM, content, fixture.Certificate)
				modifyEnvelope(t, p7, func(ed *envelopedData) {
					ed.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm = OIDEncryptionAlgorithmAES128GCM
				})
				return p7
			},
			key:        &sessionKeyLenIgnoringDecrypter{key: fixture.PrivateKey},
			diagnostic: "pkcs7: content key length 32; expected 16",
		},
		{
			name: "corrupted encrypted key, SessionKeyLen ignored",
			p7: func(t *testing.T) *PKCS7 {
				p7 := encryptForTest(t, EncryptionAlgorithmAES128GCM, content, fixture.Certificate)
				modifyEnvelope(t, p7, corruptEncryptedKey)
				return p7
			},
			key:        &sessionKeyLenIgnoringDecrypter{key: fixture.PrivateKey},
			diagnostic: rsa.ErrDecryption.Error(),
		},
	}

	var errorText string
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.p7(t).Decrypt(fixture.Certificate, tt.key)
			if err == nil {
				t.Fatalf("expected an error, got plaintext %x", got)
			}
			if got != nil {
				t.Errorf("expected no plaintext, got %x", got)
			}

			var decryptErr *DecryptError
			if !errors.As(err, &decryptErr) {
				t.Fatalf("expected a *DecryptError, got %T: %v", err, err)
			}
			if decryptErr.Diagnostic() != tt.diagnostic {
				t.Errorf("expected diagnostic %q, got %q", tt.diagnostic, decryptErr.Diagnostic())
			}

			if errorText == "" {
				errorText = err.Error()
			} else if err.Error() != errorText {
				t.Errorf("error text %q differs from %q", err.Error(), errorText)
			}

			formatted := fmt.Sprintf("%v %+v %#v %s %q", err, err, err, err, err)
			if strings.Contains(formatted, decryptErr.Diagnostic()) {
				t.Errorf("formatted error %q reveals the diagnostic", formatted)
			}
		})
	}
}

func TestDecryptChecksParametersBeforeKey(t *testing.T) {
	fixture := UnmarshalTestFixture(EncryptedTestFixture)
	content := []byte("Hello Secret World!")

	tests := []struct {
		name    string
		alg     int
		modify  func(ed *envelopedData)
		wantErr string
	}{
		{
			name: "unsupported content encryption algorithm",
			alg:  EncryptionAlgorithmAES128CBC,
			modify: func(ed *envelopedData) {
				ed.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 3, 4}
			},
			wantErr: ErrUnsupportedAlgorithm.Error(),
		},
		{
			name: "IV length",
			alg:  EncryptionAlgorithmAES128CBC,
			modify: func(ed *envelopedData) {
				params := &ed.EncryptedContentInfo.ContentEncryptionAlgorithm.Parameters
				params.Bytes = params.Bytes[:8]
			},
			wantErr: "pkcs7: encryption algorithm parameters are malformed",
		},
		{
			name: "malformed GCM parameters",
			alg:  EncryptionAlgorithmAES128GCM,
			modify: func(ed *envelopedData) {
				ed.EncryptedContentInfo.ContentEncryptionAlgorithm.Parameters.Bytes = []byte{0x01}
			},
			wantErr: "pkcs7: encryption algorithm parameters are malformed",
		},
		{
			name: "ciphertext length",
			alg:  EncryptionAlgorithmAES128CBC,
			modify: func(ed *envelopedData) {
				ciphertext := &ed.EncryptedContentInfo.EncryptedContent.Bytes
				*ciphertext = (*ciphertext)[:len(*ciphertext)-1]
			},
			wantErr: "pkcs7: ciphertext is not a multiple of the block size",
		},
	}

	// With SessionKeyLen, decrypting a corrupted key doesn't fail, so the
	// order of checks is only observable with a decrypter that ignores it.
	decrypters := []struct {
		name string
		key  crypto.PrivateKey
	}{
		{"rsa", fixture.PrivateKey},
		{"SessionKeyLen ignored", &sessionKeyLenIgnoringDecrypter{key: fixture.PrivateKey}},
	}

	for _, tt := range tests {
		tt := tt
		for _, decrypter := range decrypters {
			decrypter := decrypter
			for _, corruptKey := range []bool{false, true} {
				corruptKey := corruptKey
				t.Run(fmt.Sprintf("%s/%s/corrupted key=%t", tt.name, decrypter.name, corruptKey), func(t *testing.T) {
					p7 := encryptForTest(t, tt.alg, content, fixture.Certificate)
					modifyEnvelope(t, p7, func(ed *envelopedData) {
						tt.modify(ed)
						if corruptKey {
							corruptEncryptedKey(ed)
						}
					})

					// the result must not depend on whether the key is valid
					_, err := p7.Decrypt(fixture.Certificate, decrypter.key)
					if err == nil || err.Error() != tt.wantErr {
						t.Fatalf("expected error %q, got %v", tt.wantErr, err)
					}
					var decryptErr *DecryptError
					if errors.As(err, &decryptErr) {
						t.Errorf("expected a parameter error, got a *DecryptError")
					}
				})
			}
		}
	}
}

func TestDecryptUsingPSKErrors(t *testing.T) {
	previous := ContentEncryptionAlgorithm
	ContentEncryptionAlgorithm = EncryptionAlgorithmAES128GCM
	defer func() {
		ContentEncryptionAlgorithm = previous
	}()

	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	der, err := EncryptUsingPSK([]byte("Hello Secret World!"), key)
	if err != nil {
		t.Fatal(err)
	}
	p7, err := Parse(der)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("wrong key length", func(t *testing.T) {
		_, err := p7.DecryptUsingPSK(make([]byte, 32))
		if err == nil {
			t.Fatal("expected an error")
		}
		var decryptErr *DecryptError
		if errors.As(err, &decryptErr) {
			t.Errorf("expected a usage error, got a *DecryptError")
		}
		if !strings.Contains(err.Error(), "key length 32") {
			t.Errorf("expected error to report the key length, got %v", err)
		}
	})

	t.Run("wrong key", func(t *testing.T) {
		wrongKey := make([]byte, 16)
		_, err := p7.DecryptUsingPSK(wrongKey)
		var decryptErr *DecryptError
		if !errors.As(err, &decryptErr) {
			t.Fatalf("expected a *DecryptError, got %T: %v", err, err)
		}
	})
}

func TestDecryptMalformedOAEPParameters(t *testing.T) {
	recipient := UnmarshalTestFixture(openSSLRecipientFixture)
	block, _ := pem.Decode([]byte(openSSLOAEPSHA384Fixture))
	if block == nil {
		t.Fatal("failed decoding the fixture")
	}

	for _, corruptKey := range []bool{false, true} {
		corruptKey := corruptKey
		t.Run(fmt.Sprintf("corrupted key=%t", corruptKey), func(t *testing.T) {
			p7, err := Parse(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			modifyEnvelope(t, p7, func(ed *envelopedData) {
				// a SEQUENCE claiming more content than available
				ed.RecipientInfos[0].KeyEncryptionAlgorithm.Parameters = asn1.RawValue{FullBytes: []byte{0x30, 0x05, 0x01}}
				if corruptKey {
					corruptEncryptedKey(ed)
				}
			})

			_, err = p7.Decrypt(recipient.Certificate, recipient.PrivateKey)
			const want = "pkcs7: failed unmarshaling key encryption algorithm parameters"
			if err == nil || err.Error() != want {
				t.Fatalf("expected error %q, got %v", want, err)
			}
		})
	}
}
