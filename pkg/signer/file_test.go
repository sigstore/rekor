/*
Copyright The Rekor Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package signer

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/sigstore/sigstore/pkg/signature"
	"go.step.sm/crypto/pemutil"
)

const testEcdsaKey = `
-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-256-CBC,1ee56fe067d83265fe430391edfa6586

W5NqqRe5rOVe4OvxehYKm6wscR1JFoyRyd8M+Rutp8Q2lxPuKFhR4FZ61b0yy6pr
LGJGQWOTIZxrNZ8g4JeS9I3huDWGloZRI2fbTg69HK4EiQQWUc1wS1TWAVoaf4fr
LclBWxp2UzqHDaNJ0/2DoGFZhaeMU84VA1O41lO+p5Cx4bms0yWeEHwOrf2AmnNY
l5Zm9zoPpXxaDEPSTs5c1loRmmxPHKgb68oZPxEnsCg=
-----END EC PRIVATE KEY-----`

func TestFile(t *testing.T) {
	testKeyPass := `password123`
	td := t.TempDir()
	keyFile := filepath.Join(td, "ecdsa-key.pem")
	if err := os.WriteFile(keyFile, []byte(testEcdsaKey), 0644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		keyPath string
		keyPass string
		wantErr bool
	}{
		{
			name:    "valid ecdsa",
			keyPath: keyFile,
			keyPass: testKeyPass,
			wantErr: false,
		},
		{
			name:    "invalid pass",
			keyPath: keyFile,
			keyPass: "123",
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc := tc
			_, err := NewFile(tc.keyPath, tc.keyPass)
			if tc.wantErr != (err != nil) {
				t.Errorf("NewFile() expected %t, got err %s", tc.wantErr, err)
			}
		})
	}
}

func TestFileDefaultHash(t *testing.T) {
	msg := []byte("test payload for file signer")

	newECDSAKey := func(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
		t.Helper()
		priv, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatalf("generating ECDSA key: %v", err)
		}
		return priv
	}

	marshalPKCS8 := func(t *testing.T, key any) []byte {
		t.Helper()
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("marshaling PKCS#8 private key: %v", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}

	p256Key := newECDSAKey(t, elliptic.P256())
	p384Key := newECDSAKey(t, elliptic.P384())
	p521Key := newECDSAKey(t, elliptic.P521())

	p384SEC1DER, err := x509.MarshalECPrivateKey(p384Key)
	if err != nil {
		t.Fatalf("marshaling SEC1 P-384 key: %v", err)
	}
	p384SEC1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: p384SEC1DER})

	p384EncryptedBlock, err := pemutil.Serialize(p384Key, pemutil.WithPassword([]byte("p384-secret")))
	if err != nil {
		t.Fatalf("encrypting P-384 key: %v", err)
	}
	p384EncryptedPEM := pem.EncodeToMemory(p384EncryptedBlock)

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating Ed25519 key: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA-2048 key: %v", err)
	}

	tests := []struct {
		name          string
		pemBytes      []byte
		keyPass       string
		wantVerifier  func(t *testing.T) signature.Verifier
		wrongVerifier func(t *testing.T) signature.Verifier
	}{
		{
			name:     "ecdsa P-256 PKCS#8 uses SHA-256",
			pemBytes: marshalPKCS8(t, p256Key),
			wantVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadECDSAVerifier(&p256Key.PublicKey, crypto.SHA256)
				if err != nil {
					t.Fatalf("LoadECDSAVerifier(SHA256): %v", err)
				}
				return v
			},
			wrongVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadECDSAVerifier(&p256Key.PublicKey, crypto.SHA384)
				if err != nil {
					t.Fatalf("LoadECDSAVerifier(SHA384): %v", err)
				}
				return v
			},
		},
		{
			name:     "ecdsa P-384 PKCS#8 uses SHA-384",
			pemBytes: marshalPKCS8(t, p384Key),
			wantVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadECDSAVerifier(&p384Key.PublicKey, crypto.SHA384)
				if err != nil {
					t.Fatalf("LoadECDSAVerifier(SHA384): %v", err)
				}
				return v
			},
			wrongVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadECDSAVerifier(&p384Key.PublicKey, crypto.SHA256)
				if err != nil {
					t.Fatalf("LoadECDSAVerifier(SHA256): %v", err)
				}
				return v
			},
		},
		{
			name:     "ecdsa P-384 SEC1 uses SHA-384",
			pemBytes: p384SEC1PEM,
			wantVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadECDSAVerifier(&p384Key.PublicKey, crypto.SHA384)
				if err != nil {
					t.Fatalf("LoadECDSAVerifier(SHA384): %v", err)
				}
				return v
			},
			wrongVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadECDSAVerifier(&p384Key.PublicKey, crypto.SHA256)
				if err != nil {
					t.Fatalf("LoadECDSAVerifier(SHA256): %v", err)
				}
				return v
			},
		},
		{
			name:     "ecdsa P-384 encrypted uses SHA-384",
			pemBytes: p384EncryptedPEM,
			keyPass:  "p384-secret",
			wantVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadECDSAVerifier(&p384Key.PublicKey, crypto.SHA384)
				if err != nil {
					t.Fatalf("LoadECDSAVerifier(SHA384): %v", err)
				}
				return v
			},
			wrongVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadECDSAVerifier(&p384Key.PublicKey, crypto.SHA256)
				if err != nil {
					t.Fatalf("LoadECDSAVerifier(SHA256): %v", err)
				}
				return v
			},
		},
		{
			name:     "ecdsa P-521 PKCS#8 uses SHA-512",
			pemBytes: marshalPKCS8(t, p521Key),
			wantVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadECDSAVerifier(&p521Key.PublicKey, crypto.SHA512)
				if err != nil {
					t.Fatalf("LoadECDSAVerifier(SHA512): %v", err)
				}
				return v
			},
			wrongVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadECDSAVerifier(&p521Key.PublicKey, crypto.SHA256)
				if err != nil {
					t.Fatalf("LoadECDSAVerifier(SHA256): %v", err)
				}
				return v
			},
		},
		{
			name:     "ed25519 PKCS#8 uses pure Ed25519",
			pemBytes: marshalPKCS8(t, edPriv),
			wantVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadED25519Verifier(edPub)
				if err != nil {
					t.Fatalf("LoadED25519Verifier: %v", err)
				}
				return v
			},
			wrongVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadED25519phVerifier(edPub)
				if err != nil {
					t.Fatalf("LoadED25519phVerifier: %v", err)
				}
				return v
			},
		},
		{
			name:     "rsa 2048 PKCS#8 uses PKCS1v15 SHA-256",
			pemBytes: marshalPKCS8(t, rsaKey),
			wantVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadRSAPKCS1v15Verifier(&rsaKey.PublicKey, crypto.SHA256)
				if err != nil {
					t.Fatalf("LoadRSAPKCS1v15Verifier(SHA256): %v", err)
				}
				return v
			},
			wrongVerifier: func(t *testing.T) signature.Verifier {
				v, err := signature.LoadRSAPKCS1v15Verifier(&rsaKey.PublicKey, crypto.SHA384)
				if err != nil {
					t.Fatalf("LoadRSAPKCS1v15Verifier(SHA384): %v", err)
				}
				return v
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keyPath := filepath.Join(t.TempDir(), "key.pem")
			if err := os.WriteFile(keyPath, tc.pemBytes, 0600); err != nil {
				t.Fatalf("writing key file: %v", err)
			}

			s, err := NewFile(keyPath, tc.keyPass)
			if err != nil {
				t.Fatalf("NewFile() unexpected error: %v", err)
			}

			sig, err := s.SignMessage(bytes.NewReader(msg))
			if err != nil {
				t.Fatalf("SignMessage() unexpected error: %v", err)
			}

			if err := s.VerifySignature(bytes.NewReader(sig), bytes.NewReader(msg)); err != nil {
				t.Fatalf("VerifySignature() unexpected error: %v", err)
			}

			if err := tc.wantVerifier(t).VerifySignature(bytes.NewReader(sig), bytes.NewReader(msg)); err != nil {
				t.Fatalf("signature failed verification with expected verifier: %v", err)
			}

			if err := tc.wrongVerifier(t).VerifySignature(bytes.NewReader(sig), bytes.NewReader(msg)); err == nil {
				t.Fatalf("expected signature verification with mismatched verifier to fail")
			}
		})
	}
}

func TestFileUnsupportedKeys(t *testing.T) {
	p224Key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("generating P-224 key: %v", err)
	}
	p224DER, err := x509.MarshalECPrivateKey(p224Key)
	if err != nil {
		t.Fatalf("marshaling P-224 key: %v", err)
	}

	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating P-256 key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&p256Key.PublicKey)
	if err != nil {
		t.Fatalf("marshaling public key: %v", err)
	}

	tests := []struct {
		name     string
		pemBytes []byte
	}{
		{
			name:     "ecdsa P-224 rejected",
			pemBytes: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: p224DER}),
		},
		{
			name:     "public key PEM rejected",
			pemBytes: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keyPath := filepath.Join(t.TempDir(), "key.pem")
			if err := os.WriteFile(keyPath, tc.pemBytes, 0600); err != nil {
				t.Fatalf("writing key file: %v", err)
			}
			if _, err := NewFile(keyPath, ""); err == nil {
				t.Fatalf("expected NewFile() to fail for %s", tc.name)
			}
		})
	}
}
