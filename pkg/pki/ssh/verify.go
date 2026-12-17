//
// Copyright 2021 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ssh

import (
	"bytes"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"
)

// signingKey returns the key material a signature is actually made with,
// unwrapping an SSH certificate so that a bare key and the same key inside a
// certificate compare equal.
func signingKey(k ssh.PublicKey) ssh.PublicKey {
	if cert, ok := k.(*ssh.Certificate); ok && cert.Key != nil {
		return cert.Key
	}
	return k
}

func Verify(message io.Reader, armoredSignature []byte, publicKey []byte) error {
	decodedSignature, err := Decode(armoredSignature)
	if err != nil {
		return err
	}

	desiredPk, _, _, _, err := ssh.ParseAuthorizedKey(publicKey)
	if err != nil {
		return err
	}

	// PROTOCOL.sshsig puts the signing key inside the signature, and that is the
	// key ssh-keygen -Y verify checks against. Rekor verifies against the key the
	// entry supplies instead, and canonicalizes the signature by re-wrapping it
	// around whatever key the blob carried, so without this check an entry can
	// record a signature naming one key next to a publicKey field holding another.
	if !bytes.Equal(signingKey(decodedSignature.pk).Marshal(), signingKey(desiredPk).Marshal()) {
		return fmt.Errorf("public key in signature (%s) does not match the public key provided (%s)",
			ssh.FingerprintSHA256(decodedSignature.pk), ssh.FingerprintSHA256(desiredPk))
	}

	// Hash the message so we can verify it against the signature.
	h := supportedHashAlgorithms[decodedSignature.hashAlg]()
	if _, err := io.Copy(h, message); err != nil {
		return err
	}
	hm := h.Sum(nil)

	toVerify := MessageWrapper{
		Namespace:     "file",
		HashAlgorithm: decodedSignature.hashAlg,
		Hash:          string(hm),
	}
	signedMessage := ssh.Marshal(toVerify)
	signedMessage = append([]byte(magicHeader), signedMessage...)
	return desiredPk.Verify(signedMessage, decodedSignature.signature)
}
