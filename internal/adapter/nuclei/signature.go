package nuclei

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/gob"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// publicKey reads the key the engine trusts from its certificate.
func publicKey(path string) (*ecdsa.PublicKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("nuclei: no PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("nuclei: certificate has a %T", cert.PublicKey)
	}
	return key, nil
}

// verify checks the "# digest: <hex>:<fragment>" line at the end of a
// template the way the engine does. The engine also signs files a template
// imports; such a template would fail here and be reported.
func verify(data []byte, key *ecdsa.PublicKey) bool {
	at := bytes.LastIndex(data, []byte("# digest: "))
	if at < 0 {
		return false
	}
	content := bytes.ReplaceAll(bytes.TrimSpace(data[:at]), []byte("\r\n"), []byte("\n"))
	digest, _, _ := bytes.Cut(bytes.TrimSpace(data[at+len("# digest: "):]), []byte(":"))
	raw, err := hex.DecodeString(string(digest))
	if err != nil {
		return false
	}
	var signature []byte
	if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&signature); err != nil {
		return false
	}
	sum := sha256.Sum256(content)
	return ecdsa.VerifyASN1(key, sum[:], signature)
}
