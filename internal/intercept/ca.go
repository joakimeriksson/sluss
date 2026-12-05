// Package intercept terminates TLS from a box for hosts where a rule says to
// inject secrets, swaps surrogates for real values on the way out and real
// values for surrogates on the way in, and forwards to the real host.
package intercept

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CA is the sandbox certificate authority that boxes trust.
type CA struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer

	mu    sync.Mutex
	leafs map[string]leafEntry
}

type leafEntry struct {
	cert    *tls.Certificate
	renewAt time.Time
}

// maxLeafs bounds the leaf cache.
const maxLeafs = 1024

// CommonName of the CA certificate.
const CommonName = "sluss sandbox CA"

// LoadOrCreateCA loads dir/ca.crt and dir/ca.key, or creates both if
// neither exists. Having only one of them is an error: a new CA would not
// be trusted where the old one was installed.
func LoadOrCreateCA(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	crtPath, keyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	crtPEM, crtErr := os.ReadFile(crtPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	switch {
	case crtErr == nil && keyErr == nil:
		return parseCA(crtPEM, keyPEM)
	case errors.Is(crtErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist):
		return createCA(crtPath, keyPath)
	case crtErr != nil && !errors.Is(crtErr, os.ErrNotExist):
		return nil, crtErr
	case keyErr != nil && !errors.Is(keyErr, os.ErrNotExist):
		return nil, keyErr
	default:
		return nil, fmt.Errorf("intercept: only one of %s and %s exists; remove it to create a new CA", crtPath, keyPath)
	}
}

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

func createCA(crtPath, keyPath string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	ski := sha1.Sum(pub)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: CommonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          ski[:],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(keyPEM); err != nil {
		f.Close()
		os.Remove(keyPath)
		return nil, err
	}
	if err := f.Close(); err != nil {
		os.Remove(keyPath)
		return nil, err
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(crtPath, crtPEM, 0o644); err != nil {
		os.Remove(keyPath)
		return nil, err
	}
	return parseCA(crtPEM, keyPEM)
}

func parseCA(crtPEM, keyPEM []byte) (*CA, error) {
	cb, _ := pem.Decode(crtPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, errors.New("intercept: ca.crt: no certificate")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("intercept: ca.crt: %w", err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("intercept: ca.key: no key")
	}
	var key any
	switch kb.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(kb.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(kb.Bytes)
	default:
		err = fmt.Errorf("unsupported key type %s", kb.Type)
	}
	if err != nil {
		return nil, errors.New("intercept: ca.key: cannot parse key")
	}
	ek, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("intercept: ca.key: not an ECDSA key")
	}
	if !ek.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("intercept: ca.key does not match ca.crt")
	}
	if !cert.IsCA {
		return nil, errors.New("intercept: ca.crt is not a CA")
	}
	return &CA{cert: cert, der: cb.Bytes, key: ek, leafs: map[string]leafEntry{}}, nil
}

// CertPEM returns the CA certificate in PEM, for installing into boxes.
func (c *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})
}

// Certificate returns the parsed CA certificate.
func (c *CA) Certificate() *x509.Certificate { return c.cert }

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// Leaf returns a server certificate for host (a DNS name or an IP address)
// signed by the CA, valid from a day ago to 30 days ahead. Leaves are
// cached per host and renewed well before they expire.
func (c *CA) Leaf(host string) (*tls.Certificate, error) {
	host = normHost(host)
	if host == "" {
		return nil, errors.New("intercept: empty host")
	}
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.leafs[host]; ok && now.Before(e.renewAt) {
		c.mu.Unlock()
		return e.cert, nil
	}
	c.mu.Unlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId:        c.cert.SubjectKeyId,
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	if tmpl.NotAfter.After(c.cert.NotAfter) {
		tmpl.NotAfter = c.cert.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	tc := &tls.Certificate{Certificate: [][]byte{der, c.der}, PrivateKey: key, Leaf: leaf}

	c.mu.Lock()
	if len(c.leafs) >= maxLeafs {
		for h, e := range c.leafs {
			if !now.Before(e.renewAt) {
				delete(c.leafs, h)
			}
		}
		for h := range c.leafs {
			if len(c.leafs) < maxLeafs*3/4 {
				break
			}
			delete(c.leafs, h)
		}
	}
	c.leafs[host] = leafEntry{cert: tc, renewAt: now.Add(7 * 24 * time.Hour)}
	c.mu.Unlock()
	return tc, nil
}
