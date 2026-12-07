package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CAManager manages the local root CA and dynamically issues leaf certificates per SNI/host.
type CAManager struct {
	dir      string
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	spkiHash string

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

// NewCAManager loads an existing Root CA from dir or generates and persists a new ECDSA P-256 Root CA.
func NewCAManager(dir string) (*CAManager, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create ca dir: %w", err)
	}

	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	var rootCert *x509.Certificate
	var rootKey *ecdsa.PrivateKey

	certPEM, errCert := os.ReadFile(certPath)
	keyPEM, errKey := os.ReadFile(keyPath)
	if errCert == nil && errKey == nil {
		cBlock, _ := pem.Decode(certPEM)
		kBlock, _ := pem.Decode(keyPEM)
		if cBlock != nil && kBlock != nil {
			c, e1 := x509.ParseCertificate(cBlock.Bytes)
			k, e2 := x509.ParseECPrivateKey(kBlock.Bytes)
			if e1 == nil && e2 == nil && time.Now().Before(c.NotAfter.Add(-24*time.Hour)) {
				rootCert = c
				rootKey = k
			}
		}
	}

	if rootCert == nil || rootKey == nil {
		var err error
		rootCert, rootKey, err = generateRootCA(certPath, keyPath)
		if err != nil {
			return nil, err
		}
	}

	sum := sha256.Sum256(rootCert.RawSubjectPublicKeyInfo)
	spkiHash := base64.StdEncoding.EncodeToString(sum[:])

	return &CAManager{
		dir:      dir,
		rootCert: rootCert,
		rootKey:  rootKey,
		spkiHash: spkiHash,
		cache:    make(map[string]*tls.Certificate),
	}, nil
}

// SPKIHash returns the base64-encoded SHA-256 hash of the CA SubjectPublicKeyInfo,
// compatible with Chrome's --ignore-certificate-errors-spki-list flag.
func (m *CAManager) SPKIHash() string {
	return m.spkiHash
}

// CertPath returns the filesystem path of the Root CA PEM certificate.
func (m *CAManager) CertPath() string {
	return filepath.Join(m.dir, "ca.crt")
}

// GetCertificate returns a cached or freshly signed leaf certificate for the requested SNI or fallback host.
func (m *CAManager) GetCertificate(hello *tls.ClientHelloInfo, fallbackHost string) (*tls.Certificate, error) {
	host := ""
	if hello != nil && hello.ServerName != "" {
		host = hello.ServerName
	} else if fallbackHost != "" {
		host = fallbackHost
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		host = "localhost"
	}

	m.mu.RLock()
	if cert, ok := m.cache[host]; ok {
		m.mu.RUnlock()
		return cert, nil
	}
	m.mu.RUnlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	if cert, ok := m.cache[host]; ok {
		return cert, nil
	}

	leaf, err := m.issueLeaf(host)
	if err != nil {
		return nil, err
	}
	m.cache[host] = leaf
	return leaf, nil
}

func (m *CAManager) issueLeaf(host string) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"Carcara MITM Leaf"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.rootCert, &priv.PublicKey, m.rootKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}

	return &tls.Certificate{
		Certificate: [][]byte{der, m.rootCert.Raw},
		PrivateKey:  priv,
	}, nil
}

func generateRootCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate root CA key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Carcara Local MITM Root CA",
			Organization: []string{"Carcara TLS Parity Analyzer"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create root CA cert: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}

	certOut := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	keyOut := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := os.WriteFile(certPath, certOut, 0o644); err != nil {
		return nil, nil, fmt.Errorf("write ca.crt: %w", err)
	}
	if err := os.WriteFile(keyPath, keyOut, 0o600); err != nil {
		return nil, nil, fmt.Errorf("write ca.key: %w", err)
	}

	return parsed, priv, nil
}
