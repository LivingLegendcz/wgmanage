package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LoadOrCreateSelfSigned loads <dir>/selfsigned.{crt,key} or creates them.
// The certificate is reused across restarts so that its fingerprint stays
// stable. Returns the certificate and its SHA-256 fingerprint.
func LoadOrCreateSelfSigned(dir string, hosts []string) (tls.Certificate, string, error) {
	crtPath := filepath.Join(dir, "selfsigned.crt")
	keyPath := filepath.Join(dir, "selfsigned.key")

	if cert, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		switch {
		case err != nil:
		case !time.Now().Before(leaf.NotAfter.Add(-24 * time.Hour)):
			slog.Info("self-signed certificate expires soon, regenerating")
		case !coversHosts(leaf, hosts):
			slog.Warn("self-signed certificate does not cover the current host names/IPs, regenerating (fingerprint changes)", "hosts", hosts)
		default:
			if err := tightenKeyPerms(keyPath); err != nil {
				return tls.Certificate{}, "", err
			}
			return cert, Fingerprint(cert.Certificate[0]), nil
		}
	}

	if err := os.MkdirAll(dir, 0700); err != nil {
		return tls.Certificate{}, "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "wgmanage"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	for _, h := range hosts {
		if h == "" {
			continue
		}
		h = strings.Trim(h, "[]")
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	os.Remove(keyPath) // WriteFile keeps the mode of an existing file
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("write key: %w", err)
	}
	if err := os.WriteFile(crtPath, crtPEM, 0644); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("write cert: %w", err)
	}
	cert, err := tls.X509KeyPair(crtPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return cert, Fingerprint(der), nil
}

// coversHosts reports whether every non-empty host is in the certificate SANs.
func coversHosts(leaf *x509.Certificate, hosts []string) bool {
	for _, h := range hosts {
		h = strings.Trim(h, "[]")
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			found := false
			for _, c := range leaf.IPAddresses {
				if c.Equal(ip) {
					found = true
				}
			}
			if !found {
				return false
			}
		} else if leaf.VerifyHostname(h) != nil {
			return false
		}
	}
	return true
}

// tightenKeyPerms makes sure the private key is not readable by others.
func tightenKeyPerms(keyPath string) error {
	fi, err := os.Stat(keyPath)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		slog.Warn("self-signed private key was readable by group/others, fixing permissions to 0600", "path", keyPath, "mode", fi.Mode().Perm().String())
		if err := os.Chmod(keyPath, 0600); err != nil {
			return fmt.Errorf("chmod %s: %w", keyPath, err)
		}
	}
	return nil
}

// CertFingerprint returns the SHA-256 fingerprint of the certificate in
// <dir>/selfsigned.crt (for `wgmanage tls fingerprint`).
func CertFingerprint(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "selfsigned.crt"))
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("no certificate in %s", dir)
	}
	return Fingerprint(block.Bytes), nil
}

// Fingerprint returns the colon separated SHA-256 fingerprint of a DER cert.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}
