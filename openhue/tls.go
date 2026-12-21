package openhue

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	oh "github.com/openhue/openhue-go"
)

// Hue bridges serve a certificate signed by a Signify ("Philips Hue") root CA whose common name is the bridge ID
// (for example C42996FFFEC510A0). The certificate has no IP SAN, so Go's default hostname check cannot pass when
// connecting by IP. Instead, the chain is verified against the Hue root CAs shipped with openhue-go, and the common
// name is compared with the bridge ID saved in the configuration, as the Hue developer documentation recommends.
// The chain check alone would accept any genuine Hue bridge, including one an attacker owns.

const defaultRequestTimeout = 30 * time.Second

var errNoCertificate = errors.New("the Hue Bridge presented no certificate")

// hueRootCAs returns the pool of Hue Bridge root CA certificates.
func hueRootCAs() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(oh.HueBridgeRootCAs)) {
		return nil, errors.New("failed to parse the Hue Bridge root CA certificates")
	}
	return pool, nil
}

// verifyBridgeChain checks that the certificates presented by the bridge (leaf first) chain to one of roots.
func verifyBridgeChain(roots *x509.CertPool, certs []*x509.Certificate) error {
	if len(certs) == 0 {
		return errNoCertificate
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("the Hue Bridge certificate is not signed by a Hue root CA: %w", err)
	}
	return nil
}

// bridgeVerifier returns a VerifyConnection function that accepts only a certificate chaining to roots, then
// hands the bridge ID it carries (its common name) to checkID, which accepts or refuses it.
// VerifyConnection is used rather than VerifyPeerCertificate because it also runs on resumed sessions.
func bridgeVerifier(roots *x509.CertPool, checkID func(id string) error) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if err := verifyBridgeChain(roots, cs.PeerCertificates); err != nil {
			return err
		}
		return checkID(cs.PeerCertificates[0].Subject.CommonName)
	}
}

// errBridgeMismatch is returned when the bridge presents a certificate for another bridge than the configured one.
func errBridgeMismatch(got, want string) error {
	return fmt.Errorf("the Hue Bridge certificate is for bridge %q, but the configuration expects bridge %q. "+
		"If you replaced your bridge, run 'openhue setup' or 'openhue config' again", got, want)
}

// newBridgeTLSConfig returns a TLS configuration that verifies the bridge as described above.
func newBridgeTLSConfig(checkID func(id string) error) (*tls.Config, error) {
	roots, err := hueRootCAs()
	if err != nil {
		return nil, err
	}
	return newBridgeTLSConfigWithRoots(roots, checkID), nil
}

// newBridgeTLSConfigWithRoots is newBridgeTLSConfig with the trusted roots given, so tests can use their own CA.
func newBridgeTLSConfigWithRoots(roots *x509.CertPool, checkID func(id string) error) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// The default verification needs a hostname or IP SAN the bridge certificate does not have.
		// VerifyConnection below replaces it, and runs even when InsecureSkipVerify is set.
		InsecureSkipVerify: true,
		VerifyConnection:   bridgeVerifier(roots, checkID),
	}
}

// NewBridgeTransport returns an http.Transport that only talks to the Hue Bridge identified by the configuration.
func (c *Config) NewBridgeTransport() (*http.Transport, error) {
	tlsConfig, err := newBridgeTLSConfig(c.checkOrPinBridgeID)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return transport, nil
}

// NewBridgeHTTPClient returns an http.Client that only talks to the Hue Bridge identified by the configuration.
func (c *Config) NewBridgeHTTPClient() (*http.Client, error) {
	transport, err := c.NewBridgeTransport()
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: transport, Timeout: defaultRequestTimeout}, nil
}

// FetchBridgeID connects to the bridge at address, verifies that its certificate is signed by a Hue root CA
// and returns the bridge ID it carries.
func FetchBridgeID(address string, timeout time.Duration) (string, error) {
	var id string
	tlsConfig, err := newBridgeTLSConfig(func(presented string) error {
		id = presented
		return nil
	})
	if err != nil {
		return "", err
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(address, "443"), tlsConfig)
	if err != nil {
		return "", err
	}
	_ = conn.Close()
	if id == "" {
		return "", errors.New("the Hue Bridge certificate has no bridge ID")
	}
	return id, nil
}

// PinBridgeID connects to the configured bridge and records the ID its verified certificate carries, replacing any
// ID already set. It is meant for the commands that (re)configure the bridge. On failure, BridgeID is cleared, so
// that the ID gets pinned on the first successful connection instead.
func (c *Config) PinBridgeID(timeout time.Duration) error {
	c.BridgeID = ""
	id, err := FetchBridgeID(c.Bridge, timeout)
	if err != nil {
		return err
	}
	c.BridgeID = id
	return nil
}
