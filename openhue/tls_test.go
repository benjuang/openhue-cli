package openhue

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testBridgeID = "C42996FFFEC510A0"

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"Philips Hue"}, CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// issue returns a bridge-like server certificate: the bridge ID as common name, no IP SAN.
func (ca *testCA) issue(t *testing.T, bridgeID string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{Organization: []string{"Philips Hue"}, CommonName: bridgeID},
		DNSNames:     []string{bridgeID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// newTestBridge starts an HTTPS server presenting cert, reached by IP like a real bridge.
func newTestBridge(t *testing.T, cert tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, srv *httptest.Server, cfg *tls.Config) error {
	t.Helper()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = cfg
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
	}
	return err
}

func TestBridgeTLS_AcceptsConfiguredBridge(t *testing.T) {
	ca := newTestCA(t, "root-bridge")
	srv := newTestBridge(t, ca.issue(t, testBridgeID))
	c := &Config{BridgeID: testBridgeID}

	assert.NoError(t, get(t, srv, newBridgeTLSConfigWithRoots(ca.pool(), c.checkOrPinBridgeID)))
}

func TestBridgeTLS_BridgeIDIsCaseInsensitive(t *testing.T) {
	ca := newTestCA(t, "root-bridge")
	srv := newTestBridge(t, ca.issue(t, testBridgeID))
	c := &Config{BridgeID: "c42996fffec510a0"}

	assert.NoError(t, get(t, srv, newBridgeTLSConfigWithRoots(ca.pool(), c.checkOrPinBridgeID)))
}

func TestBridgeTLS_RefusesOtherBridge(t *testing.T) {
	ca := newTestCA(t, "root-bridge")
	srv := newTestBridge(t, ca.issue(t, "001788FFFE000000"))
	c := &Config{BridgeID: testBridgeID}

	err := get(t, srv, newBridgeTLSConfigWithRoots(ca.pool(), c.checkOrPinBridgeID))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "configuration expects bridge")
	assert.Equal(t, testBridgeID, c.BridgeID)
}

func TestBridgeTLS_RefusesUntrustedCA(t *testing.T) {
	trusted := newTestCA(t, "root-bridge")
	attacker := newTestCA(t, "root-bridge")
	// Same bridge ID, but signed by a CA that is not a Hue root.
	srv := newTestBridge(t, attacker.issue(t, testBridgeID))
	c := &Config{BridgeID: testBridgeID}

	err := get(t, srv, newBridgeTLSConfigWithRoots(trusted.pool(), c.checkOrPinBridgeID))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not signed by a Hue root CA")
}

func TestBridgeTLS_PinsFirstBridgeIDAndEnforcesIt(t *testing.T) {
	ca := newTestCA(t, "root-bridge")
	first := newTestBridge(t, ca.issue(t, testBridgeID))
	other := newTestBridge(t, ca.issue(t, "001788FFFE000000"))
	// No Key: nothing is saved to disk, the ID is only pinned for this run.
	c := &Config{}
	cfg := newBridgeTLSConfigWithRoots(ca.pool(), c.checkOrPinBridgeID)

	require.NoError(t, get(t, first, cfg))
	assert.Equal(t, testBridgeID, c.BridgeID)

	err := get(t, other, cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "configuration expects bridge")
}

func TestHueRootCAsParse(t *testing.T) {
	_, err := hueRootCAs()
	assert.NoError(t, err)
}
