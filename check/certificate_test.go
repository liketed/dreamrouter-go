package check

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/liketed/dreamrouter-go/fakerouter"
)

func makeCert(t *testing.T, days int, eku []x509.ExtKeyUsage, dns []string, ips ...string) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	start := time.Now().Add(-time.Hour)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: start,
		NotAfter: start.Add(time.Duration(days) * 24 * time.Hour), ExtKeyUsage: eku, DNSNames: dns}
	if len(dns) > 0 {
		tmpl.Subject.CommonName = dns[0]
	}
	for _, ip := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}

func TestCertificate(t *testing.T) {
	server := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	good, goodKey := makeCert(t, 825, server, []string{"gw.home.internal"}, "192.168.1.1")
	if w, err := Certificate(good, goodKey, "192.168.1.1"); err != nil || len(w) != 0 {
		t.Fatalf("good certificate: %v, %v", w, err)
	}
	if w, err := Certificate(good, goodKey, "gw.home.internal"); err != nil || len(w) != 0 {
		t.Fatalf("by name: %v, %v", w, err)
	}

	warns := map[string]struct {
		crt, key, host, want string
	}{}
	long, longKey := makeCert(t, 3650, server, []string{"gw.home.internal"})
	warns["10 years"] = struct{ crt, key, host, want string }{long, longKey, "", "valid for 3650 days"}
	noEKU, noEKUKey := makeCert(t, 365, nil, []string{"gw.home.internal"})
	warns["no EKU"] = struct{ crt, key, host, want string }{noEKU, noEKUKey, "", "no extended key usage"}
	client, clientKey := makeCert(t, 365, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, []string{"gw.home.internal"})
	warns["client only"] = struct{ crt, key, host, want string }{client, clientKey, "", "doesn't include server authentication"}
	warns["other host"] = struct{ crt, key, host, want string }{good, goodKey, "192.168.1.2", "doesn't cover 192.168.1.2"}
	for what, tc := range warns {
		w, err := Certificate(tc.crt, tc.key, tc.host)
		if err != nil || len(w) != 1 || !strings.Contains(w[0], tc.want) {
			t.Errorf("%s: %q, %v; want a warning with %q", what, w, err, tc.want)
		}
	}

	expired, expiredKey := fakerouter.NewCertificate(time.Now().Add(-time.Minute), "old.home.internal")
	ipOnly, ipOnlyKey := makeCert(t, 365, server, nil, "192.168.1.1")
	_, otherKey := makeCert(t, 365, server, []string{"x.home.internal"})
	errs := map[string]struct{ crt, key, want string }{
		"not PEM":   {"nonsense", goodKey, "not PEM"},
		"wrong key": {good, otherKey, "not the certificate's key"},
		"encrypted": {good, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n", "encrypted"},
		"expired":   {expired, expiredKey, "expired"},
		"IP only":   {ipOnly, ipOnlyKey, "needs a host name"},
	}
	for what, tc := range errs {
		if _, err := Certificate(tc.crt, tc.key, ""); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error with %q", what, err, tc.want)
		}
	}
}

func TestHostOnly(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.1.1": "192.168.1.1", "https://192.168.1.1:443/": "192.168.1.1",
		"gw.home.internal": "gw.home.internal", "[::1]:8443": "::1",
	} {
		if got := HostOnly(in); got != want {
			t.Errorf("HostOnly(%q) = %q, want %q", in, got, want)
		}
	}
}
