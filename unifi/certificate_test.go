package unifi_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/liketed/dreamrouter-go/fakerouter"
	"github.com/liketed/dreamrouter-go/unifi"
)

func TestCertificates(t *testing.T) {
	r := fakerouter.New()
	defer r.Close()
	c := newClient(t, r, nil)
	ctx := context.Background()
	year := time.Now().AddDate(1, 0, 0)

	if list, err := c.ListCertificates(ctx); err != nil || len(list) != 0 {
		t.Fatalf("ListCertificates = %v, %v", list, err)
	}
	r.SetCustomRole(true)
	if _, err := c.ListCertificates(ctx); err == nil || !strings.Contains(err.Error(), "needs the Owner or a Super Administrator") {
		t.Fatalf("custom role: %v", err)
	}
	r.SetCustomRole(false)
	crt, key := fakerouter.NewCertificate(year, "gw.home.internal", "192.168.1.1")
	cert, err := c.UploadCertificate(ctx, "gw", crt, key)
	if err != nil || cert.ID == "" || cert.Active || cert.Name != "gw" || cert.Subject["CN"] != "gw.home.internal" {
		t.Fatalf("UploadCertificate = %+v, %v", cert, err)
	}
	if names := strings.Join(cert.DNSNames(), ","); names != "gw.home.internal,192.168.1.1" {
		t.Fatalf("DNSNames = %s", names)
	}
	if !strings.Contains(cert.Fingerprint, ":") || cert.ValidTo.Before(time.Now()) {
		t.Fatalf("fingerprint %q, valid to %v", cert.Fingerprint, cert.ValidTo)
	}
	if r.ActiveCertificate() != "" {
		t.Fatal("an uploaded certificate is active before it is activated")
	}

	// The router's refusals.
	otherCrt, otherKey := fakerouter.NewCertificate(year, "other.home.internal")
	refused := map[string]struct{ name, crt, key, code string }{
		"same name":        {"gw", otherCrt, otherKey, unifi.CodeCertificateDuplicate},
		"same certificate": {"gw2", crt, key, unifi.CodeCertificateDuplicate},
		"not PEM":          {"x", "nonsense", key, unifi.CodeCertificateMalformed},
		"wrong key":        {"x", otherCrt, key, unifi.CodeCertificateKeyMismatch},
		"no host name":     {"x", badName, badNameKey, unifi.CodeCertificateInvalidName},
		"expired":          {"x", expired, expiredKey, unifi.CodeCertificateExpired},
		"ed25519":          {"x", edCert, edKey, unifi.CodeCertificateKeyType},
	}
	for what, tc := range refused {
		if _, err := c.UploadCertificate(ctx, tc.name, tc.crt, tc.key); !unifi.HasCode(err, tc.code) {
			t.Errorf("%s: %v, want %s", what, err, tc.code)
		}
	}

	if err := c.SetCertificateActive(ctx, cert.ID, true); err != nil || r.ActiveCertificate() != "gw" {
		t.Fatalf("activate: %v, active %q", err, r.ActiveCertificate())
	}
	found, err := c.FindCertificate(ctx, "gw")
	if err != nil || !found.Active || found.ID != cert.ID {
		t.Fatalf("FindCertificate = %+v, %v", found, err)
	}
	if _, err := c.FindCertificate(ctx, "nope"); !unifi.IsNotFound(err) {
		t.Fatalf("FindCertificate(nope) = %v", err)
	}

	// A second certificate takes over when activated.
	crt2, key2 := fakerouter.NewCertificate(year, "gw2.home.internal")
	cert2, err := c.UploadCertificate(ctx, "gw2", crt2, key2)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetCertificateActive(ctx, cert2.ID, true); err != nil || r.ActiveCertificate() != "gw2" {
		t.Fatalf("activate gw2: %v, active %q", err, r.ActiveCertificate())
	}
	// Deactivating one that isn't active changes nothing.
	if err := c.SetCertificateActive(ctx, cert.ID, false); err != nil || r.ActiveCertificate() != "gw2" {
		t.Fatalf("deactivate inactive: %v, active %q", err, r.ActiveCertificate())
	}
	if err := c.SetCertificateActive(ctx, cert2.ID, false); err != nil || r.ActiveCertificate() != "" {
		t.Fatalf("deactivate: %v, active %q", err, r.ActiveCertificate())
	}

	// Deleting the active certificate goes back to the router's own.
	if err := c.SetCertificateActive(ctx, cert.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteCertificate(ctx, cert.ID); err != nil || r.ActiveCertificate() != "" {
		t.Fatalf("delete active: %v, active %q", err, r.ActiveCertificate())
	}
	if err := c.DeleteCertificate(ctx, cert.ID); !unifi.IsNotFound(err) {
		t.Fatalf("deleting again: %v", err)
	}
	if list, _ := c.ListCertificates(ctx); len(list) != 1 || list[0].Name != "gw2" {
		t.Fatalf("left: %+v", list)
	}
}

var (
	badName, badNameKey = fakerouter.NewCertificate(time.Now().AddDate(1, 0, 0), "not_a_host")
	expired, expiredKey = fakerouter.NewCertificate(time.Now().Add(-time.Hour), "old.home.internal")
	edCert, edKey       = ed25519Certificate()
)

func ed25519Certificate() (string, string) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), DNSNames: []string{"ed.home.internal"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		panic(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(priv)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}
