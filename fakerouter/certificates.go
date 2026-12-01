package fakerouter

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // the router's fingerprints are SHA-1
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// UniFi OS certificates (/api/userCertificates), with the router's checks:
// PEM certificate and key that match, RSA or EC, not expired, a host name in
// the Common Name or a DNS SAN, and no duplicate name or fingerprint. As on
// the router, fetching one certificate returns its key; the list doesn't.

type fakeCert struct {
	info map[string]any // the listed fields
	key  string
	cert string
}

var hostNameRE = regexp.MustCompile(`^(([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])\.)*([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])$`)

func validHost(name string) bool {
	name = strings.TrimPrefix(name, "*.")
	return name != "" && hostNameRE.MatchString(name)
}

func certErr(w http.ResponseWriter, code, msg string) { v2Err(w, http.StatusBadRequest, code, msg) }

// SetCustomRole gives the fake's account a custom role (e.g. full Network
// access only), as on a router where it isn't the Owner or a Super
// Administrator: certificates are then refused with HTTP 403.
func (r *Router) SetCustomRole(custom bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.customRole = custom
}

// ActiveCertificate returns the name of the certificate the router serves,
// or "" for its own self-signed one.
func (r *Router) ActiveCertificate() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.certs {
		if c.info["id"] == r.activeCert {
			return c.info["name"].(string)
		}
	}
	return ""
}

func (r *Router) certView(c fakeCert, withKey bool) map[string]any {
	out := map[string]any{}
	for k, v := range c.info {
		out[k] = v
	}
	out["active"] = c.info["id"] == r.activeCert
	if withKey {
		out["key"], out["cert"] = c.key, c.cert
	}
	return out
}

func (r *Router) userCertificates(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authorised(w, req) {
		return
	}
	if r.customRole {
		w.WriteHeader(http.StatusForbidden) // the router sends no body
		return
	}
	rest := strings.Trim(strings.TrimPrefix(req.URL.Path, "/api/userCertificates"), "/")
	id, action, _ := strings.Cut(rest, "/")
	idx := -1
	for i, c := range r.certs {
		if id != "" && c.info["id"] == id {
			idx = i
		}
	}
	if id != "" && idx < 0 {
		v2Err(w, http.StatusNotFound, "NOT_FOUND", "Certificate not found")
		return
	}
	switch {
	case id == "" && req.Method == http.MethodGet:
		list := []map[string]any{}
		for _, c := range r.certs {
			list = append(list, r.certView(c, false))
		}
		writeJSON(w, http.StatusOK, list)
	case id == "" && req.Method == http.MethodPost:
		var body struct{ Name, Key, Cert *string }
		if json.NewDecoder(req.Body).Decode(&body) != nil || body.Name == nil || body.Key == nil || body.Cert == nil {
			v2Err(w, http.StatusBadRequest, "VALIDATION_ERROR", "name, key and cert are required")
			return
		}
		r.uploadCert(w, *body.Name, *body.Cert, *body.Key)
	case action == "" && req.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, r.certView(r.certs[idx], true))
	case action == "status" && req.Method == http.MethodPut:
		var body struct{ Active *bool }
		if json.NewDecoder(req.Body).Decode(&body) != nil || body.Active == nil {
			v2Err(w, http.StatusBadRequest, "VALIDATION_ERROR", "active is required")
			return
		}
		c := r.certs[idx]
		switch {
		case !*body.Active && r.activeCert == id:
			r.activeCert = ""
		case *body.Active && r.activeCert != id:
			if time.Now().After(c.info["valid_to"].(time.Time)) {
				certErr(w, "USER_CERTIFICATE_EXPIRED", "The certificate has expired")
				return
			}
			r.activeCert = id
		}
		view := r.certView(c, false)
		view["active"] = *body.Active
		writeJSON(w, http.StatusOK, view)
	case action == "" && req.Method == http.MethodDelete:
		r.certs = append(r.certs[:idx], r.certs[idx+1:]...)
		if r.activeCert == id {
			r.activeCert = ""
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (r *Router) uploadCert(w http.ResponseWriter, name, certPEM, keyPEM string) {
	const malformed = "The certificate and/or key files are in the incorrect PEM format"
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		certErr(w, "USER_CERTIFICATE_MALFORMED", malformed)
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		certErr(w, "USER_CERTIFICATE_MALFORMED", malformed)
		return
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		if kb, _ := pem.Decode([]byte(keyPEM)); kb == nil {
			certErr(w, "USER_CERTIFICATE_MALFORMED", malformed)
		} else {
			certErr(w, "USER_CERTIFICATE_KEY_MISMATCH", "The certificate and private key do not match")
		}
		return
	}
	switch pair.PrivateKey.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey:
	default:
		certErr(w, "USER_CERTIFICATE_UNSUPPORTED_TYPE", "Only RSA and ECDSA certificate types are supported")
		return
	}
	hasHost := validHost(cert.Subject.CommonName)
	for _, d := range cert.DNSNames {
		hasHost = hasHost || validHost(d)
	}
	if !hasHost {
		certErr(w, "USER_CERTIFICATE_INVALID_CN", "The certificate must contain at least one valid hostname in either the Common Name or Subject Alternative Name")
		return
	}
	if time.Now().After(cert.NotAfter) || cert.NotBefore.After(cert.NotAfter) {
		certErr(w, "USER_CERTIFICATE_EXPIRED", "The certificate has expired")
		return
	}
	sum := sha1.Sum(cert.Raw) //nolint:gosec
	hexes := make([]string, len(sum))
	for i, b := range sum {
		hexes[i] = fmt.Sprintf("%02X", b)
	}
	fingerprint := strings.Join(hexes, ":")
	for _, c := range r.certs {
		if c.info["name"] == name || c.info["fingerprint"] == fingerprint {
			certErr(w, "USER_CERTIFICATE_DUPLICATE", "Certificate with such name or fingerprint already exists")
			return
		}
	}
	alt := map[string][]string{}
	if len(cert.DNSNames) > 0 {
		alt["DNS"] = cert.DNSNames
	}
	for _, ip := range cert.IPAddresses {
		alt["IP Address"] = append(alt["IP Address"], ip.String())
	}
	subject := map[string]string{"CN": cert.Subject.CommonName}
	if len(cert.Subject.Organization) > 0 {
		subject["O"] = cert.Subject.Organization[0]
	}
	now := time.Now().UTC()
	info := map[string]any{
		"id": r.id(), "name": name, "version": cert.Version,
		"serial_number": strings.ToUpper(cert.SerialNumber.Text(16)), "fingerprint": fingerprint,
		"subject": subject, "issuer": map[string]string{"CN": cert.Issuer.CommonName},
		"subject_alt_name": alt, "valid_from": cert.NotBefore.UTC(), "valid_to": cert.NotAfter.UTC(),
		"created_at": now, "updated_at": now, "source": "uploaded", "acme_renew_error": nil,
	}
	c := fakeCert{info: info, key: keyPEM, cert: certPEM}
	r.certs = append(r.certs, c)
	view := r.certView(c, false)
	view["active"] = false
	writeJSON(w, http.StatusCreated, view)
}

// NewCertificate makes a self-signed EC certificate and key, PEM encoded,
// for tests. Names that parse as IP addresses become IP SANs; the rest
// DNS SANs. The first name is also the Common Name.
func NewCertificate(notAfter time.Time, names ...string) (certPEM, keyPEM string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if notAfter.Before(tmpl.NotBefore) {
		tmpl.NotBefore = notAfter.Add(-time.Hour)
	}
	for i, n := range names {
		if i == 0 {
			tmpl.Subject.CommonName = n
		}
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}
