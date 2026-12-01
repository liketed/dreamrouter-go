package unifi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Certificates for the router's own web interface and API (UniFi OS:
// Settings → Control Plane → Console → Certificates). Out of the box the
// router serves a self-signed certificate for unifi.local; an uploaded
// certificate that is made active replaces it, for the web interface and the
// API on port 443. Activating one reloads the router's web server; nothing
// restarts.
//
// These are UniFi OS endpoints, not the Network application's. Only the Owner
// and Super Administrators may use them: an Administrator or a custom role
// (e.g. full Network access only) gets HTTP 403, explained by certAccess.

// Error codes the router returns when it refuses a certificate.
const (
	CodeCertificateDuplicate   = "USER_CERTIFICATE_DUPLICATE"        // a certificate with this name or fingerprint exists
	CodeCertificateExpired     = "USER_CERTIFICATE_EXPIRED"          // expired, or activating one that has since expired
	CodeCertificateInvalidName = "USER_CERTIFICATE_INVALID_CN"       // no host name in the Common Name or a DNS SAN
	CodeCertificateKeyMismatch = "USER_CERTIFICATE_KEY_MISMATCH"     // the key isn't the certificate's
	CodeCertificateMalformed   = "USER_CERTIFICATE_MALFORMED"        // not PEM
	CodeCertificateKeyType     = "USER_CERTIFICATE_UNSUPPORTED_TYPE" // only RSA and EC keys
)

// Certificate is an uploaded certificate, as listed. The list never includes
// the private key.
type Certificate struct {
	ID           string              `json:"id"`
	Name         string              `json:"name"`
	Active       bool                `json:"active"`
	Source       string              `json:"source"` // "uploaded", or "lets_encrypt" for ones the router requested
	Version      int                 `json:"version"`
	SerialNumber string              `json:"serial_number"`
	Fingerprint  string              `json:"fingerprint"` // SHA-1, colon separated
	Subject      map[string]string   `json:"subject"`     // e.g. {"CN": "gw.home.internal", "O": "..."}
	Issuer       map[string]string   `json:"issuer"`
	AltNames     map[string][]string `json:"subject_alt_name"` // e.g. {"DNS": [...], "IP Address": [...]}
	ValidFrom    time.Time           `json:"valid_from"`
	ValidTo      time.Time           `json:"valid_to"`
	CreatedAt    time.Time           `json:"created_at"`
	UpdatedAt    time.Time           `json:"updated_at"`
}

// DNSNames returns the certificate's DNS names, then its IP addresses.
func (c Certificate) DNSNames() []string {
	return append(append([]string{}, c.AltNames["DNS"]...), c.AltNames["IP Address"]...)
}

func (c *Client) certURL(path string) string { return c.base + "/api/userCertificates" + path }

// certAccess explains the router's bare 403 for certificates.
func certAccess(err error) error {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden {
		return fmt.Errorf("%w: managing the router's certificates needs the Owner or a Super Administrator; "+
			"this account's role doesn't allow it (UniFi OS: Settings → Admins & Users)", err)
	}
	return err
}

// ListCertificates returns the uploaded certificates; at most one is active.
// None active means the router serves its own self-signed certificate.
func (c *Client) ListCertificates(ctx context.Context) ([]Certificate, error) {
	var list []Certificate
	if err := c.do(ctx, http.MethodGet, c.certURL(""), nil, &list); err != nil {
		return nil, certAccess(err)
	}
	return list, nil
}

// FindCertificate returns the certificate with this name or ID. It searches
// the list rather than fetching one by ID: the router's reply for a single
// certificate includes its private key.
func (c *Client) FindCertificate(ctx context.Context, nameOrID string) (Certificate, error) {
	list, err := c.ListCertificates(ctx)
	if err != nil {
		return Certificate{}, err
	}
	for _, cert := range list {
		if cert.Name == nameOrID || cert.ID == nameOrID {
			return cert, nil
		}
	}
	return Certificate{}, &APIError{Method: http.MethodGet, Path: "/api/userCertificates", Status: http.StatusNotFound,
		Message: fmt.Sprintf("no certificate named %q", nameOrID)}
}

// UploadCertificate stores a certificate and its private key, both PEM. It
// isn't used until it is activated. certPEM may hold the certificate
// followed by intermediate certificates. The router refuses a name or
// certificate it already has, an expired certificate, one without a valid
// host name in its Common Name or DNS names, and keys other than RSA and EC.
func (c *Client) UploadCertificate(ctx context.Context, name, certPEM, keyPEM string) (Certificate, error) {
	if strings.TrimSpace(name) == "" {
		return Certificate{}, fmt.Errorf("a certificate needs a name")
	}
	var cert Certificate
	err := c.write(ctx, http.MethodPost, c.certURL(""), map[string]string{"name": name, "cert": certPEM, "key": keyPEM}, &cert)
	return cert, certAccess(err)
}

// SetCertificateActive makes a certificate the one the router serves, or,
// with active false, goes back to the router's own self-signed certificate
// (only if this one is the active one). Activating an expired certificate is
// refused.
func (c *Client) SetCertificateActive(ctx context.Context, id string, active bool) error {
	return certAccess(c.write(ctx, http.MethodPut, c.certURL("/"+url.PathEscape(id)+"/status"), map[string]bool{"active": active}, nil))
}

// DeleteCertificate removes a certificate. Deleting the active one makes the
// router go back to its own self-signed certificate.
func (c *Client) DeleteCertificate(ctx context.Context, id string) error {
	return certAccess(c.write(ctx, http.MethodDelete, c.certURL("/"+url.PathEscape(id)), nil, nil))
}
