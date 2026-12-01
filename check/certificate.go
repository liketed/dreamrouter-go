package check

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// AppleMaxValidity is the longest validity Apple devices (iOS, iPadOS,
// macOS) accept for a TLS server certificate from a certificate authority
// the user installed: 825 days. Publicly trusted authorities are held to
// less, but they set that themselves.
const AppleMaxValidity = 825 * 24 * time.Hour

var certHostPattern = regexp.MustCompile(`^(([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])\.)*([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])$`)

func certHost(name string) bool {
	name = strings.TrimPrefix(name, "*.")
	return name != "" && certHostPattern.MatchString(name)
}

// Certificate checks a certificate and private key (PEM) for the router's
// web interface. It returns an error for what the router would refuse: not
// PEM, a key that isn't the certificate's, a key other than RSA or EC, an
// expired certificate, or no valid host name in the Common Name or DNS
// names.
//
// The warnings are for what the router accepts but browsers, apps or
// drctl itself would then reject: validity longer than Apple allows, no
// "server authentication" usage, no names in the Subject Alternative Name
// (browsers ignore the Common Name), not valid yet, or not covering host,
// the address used to reach the router (skipped if host is "").
func Certificate(certPEM, keyPEM, host string) (warnings []string, err error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("the certificate is not PEM (it should start with -----BEGIN CERTIFICATE-----)")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("reading the certificate: %w", err)
	}
	kb, _ := pem.Decode([]byte(keyPEM))
	switch {
	case kb == nil || !strings.Contains(kb.Type, "PRIVATE KEY"):
		return nil, fmt.Errorf("the private key is not PEM (it should start with -----BEGIN ... PRIVATE KEY-----)")
	case kb.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(kb.Headers["Proc-Type"], "ENCRYPTED"):
		return nil, fmt.Errorf("the private key is encrypted; the router needs it without a passphrase (openssl pkey -in KEY -out PLAIN.key)")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		if strings.Contains(err.Error(), "does not match") {
			return nil, fmt.Errorf("the private key is not the certificate's key")
		}
		return nil, fmt.Errorf("reading the private key: %w", err)
	}
	switch pair.PrivateKey.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey:
	default:
		return nil, fmt.Errorf("the router supports only RSA and EC keys, not %T", pair.PrivateKey)
	}
	now := time.Now()
	if now.After(cert.NotAfter) {
		return nil, fmt.Errorf("the certificate expired on %s", cert.NotAfter.Format("2 Jan 2006"))
	}
	hasHost := certHost(cert.Subject.CommonName)
	for _, d := range cert.DNSNames {
		hasHost = hasHost || certHost(d)
	}
	if !hasHost {
		return nil, fmt.Errorf("the router needs a host name in the certificate's Common Name or DNS names (an IP address alone is refused)")
	}

	if now.Before(cert.NotBefore) {
		warnings = append(warnings, fmt.Sprintf("the certificate is not valid until %s", cert.NotBefore.Format("2 Jan 2006 15:04 MST")))
	}
	if days := cert.NotAfter.Sub(cert.NotBefore); days > AppleMaxValidity {
		warnings = append(warnings, fmt.Sprintf("the certificate is valid for %d days; iPhones, iPads and Macs refuse server certificates valid for more than 825", int(days.Hours()/24)))
	}
	if len(cert.ExtKeyUsage) > 0 || len(cert.UnknownExtKeyUsage) > 0 {
		server := false
		for _, u := range cert.ExtKeyUsage {
			server = server || u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny
		}
		if !server {
			warnings = append(warnings, "the certificate's extended key usage doesn't include server authentication; browsers will refuse it")
		}
	} else {
		warnings = append(warnings, "the certificate has no extended key usage; iPhones, iPads and Macs need it to include server authentication (extendedKeyUsage = serverAuth)")
	}
	if len(cert.DNSNames) == 0 && len(cert.IPAddresses) == 0 {
		warnings = append(warnings, "the certificate has no Subject Alternative Names; browsers ignore the Common Name")
	}
	if host != "" && cert.VerifyHostname(host) != nil {
		names := append([]string{}, cert.DNSNames...)
		for _, ip := range cert.IPAddresses {
			names = append(names, ip.String())
		}
		warnings = append(warnings, fmt.Sprintf("the certificate doesn't cover %s, the address used for the router (it covers %s)", host, strings.Join(names, ", ")))
	}
	return warnings, nil
}

// HostOnly returns the host part of a router address such as
// "https://192.168.1.1:443" or "gw.home.internal".
func HostOnly(addr string) string {
	if i := strings.Index(addr, "://"); i >= 0 {
		addr = addr[i+3:]
	}
	addr = strings.TrimSuffix(addr, "/")
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return strings.Trim(addr, "[]")
}
