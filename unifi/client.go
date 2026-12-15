// Package unifi talks to the UniFi Network application on a UniFi OS gateway
// such as the Dream Router 7: static DNS records, clients (DHCP reservations
// and per-client DNS names) and networks.
//
// It is the API client shared by drctl and the dreamrouter Terraform
// provider. It uses the Network application's internal API, the same one its
// web UI uses; Ubiquiti doesn't document it.
package unifi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync"
	"time"
)

// Config holds the connection settings.
type Config struct {
	Host               string // host or host:port, optionally with scheme
	Site               string // defaults to "default"
	Username, Password string // a local UniFi OS account
	InsecureSkipVerify bool   // the router's certificate is self-signed out of the box

	// CACertPEM, if set, is the certificate authority (one or more PEM
	// certificates) the router's certificate must be signed by: the client
	// verifies the router against it alone, not the system's trusted CAs,
	// and InsecureSkipVerify is ignored. For a router given a certificate
	// from your own CA (see UploadCertificate) on a machine that doesn't
	// trust that CA.
	CACertPEM []byte

	// LoginRetryTimeout is how long to keep retrying a login refused with
	// HTTP 429 because the router's login limit was reached. 0 fails at once.
	LoginRetryTimeout time.Duration

	// CacheTTL lets reads reuse a list of DNS records or clients fetched
	// within this time, so many concurrent readers (e.g. Terraform resources
	// refreshing) share one request. Any write drops the cache. 0 disables it.
	CacheTTL time.Duration

	// Logf, if set, receives progress messages such as
	// "router login limit reached, retrying in 5s".
	Logf func(ctx context.Context, msg string)

	// Session, if set, is a saved session (from Client.Session) to use
	// instead of logging in. If the router has ended it, the client logs in
	// with Username and Password; without a Password, requests then fail
	// with ErrSessionEnded.
	Session *Session

	// RetryIntervals overrides the waits between rate-limited login attempts
	// (the last one repeats); for tests.
	RetryIntervals []time.Duration
}

// Error codes returned by the router that callers commonly check for.
const (
	CodeDNSRecordAlreadyExists    = "api.err.StaticDnsRecordAlreadyExists"
	CodeDNSOverlapsWithDeviceName = "api.err.StaticDnsOverlapsWithDeviceLocalDns"
	CodeCNAMEOverlapsOtherRecords = "api.err.StaticDnsCnameAliasOverlapsWithOtherRecords"
	CodeDuplicateFixedIP          = "api.err.DuplicateFixedIP"
	CodeInvalidFixedIP            = "api.err.InvalidFixedIP"
	CodeMACUsed                   = "api.err.MacUsed"
	CodeDeviceNameRequiresFixedIP = "api.err.LocalDnsRecordRequiresFixedIp"
	CodeIDInvalid                 = "api.err.IdInvalid"
	CodePortRangeSizeMismatch     = "api.err.IncorrectMultiportFwdPort"
	CodeInvalidBackup             = "api.err.InvalidBackup"
	CodeSubnetOverlapped          = "api.err.SubnetOverlapped"
	CodeVLANUsed                  = "api.err.VlanUsed"
	CodeInvalidDHCPRange          = "api.err.InvalidDHCPRange"
	CodeInvalidPPPoECredentials   = "api.err.InvalidWanPppoeCredentials"
	CodeWANPriorityExists         = "api.err.WanFailOverPriorityAlreadyExists"
	CodeRouteToConnectedNetwork   = "api.err.NoRoutesToDirectlyConnectedNetworks"
	CodeRouteNetworkExists        = "api.err.DestinationNetworkExisted"
	CodeRADIUSServerNotEnabled    = "api.err.RadiusServerNotEnabled"
	CodeLoginLimitReached         = "AUTHENTICATION_FAILED_LIMIT_REACHED"
	CodeInvalidUsernameOrPassword = "AUTHENTICATION_FAILED_INVALID_CREDENTIALS"
)

// APIError is an error response from the router. The newer "v2" endpoints
// (static DNS) and the classic endpoints (clients, networks) report errors
// differently; both are normalised to Code and Message.
type APIError struct {
	Method, Path string
	Status       int
	Code         string // e.g. "api.err.DuplicateFixedIP"
	Message      string
}

func (e *APIError) Error() string {
	msg := e.Message
	if e.Code != "" && e.Code != e.Message {
		msg = fmt.Sprintf("%s (%s)", e.Message, e.Code)
	}
	if e.Status == http.StatusTooManyRequests {
		msg += "; the router limits logins per minute (success.login.limit.count in " +
			"/usr/lib/ulp-go/config.props), wait a minute and try again"
	}
	return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.Path, e.Status, msg)
}

// HasCode reports whether err is an APIError with the given code.
func HasCode(err error, code string) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Code == code
}

// IsNotFound reports whether err means the requested item doesn't exist.
// The classic API reports an unknown ID as api.err.IdInvalid.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && (apiErr.Status == http.StatusNotFound || apiErr.Code == CodeIDInvalid)
}

// Client is safe for concurrent use. It logs in on first use and again if
// the session expires.
type Client struct {
	cfg     Config
	base    string
	network string // base URL of the Network application
	http    *http.Client

	mu          sync.Mutex // serialises requests; guards csrf, loggedIn, loginWaited
	csrf        string
	loggedIn    bool
	loginWaited time.Duration

	cacheMu     sync.Mutex // held while fetching, so concurrent readers share one request
	dnsCache    []DNSRecord
	dnsTime     time.Time
	clientCache []ClientDevice
	clientTime  time.Time

	retryIntervals []time.Duration
}

// Waits between login attempts after HTTP 429; the last one repeats. The
// router's limit is per minute, so the total wait rarely exceeds a minute.
var defaultRetryIntervals = []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second}

// New creates a client. It doesn't contact the router until the first request.
func New(cfg Config) (*Client, error) {
	if cfg.Host == "" {
		return nil, errors.New("host is required")
	}
	if cfg.Username == "" || (cfg.Password == "" && cfg.Session == nil) {
		return nil, errors.New("username and password are required")
	}
	if cfg.Site == "" {
		cfg.Site = "default"
	}
	tlsConfig := &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify} //nolint:gosec // the router's own certificate is self-signed
	if len(cfg.CACertPEM) > 0 {
		pool, err := caPool(cfg.CACertPEM)
		if err != nil {
			return nil, err
		}
		tlsConfig = &tls.Config{RootCAs: pool}
	}
	jar, _ := cookiejar.New(nil)
	base := cfg.Host
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	base = strings.TrimSuffix(base, "/")
	intervals := defaultRetryIntervals
	if len(cfg.RetryIntervals) > 0 {
		intervals = cfg.RetryIntervals
	}
	c := &Client{
		cfg:     cfg,
		base:    base,
		network: base + "/proxy/network",
		http: &http.Client{
			Jar:       jar,
			Timeout:   30 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsConfig},
		},
		retryIntervals: intervals,
	}
	if cfg.Session != nil {
		c.useSession(*cfg.Session)
	}
	return c, nil
}

// LoginWaited returns how long the client has waited in total because the
// router's login limit was reached.
func (c *Client) LoginWaited() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.loginWaited
}

func (c *Client) v2(path string) string      { return c.network + "/v2/api/site/" + c.cfg.Site + path }
func (c *Client) classic(path string) string { return c.network + "/api/s/" + c.cfg.Site + path }

// invalidate drops cached lists after a write. It must not be called while
// holding mu (readers hold cacheMu while waiting for mu).
func (c *Client) invalidate() {
	c.cacheMu.Lock()
	c.dnsCache, c.clientCache = nil, nil
	c.cacheMu.Unlock()
}

// write performs a request that changes something, then drops the cache.
func (c *Client) write(ctx context.Context, method, url string, body, out any) error {
	err := c.do(ctx, method, url, body, out)
	c.invalidate()
	return err
}

// do sends an authenticated request, logging in first if needed and again if
// the session has expired. out receives the decoded response body.
func (c *Client) do(ctx context.Context, method, url string, body, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for attempt := 1; ; attempt++ {
		if err := c.loginLocked(ctx); err != nil {
			return err
		}
		err := c.send(ctx, method, url, body, out)
		var apiErr *APIError
		if attempt == 1 && errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized {
			c.loggedIn = false
			continue
		}
		return err
	}
}

// classicEnvelope is how classic endpoints wrap results:
// {"meta":{"rc":"ok"},"data":[...]}.
type classicEnvelope struct {
	Data json.RawMessage `json:"data"`
}

func decodeClassic(method, path string, env classicEnvelope, out any) error {
	if out != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return fmt.Errorf("%s %s: unexpected response: %w", method, path, err)
		}
	}
	return nil
}

// loginLocked logs in if there is no session, retrying while the router's
// login limit is reached, until LoginRetryTimeout. The caller holds mu.
func (c *Client) loginLocked(ctx context.Context) error {
	if c.loggedIn {
		return nil
	}
	if c.cfg.Password == "" {
		return ErrSessionEnded
	}
	body := map[string]any{"username": c.cfg.Username, "password": c.cfg.Password, "rememberMe": false}
	start := time.Now()
	deadline := start.Add(c.cfg.LoginRetryTimeout)
	for attempt := 0; ; attempt++ {
		err := c.send(ctx, http.MethodPost, c.base+"/api/auth/login", body, nil)
		if err == nil {
			c.loggedIn = true
			return nil
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests {
			return fmt.Errorf("logging in to %s as %q: %w", c.base, c.cfg.Username, err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			if c.cfg.LoginRetryTimeout > 0 {
				err = fmt.Errorf("still refused after retrying for %s: %w", time.Since(start).Round(time.Second), err)
			}
			return fmt.Errorf("logging in to %s as %q: %w", c.base, c.cfg.Username, err)
		}
		wait := min(c.retryIntervals[min(attempt, len(c.retryIntervals)-1)], remaining)
		if c.cfg.Logf != nil {
			c.cfg.Logf(ctx, fmt.Sprintf("router login limit reached, retrying in %s", wait.Round(time.Millisecond)))
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("logging in to %s: %w", c.base, ctx.Err())
		case <-time.After(wait):
		}
		c.loginWaited += wait
	}
}

// rawBody is a request body sent as is (e.g. a multipart upload) instead of as JSON.
type rawBody struct {
	data        []byte
	contentType string
}

// send performs one HTTP request. The caller holds mu. body is sent as JSON
// unless it is a rawBody; out receives the decoded JSON response, or the raw
// bytes if it is a *[]byte.
func (c *Client) send(ctx context.Context, method, url string, body, out any) error {
	var reader io.Reader
	contentType := "application/json"
	switch b := body.(type) {
	case nil:
	case rawBody:
		reader, contentType = bytes.NewReader(b.data), b.contentType
	default:
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	if _, rawOut := out.(*[]byte); !rawOut {
		req.Header.Set("Accept", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return explainTLS(err, c.cfg)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if t := resp.Header.Get("X-Updated-CSRF-Token"); t != "" {
		c.csrf = t
	} else if t := resp.Header.Get("X-CSRF-Token"); t != "" {
		c.csrf = t
	}
	path := strings.TrimPrefix(strings.TrimPrefix(url, c.network), c.base)
	if resp.StatusCode >= 400 {
		return parseError(method, path, resp.StatusCode, raw)
	}
	if p, ok := out.(*[]byte); ok {
		*p = raw
		return nil
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("%s %s: unexpected response: %w", method, path, err)
		}
	}
	return nil
}

// caPool reads the CA certificates in PEM, saying why one can't be used
// (x509.CertPool.AppendCertsFromPEM only reports that none could).
func caPool(data []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	n := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("reading the CA certificate: %w", err)
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 {
		return nil, errors.New("the CA certificate is not PEM (it should start with -----BEGIN CERTIFICATE-----)")
	}
	return pool, nil
}

// explainTLS adds what to do when the router's certificate isn't trusted.
func explainTLS(err error, cfg Config) error {
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verify *tls.CertificateVerificationError
	switch {
	case errors.As(err, &host):
		return fmt.Errorf("%w (connect by a name or address the router's certificate covers)", err)
	case errors.As(err, &unknown) && len(cfg.CACertPEM) > 0:
		return fmt.Errorf("%w (the router's certificate isn't signed by the given CA certificate)", err)
	case errors.As(err, &unknown) || errors.As(err, &invalid) || errors.As(err, &verify):
		return fmt.Errorf("%w (give the CA that signed the router's certificate, or skip verification for its own self-signed one)", err)
	}
	return err
}

// parseError understands both error formats:
//
//	v2 and login: {"code":"api.err.X","message":"Human text"}
//	classic:      {"meta":{"rc":"error","msg":"api.err.X"},"data":[]}
func parseError(method, path string, status int, raw []byte) error {
	e := &APIError{Method: method, Path: path, Status: status}
	var payload struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Meta    struct {
			Msg string `json:"msg"`
		} `json:"meta"`
	}
	_ = json.Unmarshal(raw, &payload)
	switch {
	case payload.Message != "":
		e.Code, e.Message = payload.Code, payload.Message
	case payload.Meta.Msg != "":
		e.Code, e.Message = payload.Meta.Msg, describeCode(payload.Meta.Msg)
	default:
		e.Message = http.StatusText(status)
	}
	return e
}

// IPv6 error codes, found in the Network application.
const (
	CodePDRequiresDHCPv6WAN = "api.err.PdRequiresDhcpv6Wan"
	CodePDPrefixIDUsed      = "api.err.PdPrefixIdUsed"
	CodePDPrefixIDInvalid   = "api.err.PdPrefixIdInvalid"
	CodeInvalidWANPDSize    = "api.err.InvalidWanPdSize"
)

var ipv6ErrorText = map[string]string{
	CodePDRequiresDHCPv6WAN:                    "a network can use a connection's delegated prefix only if the connection gets IPv6 by DHCPv6",
	"api.err.PdRequiresAssignedDhcpv6Wan":      "the connection must delegate its prefix to networks (delegation \"pd\") for a network to use it",
	CodePDPrefixIDUsed:                         "another network already uses this prefix ID on the connection",
	CodePDPrefixIDInvalid:                      "the prefix ID is not valid for the delegated prefix (e.g. 0 to ff for a /56)",
	"api.err.WanPdPrefixIdUsedInNetworkConf":   "a network uses this connection's delegated prefix; change that network first",
	"api.err.InvalidWanNetworkConfForPdConfig": "the connection's IPv6 settings don't allow prefix delegation",
	CodeInvalidWANPDSize:                       "the prefix size must be from 48 to 64",
	"api.err.GatewayRequiredForPdConfig":       "prefix delegation needs a gateway",
	"api.err.InvalidIpv6Subnet":                "not a valid IPv6 subnet",
	"api.err.InvalidIpv6Addr":                  "not a valid IPv6 address",
	"api.err.NotDeployableIPv6Subnet":          "the router can't use this IPv6 subnet",
	"api.err.InvalidSlaacPrefixLength":         "SLAAC needs a /64",
	"api.err.InvalidDHCPv6Range":               "the DHCPv6 range must be inside the network's /64, start before it ends",
	"api.err.MtuTooSmallForIpv6":               "IPv6 needs an MTU of at least 1280",
	"api.err.MssClampValueTooSmallForIpv6":     "the IPv6 MSS clamp value is too small",
	"api.err.Ipv6NexthopRequiresIpv6Subnet":    "an IPv6 next hop needs an IPv6 destination",
	"api.err.SubnetSupernetPrefixMismatch":     "the subnet isn't inside its prefix",
}

// describeCode turns the classic API's bare error codes into readable text.
func describeCode(code string) string {
	switch code {
	case CodeDuplicateFixedIP:
		return "the IP address is already reserved for another device"
	case CodeInvalidFixedIP:
		return "the IP address is not valid for the network"
	case CodeMACUsed:
		return "a client with this MAC address already exists"
	case CodeDeviceNameRequiresFixedIP:
		return "a device's DNS name requires a fixed IP address"
	case "api.err.InvalidPayload":
		return "the router rejected the request as invalid"
	case "api.err.NotFound", CodeIDInvalid:
		return "not found"
	case CodeRouteToConnectedNetwork:
		return "the router is directly connected to this network; it needs no route"
	case CodeRouteNetworkExists:
		return "a static route for this network already exists"
	case "api.err.InvalidDestinationNetwork":
		return "the destination must be a network, e.g. 192.168.2.0/24"
	case CodeWANPriorityExists:
		return "another internet connection already has this priority"
	case CodeInvalidPPPoECredentials:
		return "PPPoE needs a username and a password"
	case "api.err.MissingQosTag":
		return "the VLAN must be from 1 to 4094"
	case "api.err.StaticWanMustHaveGatewayField":
		return "a static connection needs an address, netmask and gateway"
	case CodeSubnetOverlapped:
		return "the subnet overlaps another network's"
	case CodeVLANUsed:
		return "another network already uses this VLAN"
	case CodeInvalidDHCPRange:
		return "the DHCP range must be inside the subnet, start before it ends"
	case "api.err.IncorrectIPSubnetSpec":
		return "the subnet must be given as the router's address on it, e.g. 192.168.30.1/24"
	case CodeInvalidBackup:
		return "the file is not a valid backup of the Network application"
	case CodePortRangeSizeMismatch:
		return "the port and forward port ranges must be the same size"
	case CodeRADIUSServerNotEnabled:
		return "the router's RADIUS server must be enabled first, for the VPN server's local users"
	}
	if d, ok := ipv6ErrorText[code]; ok {
		return d
	}
	return code
}
