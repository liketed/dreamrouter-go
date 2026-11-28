package unifi

import (
	"context"
	"errors"
	"net/http"
	"net/url"
)

// ErrSessionEnded is returned when a client started with a saved session and
// no password needs to log in: the router has ended the session.
var ErrSessionEnded = errors.New("the saved login session has ended; log in with a password")

// Session is a logged-in session with the router: its cookies (UniFi OS
// keeps the session in TOKEN) and CSRF token. A program that runs often,
// such as a command-line tool, can save it (it is as good as the password
// until it expires: keep it private) and pass it as Config.Session next
// time, so the router's login limit (5 per minute by default) isn't reached.
type Session struct {
	Cookies map[string]string `json:"cookies"`
	CSRF    string            `json:"csrf"`
}

// Session returns the client's current session, and false if it isn't
// logged in (yet).
func (c *Client) Session() (Session, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loggedIn {
		return Session{}, false
	}
	u, err := url.Parse(c.base + "/")
	if err != nil {
		return Session{}, false
	}
	s := Session{Cookies: map[string]string{}, CSRF: c.csrf}
	for _, ck := range c.http.Jar.Cookies(u) {
		s.Cookies[ck.Name] = ck.Value
	}
	if len(s.Cookies) == 0 {
		return Session{}, false
	}
	return s, true
}

// useSession starts the client with a saved session. If the router has
// ended it, the first request gets HTTP 401 and the client logs in again.
func (c *Client) useSession(s Session) {
	u, err := url.Parse(c.base + "/")
	if err != nil || len(s.Cookies) == 0 {
		return
	}
	var cookies []*http.Cookie
	for name, value := range s.Cookies {
		cookies = append(cookies, &http.Cookie{Name: name, Value: value, Path: "/"})
	}
	c.http.Jar.SetCookies(u, cookies)
	c.csrf = s.CSRF
	c.loggedIn = true
}

// Logout ends the session on the router, so a saved copy of it no longer
// works. It does nothing if the client isn't logged in.
func (c *Client) Logout(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loggedIn {
		return nil
	}
	err := c.send(ctx, http.MethodPost, c.base+"/api/auth/logout", nil, nil)
	c.loggedIn = false
	return err
}
