// Package auth runs passkey ceremonies and issues the one-time codes that carry
// a sign-in from the auth host to an app's own domain.
package auth

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/time/rate"

	"github.com/MrCruello/passkey-gateway/internal/store"
)

const (
	ceremonyTTL = 5 * time.Minute
	codeTTL     = time.Minute
	// The most sign-in attempts, codes and clients remembered at once. Newer
	// ones replace older ones, so that a flood cannot keep everyone else out.
	maxPending = 20000
	// FreshFor is how long a passkey use counts as recent for sensitive changes.
	FreshFor = 5 * time.Minute
)

var (
	ErrExpired = errors.New("this attempt expired, please try again")
	ErrDenied  = errors.New("sign-in refused")
	ErrCloned  = errors.New("passkey signature counter went backwards; it may have been copied")
)

type kind int

const (
	kindLogin kind = iota
	kindReauth
	kindEnroll
	kindAdd
)

type ceremony struct {
	kind    kind
	data    webauthn.SessionData
	userID  int64
	invite  []byte
	expires time.Time
}

// Grant is what a one-time code stands for.
type Grant struct {
	SessionID int64
	AppID     int64
	State     string
	expires   time.Time
}

// pending holds values that can be taken once, for a limited time.
type pending[T any] struct {
	items map[string]T
	order []string // oldest first; may include values already taken
}

func (p *pending[T]) add(id string, v T) {
	if len(p.order) >= maxPending {
		delete(p.items, p.order[0])
		p.order = p.order[1:]
	}
	p.items[id] = v
	p.order = append(p.order, id)
}

func (p *pending[T]) take(id string) (T, bool) {
	v, ok := p.items[id]
	delete(p.items, id)
	return v, ok
}

// expire drops the oldest values, up to the first that is still valid.
func (p *pending[T]) expire(over func(T) bool) {
	for len(p.order) > 0 {
		if v, ok := p.items[p.order[0]]; ok && !over(v) {
			return
		}
		delete(p.items, p.order[0])
		p.order = p.order[1:]
	}
}

type client struct {
	lim  *rate.Limiter
	seen time.Time
}

type Service struct {
	st *store.Store
	wa *webauthn.WebAuthn

	mu         sync.Mutex
	ceremonies pending[ceremony]
	codes      pending[Grant]
	clients    map[netip.Prefix]*client
}

// New prepares passkeys for the auth host. Passkeys are bound to its hostname.
func New(st *store.Store, authURL *url.URL) (*Service, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          authURL.Hostname(),
		RPDisplayName: "Passkey Gateway",
		RPOrigins:     []string{authURL.Scheme + "://" + authURL.Host},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, err
	}
	return &Service{
		st: st, wa: wa,
		ceremonies: pending[ceremony]{items: map[string]ceremony{}},
		codes:      pending[Grant]{items: map[string]Grant{}},
		clients:    map[netip.Prefix]*client{},
	}, nil
}

func (s *Service) put(c ceremony) string {
	id, _ := store.NewToken()
	c.expires = s.st.Now().Add(ceremonyTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ceremonies.add(id, c)
	return id
}

// take removes a ceremony so that each challenge can be answered only once.
func (s *Service) take(id string, k kind) (ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.ceremonies.take(id)
	if !ok || c.kind != k || !s.st.Now().Before(c.expires) {
		return ceremony{}, ErrExpired
	}
	return c, nil
}

// --- sign-in ---

func (s *Service) beginLogin(k kind, userID int64) (*protocol.CredentialAssertion, string, error) {
	opts, data, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	return opts, s.put(ceremony{kind: k, data: *data, userID: userID}), nil
}

func (s *Service) finishLogin(k kind, id string, r *http.Request) (*store.User, ceremony, error) {
	c, err := s.take(id, k)
	if err != nil {
		return nil, c, err
	}
	var found *store.User
	_, cred, err := s.wa.FinishPasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		u, err := s.st.UserByHandle(handle)
		if err != nil {
			return nil, err
		}
		if u.Disabled {
			return nil, ErrDenied
		}
		found = u
		return u, nil
	}, c.data, r)
	if err != nil {
		return found, c, err
	}
	if cred.Authenticator.CloneWarning {
		return found, c, ErrCloned
	}
	return found, c, s.st.SavePasskeyUse(cred)
}

func (s *Service) BeginLogin() (*protocol.CredentialAssertion, string, error) {
	return s.beginLogin(kindLogin, 0)
}

// FinishLogin may return a user together with an error, for the audit log.
func (s *Service) FinishLogin(id string, r *http.Request) (*store.User, error) {
	u, _, err := s.finishLogin(kindLogin, id, r)
	return u, err
}

// BeginReauth asks a signed-in user to use a passkey again.
func (s *Service) BeginReauth(userID int64) (*protocol.CredentialAssertion, string, error) {
	return s.beginLogin(kindReauth, userID)
}

func (s *Service) FinishReauth(id string, v *store.Session, r *http.Request) error {
	u, c, err := s.finishLogin(kindReauth, id, r)
	if err != nil {
		return err
	}
	if u.ID != v.UserID || c.userID != v.UserID {
		return errors.New("that passkey belongs to a different user")
	}
	return s.st.MarkVerified(v.ID)
}

// --- enrollment ---

func (s *Service) beginRegistration(u *store.User, c ceremony) (*protocol.CredentialCreation, string, error) {
	var exclude []protocol.CredentialDescriptor
	for _, cred := range u.WebAuthnCredentials() {
		exclude = append(exclude, cred.Descriptor())
	}
	opts, data, err := s.wa.BeginRegistration(u, webauthn.WithExclusions(exclude))
	if err != nil {
		return nil, "", err
	}
	c.data, c.userID = *data, u.ID
	return opts, s.put(c), nil
}

func (s *Service) finishRegistration(c ceremony, r *http.Request) (*store.User, *webauthn.Credential, error) {
	u, err := s.st.User(c.userID)
	if err != nil {
		return nil, nil, err
	}
	cred, err := s.wa.FinishRegistration(u, c.data, r)
	return u, cred, err
}

// BeginEnroll starts registration for the holder of an enrollment link.
func (s *Service) BeginEnroll(token string) (*protocol.CredentialCreation, string, error) {
	hash := store.Hash(token)
	u, err := s.st.InviteUser(hash)
	if err != nil {
		return nil, "", err
	}
	return s.beginRegistration(u, ceremony{kind: kindEnroll, invite: hash})
}

func (s *Service) FinishEnroll(id, label string, r *http.Request) (*store.User, error) {
	c, err := s.take(id, kindEnroll)
	if err != nil {
		return nil, err
	}
	u, cred, err := s.finishRegistration(c, r)
	if err != nil {
		return nil, err
	}
	return u, s.st.RedeemInvite(c.invite, u.ID, label, cred)
}

// BeginAdd starts registration of a further passkey for a signed-in user.
func (s *Service) BeginAdd(userID int64) (*protocol.CredentialCreation, string, error) {
	u, err := s.st.User(userID)
	if err != nil {
		return nil, "", err
	}
	return s.beginRegistration(u, ceremony{kind: kindAdd})
}

func (s *Service) FinishAdd(id, label string, userID int64, r *http.Request) error {
	c, err := s.take(id, kindAdd)
	if err != nil {
		return err
	}
	if c.userID != userID {
		return ErrDenied
	}
	_, cred, err := s.finishRegistration(c, r)
	if err != nil {
		return err
	}
	return s.st.AddPasskey(userID, label, cred)
}

// --- one-time codes ---

func (s *Service) IssueCode(g Grant) string {
	code, _ := store.NewToken()
	g.expires = s.st.Now().Add(codeTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.codes.add(code, g)
	return code
}

// RedeemCode returns the sign-in session behind a code. A code is used up by
// the first attempt, even one for the wrong app or state.
func (s *Service) RedeemCode(code string, appID int64, state string) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.codes.take(code)
	if !ok || g.AppID != appID || g.State != state || !s.st.Now().Before(g.expires) {
		return 0, false
	}
	return g.SessionID, true
}

// --- clients ---

// ClientIP returns the visitor's address. Cloudflare's header is believed only
// when the connection comes from this machine, where cloudflared runs.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
		if cf, err := netip.ParseAddr(r.Header.Get("CF-Connecting-IP")); err == nil && cf.Zone() == "" {
			return cf.String()
		}
	}
	return host
}

// Allow limits passkey attempts per client: 20 at once, then one every 2 s.
func (s *Service) Allow(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	bits := 32
	if addr.Is6() {
		bits = 64 // one IPv6 customer usually controls a whole /64
	}
	key, _ := addr.WithZone("").Prefix(bits)
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.clients[key]
	if c == nil {
		if len(s.clients) >= maxPending {
			for other := range s.clients { // any one will do; it only gets a full bucket again
				delete(s.clients, other)
				break
			}
		}
		c = &client{lim: rate.NewLimiter(rate.Every(2*time.Second), 20)}
		s.clients[key] = c
	}
	c.seen = time.Now()
	return c.lim.Allow()
}

// Cleanup drops expired in-memory state.
func (s *Service) Cleanup() {
	now := s.st.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ceremonies.expire(func(c ceremony) bool { return now.After(c.expires) })
	s.codes.expire(func(g Grant) bool { return now.After(g.expires) })
	for ip, c := range s.clients {
		if time.Since(c.seen) > time.Minute { // the bucket is full again by then
			delete(s.clients, ip)
		}
	}
}
