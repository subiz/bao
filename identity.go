package bao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/openbao/openbao/api/v2"
)

// Service-to-service calls. OpenBao is the only issuer services trust. A
// caller logs in to OpenBao (a pod with Kubernetes auth as WorkloadRole, a
// server outside Google Cloud with AppRole) and gets a short-lived JWT for
// the service it calls: the audience is the receiver, so a token sent to
// one service cannot be replayed to another. The receiver checks the JWT
// against OpenBao's public keys, then its access list in OpenBao.
//
// Caller:
//
//	ts := bao.NewTokenSource("user") // the service called
//	client := &http.Client{Transport: ts.Transport(nil)}
//
// Receiver (the service "user"):
//
//	v, err := bao.NewVerifier(ctx, "user")
//	claims, err := v.Authorize(ctx, bearerToken) // claims.Service is the caller
//
// OpenBao, set up once for all services (see README):
//
//   - auth/kubernetes/role/workload: every ServiceAccount of the namespace
//     "default", token TTL 1h, policy "workload".
//   - identity/oidc/role/<service> for each service: key "workload", TTL
//     30m, a template that puts the ServiceAccount name (or the AppRole
//     name) in the claims "service_account", "k8s_namespace" and "approle".
//   - secret/acl/<service>: callers=api,call (or * for every service).
//   - policy "workload" (templated): read identity/oidc/token/*, and its own
//     identity/oidc/role/<service> and secret/data/acl/<service>.

// WorkloadRole is the Kubernetes auth role a pod logs in as to get identity
// tokens and read its access list, whatever role it uses for its secrets.
const WorkloadRole = "workload"

// DefaultIssuer is the issuer of OpenBao's identity tokens. A Verifier
// refuses an OpenBao that announces another issuer.
const DefaultIssuer = "https://10.148.15.195:8200/v1/identity/oidc"

// ServiceNamespace is the only Kubernetes namespace whose ServiceAccounts
// are services.
const ServiceNamespace = "default"

// trustedIssuer is DefaultIssuer; tests point it at a fake OpenBao.
var trustedIssuer = DefaultIssuer

// ErrDisabled is returned when there is no way to log in to OpenBao: no
// ServiceAccount token, no BAO_TOKEN, no BAO_ROLE_ID and no BAO_ROLE. That
// is a local run.
var ErrDisabled = errors.New("bao: no ServiceAccount token, BAO_TOKEN, BAO_ROLE_ID or BAO_ROLE; OpenBao is not used")

// ErrNotAllowed is returned by Authorize when the token is valid but its
// service is not on the receiver's access list.
var ErrNotAllowed = errors.New("bao: caller is not allowed")

// Enabled says whether this process can log in to OpenBao.
func Enabled() bool { return enabled() }

// login logs in for service-to-service identity; a variable for tests.
var login = func(ctx context.Context) (*api.Client, string, error) {
	return loginAs(ctx, WorkloadRole)
}

// session is a logged-in client that logs in again once when a call is
// refused, because the login token (TTL 1h) may have expired.
type session struct {
	mu     sync.Mutex
	client *api.Client
}

func (s *session) do(ctx context.Context, call func(*api.Client) error) error {
	for attempt := 0; ; attempt++ {
		s.mu.Lock()
		client := s.client
		s.mu.Unlock()
		if client == nil {
			c, _, err := login(ctx)
			if err != nil {
				return err
			}
			s.mu.Lock()
			s.client, client = c, c
			s.mu.Unlock()
		}
		err := call(client)
		if err == nil || attempt == 1 {
			return err
		}
		s.mu.Lock()
		if s.client == client {
			s.client = nil
		}
		s.mu.Unlock()
	}
}

// TokenSource gets identity tokens for one receiver from OpenBao and keeps
// each until two thirds of its lifetime have passed. It is safe for
// concurrent use.
type TokenSource struct {
	audience string
	session  session

	mu        sync.Mutex
	token     string
	refreshAt time.Time
	expires   time.Time
	failedAt  time.Time
	lastErr   error
}

// NewTokenSource returns a TokenSource for calls to the service audience.
// It does not call OpenBao until the first Token.
func NewTokenSource(audience string) *TokenSource {
	return &TokenSource{audience: audience}
}

// retryAfterFailure stops a caller from hammering OpenBao while it is down.
const retryAfterFailure = 5 * time.Second

// Token returns a valid identity token. When OpenBao cannot be reached it
// keeps returning the last token while that is still valid.
func (s *TokenSource) Token(ctx context.Context) (string, error) {
	if !enabled() {
		return "", ErrDisabled
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.token != "" && now.Before(s.refreshAt) {
		return s.token, nil
	}
	if s.lastErr != nil && now.Sub(s.failedAt) < retryAfterFailure {
		return s.stillValid(now, s.lastErr)
	}
	var token string
	var ttl time.Duration
	err := s.session.do(ctx, func(c *api.Client) (err error) {
		token, ttl, err = readIdentityToken(ctx, c, s.audience)
		return err
	})
	if err != nil {
		s.failedAt, s.lastErr = now, err
		return s.stillValid(now, err)
	}
	s.lastErr = nil
	s.token, s.expires = token, now.Add(ttl)
	s.refreshAt = now.Add(ttl * 2 / 3)
	return token, nil
}

// stillValid returns the last token if it has at least 10 seconds left.
func (s *TokenSource) stillValid(now time.Time, err error) (string, error) {
	if s.token != "" && now.Add(10*time.Second).Before(s.expires) {
		return s.token, nil
	}
	return "", err
}

func readIdentityToken(ctx context.Context, client *api.Client, role string) (string, time.Duration, error) {
	secret, err := client.Logical().ReadWithContext(ctx, "identity/oidc/token/"+role)
	if err != nil {
		return "", 0, fmt.Errorf("bao: identity token for %q: %w", role, err)
	}
	if secret == nil || secret.Data == nil {
		return "", 0, fmt.Errorf("bao: identity token for %q: no data", role)
	}
	token, _ := secret.Data["token"].(string)
	if strings.Count(token, ".") != 2 {
		return "", 0, fmt.Errorf("bao: identity token for %q: not a JWT", role)
	}
	ttl, err := secondsField(secret.Data["ttl"])
	if err != nil || ttl <= 0 {
		return "", 0, fmt.Errorf("bao: identity token for %q: bad ttl", role)
	}
	return token, ttl, nil
}

func secondsField(v any) (time.Duration, error) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return time.Duration(i) * time.Second, err
	case float64:
		return time.Duration(n) * time.Second, nil
	case int:
		return time.Duration(n) * time.Second, nil
	case int64:
		return time.Duration(n) * time.Second, nil
	}
	return 0, fmt.Errorf("not a number: %T", v)
}

// Transport returns a RoundTripper that sets "Authorization: Bearer <token>"
// on every request and sends it with base (http.DefaultTransport if nil).
// A request fails without being sent when there is no token.
func (s *TokenSource) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &bearerTransport{source: s, base: base}
}

type bearerTransport struct {
	source *TokenSource
	base   http.RoundTripper
}

func (t *bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	token, err := t.source.Token(r.Context())
	if err != nil {
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, err
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+token)
	return t.base.RoundTrip(r)
}

// Verifier checks identity tokens sent to one service: the signature against
// OpenBao's public keys, the issuer (DefaultIssuer), the audience (the
// client ID of the service's OIDC role) and the expiry; then the service's
// access list in OpenBao (secret/acl/<service>). It calls OpenBao only in
// the background: for the keys when a token is signed by a key it does not
// know (OpenBao rotated its key) or they are an hour old, and for the
// access list every minute. It is safe for concurrent use.
type Verifier struct {
	service  string
	audience string
	public   *api.Client // without a token, for the public endpoints
	session  session

	mu        sync.Mutex
	keys      jose.JSONWebKeySet
	fetchedAt time.Time

	aclMu       sync.Mutex
	acl         accessList
	aclLoadedAt time.Time
	aclLoading  bool
}

// Claims are the checked claims of an identity token.
type Claims struct {
	// Service is the caller: its ServiceAccount name (in ServiceNamespace),
	// or its AppRole name for a server outside Google Cloud.
	Service string
	// Subject is the caller's OpenBao entity ID.
	Subject string
	Expiry  time.Time
	// Extra holds the other claims of the role's template.
	Extra map[string]any
}

var signatureAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

const (
	keysMaxAge       = time.Hour
	keysMinRefetch   = 30 * time.Second
	aclMaxAge        = time.Minute
	verifyClockSkew  = 30 * time.Second
	maxTokenLifetime = 24 * time.Hour
)

// NewVerifier logs in to OpenBao and reads what it needs to check tokens
// sent to service: the client ID of its OIDC role, the issuer, the public
// keys and its access list. It fails when OpenBao announces an issuer other
// than DefaultIssuer.
func NewVerifier(ctx context.Context, service string) (*Verifier, error) {
	if !enabled() {
		return nil, ErrDisabled
	}
	v := &Verifier{service: service}
	err := v.session.do(ctx, func(c *api.Client) error {
		secret, err := c.Logical().ReadWithContext(ctx, "identity/oidc/role/"+service)
		if err != nil {
			return fmt.Errorf("bao: read OIDC role %q: %w", service, err)
		}
		if secret != nil && secret.Data != nil {
			v.audience, _ = secret.Data["client_id"].(string)
		}
		if v.audience == "" {
			return fmt.Errorf("bao: OIDC role %q has no client_id", service)
		}
		public, err := c.Clone()
		if err != nil {
			return fmt.Errorf("bao: clone client: %w", err)
		}
		public.ClearToken()
		v.public = public
		return nil
	})
	if err != nil {
		return nil, err
	}
	var discovery struct {
		Issuer string `json:"issuer"`
	}
	if err := readJSON(ctx, v.public, "identity/oidc/.well-known/openid-configuration", &discovery); err != nil {
		return nil, err
	}
	if discovery.Issuer != trustedIssuer {
		return nil, fmt.Errorf("bao: OpenBao announces issuer %q, want %q", discovery.Issuer, trustedIssuer)
	}
	if err := v.refreshKeys(ctx); err != nil {
		return nil, err
	}
	if err := v.loadACL(ctx); err != nil {
		return nil, err
	}
	return v, nil
}

func readJSON(ctx context.Context, client *api.Client, path string, out any) error {
	resp, err := client.Logical().ReadRawWithContext(ctx, path)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return fmt.Errorf("bao: read %s: %w", path, err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("bao: read %s: %w", path, err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("bao: decode %s: %w", path, err)
	}
	return nil
}

// refreshKeys fetches the public keys. The caller holds v.mu, or v is not
// shared yet.
func (v *Verifier) refreshKeys(ctx context.Context) error {
	var keys jose.JSONWebKeySet
	if err := readJSON(ctx, v.public, "identity/oidc/.well-known/keys", &keys); err != nil {
		return err
	}
	if len(keys.Keys) == 0 {
		return errors.New("bao: OpenBao published no OIDC keys")
	}
	v.keys, v.fetchedAt = keys, time.Now()
	return nil
}

// key returns the public key with the ID, fetching the keys again when they
// are old or the ID is unknown (but not more often than keysMinRefetch, so
// forged key IDs cannot flood OpenBao).
func (v *Verifier) key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	age := time.Since(v.fetchedAt)
	found := v.keys.Key(kid)
	if (len(found) == 0 && age > keysMinRefetch) || age > keysMaxAge {
		if err := v.refreshKeys(ctx); err != nil && len(found) == 0 {
			return nil, err
		}
		found = v.keys.Key(kid)
	}
	if len(found) == 0 {
		return nil, errors.New("bao: token signed by an unknown key")
	}
	return &found[0], nil
}

// Verify checks a token and returns its claims; it does not look at the
// access list (see Authorize). The error says why a token was refused; it
// does not contain the token.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	parsed, err := jwt.ParseSigned(token, signatureAlgorithms)
	if err != nil {
		return nil, errors.New("bao: not a signed JWT")
	}
	if len(parsed.Headers) != 1 || parsed.Headers[0].KeyID == "" {
		return nil, errors.New("bao: token has no key ID")
	}
	key, err := v.key(ctx, parsed.Headers[0].KeyID)
	if err != nil {
		return nil, err
	}
	var std jwt.Claims
	extra := map[string]any{}
	if err := parsed.Claims(key, &std, &extra); err != nil {
		return nil, errors.New("bao: bad token signature")
	}
	if std.Expiry == nil || std.IssuedAt == nil {
		return nil, errors.New("bao: token has no expiry or issue time")
	}
	if std.Expiry.Time().Sub(std.IssuedAt.Time()) > maxTokenLifetime {
		return nil, errors.New("bao: token lives too long")
	}
	err = std.ValidateWithLeeway(jwt.Expected{
		Issuer:      trustedIssuer,
		AnyAudience: jwt.Audience{v.audience},
		Time:        time.Now(),
	}, verifyClockSkew)
	if err != nil {
		return nil, fmt.Errorf("bao: token refused: %w", err)
	}
	for _, name := range []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti"} {
		delete(extra, name)
	}
	service, err := serviceOf(extra)
	if err != nil {
		return nil, err
	}
	return &Claims{Service: service, Subject: std.Subject, Expiry: std.Expiry.Time(), Extra: extra}, nil
}

// serviceOf names the caller from the template's claims: a ServiceAccount
// of ServiceNamespace, or else an AppRole. The namespace claim is
// "k8s_namespace" because OpenBao reserves "namespace" for its own.
func serviceOf(extra map[string]any) (string, error) {
	if sa, _ := extra["service_account"].(string); sa != "" {
		if ns, _ := extra["k8s_namespace"].(string); ns != ServiceNamespace {
			return "", fmt.Errorf("bao: ServiceAccount %q is not in namespace %q", sa, ServiceNamespace)
		}
		return sa, nil
	}
	if role, _ := extra["approle"].(string); role != "" {
		return role, nil
	}
	return "", errors.New("bao: token names no service")
}

// Authorize is Verify, then the access list: it returns ErrNotAllowed (and
// the claims) when the caller may not call this service.
func (v *Verifier) Authorize(ctx context.Context, token string) (*Claims, error) {
	claims, err := v.Verify(ctx, token)
	if err != nil {
		return nil, err
	}
	if !v.Allowed(claims.Service) {
		return claims, fmt.Errorf("%w: %q may not call %q", ErrNotAllowed, claims.Service, v.service)
	}
	return claims, nil
}

// accessList is secret/acl/<service>: callers=api,call, or * for any
// service. Missing means nobody.
type accessList struct {
	all     bool
	callers map[string]bool
}

// Allowed says whether caller is on the access list. A list older than a
// minute is read again in the background; until then the old one is used.
func (v *Verifier) Allowed(caller string) bool {
	v.aclMu.Lock()
	acl := v.acl
	if time.Since(v.aclLoadedAt) > aclMaxAge && !v.aclLoading {
		v.aclLoading = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := v.loadACL(ctx); err != nil {
				log.Printf("bao: keep the access list of %q: %v", v.service, err)
			}
			v.aclMu.Lock()
			v.aclLoading = false
			v.aclMu.Unlock()
		}()
	}
	v.aclMu.Unlock()
	return caller != "" && (acl.all || acl.callers[caller])
}

// loadACL reads secret/acl/<service>. A list that does not exist is empty:
// nobody may call. On another error the old list stays.
func (v *Verifier) loadACL(ctx context.Context) error {
	var acl accessList
	err := v.session.do(ctx, func(c *api.Client) error {
		secret, err := c.KVv2("secret").Get(ctx, "acl/"+v.service)
		if errors.Is(err, api.ErrSecretNotFound) {
			acl = accessList{}
			return nil
		}
		if err != nil {
			return fmt.Errorf("bao: read access list secret/acl/%s: %w", v.service, err)
		}
		acl, err = parseAccessList(secret.Data["callers"])
		return err
	})
	v.aclMu.Lock()
	defer v.aclMu.Unlock()
	if err != nil {
		v.aclLoadedAt = time.Now() // retry after aclMaxAge, not on every call
		return err
	}
	v.acl, v.aclLoadedAt = acl, time.Now()
	return nil
}

// parseAccessList reads "api,call", "*" or a JSON list.
func parseAccessList(value any) (accessList, error) {
	var names []string
	switch v := value.(type) {
	case nil:
	case string:
		names = strings.Split(v, ",")
	case []any:
		for _, n := range v {
			s, ok := n.(string)
			if !ok {
				return accessList{}, errors.New("bao: access list holds a non-string")
			}
			names = append(names, s)
		}
	default:
		return accessList{}, fmt.Errorf("bao: access list is a %T", value)
	}
	acl := accessList{callers: map[string]bool{}}
	for _, n := range names {
		n = strings.TrimSpace(n)
		switch n {
		case "":
		case "*":
			acl.all = true
		default:
			acl.callers[n] = true
		}
	}
	return acl, nil
}

// Callers lists the access list, "*" first when every service may call;
// for logs and debugging.
func (v *Verifier) Callers() []string {
	v.aclMu.Lock()
	defer v.aclMu.Unlock()
	var out []string
	for n := range v.acl.callers {
		out = append(out, n)
	}
	sort.Strings(out)
	if v.acl.all {
		out = append([]string{"*"}, out...)
	}
	return out
}
