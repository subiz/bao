package bao

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	testOIDCRole = "user" // the receiver
	testClientID = "client-user"
	testLoginTok = "s.login"
)

// fakeOIDC is an OpenBao that logs in a pod (Kubernetes) or an AppRole and
// issues identity tokens of one OIDC role.
type fakeOIDC struct {
	t      *testing.T
	srv    *httptest.Server
	issuer string

	mu          sync.Mutex
	signer      jose.Signer
	signKey     *ecdsa.PrivateKey
	kid         string
	published   []jose.JSONWebKey
	ttl         int
	rejectNext  bool           // answer the next token read with 403
	acl         map[string]any // secret/acl/user; nil: not found
	claims      map[string]any // template claims of issued tokens
	logins      atomic.Int32
	tokenReads  atomic.Int32
	keysFetches atomic.Int32
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	f := &fakeOIDC{t: t, ttl: 1800,
		acl:    map[string]any{"callers": "api, call"},
		claims: map[string]any{"service_account": "api", "k8s_namespace": "default"}}
	f.rotate("key-1")
	mux := http.NewServeMux()
	login := func(w http.ResponseWriter, ok bool) {
		if !ok {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		f.logins.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": testLoginTok}})
	}
	mux.HandleFunc("/v1/auth/kubernetes/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		login(w, body["role"] == WorkloadRole && body["jwt"] == testJWT)
	})
	mux.HandleFunc("/v1/auth/approle/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		login(w, body["role_id"] == "call-role" && body["secret_id"] == "call-secret")
	})
	authed := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("X-Vault-Token") != testLoginTok {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return false
		}
		return true
	}
	mux.HandleFunc("/v1/identity/oidc/token/"+testOIDCRole, func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		reject := f.rejectNext
		f.rejectNext = false
		f.mu.Unlock()
		if reject || !authed(w, r) {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		f.tokenReads.Add(1)
		f.mu.Lock()
		ttl := f.ttl
		f.mu.Unlock()
		token := f.sign(t, testClientID, f.issuer, time.Now(), time.Duration(ttl)*time.Second)
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"token": token, "client_id": testClientID, "ttl": ttl}})
	})
	mux.HandleFunc("/v1/identity/oidc/role/"+testOIDCRole, func(w http.ResponseWriter, r *http.Request) {
		if authed(w, r) {
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"client_id": testClientID, "key": "logserver"}})
		}
	})
	mux.HandleFunc("/v1/secret/data/acl/"+testOIDCRole, func(w http.ResponseWriter, r *http.Request) {
		if !authed(w, r) {
			return
		}
		f.mu.Lock()
		acl := f.acl
		f.mu.Unlock()
		if acl == nil {
			http.Error(w, `{"errors":[]}`, http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": acl, "metadata": map[string]any{"version": 1}}})
	})
	mux.HandleFunc("/v1/identity/oidc/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": f.issuer, "jwks_uri": f.issuer + "/.well-known/keys"})
	})
	mux.HandleFunc("/v1/identity/oidc/.well-known/keys", func(w http.ResponseWriter, r *http.Request) {
		f.keysFetches.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: f.published})
	})
	f.srv = httptest.NewServer(mux)
	f.issuer = f.srv.URL + "/v1/identity/oidc"
	t.Cleanup(f.srv.Close)
	old := trustedIssuer
	trustedIssuer = f.issuer
	t.Cleanup(func() { trustedIssuer = old })
	return f
}

// rotate signs new tokens with a new key, published next to the old ones.
func (f *fakeOIDC) rotate(kid string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signer, f.signKey, f.kid = signer, key, kid
	f.published = append(f.published, jose.JSONWebKey{Key: key.Public(), KeyID: kid, Algorithm: "ES256", Use: "sig"})
}

func (f *fakeOIDC) sign(t *testing.T, aud, iss string, iat time.Time, ttl time.Duration) string {
	f.mu.Lock()
	signer, claims := f.signer, f.claims
	f.mu.Unlock()
	return signWith(t, signer, aud, iss, iat, ttl, claims)
}

func signWith(t *testing.T, signer jose.Signer, aud, iss string, iat time.Time, ttl time.Duration, claims map[string]any) string {
	t.Helper()
	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: iss, Subject: "entity-api", Audience: jwt.Audience{aud},
		IssuedAt: jwt.NewNumericDate(iat), Expiry: jwt.NewNumericDate(iat.Add(ttl)),
	}).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func setupOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	f := newFakeOIDC(t)
	setup(t, f.srv.URL)
	t.Setenv("BAO_ROLE_ID", "")
	return f
}

func TestTokenSourceAndVerifier(t *testing.T) {
	f := setupOIDC(t)
	ctx := context.Background()
	ts := NewTokenSource(testOIDCRole)
	token, err := ts.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ts.Token(ctx)
	if err != nil || again != token || f.tokenReads.Load() != 1 || f.logins.Load() != 1 {
		t.Fatalf("token not cached: reads=%d logins=%d err=%v", f.tokenReads.Load(), f.logins.Load(), err)
	}

	v, err := NewVerifier(ctx, testOIDCRole)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := v.Verify(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Service != "api" || claims.Subject != "entity-api" || claims.Extra["iss"] != nil {
		t.Fatalf("claims %+v", claims)
	}
	if _, err := v.Authorize(ctx, token); err != nil {
		t.Fatalf("api is on the access list: %v", err)
	}
}

func TestTokenSourceRefreshAndRelogin(t *testing.T) {
	f := setupOIDC(t)
	ctx := context.Background()
	ts := NewTokenSource(testOIDCRole)
	first, err := ts.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// two thirds of the lifetime passed, and the login token expired
	ts.mu.Lock()
	ts.refreshAt = time.Now().Add(-time.Second)
	ts.mu.Unlock()
	f.mu.Lock()
	f.rejectNext = true
	f.mu.Unlock()
	time.Sleep(1100 * time.Millisecond) // a new iat, so a new token
	second, err := ts.Token(ctx)
	if err != nil || second == first {
		t.Fatalf("not refreshed: %v", err)
	}
	if f.logins.Load() != 2 {
		t.Fatalf("logins = %d, want a second login after 403", f.logins.Load())
	}
}

func TestTokenSourceKeepsValidTokenWhenOpenBaoIsDown(t *testing.T) {
	f := setupOIDC(t)
	ctx := context.Background()
	ts := NewTokenSource(testOIDCRole)
	first, err := ts.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Close()
	ts.mu.Lock()
	ts.refreshAt = time.Now().Add(-time.Second)
	ts.mu.Unlock()
	if got, err := ts.Token(ctx); err != nil || got != first {
		t.Fatalf("expected the still-valid token, got err %v", err)
	}
	ts.mu.Lock()
	ts.expires = time.Now().Add(5 * time.Second)
	ts.mu.Unlock()
	if _, err := ts.Token(ctx); err == nil {
		t.Fatal("expected an error once the token is about to expire")
	}
}

func TestVerifierRefuses(t *testing.T) {
	f := setupOIDC(t)
	ctx := context.Background()
	v, err := NewVerifier(ctx, testOIDCRole)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forger, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: other},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "key-1"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	good := f.sign(t, testClientID, f.issuer, now, 15*time.Minute)
	parts := strings.Split(good, ".")
	for name, token := range map[string]string{
		"other audience": f.sign(t, "client-other", f.issuer, now, 15*time.Minute),
		"other issuer":   f.sign(t, testClientID, "https://evil/v1/identity/oidc", now, 15*time.Minute),
		"expired":        f.sign(t, testClientID, f.issuer, now.Add(-time.Hour), 15*time.Minute),
		"too long":       f.sign(t, testClientID, f.issuer, now, 48*time.Hour),
		"forged":         signWith(t, forger, testClientID, f.issuer, now, 15*time.Minute, f.claims),
		"alg none":       "eyJhbGciOiJub25lIiwia2lkIjoia2V5LTEifQ." + parts[1] + ".",
		"tampered":       parts[0] + "." + parts[1] + "x." + parts[2],
		"garbage":        "not-a-jwt",
		"empty":          "",
	} {
		if _, err := v.Verify(ctx, token); err == nil {
			t.Errorf("%s: accepted", name)
		} else if token != "" && strings.Contains(err.Error(), token) {
			t.Errorf("%s: error contains the token", name)
		}
	}
	if _, err := v.Verify(ctx, good); err != nil {
		t.Fatalf("good token refused: %v", err)
	}
}

func TestVerifierFollowsKeyRotation(t *testing.T) {
	f := setupOIDC(t)
	ctx := context.Background()
	v, err := NewVerifier(ctx, testOIDCRole)
	if err != nil {
		t.Fatal(err)
	}
	f.rotate("key-2")
	token := f.sign(t, testClientID, f.issuer, time.Now(), 15*time.Minute)
	// keys fetched a moment ago: an unknown key ID does not refetch yet
	if _, err := v.Verify(ctx, token); err == nil {
		t.Fatal("expected refusal before the refetch interval")
	}
	fetches := f.keysFetches.Load()
	v.mu.Lock()
	v.fetchedAt = time.Now().Add(-time.Minute)
	v.mu.Unlock()
	if _, err := v.Verify(ctx, token); err != nil {
		t.Fatalf("rotated key refused: %v", err)
	}
	if f.keysFetches.Load() != fetches+1 {
		t.Fatalf("keys fetched %d times, want one more", f.keysFetches.Load()-fetches)
	}
}

func TestTransportSetsBearer(t *testing.T) {
	setupOIDC(t)
	var got string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
	}))
	defer target.Close()
	ts := NewTokenSource(testOIDCRole)
	resp, err := (&http.Client{Transport: ts.Transport(nil)}).Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	token, _ := ts.Token(context.Background())
	if got != "Bearer "+token {
		t.Fatalf("Authorization = %q", got)
	}
}

func TestIdentityDisabledLocally(t *testing.T) {
	t.Setenv("BAO_TOKEN", "")
	t.Setenv("BAO_ROLE", "")
	t.Setenv("BAO_ROLE_ID", "")
	t.Setenv("BAO_K8S_TOKEN_PATH", filepath.Join(t.TempDir(), "missing"))
	if Enabled() {
		t.Fatal("Enabled() outside Kubernetes")
	}
	if _, err := NewTokenSource(testOIDCRole).Token(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("Token: %v", err)
	}
	if _, err := NewVerifier(context.Background(), testOIDCRole); !errors.Is(err, ErrDisabled) {
		t.Fatalf("NewVerifier: %v", err)
	}
}

func TestAppRoleLogin(t *testing.T) {
	f := newFakeOIDC(t)
	t.Setenv("BAO_ADDR", f.srv.URL)
	t.Setenv("BAO_CACERT", "")
	t.Setenv("BAO_TOKEN", "")
	t.Setenv("BAO_ROLE", "")
	t.Setenv("BAO_K8S_TOKEN_PATH", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("BAO_ROLE_ID", "call-role")
	secretFile := filepath.Join(t.TempDir(), "secret-id")
	if err := os.WriteFile(secretFile, []byte("call-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BAO_SECRET_ID_FILE", secretFile)
	t.Setenv("BAO_SECRET_ID", "")
	if !Enabled() {
		t.Fatal("AppRole not enabled")
	}
	if _, err := NewTokenSource(testOIDCRole).Token(context.Background()); err != nil {
		t.Fatalf("AppRole token: %v", err)
	}

	t.Setenv("BAO_SECRET_ID_FILE", "")
	t.Setenv("BAO_SECRET_ID", "wrong-secret-value")
	_, _, err := Login(context.Background())
	if err == nil || strings.Contains(err.Error(), "wrong-secret-value") {
		t.Fatalf("wrong secret ID: %v", err)
	}
	t.Setenv("BAO_SECRET_ID", "")
	if _, _, err := Login(context.Background()); err == nil {
		t.Fatal("expected an error without a secret ID")
	}
}

func TestServiceFromClaims(t *testing.T) {
	f := setupOIDC(t)
	ctx := context.Background()
	v, err := NewVerifier(ctx, testOIDCRole)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		claims  map[string]any
		service string
	}{
		"pod":             {map[string]any{"service_account": "call", "k8s_namespace": "default"}, "call"},
		"vietnam server":  {map[string]any{"approle": "call"}, "call"},
		"other namespace": {map[string]any{"service_account": "api", "k8s_namespace": "kube-system"}, ""},
		"no namespace":    {map[string]any{"service_account": "api"}, ""},
		"no service":      {map[string]any{}, ""},
		"empty values":    {map[string]any{"service_account": "", "approle": ""}, ""},
	} {
		f.mu.Lock()
		f.claims = tc.claims
		f.mu.Unlock()
		claims, err := v.Verify(ctx, f.sign(t, testClientID, f.issuer, time.Now(), 30*time.Minute))
		if tc.service == "" {
			if err == nil {
				t.Errorf("%s: accepted as %q", name, claims.Service)
			}
			continue
		}
		if err != nil || claims.Service != tc.service {
			t.Errorf("%s: %v %+v", name, err, claims)
		}
	}
}

func TestAccessList(t *testing.T) {
	f := setupOIDC(t)
	ctx := context.Background()
	v, err := NewVerifier(ctx, testOIDCRole)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.claims = map[string]any{"service_account": "billing", "k8s_namespace": "default"}
	f.mu.Unlock()
	token := f.sign(t, testClientID, f.issuer, time.Now(), 30*time.Minute)
	claims, err := v.Authorize(ctx, token)
	if !errors.Is(err, ErrNotAllowed) || claims == nil || claims.Service != "billing" {
		t.Fatalf("billing is not on the list: %v %+v", err, claims)
	}

	reload := func(acl map[string]any) {
		t.Helper()
		f.mu.Lock()
		f.acl = acl
		f.mu.Unlock()
		if err := v.loadACL(ctx); err != nil {
			t.Fatal(err)
		}
	}
	reload(map[string]any{"callers": []any{"billing"}})
	if _, err := v.Authorize(ctx, token); err != nil {
		t.Fatalf("JSON list: %v", err)
	}
	reload(map[string]any{"callers": "*"})
	if _, err := v.Authorize(ctx, token); err != nil || v.Callers()[0] != "*" {
		t.Fatalf("wildcard: %v %v", err, v.Callers())
	}
	reload(nil)
	if _, err := v.Authorize(ctx, token); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("missing list must refuse everyone: %v", err)
	}
	if v.Allowed("") {
		t.Fatal("empty caller allowed")
	}

	// an old list is read again in the background
	f.mu.Lock()
	f.acl = map[string]any{"callers": "billing"}
	f.mu.Unlock()
	v.aclMu.Lock()
	v.aclLoadedAt = time.Now().Add(-2 * time.Minute)
	v.aclMu.Unlock()
	v.Allowed("billing") // starts the reload, answers with the old list
	deadline := time.Now().Add(2 * time.Second)
	for !v.Allowed("billing") {
		if time.Now().After(deadline) {
			t.Fatal("access list not reloaded")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestVerifierRefusesOtherIssuer(t *testing.T) {
	setupOIDC(t)
	trustedIssuer = DefaultIssuer // the fake announces its own URL
	if _, err := NewVerifier(context.Background(), testOIDCRole); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("expected an issuer error, got %v", err)
	}
}
