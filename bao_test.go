package bao

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testJWT is a fake ServiceAccount token for ServiceAccount "app".
var testJWT = "eyJhbGciOiJSUzI1NiJ9." +
	base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"system:serviceaccount:default:app"}`)) +
	".sig"

func TestParseRef(t *testing.T) {
	good := map[string]ref{
		"secret/shared/ses#KEY": {"secret", "shared/ses", "KEY"},
		"/kv/app/db/#password":  {"kv", "app/db", "password"},
		"secret/a#b#c":          {"secret", "a", "b#c"},
	}
	for in, want := range good {
		got, err := parseRef(in)
		if err != nil || got != want {
			t.Errorf("parseRef(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "secret", "secret#k", "secret/a", "secret/a#", "/a#k"} {
		if _, err := parseRef(in); err == nil {
			t.Errorf("parseRef(%q) should fail", in)
		}
	}
}

func TestServiceAccountName(t *testing.T) {
	name, err := serviceAccountName(testJWT + "\n")
	if err != nil || name != "app" {
		t.Fatalf("got %q, %v; want app", name, err)
	}
	if _, err := serviceAccountName("not-a-jwt"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestEmbeddedCA(t *testing.T) {
	if len(CACert) == 0 {
		t.Fatal("ca.crt is not embedded")
	}
	if w := warnCAExpiry(CACert, time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)); len(w) != 0 {
		t.Errorf("unexpected warning today: %v", w)
	}
	if w := warnCAExpiry(CACert, time.Date(2036, 6, 1, 0, 0, 0, 0, time.UTC)); len(w) != 1 {
		t.Errorf("expected one warning six months before expiry, got %v", w)
	}
}

// testGCEJWT is a fake identity token of a Google Cloud VM.
const testGCEJWT = "gce.vm.token"

// fakeBao serves the calls LoadEnv makes: Kubernetes or GCE login and a KV v2 read.
func fakeBao(t *testing.T, kv map[string]map[string]any) *httptest.Server {
	t.Helper()
	const token = "s.test"
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/kubernetes/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if body["role"] != "app" || body["jwt"] != testJWT {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": token}})
	})
	mux.HandleFunc("/v1/auth/gce/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if body["role"] != "vm" || body["jwt"] != testGCEJWT {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": token}})
	})
	mux.HandleFunc("/v1/secret/data/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != token {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		data, ok := kv[r.URL.Path[len("/v1/secret/data/"):]]
		if !ok {
			http.Error(w, `{"errors":[]}`, http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": data, "metadata": map[string]any{"version": 1}},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// setup points the package at a fake OpenBao with a fake ServiceAccount
// token, and no BAO_ROLE so the role comes from the token.
func setup(t *testing.T, addr string) {
	t.Helper()
	jwt := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwt, []byte(testJWT+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BAO_ADDR", addr)
	t.Setenv("BAO_ROLE", "")
	t.Setenv("BAO_K8S_TOKEN_PATH", jwt)
	t.Setenv("BAO_TOKEN", "")
	t.Setenv("BAO_CACERT", "")
}

func TestLoadEnv(t *testing.T) {
	srv := fakeBao(t, map[string]map[string]any{
		"shared/ses": {"ID": "id-1", "KEY": "key-1", "PORT": 25},
	})
	setup(t, srv.URL)
	t.Setenv("OUT_ID", "")
	t.Setenv("OUT_KEY", "")
	t.Setenv("OUT_PORT", "")

	err := LoadEnv(context.Background(), map[string]string{
		"OUT_ID":   "secret/shared/ses#ID",
		"OUT_KEY":  "secret/shared/ses#KEY",
		"OUT_PORT": "secret/shared/ses#PORT",
	})
	if err != nil {
		t.Fatal(err)
	}
	for env, want := range map[string]string{"OUT_ID": "id-1", "OUT_KEY": "key-1", "OUT_PORT": "25"} {
		if got := os.Getenv(env); got != want {
			t.Errorf("%s = %q, want %q", env, got, want)
		}
	}
}

func TestLoadEnvMissingKeyChangesNothing(t *testing.T) {
	srv := fakeBao(t, map[string]map[string]any{"shared/ses": {"ID": "id-1"}})
	setup(t, srv.URL)
	t.Setenv("OUT_ID", "old")

	err := LoadEnv(context.Background(), map[string]string{
		"OUT_ID":  "secret/shared/ses#ID",
		"OUT_KEY": "secret/shared/ses#KEY",
	})
	if err == nil {
		t.Fatal("expected an error for the missing key")
	}
	if got := os.Getenv("OUT_ID"); got != "old" {
		t.Errorf("OUT_ID changed to %q after a failed load", got)
	}
}

func TestLoadEnvWrongRole(t *testing.T) {
	srv := fakeBao(t, map[string]map[string]any{})
	setup(t, srv.URL)
	t.Setenv("BAO_ROLE", "other")
	if err := LoadEnv(context.Background(), map[string]string{"X": "secret/a#b"}); err == nil {
		t.Fatal("expected login to fail")
	}
}

func TestLoadEnvOutsideKubernetesDoesNothing(t *testing.T) {
	t.Setenv("BAO_TOKEN", "")
	t.Setenv("BAO_ROLE", "")
	t.Setenv("BAO_K8S_TOKEN_PATH", filepath.Join(t.TempDir(), "missing"))
	if err := LoadEnv(context.Background(), map[string]string{"X": "secret/a#b"}); err != nil {
		t.Fatalf("got %v, want nil outside Kubernetes", err)
	}
}

func TestLoadEnvWithDeveloperToken(t *testing.T) {
	srv := fakeBao(t, map[string]map[string]any{"shared/ses": {"ID": "id-2"}})
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", "s.test") // what bao print token gives a developer
	t.Setenv("BAO_K8S_TOKEN_PATH", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("BAO_CACERT", "")
	t.Setenv("OUT_ID", "")

	if err := LoadEnv(context.Background(), map[string]string{"OUT_ID": "secret/shared/ses#ID"}); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("OUT_ID"); got != "id-2" {
		t.Errorf("OUT_ID = %q, want id-2", got)
	}
}

// fakeMetadata is the metadata server of a Google Cloud VM. Each query it
// is asked arrives on the returned channel.
func fakeMetadata(t *testing.T, status int, jwt string) <-chan string {
	t.Helper()
	asked := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.Error(w, "missing Metadata-Flavor", http.StatusForbidden)
			return
		}
		asked <- r.URL.RawQuery
		w.WriteHeader(status)
		w.Write([]byte(jwt + "\n"))
	}))
	t.Cleanup(srv.Close)
	old := gceIdentityURL
	gceIdentityURL = srv.URL
	t.Cleanup(func() { gceIdentityURL = old })
	return asked
}

// setupGCE points the package at a fake OpenBao, with no Kubernetes
// ServiceAccount token and the role of a Google Cloud VM.
func setupGCE(t *testing.T, addr, role string) {
	t.Helper()
	t.Setenv("BAO_ADDR", addr)
	t.Setenv("BAO_ROLE", role)
	t.Setenv("BAO_TOKEN", "")
	t.Setenv("BAO_CACERT", "")
	t.Setenv("BAO_GCE_MOUNT", "")
	t.Setenv("BAO_GCE_AUDIENCE", "")
	t.Setenv("BAO_K8S_TOKEN_PATH", filepath.Join(t.TempDir(), "missing"))
}

func TestLoadEnvGCE(t *testing.T) {
	srv := fakeBao(t, map[string]map[string]any{"logserver/config": {"MCP_KEY": "k-1"}})
	asked := fakeMetadata(t, http.StatusOK, testGCEJWT)
	setupGCE(t, srv.URL, "vm")
	t.Setenv("OUT_MCP", "")

	if err := LoadEnv(context.Background(), map[string]string{"OUT_MCP": "secret/logserver/config#MCP_KEY"}); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("OUT_MCP"); got != "k-1" {
		t.Errorf("OUT_MCP = %q, want k-1", got)
	}
	select {
	case q := <-asked:
		if q != "audience=openbao&format=full" {
			t.Errorf("the metadata server was asked %q", q)
		}
	default:
		t.Error("the metadata server was not asked")
	}
}

func TestLoadEnvGCEMetadataFails(t *testing.T) {
	srv := fakeBao(t, map[string]map[string]any{})
	fakeMetadata(t, http.StatusInternalServerError, "secret-looking-body.a.b")
	setupGCE(t, srv.URL, "vm")

	err := LoadEnv(context.Background(), map[string]string{"X": "secret/a#b"})
	if err == nil {
		t.Fatal("expected an error when the metadata server fails")
	}
	if strings.Contains(err.Error(), "secret-looking-body") {
		t.Errorf("the error shows the response body: %v", err)
	}
}

func TestLoadEnvGCEWrongRole(t *testing.T) {
	srv := fakeBao(t, map[string]map[string]any{})
	fakeMetadata(t, http.StatusOK, testGCEJWT)
	setupGCE(t, srv.URL, "other")
	if err := LoadEnv(context.Background(), map[string]string{"X": "secret/a#b"}); err == nil {
		t.Fatal("expected login to fail")
	}
}

func TestKubernetesTokenWinsOverGCE(t *testing.T) {
	srv := fakeBao(t, map[string]map[string]any{"shared/ses": {"ID": "id-3"}})
	asked := fakeMetadata(t, http.StatusInternalServerError, "") // must not be used
	setup(t, srv.URL)
	t.Setenv("BAO_ROLE", "app") // set, as on a Kubernetes pod with an explicit role
	t.Setenv("OUT_ID", "")

	if err := LoadEnv(context.Background(), map[string]string{"OUT_ID": "secret/shared/ses#ID"}); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("OUT_ID"); got != "id-3" {
		t.Errorf("OUT_ID = %q, want id-3", got)
	}
	select {
	case <-asked:
		t.Error("the metadata server was used although a ServiceAccount token exists")
	default:
	}
}
