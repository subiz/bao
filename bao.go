// Package bao loads secrets from Subiz's OpenBao when a service starts.
//
// The service logs in with its Kubernetes ServiceAccount token, reads the
// KV v2 secrets it asks for and sets them as environment variables, so the
// rest of the program (envconfig, os.Getenv, ...) works unchanged. Secrets
// are kept in memory only.
//
// Typical use, first thing in main, with a config struct (see ProcessEnv):
//
//	type Config struct {
//		DBHost     string `required:"true"`
//		DBPassword string `required:"true" secret:"secret/myservice/db#password"`
//	}
//	var cf Config
//	if err := bao.ProcessEnv(&cf); err != nil {
//		panic(err)
//	}
//
// or without a struct, with LoadEnv.
//
// Everything has a Subiz default, so a pod normally needs no settings: it
// only has to run with a ServiceAccount that has a matching OpenBao role.
//
//	BAO_ADDR             OpenBao address. Default DefaultAddr.
//	BAO_CACERT           PEM file of the CA to trust. Default: the Subiz
//	                     OpenBao CA embedded in this package (ca.crt).
//	BAO_ROLE             Kubernetes auth role. Default: the pod's
//	                     ServiceAccount name.
//	BAO_K8S_MOUNT        mount path of the Kubernetes auth method.
//	                     Default "kubernetes".
//	BAO_K8S_TOKEN_PATH   ServiceAccount token file. Default DefaultTokenPath.
//
// A Google Cloud VM (for example a Docker Compose host, no Kubernetes) logs
// in with the identity of the VM itself: it asks the metadata server for a
// signed identity token and sends it to OpenBao. Nothing is delivered to the
// VM. It is used when there is no ServiceAccount token and BAO_ROLE is set:
//
//	BAO_ROLE             role of the GCE auth mount (required for a VM).
//	BAO_GCE_MOUNT        mount path of the GCE auth method. Default "gce".
//	BAO_GCE_AUDIENCE     audience of the identity token. Default "openbao".
//
// A server outside Google Cloud (for example in a Vietnamese data center,
// reaching OpenBao over Tailscale) has no identity of its own, so it logs in
// with AppRole. The secret ID is the one secret put on the machine: give it
// a narrow policy. It is used when there is no ServiceAccount token and
// BAO_ROLE_ID is set:
//
//	BAO_ROLE_ID          role ID of the AppRole (not a secret).
//	BAO_SECRET_ID_FILE   file that holds the secret ID; preferred.
//	BAO_SECRET_ID        the secret ID, when there is no file.
//	BAO_APPROLE_MOUNT    mount path of the AppRole auth method. Default "approle".
//
// Local runs: with BAO_TOKEN set (bao login, then
// export BAO_TOKEN=$(bao print token)), LoadEnv reads the secrets with the
// developer's own token, so their OpenBao policy decides what they get.
// With neither BAO_TOKEN nor a ServiceAccount token, LoadEnv does nothing
// and the service uses its own environment.
package bao

import (
	"context"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openbao/openbao/api/auth/kubernetes/v2"
	"github.com/openbao/openbao/api/v2"
)

const (
	// DefaultAddr is Subiz's OpenBao, reachable inside the Subiz VPC only.
	DefaultAddr = "https://10.148.15.195:8200"
	// DefaultTokenPath is where Kubernetes mounts the ServiceAccount token.
	DefaultTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	// DefaultGCEMount is the mount path of the auth method that accepts the
	// identity of a Google Cloud VM.
	DefaultGCEMount = "gce"
	// DefaultGCEAudience is the audience of the identity token a VM asks for.
	DefaultGCEAudience = "openbao"
)

// gceIdentityURL is where a Google Cloud VM gets a signed identity token (a
// JWT) that says which service account and VM it is. A variable so that
// tests can point somewhere else.
var gceIdentityURL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"

// CACert is the Subiz OpenBao CA certificate (public, not a secret).
//
//go:embed ca.crt
var CACert []byte

// newClient creates an OpenBao client with the Subiz defaults. It carries
// BAO_TOKEN if that variable is set.
func newClient() (*api.Client, error) {
	cfg := api.DefaultConfig() // reads BAO_ADDR, BAO_CACERT, BAO_TOKEN, ...
	if cfg.Error != nil {
		return nil, fmt.Errorf("bao: config: %w", cfg.Error)
	}
	if os.Getenv("BAO_ADDR") == "" {
		cfg.Address = DefaultAddr
	}
	if os.Getenv("BAO_CACERT") == "" && os.Getenv("BAO_CAPATH") == "" && os.Getenv("BAO_CACERT_BYTES") == "" {
		if err := cfg.ConfigureTLS(&api.TLSConfig{CACertBytes: CACert}); err != nil {
			return nil, fmt.Errorf("bao: CA: %w", err)
		}
		warnCAExpiry(CACert, time.Now())
	}
	client, err := api.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("bao: new client: %w", err)
	}
	return client, nil
}

// Login returns an OpenBao client that is logged in, and who it is logged
// in as. With BAO_TOKEN set (a developer's own token, for local runs) it
// uses that token. With a Kubernetes ServiceAccount token it logs in as the
// pod. Otherwise it logs in with AppRole when BAO_ROLE_ID is set (see
// appRoleLogin), or as the Google Cloud VM it runs on when BAO_ROLE is set
// (see gceLogin). The client can be used for further calls.
func Login(ctx context.Context) (*api.Client, string, error) {
	return loginAs(ctx, "")
}

// loginAs is Login with the Kubernetes role given: when k8sRole is not
// empty, a pod logs in as that role instead of BAO_ROLE or its
// ServiceAccount name. Service-to-service identity uses WorkloadRole.
func loginAs(ctx context.Context, k8sRole string) (*api.Client, string, error) {
	client, err := newClient()
	if err != nil {
		return nil, "", err
	}
	if os.Getenv("BAO_TOKEN") != "" {
		return client, "BAO_TOKEN", nil
	}

	jwt, err := os.ReadFile(tokenPath())
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && appRoleID() != "" {
			return appRoleLogin(ctx, client)
		}
		if errors.Is(err, fs.ErrNotExist) && gceRole() != "" {
			return gceLogin(ctx, client)
		}
		return nil, "", fmt.Errorf("bao: read ServiceAccount token: %w", err)
	}
	role := k8sRole
	if role == "" {
		role = os.Getenv("BAO_ROLE")
	}
	if role == "" {
		if role, err = serviceAccountName(string(jwt)); err != nil {
			return nil, "", fmt.Errorf("bao: BAO_ROLE is empty and %w", err)
		}
	}

	opts := []kubernetes.LoginOption{kubernetes.WithServiceAccountToken(strings.TrimSpace(string(jwt)))}
	if m := os.Getenv("BAO_K8S_MOUNT"); m != "" {
		opts = append(opts, kubernetes.WithMountPath(m))
	}
	auth, err := kubernetes.NewKubernetesAuth(role, opts...)
	if err != nil {
		return nil, "", fmt.Errorf("bao: kubernetes auth: %w", err)
	}
	secret, err := client.Auth().Login(ctx, auth)
	if err != nil {
		return nil, "", fmt.Errorf("bao: login as role %q: %w", role, err)
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return nil, "", errors.New("bao: login returned no token")
	}
	return client, "role " + role, nil
}

// gceRole is the role to log in as from a Google Cloud VM, empty if BAO_ROLE
// is not set.
func gceRole() string { return strings.TrimSpace(os.Getenv("BAO_ROLE")) }

// gceAuth logs in with the identity token of the VM. It implements
// api.AuthMethod.
type gceAuth struct {
	mount, role string
}

func (a gceAuth) Login(ctx context.Context, client *api.Client) (*api.Secret, error) {
	jwt, err := gceIdentityToken(ctx)
	if err != nil {
		return nil, err
	}
	return client.Logical().WriteWithContext(ctx, "auth/"+a.mount+"/login", map[string]any{
		"role": a.role,
		"jwt":  jwt,
	})
}

// gceLogin logs in with the identity of the Google Cloud VM. The metadata
// server of the VM signs a short-lived token that names the VM's service
// account; OpenBao checks the signature with Google's public keys and the
// role decides who may log in. No secret is put on the VM.
func gceLogin(ctx context.Context, client *api.Client) (*api.Client, string, error) {
	role := gceRole()
	mount := strings.Trim(os.Getenv("BAO_GCE_MOUNT"), "/")
	if mount == "" {
		mount = DefaultGCEMount
	}
	secret, err := client.Auth().Login(ctx, gceAuth{mount: mount, role: role})
	if err != nil {
		return nil, "", fmt.Errorf("bao: login as role %q: %w", role, err)
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return nil, "", errors.New("bao: login returned no token")
	}
	return client, "role " + role + " (GCE)", nil
}

// appRoleID is the AppRole role ID to log in with, empty if BAO_ROLE_ID is
// not set.
func appRoleID() string { return strings.TrimSpace(os.Getenv("BAO_ROLE_ID")) }

// appRoleSecretID reads the secret ID from BAO_SECRET_ID_FILE, or else from
// BAO_SECRET_ID. It never appears in an error.
func appRoleSecretID() (string, error) {
	if path := os.Getenv("BAO_SECRET_ID_FILE"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("bao: read BAO_SECRET_ID_FILE: %w", err)
		}
		if id := strings.TrimSpace(string(b)); id != "" {
			return id, nil
		}
		return "", errors.New("bao: BAO_SECRET_ID_FILE is empty")
	}
	if id := strings.TrimSpace(os.Getenv("BAO_SECRET_ID")); id != "" {
		return id, nil
	}
	return "", errors.New("bao: BAO_ROLE_ID is set but neither BAO_SECRET_ID_FILE nor BAO_SECRET_ID is")
}

// appRoleAuth logs in with a role ID and a secret ID. It implements
// api.AuthMethod.
type appRoleAuth struct {
	mount, roleID, secretID string
}

func (a appRoleAuth) Login(ctx context.Context, client *api.Client) (*api.Secret, error) {
	return client.Logical().WriteWithContext(ctx, "auth/"+a.mount+"/login", map[string]any{
		"role_id":   a.roleID,
		"secret_id": a.secretID,
	})
}

// appRoleLogin logs in with AppRole, for a server outside Google Cloud.
func appRoleLogin(ctx context.Context, client *api.Client) (*api.Client, string, error) {
	secretID, err := appRoleSecretID()
	if err != nil {
		return nil, "", err
	}
	mount := strings.Trim(os.Getenv("BAO_APPROLE_MOUNT"), "/")
	if mount == "" {
		mount = "approle"
	}
	roleID := appRoleID()
	secret, err := client.Auth().Login(ctx, appRoleAuth{mount: mount, roleID: roleID, secretID: secretID})
	if err != nil {
		// the role ID is not a secret; the secret ID is never in the error
		return nil, "", fmt.Errorf("bao: AppRole login with role ID %q: %w", roleID, err)
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return nil, "", errors.New("bao: login returned no token")
	}
	return client, "AppRole " + roleID, nil
}

// gceIdentityToken asks the metadata server of the VM for an identity token
// for OpenBao. The token never appears in an error.
func gceIdentityToken(ctx context.Context) (string, error) {
	audience := os.Getenv("BAO_GCE_AUDIENCE")
	if audience == "" {
		audience = DefaultGCEAudience
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	q := url.Values{"audience": {audience}, "format": {"full"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, gceIdentityURL+"?"+q.Encode(), nil)
	if err != nil {
		return "", fmt.Errorf("bao: GCE metadata request: %w", err)
	}
	req.Header.Set("Metadata-Flavor", "Google")
	// no proxy: the metadata server is only reachable from the VM itself
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("bao: GCE metadata server (is BAO_ROLE set on a machine that is not a Google Cloud VM?): %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return "", fmt.Errorf("bao: read GCE identity token: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("bao: GCE metadata server answered %s", resp.Status)
	}
	jwt := strings.TrimSpace(string(body))
	if strings.Count(jwt, ".") != 2 {
		return "", errors.New("bao: GCE metadata server did not return a JWT")
	}
	return jwt, nil
}

// LoadEnv logs in to OpenBao and sets environment variables from KV v2
// secrets. refs maps an environment variable name to a reference of the
// form "mount/path#key", e.g. "secret/myservice/db#password". Each secret
// path is read once even if several keys come from it. Variables are set
// only after every value was found, so a failure leaves the environment
// unchanged. One log line per secret says what was loaded, never a value.
//
// It does nothing (and returns nil) when there is no Kubernetes
// ServiceAccount token, no BAO_TOKEN and no BAO_ROLE: a local run then uses its own
// environment. To use OpenBao locally: bao login, then
// export BAO_TOKEN=$(bao print token).
func LoadEnv(ctx context.Context, refs map[string]string) error {
	parsed, err := parseRefs(refs)
	if err != nil {
		return err
	}
	wants := make(map[string]want, len(parsed))
	for env, r := range parsed {
		wants[env] = want{ref: r}
	}
	return loadEnv(ctx, wants)
}

// want is one environment variable to load from OpenBao.
type want struct {
	ref
	// optional: when the secret or the key does not exist, the variable
	// is left as it is instead of failing.
	optional bool
}

// loadEnv is LoadEnv for parsed references, see want.
func loadEnv(ctx context.Context, wants map[string]want) error {
	if len(wants) == 0 {
		return nil
	}
	if !enabled() {
		log.Print("bao: no ServiceAccount token, no BAO_TOKEN and no BAO_ROLE; not loading secrets from OpenBao")
		return nil
	}
	client, who, err := Login(ctx)
	if err != nil {
		return err
	}
	values, loaded, err := readValues(ctx, client, wants)
	if err != nil {
		return err
	}
	for env, v := range values {
		if err := os.Setenv(env, v); err != nil {
			return fmt.Errorf("bao: set %s: %w", env, err)
		}
		markSecretEnv(env)
	}
	for _, l := range loaded {
		if len(l.envs) > 0 {
			log.Printf("bao: %s loaded %s from %s (version %d)", who, strings.Join(l.envs, ", "), l.id, l.version)
		}
		if len(l.missing) > 0 {
			log.Printf("bao: %s found no value in %s for the optional %s", who, l.id, strings.Join(l.missing, ", "))
		}
	}
	return nil
}

// secretEnvs holds the names of the environment variables that hold a
// secret: those LoadEnv has set and those a `secret` field reads. An error
// never quotes the value of such a variable, whichever field reads it.
var secretEnvs = struct {
	sync.Mutex
	names map[string]bool
}{names: map[string]bool{}}

func markSecretEnv(names ...string) {
	secretEnvs.Lock()
	defer secretEnvs.Unlock()
	for _, name := range names {
		if name != "" {
			secretEnvs.names[name] = true
		}
	}
}

func isSecretEnv(name string) bool {
	secretEnvs.Lock()
	defer secretEnvs.Unlock()
	return secretEnvs.names[name]
}

// enabled reports whether to use OpenBao: with BAO_TOKEN set, when the
// process runs in Kubernetes with a ServiceAccount token, or when BAO_ROLE
// asks for a login as a Google Cloud VM.
func enabled() bool {
	if os.Getenv("BAO_TOKEN") != "" {
		return true
	}
	if _, err := os.Stat(tokenPath()); err == nil {
		return true
	}
	return appRoleID() != "" || gceRole() != ""
}

func tokenPath() string {
	if p := os.Getenv("BAO_K8S_TOKEN_PATH"); p != "" {
		return p
	}
	return DefaultTokenPath
}

// serviceAccountName reads the ServiceAccount name from the token's "sub"
// claim (system:serviceaccount:<namespace>:<name>). The token is not
// verified here; OpenBao verifies it at login.
func serviceAccountName(jwt string) (string, error) {
	parts := strings.Split(strings.TrimSpace(jwt), ".")
	if len(parts) != 3 {
		return "", errors.New("the ServiceAccount token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decode ServiceAccount token: %w", err)
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("decode ServiceAccount token: %w", err)
	}
	f := strings.Split(claims.Sub, ":")
	if len(f) != 4 || f[0] != "system" || f[1] != "serviceaccount" || f[3] == "" {
		return "", fmt.Errorf("unexpected ServiceAccount token subject %q", claims.Sub)
	}
	return f[3], nil
}

type ref struct{ mount, path, key string }

func parseRefs(refs map[string]string) (map[string]ref, error) {
	out := make(map[string]ref, len(refs))
	for env, r := range refs {
		p, err := parseRef(r)
		if err != nil {
			return nil, fmt.Errorf("bao: %s: %w", env, err)
		}
		out[env] = p
	}
	return out, nil
}

// parseRef splits "mount/path#key".
func parseRef(r string) (ref, error) {
	loc, key, ok := strings.Cut(r, "#")
	if !ok || key == "" {
		return ref{}, fmt.Errorf("reference %q must look like mount/path#key", r)
	}
	mount, path, ok := strings.Cut(strings.Trim(loc, "/"), "/")
	if !ok || mount == "" || path == "" {
		return ref{}, fmt.Errorf("reference %q must look like mount/path#key", r)
	}
	return ref{mount: mount, path: path, key: key}, nil
}

// loaded describes one secret that was read, for the log lines.
type loaded struct {
	id      string
	version int
	envs    []string // variables that got a value
	missing []string // optional variables the secret has no value for
}

func readValues(ctx context.Context, client *api.Client, wants map[string]want) (map[string]string, []loaded, error) {
	// read in a stable order so logs and errors are the same on every start
	envs := make([]string, 0, len(wants))
	for env := range wants {
		envs = append(envs, env)
	}
	sort.Strings(envs)

	cache := map[string]*loaded{}
	data := map[string]map[string]any{}
	notFound := map[string]error{}
	var order []*loaded
	values := make(map[string]string, len(wants))
	for _, env := range envs {
		w := wants[env]
		id := w.mount + "/" + w.path
		l, ok := cache[id]
		if !ok {
			l = &loaded{id: id}
			s, err := client.KVv2(w.mount).Get(ctx, w.path)
			switch {
			case errors.Is(err, api.ErrSecretNotFound):
				// only an error for a variable that is not optional
				notFound[id] = err
			case err != nil:
				return nil, nil, fmt.Errorf("bao: read %s: %w", id, err)
			default:
				if s.VersionMetadata != nil {
					l.version = s.VersionMetadata.Version
				}
				data[id] = s.Data
			}
			cache[id] = l
			order = append(order, l)
		}
		v, err := toString(data[id][w.key])
		if err != nil {
			return nil, nil, fmt.Errorf("bao: %s#%s (needed by %s): %w", id, w.key, env, err)
		}
		if v == "" {
			if w.optional {
				l.missing = append(l.missing, env)
				continue
			}
			if err := notFound[id]; err != nil {
				return nil, nil, fmt.Errorf("bao: read %s (needed by %s): %w", id, env, err)
			}
			return nil, nil, fmt.Errorf("bao: %s has no value for key %q (needed by %s)", id, w.key, env)
		}
		values[env] = v
		l.envs = append(l.envs, env)
	}
	out := make([]loaded, len(order))
	for i, l := range order {
		out[i] = *l
	}
	return values, out, nil
}

// toString returns strings as they are and other JSON values encoded: a
// number as "25", a list as ["a","b"], which a slice field reads.
func toString(v any) (string, error) {
	switch t := v.(type) {
	case nil:
		return "", nil
	case string:
		return t, nil
	default:
		b, err := json.Marshal(t)
		return string(b), err
	}
}

// warnCAExpiry logs a warning when a certificate in pemBytes expires within
// a year, so the CA is rotated before services stop trusting OpenBao. It
// returns the warnings it logged.
func warnCAExpiry(pemBytes []byte, now time.Time) []string {
	var warnings []string
	for rest := pemBytes; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil || cert.NotAfter.After(now.AddDate(1, 0, 0)) {
			continue
		}
		w := fmt.Sprintf("bao: WARNING: the embedded OpenBao CA %q expires on %s; "+
			"rotate it (see the openbao README, \"Rotate the CA\") and update github.com/subiz/bao",
			cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02"))
		log.Print(w)
		warnings = append(warnings, w)
	}
	return warnings
}
