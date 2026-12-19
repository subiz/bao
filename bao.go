// Package bao loads secrets from Subiz's OpenBao when a service starts.
//
// The service logs in with its Kubernetes ServiceAccount token, reads the
// KV v2 secrets it asks for and sets them as environment variables, so the
// rest of the program (envconfig, os.Getenv, ...) works unchanged. Secrets
// are kept in memory only.
//
// Typical use, first thing in main:
//
//	err := bao.LoadEnv(context.Background(), map[string]string{
//		"DB_PASSWORD": "secret/myservice/db#password",
//	})
//	if err != nil {
//		panic(err)
//	}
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
	"log"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/openbao/openbao/api/auth/kubernetes/v2"
	"github.com/openbao/openbao/api/v2"
)

const (
	// DefaultAddr is Subiz's OpenBao, reachable inside the Subiz VPC only.
	DefaultAddr = "https://10.148.15.195:8200"
	// DefaultTokenPath is where Kubernetes mounts the ServiceAccount token.
	DefaultTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
)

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
// uses that token. Otherwise it logs in with the pod's Kubernetes
// ServiceAccount token. The client can be used for further calls.
func Login(ctx context.Context) (*api.Client, string, error) {
	client, err := newClient()
	if err != nil {
		return nil, "", err
	}
	if os.Getenv("BAO_TOKEN") != "" {
		return client, "BAO_TOKEN", nil
	}

	jwt, err := os.ReadFile(tokenPath())
	if err != nil {
		return nil, "", fmt.Errorf("bao: read ServiceAccount token: %w", err)
	}
	role := os.Getenv("BAO_ROLE")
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

// LoadEnv logs in to OpenBao and sets environment variables from KV v2
// secrets. refs maps an environment variable name to a reference of the
// form "mount/path#key", e.g. "secret/myservice/db#password". Each secret
// path is read once even if several keys come from it. Variables are set
// only after every value was found, so a failure leaves the environment
// unchanged. One log line per secret says what was loaded, never a value.
//
// It does nothing (and returns nil) when there is neither a Kubernetes
// ServiceAccount token nor BAO_TOKEN: a local run then uses its own
// environment. To use OpenBao locally: bao login, then
// export BAO_TOKEN=$(bao print token).
func LoadEnv(ctx context.Context, refs map[string]string) error {
	if len(refs) == 0 {
		return nil
	}
	parsed, err := parseRefs(refs)
	if err != nil {
		return err
	}
	if !enabled() {
		log.Print("bao: no ServiceAccount token and no BAO_TOKEN; not loading secrets from OpenBao")
		return nil
	}
	client, who, err := Login(ctx)
	if err != nil {
		return err
	}
	values, loaded, err := readValues(ctx, client, parsed)
	if err != nil {
		return err
	}
	for env, v := range values {
		if err := os.Setenv(env, v); err != nil {
			return fmt.Errorf("bao: set %s: %w", env, err)
		}
	}
	for _, l := range loaded {
		log.Printf("bao: %s loaded %s from %s (version %d)", who, strings.Join(l.envs, ", "), l.id, l.version)
	}
	return nil
}

// enabled reports whether to use OpenBao: with BAO_TOKEN set, or when the
// process runs in Kubernetes with a ServiceAccount token.
func enabled() bool {
	if os.Getenv("BAO_TOKEN") != "" {
		return true
	}
	_, err := os.Stat(tokenPath())
	return err == nil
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

// loaded describes one secret that was read, for the log line.
type loaded struct {
	id      string
	version int
	envs    []string
}

func readValues(ctx context.Context, client *api.Client, refs map[string]ref) (map[string]string, []loaded, error) {
	// read in a stable order so logs and errors are the same on every start
	envs := make([]string, 0, len(refs))
	for env := range refs {
		envs = append(envs, env)
	}
	sort.Strings(envs)

	cache := map[string]*loaded{}
	data := map[string]map[string]any{}
	var order []*loaded
	values := make(map[string]string, len(refs))
	for _, env := range envs {
		r := refs[env]
		id := r.mount + "/" + r.path
		l, ok := cache[id]
		if !ok {
			s, err := client.KVv2(r.mount).Get(ctx, r.path)
			if err != nil {
				return nil, nil, fmt.Errorf("bao: read %s: %w", id, err)
			}
			l = &loaded{id: id}
			if s.VersionMetadata != nil {
				l.version = s.VersionMetadata.Version
			}
			cache[id] = l
			data[id] = s.Data
			order = append(order, l)
		}
		v, err := toString(data[id][r.key])
		if err != nil {
			return nil, nil, fmt.Errorf("bao: %s#%s: %w", id, r.key, err)
		}
		if v == "" {
			return nil, nil, fmt.Errorf("bao: %s has no value for key %q (needed by %s)", id, r.key, env)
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

// toString returns strings as they are and other JSON values encoded.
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
