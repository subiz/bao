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
// Outside Kubernetes (no ServiceAccount token file and BAO_ADDR not set),
// LoadEnv does nothing, so the service runs locally with its usual
// environment.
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

// Login creates an OpenBao client and logs in with the pod's Kubernetes
// ServiceAccount token. The returned client carries the OpenBao token and
// can be used for further calls.
func Login(ctx context.Context) (*api.Client, error) {
	cfg := api.DefaultConfig() // reads BAO_ADDR, BAO_CACERT, ...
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

	tokenPath := tokenPath()
	jwt, err := os.ReadFile(tokenPath)
	if err != nil {
		return nil, fmt.Errorf("bao: read ServiceAccount token: %w", err)
	}
	role := os.Getenv("BAO_ROLE")
	if role == "" {
		if role, err = serviceAccountName(string(jwt)); err != nil {
			return nil, fmt.Errorf("bao: BAO_ROLE is empty and %w", err)
		}
	}

	opts := []kubernetes.LoginOption{kubernetes.WithServiceAccountToken(strings.TrimSpace(string(jwt)))}
	if m := os.Getenv("BAO_K8S_MOUNT"); m != "" {
		opts = append(opts, kubernetes.WithMountPath(m))
	}
	auth, err := kubernetes.NewKubernetesAuth(role, opts...)
	if err != nil {
		return nil, fmt.Errorf("bao: kubernetes auth: %w", err)
	}

	secret, err := client.Auth().Login(ctx, auth)
	if err != nil {
		return nil, fmt.Errorf("bao: login as role %q: %w", role, err)
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return nil, errors.New("bao: login returned no token")
	}
	return client, nil
}

// LoadEnv logs in to OpenBao and sets environment variables from KV v2
// secrets. refs maps an environment variable name to a reference of the
// form "mount/path#key", e.g. "secret/myservice/db#password". Each secret
// path is read once even if several keys come from it. Variables are set
// only after every value was found, so a failure leaves the environment
// unchanged.
//
// Outside Kubernetes (no ServiceAccount token file and BAO_ADDR not set),
// LoadEnv does nothing and returns nil.
func LoadEnv(ctx context.Context, refs map[string]string) error {
	if len(refs) == 0 || !enabled() {
		return nil
	}
	parsed, err := parseRefs(refs)
	if err != nil {
		return err
	}
	client, err := Login(ctx)
	if err != nil {
		return err
	}
	values, err := readValues(ctx, client, parsed)
	if err != nil {
		return err
	}
	for env, v := range values {
		if err := os.Setenv(env, v); err != nil {
			return fmt.Errorf("bao: set %s: %w", env, err)
		}
	}
	return nil
}

// enabled reports whether to use OpenBao: when BAO_ADDR is set, or when the
// process runs in Kubernetes with a ServiceAccount token.
func enabled() bool {
	if os.Getenv("BAO_ADDR") != "" {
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

func readValues(ctx context.Context, client *api.Client, refs map[string]ref) (map[string]string, error) {
	cache := map[string]map[string]any{}
	values := make(map[string]string, len(refs))
	for env, r := range refs {
		id := r.mount + "/" + r.path
		data, ok := cache[id]
		if !ok {
			s, err := client.KVv2(r.mount).Get(ctx, r.path)
			if err != nil {
				return nil, fmt.Errorf("bao: read %s: %w", id, err)
			}
			data = s.Data
			cache[id] = data
		}
		v, err := toString(data[r.key])
		if err != nil {
			return nil, fmt.Errorf("bao: %s#%s: %w", id, r.key, err)
		}
		if v == "" {
			return nil, fmt.Errorf("bao: %s has no value for key %q (needed by %s)", id, r.key, env)
		}
		values[env] = v
	}
	return values, nil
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
