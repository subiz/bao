# bao

Load secrets from Subiz's [OpenBao](https://openbao.org) into environment
variables when a Go service starts in Kubernetes or on a Google Cloud VM.

The service logs in with its Kubernetes ServiceAccount token (OpenBao
Kubernetes auth), or with the identity of its Google Cloud VM (see "Google
Cloud VMs"), reads KV v2 secrets and sets them as environment
variables. The rest of the program (`os.Getenv`, envconfig, ...) does not
change. Secrets stay in memory; nothing is written to disk.

Built on the official client, `github.com/openbao/openbao/api/v2`.

## Use

Describe the config as a struct. Fields tagged `secret` come from OpenBao,
the others from the environment (`deploy.prod.yaml`, a local `.env`):

```go
import "github.com/subiz/bao"

type Config struct {
	EmailDomain  string `required:"true"`
	SesKeyID     string `required:"true" secret:"secret/shared/ses#SES_KEY_ID"`
	SesAccessKey string `required:"true" secret:"secret/shared/ses#SES_ACCESS_KEY"`
	Retries      int    `default:"3"`
}

func main() {
	var cf Config
	bao.MustProcess(&cf) // panics: do not start without config
}
```

`bao.ProcessEnv(&cf)` is the same and returns the error instead.

A field reads the environment variable named after it in upper case
(`EmailDomain` reads `EMAILDOMAIN`). A `secret` field has such a variable
too (here `SESKEYID`): in Kubernetes it is filled from OpenBao, in a local
run from your environment. Errors never contain a secret value.

| Tag | Meaning |
|-----|---------|
| `envconfig:"NAME"` | read the variable `NAME` |
| `split_words:"true"` | `EmailDomain` reads `EMAIL_DOMAIN` |
| `required:"true"` | fail when the variable is not set |
| `default:"value"` | the value when the variable is not set |
| `ignored:"true"` | leave the field alone |
| `secret:"mount/path#key"` | load the variable from OpenBao first |

A field is a string, a bool, a number, a `time.Duration` (`5s`), an
`encoding.TextUnmarshaler`, a slice (`a,b` or the JSON list `["a","b"]`),
a map (`k1:v1,k2:v2` or the JSON object `{"k1":"v1"}`), or a pointer to one
of these. A list or an object stored in OpenBao fills a slice or a map
field. The field of a nested struct has the outer field's name in front
(`DB.Host` reads `DB_HOST`).

Rules for a `secret` field:

- OpenBao must have a value only if the field is `required` and has no
  `default`. Otherwise a secret or key that does not exist is logged and
  the field gets its environment variable, its `default`, or stays empty.
- The tag goes on the field that gets the value. On a field that is itself
  a struct it is an error; tag the fields inside it.
- Two fields that share an environment variable must share the reference.

The tags are those of [envconfig](https://github.com/kelseyhightower/envconfig),
which this code started from (MIT, see `LICENSE.envconfig`), so a service
that uses envconfig replaces `envconfig.MustProcess("", &cf)` with
`bao.MustProcess(&cf)` and adds `secret` tags. There is no prefix, `Usage`
or `CheckDisallowed`.

### Without a struct


```go
import "github.com/subiz/bao"

func main() {
	err := bao.LoadEnv(context.Background(), map[string]string{
		"DB_PASSWORD": "secret/myservice/db#password",
		"API_KEY":     "secret/shared/thirdparty#api_key",
	})
	if err != nil {
		panic(err) // do not start without secrets
	}
	// os.Getenv("DB_PASSWORD") now holds the value from OpenBao
}
```

A reference is `mount/path#key`: KV v2 mount, secret path, key inside the
secret. Several keys from the same secret cost one read.

At start it logs one line per secret, never a value:

```
bao: role email loaded SES_ACCESS_KEY, SES_KEY_ID from secret/shared/ses (version 1)
```

## Local runs

Use your own OpenBao login. Your policy decides what you can read:

```sh
bao login -method=userpass username=<you>
export BAO_TOKEN=$(bao print token)
go run .
```

Without `BAO_TOKEN` and outside Kubernetes, `LoadEnv` does nothing and the
service uses its own environment (for example a local `.env`).

`bao.Login` returns a logged-in `*api.Client` for anything else.

## Settings

All settings have Subiz defaults. A pod normally needs only
`serviceAccountName` and an OpenBao role with the same name.

| Variable | Default |
|----------|---------|
| `BAO_ADDR` | `https://10.148.15.195:8200` (Subiz VPC, or Tailscale) |
| `BAO_TOKEN` | empty: log in with the pod's ServiceAccount. Set: use this token (local runs). |
| `BAO_CACERT` | the Subiz OpenBao CA embedded in this package (`ca.crt`, public) |
| `BAO_ROLE` | the pod's ServiceAccount name. On a Google Cloud VM it is required: the role of the GCE auth mount. |
| `BAO_GCE_MOUNT` | `gce` |
| `BAO_GCE_AUDIENCE` | `openbao` |
| `BAO_K8S_MOUNT` | `kubernetes` |
| `BAO_K8S_TOKEN_PATH` | `/var/run/secrets/kubernetes.io/serviceaccount/token` |

## Add a service

In OpenBao, a policy and a Kubernetes role named after the ServiceAccount:

```sh
bao policy write myservice - <<'EOF'
path "secret/data/myservice/*" { capabilities = ["read"] }
EOF
bao write auth/kubernetes/role/myservice \
  bound_service_account_names=myservice \
  bound_service_account_namespaces=default \
  token_policies=myservice token_ttl=15m
```

In Kubernetes:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: myservice
---
# in the Deployment's pod spec
spec:
  serviceAccountName: myservice
```

## Google Cloud VMs

A service in Docker Compose on a Google Cloud VM has no ServiceAccount token.
It logs in with the identity of the VM: the VM's metadata server signs a
short-lived token that names the VM's service account, and OpenBao checks it
against Google's public keys. No token or password is put on the VM, in the
image or in Cloud Build.

It is used when there is no Kubernetes ServiceAccount token and `BAO_ROLE`
is set. Order: `BAO_TOKEN`, then a Kubernetes ServiceAccount token, then GCE.

In OpenBao (once for all VMs, then one policy and role per service):

```sh
bao auth enable -path=gce jwt
bao write auth/gce/config \
  jwks_url="https://www.googleapis.com/oauth2/v3/certs" \
  bound_issuer="https://accounts.google.com"

bao policy write myservice - <<'EOF'
path "secret/data/myservice/*" { capabilities = ["read"] }
EOF

bao write auth/gce/role/myservice - <<'EOF'
{
  "role_type": "jwt",
  "user_claim": "sub",
  "bound_audiences": ["openbao"],
  "bound_claims": {"email": "<service account of the VM>"},
  "token_policies": ["myservice"],
  "token_ttl": "15m",
  "token_max_ttl": "1h",
  "token_bound_cidrs": ["<internal IP of the VM>/32"]
}
EOF
```

In `docker-compose.yaml`, the only setting the service needs:

```yaml
environment:
  BAO_ROLE: myservice
```

Every container on the VM can ask the metadata server for the same token,
so the identity is the VM's, not the container's. Keep the role's policy as
small as the service needs, bind the role to the VM's internal IP with
`token_bound_cidrs`, and block other containers from `169.254.169.254` if
the VM runs services that should not read these secrets.

## Servers outside Google Cloud (AppRole)

A server in a Vietnamese data center has no identity of its own. It reaches
OpenBao over Tailscale and logs in with AppRole: a role ID (not a secret) and
a secret ID, the one secret put on the machine. Give the role a narrow policy.

| Variable | Meaning |
|----------|---------|
| `BAO_ROLE_ID` | role ID; setting it turns AppRole on |
| `BAO_SECRET_ID_FILE` | file with the secret ID (mode 600); preferred |
| `BAO_SECRET_ID` | the secret ID, when there is no file |
| `BAO_APPROLE_MOUNT` | mount path, default `approle` |

`sh openbao/add-approle.sh call vinahost` creates the role `call` (policy
`workload`, secret ID valid 90 days) and writes the secret ID to a file to
copy to the server.

## Service-to-service calls

OpenBao is the only issuer services trust. A caller gets a short-lived JWT
(30 minutes) for the service it calls, signed by OpenBao; the receiver checks
it against OpenBao's public keys and its access list. No secret is shared
between services.

```
caller ──login (Kubernetes: role "workload"; outside GCP: AppRole)──► OpenBao
caller ──identity/oidc/token/<receiver>──► OpenBao: JWT, aud = receiver, 30 min
caller ──Authorization: Bearer <JWT>──► receiver
receiver: signature (OpenBao keys, cached), iss = bao.DefaultIssuer,
          aud = itself, expiry, then secret/acl/<receiver>
```

- **Identity** is the ServiceAccount name (namespace `default` only), or the
  AppRole name for a server outside Google Cloud. Each service needs its own
  ServiceAccount: with `default`, every pod would be the same service.
- **Audience** is the receiver, so a token sent to `user` cannot be replayed
  to `billing`.
- **Access list** `secret/acl/<receiver>`: `callers=api,call`, or `*` for
  every service. Missing means nobody. Receivers read it again every minute.
- The library logs in as `workload` for this, whatever role the service uses
  for its secrets. The login token lives 1 hour.

HTTP caller:

```go
ts := bao.NewTokenSource("user") // the service called
client := &http.Client{Transport: ts.Transport(nil)}
```

HTTP receiver (the service `user`):

```go
v, err := bao.NewVerifier(ctx, "user")
claims, err := v.Authorize(ctx, token) // claims.Service: the caller
// errors.Is(err, bao.ErrNotAllowed): valid token, not on the access list
```

gRPC, with `github.com/subiz/bao/baogrpc`:

```go
// caller
conn, err := grpc.NewClient("user:8080", grpc.WithTransportCredentials(creds),
	grpc.WithPerRPCCredentials(baogrpc.PerRPC(bao.NewTokenSource("user"))))

// receiver
v, err := bao.NewVerifier(ctx, "user")
srv := grpc.NewServer(
	grpc.ChainUnaryInterceptor(baogrpc.UnaryServerInterceptor(v, baogrpc.AuditOnly)),
	grpc.ChainStreamInterceptor(baogrpc.StreamServerInterceptor(v, baogrpc.AuditOnly)))
caller := baogrpc.Caller(ctx) // in a handler
```

Start with `baogrpc.AuditOnly`: nothing is refused, and each call that would
be refused is logged (at most once a minute per method, caller and reason).
Switch to `baogrpc.Enforce` when the log is quiet. TLS (OpenBao PKI) comes
later; until then tokens travel unencrypted inside the VPC.

OpenBao setup, once: `sh openbao/setup-workload.sh` (AppRole mount, issuer,
signing key, templated policy `workload`, Kubernetes role `workload`). Then
for each service that receives calls: `sh openbao/add-service.sh user api,call`.
A service that only calls others needs nothing in OpenBao, only its own
ServiceAccount.

## Updating the CA

`ca.crt` is the public certificate of the CA that signs OpenBao's server
certificate (valid until 2036). If the CA changes, replace `ca.crt` and tag
a new version. It never contains a private key.
