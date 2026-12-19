# bao

Load secrets from Subiz's [OpenBao](https://openbao.org) into environment
variables when a Go service starts in Kubernetes.

The service logs in with its Kubernetes ServiceAccount token (OpenBao
Kubernetes auth), reads KV v2 secrets and sets them as environment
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
| `BAO_ROLE` | the pod's ServiceAccount name |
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

## Updating the CA

`ca.crt` is the public certificate of the CA that signs OpenBao's server
certificate (valid until 2036). If the CA changes, replace `ca.crt` and tag
a new version. It never contains a private key.
