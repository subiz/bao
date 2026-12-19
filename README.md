# bao

Load secrets from Subiz's [OpenBao](https://openbao.org) into environment
variables when a Go service starts in Kubernetes.

The service logs in with its Kubernetes ServiceAccount token (OpenBao
Kubernetes auth), reads KV v2 secrets and sets them as environment
variables. The rest of the program (`os.Getenv`, envconfig, ...) does not
change. Secrets stay in memory; nothing is written to disk.

Built on the official client, `github.com/openbao/openbao/api/v2`.

## Use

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
