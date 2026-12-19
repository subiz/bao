#!/bin/sh
# One-time setup of service-to-service identity in OpenBao (see README,
# "Service-to-service calls"). Safe to run again: every step overwrites the
# same object with the same value. Needs an admin token (bao login) and jq.
set -eu

ISSUER=https://10.148.15.195:8200   # tokens get iss=$ISSUER/v1/identity/oidc (bao.DefaultIssuer)
NAMESPACE=default                   # bao.ServiceNamespace

# AppRole, for servers outside Google Cloud
bao auth list -format=json | jq -e '."approle/"' >/dev/null || bao auth enable approle
K8S=$(bao auth list -format=json | jq -r '."kubernetes/".accessor')
APPROLE=$(bao auth list -format=json | jq -r '."approle/".accessor')

# Issuer fixed, so it does not change with api_addr
bao write identity/oidc/config issuer="$ISSUER"

# Signing key of all service tokens; OpenBao rotates it daily and keeps
# publishing the old public key for a day
bao write identity/oidc/key/workload algorithm=ES256 \
  rotation_period=24h verification_ttl=24h allowed_client_ids='*'

# One policy for every service, templated by who logs in: get a token for
# any receiver; read only its own OIDC role and access list
bao policy write workload - <<POLICY
path "identity/oidc/token/*" { capabilities = ["read"] }
path "identity/oidc/role/{{identity.entity.aliases.$K8S.metadata.service_account_name}}" { capabilities = ["read"] }
path "secret/data/acl/{{identity.entity.aliases.$K8S.metadata.service_account_name}}" { capabilities = ["read"] }
path "identity/oidc/role/{{identity.entity.aliases.$APPROLE.metadata.role_name}}" { capabilities = ["read"] }
path "secret/data/acl/{{identity.entity.aliases.$APPROLE.metadata.role_name}}" { capabilities = ["read"] }
POLICY

# Every ServiceAccount of the namespace logs in as "workload"
# (bao.WorkloadRole). Its name is the service's identity.
bao write auth/kubernetes/role/workload \
  bound_service_account_names='*' bound_service_account_namespaces="$NAMESPACE" \
  token_policies=workload token_ttl=1h token_max_ttl=1h

echo "done. Add each service with: sh openbao/add-service.sh <name> [callers]"
