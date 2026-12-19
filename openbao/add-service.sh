#!/bin/sh
# Make a service able to receive calls: its OIDC role (the audience of the
# tokens sent to it) and its access list. Safe to run again.
#
#   sh openbao/add-service.sh user api,call   # api and call may call user
#   sh openbao/add-service.sh logserver '*'   # every service may call
#   sh openbao/add-service.sh billing         # role only; access list unchanged
#
# Callers need nothing: the policy "workload" lets every service get a
# token for any receiver. The receiver decides, from its access list.
set -eu
NAME=${1:?usage: add-service.sh <name> [callers]}
CALLERS=${2:-}

K8S=$(bao auth list -format=json | jq -r '."kubernetes/".accessor')
APPROLE=$(bao auth list -format=json | jq -r '."approle/".accessor')
# Claims that name the caller (bao.Claims.Service): the ServiceAccount and
# its namespace for a pod, the AppRole name for a server outside Google Cloud
TEMPLATE=$(cat <<T
{"service_account": {{identity.entity.aliases.$K8S.metadata.service_account_name}},
 "k8s_namespace": {{identity.entity.aliases.$K8S.metadata.service_account_namespace}},
 "approle": {{identity.entity.aliases.$APPROLE.metadata.role_name}}}
T
)
bao write "identity/oidc/role/$NAME" key=workload ttl=30m template="$TEMPLATE" >/dev/null
echo "role identity/oidc/role/$NAME: audience $(bao read -field=client_id "identity/oidc/role/$NAME")"

if [ -n "$CALLERS" ]; then
  bao kv put -mount=secret "acl/$NAME" callers="$CALLERS" >/dev/null
  echo "access list secret/acl/$NAME: $CALLERS"
fi
