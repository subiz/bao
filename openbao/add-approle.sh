#!/bin/sh
# Identity for a server outside Google Cloud (reaching OpenBao over
# Tailscale): an AppRole named after the service, and a secret ID file to
# copy to the server. The role name is the service's identity, like a
# ServiceAccount name in Kubernetes.
#
#   sh openbao/add-approle.sh call vinahost
#
# On the server: BAO_ROLE_ID=<printed>, BAO_SECRET_ID_FILE=<the file>.
# The secret ID expires after 90 days: run this again and replace the file.
set -eu
NAME=${1:?usage: add-approle.sh <service> <machine>}
MACHINE=${2:?usage: add-approle.sh <service> <machine>}

bao write "auth/approle/role/$NAME" token_policies=workload \
  token_ttl=1h token_max_ttl=1h secret_id_ttl=2160h >/dev/null
ROLE_ID=$(bao read -field=role_id "auth/approle/role/$NAME/role-id")
FILE="secret-id.$NAME.$MACHINE"
umask 077
bao write -f -field=secret_id "auth/approle/role/$NAME/secret-id" \
  metadata="machine=$MACHINE" > "$FILE"
echo "BAO_ROLE_ID=$ROLE_ID"
echo "secret ID in ./$FILE (mode 600): copy it to $MACHINE, then delete it here"
