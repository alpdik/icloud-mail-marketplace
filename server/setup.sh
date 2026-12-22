#!/usr/bin/env bash
# Run this yourself: it asks for your passwords without showing them on screen.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
mkdir -p secrets
chmod 700 secrets

read -rp "iCloud email address: " user
read -rsp "App-specific password from account.apple.com: " app_password; echo
while true; do
  read -rsp "Choose a connector password (at least 14 characters): " pw; echo
  [ "${#pw}" -ge 14 ] || { echo "Too short."; continue; }
  read -rsp "Repeat it: " pw2; echo
  [ "$pw" = "$pw2" ] && break
  echo "They don't match."
done
[ -n "$user" ] && [ -n "$app_password" ] || { echo "Nothing saved: a value was empty."; exit 1; }

printf '%s' "$user" > secrets/icloud_user
printf '%s' "$app_password" > secrets/icloud_app_password
printf '%s' "$pw" | python3 -c '
import hashlib, os, sys
salt = os.urandom(16)
digest = hashlib.scrypt(sys.stdin.buffer.read(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024)
print(salt.hex() + ":" + digest.hex())' > secrets/connector_password_hash
unset app_password pw pw2

echo "Saved. Checking the iCloud login..."
docker exec -i icloud-mail python - <<'PY'
import mail
try:
    with mail.mailbox() as client:
        caps = mail.capabilities(client)
        print("iCloud login works.")
        print("Moving messages supported:", "yes" if caps & {b"MOVE", b"UIDPLUS"} else "NO")
except mail.MailError as exc:
    print("Problem:", exc)
PY
