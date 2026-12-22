# iCloud Mail for Claude

A Claude Code plugin marketplace with one plugin, `icloud-mail`. It connects Claude to a self-hosted
server that can search, read, move, flag and draft iCloud mail. The server has no tools to send mail
or delete it permanently.

## Install

    claude plugin marketplace add https://github.com/alpdik/icloud-mail-marketplace.git
    claude plugin install icloud-mail@icloud-mail-marketplace

Then start Claude Code, run `/mcp`, choose `icloud-mail`, and sign in with the connector password.

## Contents

- `plugins/icloud-mail`: the plugin, which only holds the server's address
- `server`: the server itself (Docker). Run `setup.sh` on the host to enter the iCloud login.

Passwords are never stored here. They live in `secrets/` on the server, which git ignores.
