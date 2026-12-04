# 2fa-cli

Generate TOTP codes in your terminal.

## Install

Requires Git and Python 3.14+.

```sh
python -m pip install git+https://github.com/lain804/2fa-cli.git
# or
uv tool install git+https://github.com/lain804/2fa-cli.git
```

## Commands

```sh
2fa add example BASE32_SECRET
2fa example
2fa example --copy
2fa get --secret BASE32_SECRET  # Generate without opening the database
2fa list
2fa list --show-codes
2fa list --show-secrets               # Print saved seeds in plaintext
2fa list --show-codes --show-secrets  # Show codes first
2fa rename example work
2fa update work NEW_BASE32_SECRET
2fa remove work
2fa --help
```

## Encryption

`~/.2fa-cli/secrets.db` is plaintext until you set a passphrase. Aliases stay
readable unless you encrypt them too.

```sh
2fa password add              # Encrypt saved seeds
2fa password change           # Change the passphrase
2fa password remove           # Return to plaintext
2fa password --encrypt-names  # Encrypt aliases too
2fa password --decrypt-names  # Make aliases readable and keep seeds encrypted
```
