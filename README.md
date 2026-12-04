# 2fa-cli

Generate time-based two-factor authentication (TOTP) codes from your terminal.

## Install

Requires Git and Python 3.14 or newer. Run either command from any directory to install `2fa` directly from GitHub.

```sh
python -m pip install git+https://github.com/lain804/2fa-cli.git
# or
uv tool install git+https://github.com/lain804/2fa-cli.git
```

If your shell can’t find `2fa` after installing with uv, run `uv tool update-shell` and reopen your terminal.

## Use

Replace `BASE32_SECRET` with the setup key from your account. The `get` command
is optional. Use it explicitly if your alias matches a command name.

```sh
2fa BASE32_SECRET
2fa add example BASE32_SECRET
2fa example
2fa list
2fa --help
```

The database is stored in `~/.2fa-cli/secrets.db`. Encryption is off by default.

## Database encryption

Set a passphrase to encrypt your saved TOTP seeds. Aliases stay readable by
default, so `2fa list` and `2fa BASE32_SECRET` can run without an unlock prompt
when they only need the alias index. Generating a code from a saved seed asks
for the passphrase at a hidden prompt.

```sh
2fa passphrase add
2fa passphrase change
2fa passphrase remove
2fa password --encrypt-indices
2fa password --decrypt-indices
2fa get --secret BASE32_SECRET
```

`pass` and `password` are aliases for `passphrase`. Removing the passphrase
converts the database back to plaintext after confirmation.

With a passphrase set, `--encrypt-indices` uses SQLCipher to encrypt the whole
database, including aliases. `--decrypt-indices` makes aliases readable again
and keeps seeds encrypted. Existing SQLCipher databases keep their aliases
encrypted until you run `--decrypt-indices`. The same options are available as
`--encrypt-names` and `--decrypt-names`. Use `get --secret` to generate a code
from a raw key without opening the database in either mode.

Enabling encryption converts the active database. Existing plaintext backups
and copies still contain the original secrets.
