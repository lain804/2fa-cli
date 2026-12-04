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

Secrets are NOT encrypted 

The database is stored in `~/.2fa-cli/secrets.db`.
