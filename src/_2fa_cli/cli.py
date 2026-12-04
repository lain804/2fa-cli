from argparse import (
    ArgumentError,
    ArgumentParser,
    REMAINDER,
    SUPPRESS
)
from getpass import GetPassWarning, getpass
import sys
import warnings

import copykitten
from filelock import Timeout as FileLockTimeout
from loguru import logger
from sqlcipher3 import Error as SQLiteError
from wcwidth import wcswidth

from _2fa_cli.database import (
    Database,
    InvalidSecretError,
    generate_code,
)
from _2fa_cli.constants import (
    DEFAULT_DIGITS,
    DEFAULT_INTERVAL,
    EXIT_FAILURE,
    EXIT_SUCCESS
)


def read_passphrase(prompt="Database passphrase: "):
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        try:
            passphrase = getpass(prompt)
        except GetPassWarning as error:
            raise ValueError("A terminal that can hide input is required.") from error
    if not passphrase:
        raise ValueError("The passphrase cannot be empty.")
    return passphrase


def manage_passphrase(db, args):
    db.unlock()
    if args.index_encryption is not None:
        db.set_index_encryption(args.index_encryption)
        return

    if args.passphrase_action == "remove":
        if input("Remove encryption and store the database in plaintext? [y/N] ").strip().lower() in ("y", "yes"):
            db.change_passphrase(None)
        return

    passphrase = read_passphrase("New database passphrase: ")
    if passphrase != read_passphrase("Confirm new passphrase: "):
        raise ValueError("The new passphrases do not match.")
    db.change_passphrase(passphrase)


def show_code(code, copy):
    if copy:
        copykitten.copy(code)
    else:
        print(code)


def table_cell(value):
    return "".join(
        character if character.isprintable() or character == "\u200d" else ascii(character)[1:-1]
        for character in value
    )


def print_table(headers, rows):
    cells = [[table_cell(value) for value in row] for row in rows]
    columns = zip(headers, *cells, strict=True)
    widths = [max(map(wcswidth, column)) for column in columns]
    divider = ["-" * width for width in widths]
    for row in [headers, divider, *cells]:
        padded = [
            value + " " * (width - wcswidth(value))
            for value, width in zip(row[:-1], widths[:-1], strict=True)
        ]
        print("  ".join([*padded, row[-1]]))


def show_entries(db, args):
    if not (args.show_codes or args.show_secrets):
        for alias in db.list_aliases():
            print(alias)
        return

    code_position = 0 if args.show_secrets else 1
    headers = ["Alias"]
    if args.show_codes:
        headers.insert(code_position, "Code")
    if args.show_secrets:
        headers.append("Secret")

    rows = []
    for alias, secret in db.list_seeds():
        row = [alias]
        if args.show_codes:
            code = generate_code(secret, digits=args.digits, interval=args.interval)
            row.insert(code_position, code)
        if args.show_secrets:
            row.append(secret)
        rows.append(row)
    if rows:
        print_table(headers, rows)


def run_database_command(db, args):
    match args.command:
        case "add":
            db.add_secret(args.alias, args.secret)
        case "remove":
            db.remove_secret(args.alias)
        case "rename":
            db.update_alias(args.alias_from, args.alias_to)
        case "update":
            db.update_secret(args.alias, args.secret)
        case "get":
            code = db.get_code(args.alias_or_secret, digits=args.digits, interval=args.interval)
            show_code(code, args.copy)
        case "list":
            show_entries(db, args)
        case "passphrase":
            manage_passphrase(db, args)


def main():
    parser = ArgumentParser(
        epilog="To generate a code, pass an alias or Base32 secret directly."
    )

    base = ArgumentParser(
        add_help=False, 
        argument_default=SUPPRESS
    )

    for current_parser in [parser, base]:
        current_parser.add_argument("--interval", "-i", type=float, help=f"How often the code is rotated ({DEFAULT_INTERVAL} by default)")
        current_parser.add_argument("--digits", "-d", type=int, help=f"Generate this many digits ({DEFAULT_DIGITS} by default)")
        current_parser.add_argument("--copy", "-c", action="store_true", help="Copy code to clipboard")

    parser.set_defaults(
        interval=DEFAULT_INTERVAL,
        digits=DEFAULT_DIGITS,
        copy=False
    )

    commands = parser.add_subparsers(dest="command", required=True)

    add = commands.add_parser("add")
    add.add_argument("alias", type=str)
    add.add_argument("secret", type=str)

    remove = commands.add_parser("remove",aliases=["rm"])
    remove.set_defaults(command="remove")
    remove.add_argument("alias", type=str)

    rename = commands.add_parser("rename",aliases=["ren","mv"])
    rename.set_defaults(command="rename")
    rename.add_argument("alias_from",type=str)
    rename.add_argument("alias_to", type=str)

    update = commands.add_parser("update",aliases=["upd"])
    update.set_defaults(command="update")
    update.add_argument("alias",type=str)
    update.add_argument("secret", type=str)

    code = commands.add_parser("get",aliases=["code"], parents=[base])
    code.set_defaults(command="get")
    code.add_argument("--secret", action="store_true", help="Generate from a raw secret without opening the database")
    code.add_argument("alias_or_secret", type=str)

    list_codes = commands.add_parser("list",aliases=["ls"], parents=[base])
    list_codes.set_defaults(command="list")

    list_codes.add_argument("--show-codes", action="store_true", help="Show current codes")
    list_codes.add_argument("--show-secrets", action="store_true", help="Print saved TOTP seeds in plaintext")

    passphrase = commands.add_parser("passphrase", aliases=["pass", "password"])
    passphrase.set_defaults(command="passphrase", index_encryption=None)
    index_options = passphrase.add_mutually_exclusive_group()
    index_options.add_argument(
        "--encrypt-indices", "--encrypt-names", dest="index_encryption", action="store_const", const=True,
        help="Encrypt saved aliases as well as seeds",
    )
    index_options.add_argument(
        "--decrypt-indices", "--decrypt-names", dest="index_encryption", action="store_const", const=False,
        help="Make aliases readable while keeping seeds encrypted",
    )
    actions = passphrase.add_subparsers(dest="passphrase_action")
    actions.add_parser("add", help="Enable database encryption")
    actions.add_parser("change", aliases=["modify"], help="Change the database passphrase")
    actions.add_parser("remove", help="Disable database encryption")

    # Find the first operand without consuming options that follow it.
    prefix = ArgumentParser(add_help=False, exit_on_error=False, parents=[base])
    prefix.add_argument("operands", nargs=REMAINDER)
    argv = sys.argv[1:]
    try:
        prefix_args, _ = prefix.parse_known_args(argv)
        remaining = prefix_args.operands
    except ArgumentError:
        remaining = []  # Let the main parser report invalid option values.

    implicit_get = bool(remaining) and remaining[0] not in commands.choices
    if implicit_get:
        argv.insert(len(argv) - len(remaining), "get")

    args = parser.parse_args(argv)
    if args.command == "passphrase" and (args.index_encryption is None) == (args.passphrase_action is None):
        passphrase.error("choose one passphrase action or index encryption option")
    try:
        if args.command == "get" and args.secret:
            code = generate_code(args.alias_or_secret, digits=args.digits, interval=args.interval)
            show_code(code, args.copy)
        else:
            require_encrypted = None
            create = args.command not in ("get", "list")
            if args.command == "passphrase":
                require_encrypted = args.passphrase_action != "add"
                create = not require_encrypted
            with Database(
                request_passphrase=read_passphrase,
                require_encrypted=require_encrypted,
                create=create,
            ) as db:
                run_database_command(db, args)
    except FileLockTimeout:
        logger.error("The database is in use by another 2fa command.")
        return EXIT_FAILURE
    except (EOFError, KeyboardInterrupt):
        logger.error("Input canceled.")
        return EXIT_FAILURE
    except (OSError, ValueError, SQLiteError) as error:
        if implicit_get and isinstance(error, InvalidSecretError):
            logger.error("invalid Base32 secret, alias or command")
        elif args.command == "get":
            logger.error(f"failed to generate code: {error}")
        elif args.command == "list":
            logger.error(f"failed to list aliases: {error}")
        else:
            logger.error(str(error))
        return EXIT_FAILURE
    return EXIT_SUCCESS
