from argparse import (
    ArgumentError,
    ArgumentParser,
    REMAINDER,
    SUPPRESS
)

import sys

import copykitten
from loguru import logger

from _2fa_cli.database import (
    Database,
    InvalidSecretError
)
from _2fa_cli.constants import (
    DEFAULT_DIGITS,
    DEFAULT_INTERVAL,
    EXIT_FAILURE,
    EXIT_SUCCESS
)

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
    code.add_argument("alias_or_secret", type=str)

    list_codes = commands.add_parser("list",aliases=["ls"], parents=[base])
    list_codes.set_defaults(command="list")

    list_codes.add_argument("--show-codes", action="store_true", default=False, help="Show codes next to aliases")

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
    db = Database()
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
            try:
                code = db.get_code(
                    args.alias_or_secret,
                    digits=args.digits,
                    interval=args.interval
                )
            except Exception as e:
                if implicit_get and isinstance(e, InvalidSecretError):
                    logger.error("invalid Base32 secret, alias or command")
                else:
                    logger.error(f"failed to generate code: {e}")
                exit(EXIT_FAILURE)

            if args.copy:
                copykitten.copy(code)
            else:
                print(code)
        case "list":
            try:
                db.list_aliases(
                    show_codes=args.show_codes,
                    digits=args.digits,
                    interval=args.interval
                )
            except Exception as e:
                logger.error(f"failed to list aliases: {e}")
                exit(EXIT_FAILURE)
        case _:
            logger.error("unknown command")
            exit(EXIT_FAILURE)
        
    return EXIT_SUCCESS
