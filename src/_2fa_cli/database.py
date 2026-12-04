from contextlib import ExitStack, closing
from enum import Enum, auto
from pathlib import Path
from secrets import token_bytes
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidTag
from filelock import FileLock
import pyotp
import sqlcipher3
from _2fa_cli.constants import (
    DATABASE_FOLDER,
    DEFAULT_DATABASE_NAME,
    MINIMUM_SECRET_LENGTH,
    DEFAULT_DIGITS,
    DEFAULT_INTERVAL
)
from _2fa_cli.seed_encryption import SeedCipher

class InvalidSecretError(ValueError):
    pass

class DatabaseStateError(ValueError):
    pass


SQLITE_HEADER = b"SQLite format 3\0"
UNLOCK_ERROR = "Could not unlock the database. The passphrase may be wrong or the file damaged."


class Encryption(Enum):
    OFF = auto()
    SEEDS = auto()
    ALL = auto()


def create_secrets_table(db, encryption):
    secret_column = "BLOB NOT NULL CHECK (typeof(secret) = 'blob')"
    if encryption is not Encryption.SEEDS:
        secret_column = "TEXT NOT NULL"
    db.execute(f"""
        CREATE TABLE IF NOT EXISTS secrets (
            alias TEXT PRIMARY KEY,
            secret {secret_column}
        )
    """)

# default is 112 but we adjust the subclass to 80 because some websites do that
class _TOTP(pyotp.TOTP):
    min_secret_length_bits = MINIMUM_SECRET_LENGTH

    def byte_secret(self) -> bytes:
        try:
            return super().byte_secret()
        except ValueError as error:
            raise InvalidSecretError(str(error)) from error


def generate_code(secret, digits=DEFAULT_DIGITS, interval=DEFAULT_INTERVAL):
    return _TOTP(s=secret, interval=interval, digits=digits).now()


class Database:
    def __init__(
        self, database_name=DEFAULT_DATABASE_NAME, *, request_passphrase=None,
        require_encrypted=None, create=True,
    ):
        self.path = DATABASE_FOLDER / database_name
        self._request_passphrase = request_passphrase
        self._passphrase = None
        self._seed_cipher = None
        if create:
            DATABASE_FOLDER.mkdir(parents=True, exist_ok=True)
        use_file = create or self.path.exists()
        # Hold the lock through connection close and any file replacement.
        with ExitStack() as resources:
            header = b""
            if use_file:
                resources.enter_context(FileLock(f"{self.path}.lock", timeout=5))
                try:
                    with self.path.open("rb") as file:
                        header = file.read(len(SQLITE_HEADER))
                except FileNotFoundError:
                    use_file = create

            self.db = sqlcipher3.connect(self.path if use_file else ":memory:")
            resources.callback(self.db.close)
            self.db.execute("PRAGMA cipher_log_level = NONE")
            self.encryption = self._detect_encryption(header)
            if require_encrypted is False and self.encryption is not Encryption.OFF:
                raise DatabaseStateError("Database encryption is already enabled.")
            if require_encrypted is True and self.encryption is Encryption.OFF:
                raise DatabaseStateError("Database encryption is off. Run 2fa password add first.")
            if self.encryption is Encryption.ALL:
                self.unlock()
            if not header or (create and self.encryption is Encryption.OFF):
                create_secrets_table(self.db, self.encryption)
            self._resources = resources.pop_all()

    def _detect_encryption(self, header):
        if header and header != SQLITE_HEADER:
            return Encryption.ALL
        has_seed_metadata = self.db.execute("""
            SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'seed_encryption'
        """).fetchone()
        return Encryption.SEEDS if has_seed_metadata else Encryption.OFF

    def unlock(self):
        if self.encryption is Encryption.OFF or self._passphrase is not None:
            return
        if self._request_passphrase is None:
            raise DatabaseStateError("A database passphrase is required.")
        passphrase = self._request_passphrase()
        if not passphrase:
            raise DatabaseStateError("The passphrase cannot be empty.")
        if self.encryption is Encryption.ALL:
            self.db.set_key(passphrase)
            try:
                self.db.execute("SELECT count(*) FROM sqlite_master").fetchone()
            except sqlcipher3.DatabaseError as error:
                raise DatabaseStateError(UNLOCK_ERROR) from error
        else:
            metadata = self.db.execute("SELECT salt, verifier FROM seed_encryption WHERE id = 1").fetchone()
            if metadata is None:
                raise DatabaseStateError("The database encryption settings are missing.")
            salt, verifier = metadata
            try:
                cipher = SeedCipher(passphrase, salt)
                cipher.verify(verifier)
            except InvalidTag as error:
                raise DatabaseStateError(UNLOCK_ERROR) from error
            except ValueError as error:
                raise DatabaseStateError("The database encryption settings are damaged.") from error
            self._seed_cipher = cipher
        self._passphrase = passphrase

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self._resources.close()

    def change_passphrase(self, passphrase):
        """Set a new passphrase, or pass None to remove encryption."""
        if passphrase == "":
            raise DatabaseStateError("The passphrase cannot be empty.")
        self.unlock()
        if self.encryption is Encryption.ALL and passphrase is not None:
            self.db.reset_key(passphrase)
            self._passphrase = passphrase
            return
        encryption = Encryption.OFF if passphrase is None else Encryption.SEEDS
        self._convert(encryption, passphrase)

    def set_index_encryption(self, enabled):
        if self.encryption is Encryption.OFF:
            raise DatabaseStateError("Database encryption is off. Run 2fa password add first.")
        self.unlock()
        encryption = Encryption.ALL if enabled else Encryption.SEEDS
        if self.encryption is not encryption:
            self._convert(encryption, self._passphrase)

    def _convert(self, encryption, passphrase):
        tables = {("table", "secrets")}
        if self.encryption is Encryption.SEEDS:
            tables.add(("table", "seed_encryption"))
        schema = self.db.execute("SELECT type, name FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'")
        if set(schema) != tables:
            raise DatabaseStateError("The database has an unexpected schema. Conversion was canceled.")

        # Checkpoint any WAL before replacing the main file and its salt.
        if self.db.execute("PRAGMA journal_mode = DELETE").fetchone() != ("delete",):
            raise DatabaseStateError("Could not prepare the database for conversion.")
        with TemporaryDirectory(prefix=".convert-", dir=self.path.parent) as directory:
            replacement = Path(directory) / self.path.name
            replacement.touch(mode=0o600)
            with closing(sqlcipher3.connect(replacement)) as converted:
                if encryption is Encryption.ALL:
                    converted.set_key(passphrase)
                with converted:
                    create_secrets_table(converted, encryption)
                    cipher = None
                    if encryption is Encryption.SEEDS:
                        salt = token_bytes(SeedCipher.salt_size)
                        cipher = SeedCipher(passphrase, salt)
                        converted.execute("""
                            CREATE TABLE seed_encryption (
                                id INTEGER PRIMARY KEY CHECK (id = 1),
                                salt BLOB NOT NULL,
                                verifier BLOB NOT NULL
                            )
                        """)
                        converted.execute(
                            "INSERT INTO seed_encryption VALUES (1, ?, ?)", (salt, cipher.verifier())
                        )
                    rows = self.db.execute("SELECT alias, secret FROM secrets")
                    converted.executemany(
                        "INSERT INTO secrets (alias, secret) VALUES (?, ?)",
                        self._convert_rows(rows, cipher),
                    )
                status = converted.execute("PRAGMA cipher_status").fetchone()
                check = converted.execute("PRAGMA integrity_check").fetchall()
                expected_status = "1" if encryption is Encryption.ALL else "0"
                if status != (expected_status,) or check != [("ok",)]:
                    raise DatabaseStateError("The converted database failed verification.")
            self.db.close()
            replacement.replace(self.path)

    def _convert_rows(self, rows, cipher):
        for alias, value in rows:
            seed = self._read_seed(alias, value)
            yield alias, cipher.seal(alias, seed) if cipher is not None else seed

    def _read_seed(self, alias, value):
        if self.encryption is Encryption.SEEDS:
            self.unlock()
            if not isinstance(value, bytes):
                raise DatabaseStateError("The saved seed is damaged.")
            try:
                return self._seed_cipher.open(alias, value)
            except (InvalidTag, ValueError) as error:
                raise DatabaseStateError("The saved seed could not be authenticated.") from error
        if not isinstance(value, str):
            raise DatabaseStateError("The saved seed is damaged.")
        return value

    def _store_seed(self, alias, seed):
        if self.encryption is Encryption.SEEDS:
            self.unlock()
            return self._seed_cipher.seal(alias, seed)
        return seed

    def add_secret(self, alias, secret):
        self.db.execute(
            """
            INSERT INTO 
                secrets (alias, secret)
            VALUES
                (?,?)
            """,
            [alias, self._store_seed(alias, secret)]
        )
        self.db.commit()

    def remove_secret(self, alias):
        self.unlock()
        self.db.execute(
            """
            DELETE FROM 
                secrets
            WHERE
                alias = ?
            """,
            [alias]
        )
        self.db.commit()

    def update_alias(self, alias_from, alias_to):
        if self.encryption is Encryption.SEEDS:
            self.unlock()
            row = self.db.execute("SELECT secret FROM secrets WHERE alias = ?", (alias_from,)).fetchone()
            if row is not None:
                seed = self._read_seed(alias_from, row[0])
                self.db.execute(
                    "UPDATE secrets SET alias = ?, secret = ? WHERE alias = ?",
                    (alias_to, self._store_seed(alias_to, seed), alias_from),
                )
                self.db.commit()
            return
        self.db.execute(
            """
            UPDATE
                secrets
            SET
                alias = ?
            WHERE
                alias = ?
            """,
            [alias_to, alias_from]
        )
        self.db.commit()

    def update_secret(self, alias, secret):
        self.db.execute(
            """
            UPDATE
                secrets
            SET
                secret = ?
            WHERE
                alias = ?
            """,
            [self._store_seed(alias, secret), alias]
        )
        self.db.commit()

    def list_aliases(self, show_codes, digits, interval):
        if not show_codes:
            for (alias,) in self.db.execute("SELECT alias FROM secrets ORDER BY alias"):
                print(alias)
            return
        rows = self.db.execute(
            """
            SELECT
                alias, secret
            FROM
                secrets
            ORDER BY
                alias
            """
        ).fetchall()

        for alias, value in rows:
            secret = self._read_seed(alias, value)
            code = generate_code(secret, digits=digits, interval=interval)
            print(f"{alias} {code}")

    def get_code(self, alias_or_secret, digits=DEFAULT_DIGITS, interval=DEFAULT_INTERVAL):
        row = self.db.execute(
            """
            SELECT
                secret
            FROM
                secrets
            WHERE
                alias = ?
            """,
            [alias_or_secret]
        ).fetchone()

        if row is not None:
            secret = self._read_seed(alias_or_secret, row[0])
        else:
            secret = alias_or_secret

        try:
            return generate_code(secret, digits=digits, interval=interval)
        except InvalidSecretError as error:
            if row is not None:
                raise ValueError(f"invalid secret for saved alias: {error}") from error
            raise
