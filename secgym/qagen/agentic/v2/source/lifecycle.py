# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Active verified read-only source ownership; metadata checks do not replace initial content verification."""

import os
import stat
from copy import deepcopy
from pathlib import Path

from ...snapshot.contracts import Contract, Digest, Text, fingerprint
from ...snapshot.graph import load_ledger
from ...snapshot.mysql_serving import load_serving_report


class OwnershipAcquisitionError(ValueError):
    def __init__(self,primary,*,owner,cleanup_proven,owned_files_started,cleanup_error=None):
        self.primary,self.owner=primary,owner
        self.cleanup_proven,self.owned_files_started=cleanup_proven,owned_files_started
        self.cleanup_error=cleanup_error
        super().__init__(f"ownership acquisition failed: {type(primary).__name__}: {primary}"
                         +(f"; cleanup: {type(cleanup_error).__name__}: {cleanup_error}" if cleanup_error else ""))


class SourceIdentity(Contract):
    snapshot_id: Text
    graph_version: Text
    serving_view_id: Text
    public_sha256: Digest
    mapping_sha256: Digest
    ledger_sha256: Digest
    projection_implementation: dict[str, str]


def source_identity(verifier) -> SourceIdentity:
    report = verifier.report
    return SourceIdentity(
        snapshot_id=report["snapshot_id"], graph_version=report["graph_id"], serving_view_id=report["serving_view_id"],
        public_sha256=report["public_database"]["sha256"], mapping_sha256=report["private_mapping"]["sha256"],
        ledger_sha256=report["ledger_sha256"], projection_implementation=report["implementation_sha256"],
    )


class FileOwnership:
    """Keep actual file identities open; replacement, writes and symlink substitution invalidate the lease."""
    def __init__(self, paths):
        self.files = []
        try:
            for path in sorted(set(Path(path).absolute() for path in paths)):
                descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                self.files.append((path,descriptor,None))
                self.files[-1]=(path,descriptor,self.identity(os.fstat(descriptor)))
            self.check()
        except BaseException as primary:
            started=bool(self.files)
            try:
                self.close()
            except OSError as cleanup:
                raise OwnershipAcquisitionError(primary,owner=self,cleanup_proven=False,owned_files_started=started,
                                                cleanup_error=cleanup) from primary
            raise OwnershipAcquisitionError(primary,owner=self,cleanup_proven=True,owned_files_started=started) from primary

    @staticmethod
    def identity(value):
        if not stat.S_ISREG(value.st_mode):
            raise ValueError("verified source artifact is not a regular file")
        return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns

    def check(self):
        if not self.files:
            raise ValueError("source file ownership is closed")
        for path, descriptor, expected in self.files:
            current = path.lstat()
            if stat.S_ISLNK(current.st_mode) or self.identity(current) != expected or self.identity(os.fstat(descriptor)) != expected:
                raise ValueError(f"verified source artifact changed or was substituted: {path.name}")

    def close(self):
        failures,errors=[],[]
        for _, descriptor, _ in reversed(self.files):
            try:
                os.close(descriptor)
            except OSError as error:
                failures.append(descriptor)
                errors.append(str(error))
        self.files=[item for item in self.files if item[1] in failures]
        if errors:
            raise OSError("owned source descriptor cleanup failed: "+"; ".join(errors))


CATALOG_CHECK_QUERIES=(
    "SELECT database_name,path,readonly FROM duckdb_databases() WHERE NOT internal ORDER BY database_name",
    "SELECT database_name,schema_name,table_name,sql FROM duckdb_tables() WHERE NOT internal "
    "UNION ALL SELECT database_name,schema_name,view_name,sql FROM duckdb_views() WHERE NOT internal ORDER BY ALL",
    "SELECT current_database(),current_schema(),current_setting('search_path')",
)


class CatalogOwnership:
    def __init__(self, connection, *, require_readonly=True, bind_search_path=False):
        self.connection = connection
        self.bind_search_path = bind_search_path
        self.queries = 0
        self.signature = self.read()
        if require_readonly and any(path and not readonly for _, path, readonly in self.signature[0]):
            raise ValueError("source catalog must be attached read-only")

    def read(self):
        self.queries += 3 if self.bind_search_path else 2
        databases = self.connection.execute(CATALOG_CHECK_QUERIES[0]).fetchall()
        objects = self.connection.execute(CATALOG_CHECK_QUERIES[1]).fetchall()
        context = self.connection.execute(CATALOG_CHECK_QUERIES[2]).fetchone() \
            if self.bind_search_path else None
        return databases, objects, context

    def check(self,*,verification_ledger=None):
        if verification_ledger is None:
            actual=self.read()
        else:
            with self.connection.failure_integrity_scope(verification_ledger):
                actual=self.read()
        if actual != self.signature:
            raise ValueError("read-only source catalog, schema, view or window binding was substituted")


class VerifiedSourceLease:
    """Reuse existing serving/ledger verification once, then retain active read-only handles and file ownership."""
    def __init__(self, verifier, *, hash_file=None, read_json=None):
        self.files: FileOwnership | None=None
        self.closed=False
        try:
            self._initialize(verifier,hash_file=hash_file,read_json=read_json)
        except OwnershipAcquisitionError as failure:
            if not failure.cleanup_proven:
                raise
            self.closed=True
            raise OwnershipAcquisitionError(failure.primary,owner=self,cleanup_proven=True,
                                            owned_files_started=failure.owned_files_started) from failure.primary
        except BaseException as primary:
            started=self.files is not None
            try:
                self.close()
            except (OSError,ValueError,RuntimeError) as cleanup:
                raise OwnershipAcquisitionError(primary,owner=self,cleanup_proven=False,owned_files_started=started,
                                                cleanup_error=cleanup) from primary
            raise OwnershipAcquisitionError(primary,owner=self,cleanup_proven=True,owned_files_started=started) from primary

    def _initialize(self,verifier,*,hash_file=None,read_json=None):
        if verifier.engine.engine != "duckdb":
            raise ValueError("this owned source lease currently supports DuckDB only")
        self.verifier, self.engine, self.private = verifier, verifier.engine, verifier.private
        self.identity = source_identity(verifier)
        self.fingerprint = fingerprint(self.identity)
        self.closed = False
        self.public_catalog = CatalogOwnership(self.engine.connection, bind_search_path=True)
        self.private_catalog = CatalogOwnership(self.private)
        public_paths = [Path(path) for _, path, _ in self.public_catalog.signature[0] if path]
        if len(public_paths) != 1:
            raise ValueError("verified public source must have one exact read-only database")
        self.bundle = public_paths[0].parent
        loaders = {key:value for key,value in (("hash_file",hash_file),("read_json",read_json)) if value is not None}
        report = load_serving_report(self.bundle, **loaders)
        if report != verifier.report or public_paths[0] != self.bundle / report["public_database"]["path"]:
            raise ValueError("active source does not match the verified serving projection")
        ledger, ledger_report = load_ledger(Path(report["ledger_bundle"]), **loaders)
        private_paths = {name: Path(path) for name, path, _ in self.private_catalog.signature[0] if path}
        if private_paths != {"mapping": self.bundle / report["private_mapping"]["path"], "ledger": ledger}:
            raise ValueError("private provenance connections do not own the bound source artifacts")
        if ledger_report["database"]["sha256"] != report["ledger_sha256"]:
            raise ValueError("verified ledger differs from the serving source")
        self.files = FileOwnership([
            *public_paths, *private_paths.values(), self.bundle / "serving_report.json",
            Path(report["ledger_bundle"]) / "ledger_report.json",
        ])
        self._tables = self.engine.tables
        self._literals = verifier.allowed_literals
        self._public_metadata = deepcopy(verifier.tables)

    def check_ownership(self):
        if self.closed or self.files is None or self.verifier.engine is not self.engine or self.verifier.private is not self.private:
            raise ValueError("verified source ownership changed or is closed")
        if self.engine.connection is not self.public_catalog.connection:
            raise ValueError("verified public source connection ownership changed")
        if (source_identity(self.verifier) != self.identity or self.engine.tables != self._tables
                or self.verifier.allowed_literals != self._literals):
            raise ValueError("verified source identity or public schema changed")
        if self.verifier.tables != self._public_metadata:
            raise ValueError("verified public-column metadata was changed")
        self.files.check()

    def check(self,*,verification_ledger=None):
        self.check_ownership()
        if verification_ledger is None:
            self.public_catalog.check()
            self.private_catalog.check()
        else:
            self.public_catalog.check(verification_ledger=verification_ledger)
            self.private_catalog.check(verification_ledger=verification_ledger)

    def close(self):
        if not self.closed:
            if self.files is not None:
                self.files.close()
            self.closed = True
