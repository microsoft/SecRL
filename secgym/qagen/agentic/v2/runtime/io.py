# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Bounded read-only source sessions and publication below the v2 evaluator."""

import hashlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
import time
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from pathlib import Path
from threading import Lock, Timer
from typing import Annotated, Literal

import duckdb
from pydantic import Field, model_validator

from ...snapshot.contracts import Contract, Digest
from ...snapshot.ledger import attach_readonly
from ...snapshot.mysql_serving import load_serving_report
from ...snapshot.query import PublicQueryEngine, QueryFailure, QueryLimits
from ...snapshot.sources import quote_identifier
from ...evidence.verifier import EvidenceVerifier
from ..protocol import json_digest
from ..source.lifecycle import (
    CATALOG_CHECK_QUERIES,
    FileOwnership,
    OwnershipAcquisitionError,
    SourceIdentity,
    VerifiedSourceLease,
    source_identity,
)
from .artifacts import immutable_json
from .budget import SQL_OPERATION_CONTEXT, STUDENT_SQL_EFFECT, LifetimeLedger, ResourceExhausted

_TRUSTED_STATEMENT_TIMEOUT: ContextVar[tuple[object,int,str]|None] = ContextVar(
    "v2_trusted_statement_timeout",default=None)
_FAILURE_INTEGRITY: ContextVar[tuple[object,LifetimeLedger]|None] = ContextVar(
    "v2_failure_integrity_accounting",default=None)


class SourceArtifact(Contract):
    path: Path
    sha256: Digest
    size_bytes: Annotated[int,Field(ge=0)]
    kind: Literal["json","database"]


class SourceSpec(Contract):
    serving_bundle: Path
    expected: SourceIdentity
    artifacts: tuple[SourceArtifact,...]
    query_limits: QueryLimits
    allowed_literals: frozenset[str]

    @model_validator(mode="after")
    def finite_inventory(self):
        if len(self.artifacts)!=5 or len({str(item.path.absolute()) for item in self.artifacts})!=5:
            raise ValueError("one serving/ledger source requires the exact five unique report/database artifacts")
        if sum(item.kind=="json" for item in self.artifacts)!=2:
            raise ValueError("source inventory requires the two exact report JSON files")
        return self


class _DuckDBResult:
    def __init__(self,description,rows):
        self.description,self.rows,self.index=description,rows,0

    def fetchone(self):
        if self.index>=len(self.rows):
            return None
        row=self.rows[self.index]
        self.index+=1
        return row

    def fetchall(self):
        rows=self.rows[self.index:]
        self.index=len(self.rows)
        return rows


class MeteredDuckDB:
    @classmethod
    def readonly_public(cls,ledger,session_id,*,timeout_ms,database):
        database=Path(database).resolve()
        directory=ledger.path.parent/("public-spill-"+hashlib.sha256(session_id.encode()).hexdigest())
        connection=cls(ledger,session_id,timeout_ms=timeout_ms,config={
            "threads":1,"memory_limit":"512MB","temp_directory":str(directory),
            "max_temp_directory_size":str(ledger.limits.caps["bytes_written"])+"B"})
        try:
            attach_readonly(connection,database,database.stem)
            connection.execute("USE "+quote_identifier(database.stem))
            connection.execute("SET enable_external_access=false")
        except BaseException as primary:
            try:
                connection.close()
            except (OSError,ValueError,RuntimeError,duckdb.Error) as cleanup:
                raise OwnershipAcquisitionError(primary,owner=connection,cleanup_proven=False,
                    owned_files_started=True,cleanup_error=cleanup) from primary
            raise
        return connection

    def __init__(self,ledger,session_id,*,timeout_ms,**connect_kwargs):
        self.ledger,self.session_id,self.timeout_ms=ledger,session_id,timeout_ms
        self.closed=False
        ledger.session_opening(session_id,"duckdb")
        try:
            self._raw=duckdb.connect(**connect_kwargs)
        except (duckdb.Error,OSError,RuntimeError) as error:
            ledger.unknown("session-open:"+session_id,{"error":type(error).__name__})
            raise
        self._bound_raw=self._raw
        self._children=[]
        self._statement_lock=Lock()
        self._execution_lock=Lock()
        self._statement_active=self._statement_interrupted=False
        self._interrupt_error=None
        self._description=None
        self._rows=[]
        self._row_index=0
        try:
            ledger.session_opened(session_id)
        except BaseException:
            self.close()
            raise

    def execute(self,query,parameters=None):
        with self._execution_lock:
            return self._execute(query,parameters)

    @contextmanager
    def failure_integrity_scope(self,ledger:LifetimeLedger):
        if (ledger is self.ledger or ledger._closed or self.ledger._closed
                or ledger.limits.model_accounting_policy!="pipeline-testing"
                or self.ledger.limits.model_accounting_policy!="pipeline-testing"):
            raise ValueError("failure integrity needs an independent active testing source epoch")
        with ledger._lock:
            owner=ledger.con.execute("SELECT state FROM sessions WHERE id='verified-source-lease'").fetchone()
        if owner!=("open",):
            raise ValueError("failure integrity needs its retained open source-verification owner")
        token=_FAILURE_INTEGRITY.set((self,ledger))
        try:
            yield
        finally:
            _FAILURE_INTEGRITY.reset(token)

    @contextmanager
    def trusted_statement_timeout(self,timeout_ms:int,*,phase:str):
        if type(timeout_ms) is not int or timeout_ms<=0 or not isinstance(phase,str) or not phase:
            raise ValueError("trusted SQL requires an explicit finite timeout and phase")
        token=_TRUSTED_STATEMENT_TIMEOUT.set((self,timeout_ms,phase[:96]))
        try:
            yield
        finally:
            _TRUSTED_STATEMENT_TIMEOUT.reset(token)

    def _execute(self,query,parameters=None):
        if self.closed or getattr(self,"_close_error",None) is not None or self._raw is not self._bound_raw:
            raise ValueError("metered source connection ownership changed or is closed")
        verification=_FAILURE_INTEGRITY.get()
        ledger=self.ledger
        verifying=False
        if verification is not None and verification[0] is self:
            if query not in CATALOG_CHECK_QUERIES or parameters is not None or STUDENT_SQL_EFFECT.get() is not None:
                raise ValueError("failure integrity may execute only the fixed owned catalog checks")
            ledger=verification[1]
            verifying=True
        identity=ledger.next_id("sql")
        parent=STUDENT_SQL_EFFECT.get()
        if parent is None:
            bounds=ledger.before_sql(identity)
        else:
            ledger.reserve_student_statement(identity,parent)
            bounds={}
        trusted=_TRUSTED_STATEMENT_TIMEOUT.get()
        selected_timeout=self.timeout_ms
        phase="runtime"
        scoped=False
        if trusted is not None and trusted[0] is self:
            selected_timeout,phase=trusted[1],trusted[2]
            scoped=True
        remaining=ledger.remaining_seconds
        seconds=min(selected_timeout/1000,remaining)
        if seconds<=0:
            ledger.settle(identity,bounds,failed=True,detail={"dispatched":False})
            raise ResourceExhausted("no run SQL time remains")
        def timed_interrupt():
            try:
                self.interrupt()
            except (duckdb.Error,OSError,RuntimeError) as error:
                self._interrupt_error=f"{type(error).__name__}: {error}"
        with self._statement_lock:
            if self._statement_active:
                raise ValueError("one metered DuckDB session cannot execute concurrent statements")
            self._statement_active=True
            self._statement_interrupted=False
            self._interrupt_error=None
        self._rows,self._row_index=[],0
        started=time.monotonic()
        context=SQL_OPERATION_CONTEXT.get()
        operation_context={"operation_context":dict(context)} if context is not None else {}
        operation_context.update(connection_session=self.session_id,connection_timeout_ms=self.timeout_ms,
            selected_timeout_ms=selected_timeout,effective_timeout_ms=seconds*1000,
            timeout_source="trusted_bulk" if scoped else "connection",
            limiting_budget="remaining_work" if remaining<selected_timeout/1000 else "statement",
            phase=phase)
        if verifying:
            operation_context.update(phase="failure_integrity",verification_owner="verified-source-lease",
                                     connection_ledger=str(self.ledger.path))
        timer=Timer(seconds,timed_interrupt)
        timer.start()
        try:
            try:
                self._bound_raw.execute(query) if parameters is None else self._bound_raw.execute(query,parameters)
                self._description=self._bound_raw.description
                # Public queries are already row/byte bounded; internal results belong to the bounded metadata/frontier profile.
                self._rows=self._bound_raw.fetchall() if self._description is not None else []
            finally:
                with self._statement_lock:
                    self._statement_active=False
                timer.cancel()
                timer.join()
            if self._statement_interrupted:
                raise QueryFailure("query_interrupted","statement interruption requested; no completed result is credited"
                                   +("; "+self._interrupt_error if self._interrupt_error else ""))
        except (duckdb.Error,OSError,RuntimeError,QueryFailure) as error:
            self._rows=[]
            ledger.settle(identity,bounds,failed=True,detail={
                "error":type(error).__name__,"query_sha256":hashlib.sha256(query.encode()).hexdigest(),
                "statement_seconds":time.monotonic()-started,"timer_joined_before_settlement":True,
                "interruption_requested":self._statement_interrupted,"interrupt_error":self._interrupt_error,
                **operation_context,
            })
            raise
        else:
            ledger.settle(identity,bounds,detail={"query_sha256":hashlib.sha256(query.encode()).hexdigest(),
                "statement_seconds":time.monotonic()-started,"timer_joined_before_settlement":True,
                **operation_context})
        return _DuckDBResult(self._description,self._rows)

    @property
    def description(self):
        return self._description

    def fetchone(self):
        if self._row_index>=len(self._rows):
            return None
        row=self._rows[self._row_index]
        self._row_index+=1
        return row

    def fetchall(self):
        rows=self._rows[self._row_index:]
        self._row_index=len(self._rows)
        return rows

    def executemany(self,query,parameters):
        for values in parameters:
            self.execute(query,values)
        return self

    def cursor(self):
        identity=self.ledger.next_id("duckdb-cursor")
        self.ledger.session_opening(identity,"duckdb-cursor")
        try:
            raw=self._bound_raw.cursor()
        except (duckdb.Error,OSError,RuntimeError) as error:
            self.ledger.unknown("session-open:"+identity,{"error":type(error).__name__})
            raise
        child=object.__new__(MeteredDuckDB)
        child.ledger,child.session_id,child.timeout_ms=self.ledger,identity,self.timeout_ms
        child._raw=child._bound_raw=raw
        child._children=[]
        child.closed=False
        child._statement_lock=Lock()
        child._execution_lock=Lock()
        child._statement_active=child._statement_interrupted=False
        child._interrupt_error=None
        child._description=None
        child._rows=[]
        child._row_index=0
        self._children.append(child)
        self.ledger.session_opened(identity)
        return child

    def __enter__(self):
        return self

    def __exit__(self,kind,value,traceback):
        try:
            self.close()
        except (OSError,ValueError,RuntimeError,duckdb.Error) as cleanup:
            if value is not None:
                raise OwnershipAcquisitionError(value,owner=self,cleanup_proven=False,
                                                owned_files_started=True,cleanup_error=cleanup) from value
            raise

    def interrupt(self):
        with self._statement_lock:
            if self._statement_active:
                self._statement_interrupted=True
                self._bound_raw.interrupt()

    def close(self):
        if self.closed:
            return
        if getattr(self,"_close_error",None) is not None:
            raise self._close_error
        errors=[]
        for child in reversed(self._children):
            try:
                child.close()
            except (duckdb.Error,OSError,RuntimeError,ValueError,sqlite3.Error) as error:
                errors.append(error)
        cleanup_started=False
        try:
            self.ledger.start_cleanup(self.session_id)
            cleanup_started=True
        except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
            errors.append(error)
        try:
            self._bound_raw.close()
        except (duckdb.Error,OSError,RuntimeError) as error:
            errors.append(error)
        if cleanup_started:
            try:
                self.ledger.session_closed(self.session_id,error="; ".join(str(error) for error in errors) if errors else None)
            except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
                errors.append(error)
        if errors:
            self._close_error=errors[0]
            raise errors[0]
        self.closed=True
        self._rows=[]


class BoundedSourceIO:
    def __init__(self,ledger,spec:SourceSpec,*,engine_type=PublicQueryEngine,verified_io=None):
        self.ledger=ledger
        self.spec=spec
        self.artifacts={item.path.absolute():item for item in spec.artifacts}
        self.cache={}
        self.closed=False
        self.verified_io=verified_io
        if verified_io is not None:
            if verified_io.closed or verified_io.spec!=spec:
                raise ValueError("active source verification differs from the exact requested source")
            verified_io.files.check()
            if set(verified_io.cache)!=set(self.artifacts):
                raise ValueError("source verification is not complete")
        ledger.session_opening("source-files","source-file-lease")
        try:
            self.files=FileOwnership(self.artifacts)
        except OwnershipAcquisitionError as failed:
            ledger.session_acquisition_failed("source-files",
                error={"type":type(failed.primary).__name__,"detail":str(failed.primary),
                       "cleanup_error":str(failed.cleanup_error) if failed.cleanup_error else None},
                cleanup_proven=failed.cleanup_proven,owned_files_started=failed.owned_files_started)
            if not failed.cleanup_proven:
                raise
            raise failed.primary
        except (OSError,ValueError) as error:
            ledger.unknown("session-open:source-files",{"error":type(error).__name__})
            raise
        try:
            ledger.session_opened("source-files")
        except BaseException:
            self.close()
            raise

    def _read(self,path,*,collect):
        self.files.check()
        path=path.absolute()
        artifact=self.artifacts.get(path)
        if artifact is None or path.stat().st_size!=artifact.size_bytes:
            raise ValueError("source read is outside the frozen exact artifact inventory")
        if path in self.cache:
            return self.cache[path]
        if self.verified_io is not None:
            self.verified_io.files.check()
            self.cache[path]=self.verified_io.cache[path]
            return self.cache[path]
        identity=self.ledger.next_id("source-read")
        self.ledger.reserve(identity,"source_read",{"bytes_read":artifact.size_bytes})
        used=0
        digest=hashlib.sha256()
        chunks=[]
        try:
            with path.open("rb") as stream:
                while used<artifact.size_bytes:
                    if self.ledger.remaining_seconds<=0:
                        raise ResourceExhausted("source hashing/read reached the total run deadline")
                    data=stream.read(min(1024*1024,artifact.size_bytes-used))
                    if not data:
                        raise ValueError("source artifact ended before its bound inventory size")
                    used+=len(data)
                    digest.update(data)
                    if collect:
                        chunks.append(data)
            self.files.check()
            actual=digest.hexdigest()
            if actual!=artifact.sha256:
                raise ValueError("source artifact checksum differs from the frozen source")
        except (OSError,ValueError,RuntimeError):
            self.ledger.settle(identity,{"bytes_read":used},failed=True)
            raise
        self.ledger.settle(identity,{"bytes_read":used})
        value=(actual,b"".join(chunks) if collect else None)
        self.cache[path]=value
        return value

    def hash_file(self,path):
        return self._read(path,collect=False)[0]

    def read_json(self,path):
        artifact=self.artifacts.get(path.absolute())
        if artifact is None or artifact.kind!="json" or artifact.size_bytes>1024*1024:
            raise ValueError("only the two bounded source metadata reports may be decoded")
        _,data=self._read(path,collect=True)
        if data is None:
            raise ValueError("report was previously requested as a database-only checksum")
        value=json.loads(data)
        if not isinstance(value,dict):
            raise ValueError("source report must be an object")
        return value

    def close(self):
        if not self.closed:
            self.ledger.start_cleanup("source-files")
            try:
                self.files.close()
            except OSError as error:
                self.ledger.session_closed("source-files",error=type(error).__name__)
                raise
            else:
                self.closed=True
                self.ledger.session_closed("source-files")


class VerifiedSourceSession:
    def __init__(self,ledger,spec:SourceSpec,*,engine_type=PublicQueryEngine,verified_source=None):
        spec=SourceSpec.model_validate_json(spec.model_dump_json())
        self.ledger,self.spec=ledger,spec
        self.stack=ExitStack()
        try:
            if verified_source is not None:
                if verified_source.ledger._closed or verified_source.ledger.remaining_seconds<=0:
                    raise ValueError("source verification owner is no longer active")
                verified_source.source.check_ownership()
            io=BoundedSourceIO(ledger,spec,verified_io=verified_source.io if verified_source is not None else None)
            self.stack.callback(io.close)
            loaders={"hash_file":io.hash_file,"read_json":io.read_json}
            report=load_serving_report(spec.serving_bundle,**loaders)
            connection=MeteredDuckDB.readonly_public(ledger,"public",timeout_ms=spec.query_limits.timeout_ms,
                                    database=spec.serving_bundle/report["public_database"]["path"])
            self.stack.callback(connection.close)
            tables={table["table"] for table in report["tables"] if table["status"]=="public"}
            self.engine=engine_type(connection,"duckdb",tables,spec.query_limits,report["serving_view_id"])
            def connect(**kwargs):
                result=MeteredDuckDB(ledger,"private",timeout_ms=spec.query_limits.timeout_ms,**kwargs)
                self.stack.callback(result.close)
                return result
            self.verifier=EvidenceVerifier(spec.serving_bundle,self.engine,spec.allowed_literals,connect=connect,**loaders)
            if source_identity(self.verifier)!=spec.expected:
                raise ValueError("verified real source differs from the frozen expected source")
            ledger.session_opening("verified-source-lease","verified-source-lease")
            try:
                self.source=VerifiedSourceLease(self.verifier,**loaders)
            except OwnershipAcquisitionError as failed:
                ledger.session_acquisition_failed("verified-source-lease",
                    error={"type":type(failed.primary).__name__,"detail":str(failed.primary),
                           "cleanup_error":str(failed.cleanup_error) if failed.cleanup_error else None},
                    cleanup_proven=failed.cleanup_proven,owned_files_started=failed.owned_files_started)
                if not failed.cleanup_proven:
                    self.failed_owner=failed.owner
                    raise
                raise failed.primary
            except (OSError,ValueError,RuntimeError,duckdb.Error) as failed:
                ledger.session_acquisition_failed("verified-source-lease",
                    error={"type":type(failed).__name__,"detail":str(failed)},cleanup_proven=False,owned_files_started=False)
                raise
            lease=self.source
            def close_lease():
                ledger.start_cleanup("verified-source-lease")
                try:
                    lease.close()
                except (OSError,ValueError,RuntimeError) as error:
                    ledger.session_closed("verified-source-lease",error=type(error).__name__)
                    raise
                else:
                    ledger.session_closed("verified-source-lease")
            self.stack.callback(close_lease)
            ledger.session_opened("verified-source-lease")
            self.io=io
        except BaseException as primary:
            try:
                self.stack.close()
            except (OSError,ValueError,RuntimeError,duckdb.Error) as cleanup:
                raise OwnershipAcquisitionError(primary,owner=self,cleanup_proven=False,owned_files_started=True,
                                                cleanup_error=cleanup) from primary
            raise

    def close(self):
        self.stack.close()

    def student_port(self,trial_id):
        from ..evaluation.solver import SecRLSQLPort

        self.source.check()
        connection=self.engine.connection.cursor()
        self.stack.callback(connection.close)
        connection.execute("USE "+quote_identifier(Path(self.verifier.report["public_database"]["path"]).stem))
        engine=type(self.engine)(connection,"duckdb",set(self.engine.tables),self.spec.query_limits,self.engine.serving_view_id)
        return SecRLSQLPort(engine,source=self.source,trial_id=trial_id)


def publish(ledger,path,value):
    data=value.model_dump(mode="json") if isinstance(value,Contract) else value
    bound=len((json.dumps(data,indent=2,allow_nan=False)+"\n").encode())
    existing=path.stat().st_size if path.exists() else 0
    identity=ledger.next_id("publication",cleanup=True)
    charges={"publication_ops":1,"bytes_written":0 if existing else bound,"bytes_read":existing}
    ledger.reserve(identity,"publication",charges,cleanup=True)
    try:
        immutable_json(path,value)
    except (OSError,ValueError,RuntimeError) as error:
        ledger.unknown(identity,{"error":type(error).__name__},known={"publication_ops":1})
        raise
    ledger.settle(identity,charges,detail={"path":str(path.resolve()),"payload_sha256":json_digest(data)})


class _MeteredFile(io.RawIOBase):
    def __init__(self,owner,raw,identity):
        self.owner,self.raw,self.identity=owner,raw,identity
        self.close_error=None
        self.cleanup_started=False

    def readable(self):
        return self.raw.readable()

    def writable(self):
        return self.raw.writable()

    def seekable(self):
        return self.raw.seekable()

    def fileno(self):
        return self.raw.fileno()

    def tell(self):
        return self.raw.tell()

    def seek(self,offset,whence=0):
        return self.raw.seek(offset,whence)

    def readinto(self,buffer):
        remaining=max(0,os.fstat(self.raw.fileno()).st_size-self.raw.tell())
        bound=min(len(buffer),remaining)
        if not bound:
            return 0
        operation=self.owner.ledger.next_id("native-file-read")
        self.owner.reserve(operation,"native_file_read",{"bytes_read":bound})
        try:
            used=self.raw.readinto(memoryview(buffer)[:bound])
        except (OSError,ValueError,RuntimeError) as error:
            self.owner.remember(error)
            self.owner.ledger.unknown(operation,{"error":str(error)})
            raise
        self.owner.ledger.settle(operation,{"bytes_read":used})
        return used

    def write(self,data):
        operation=self.owner.ledger.next_id("native-file-write")
        self.owner.reserve(operation,"native_file_write",{"bytes_written":len(data)})
        try:
            used=self.raw.write(data)
        except (OSError,ValueError,RuntimeError) as error:
            self.owner.remember(error)
            self.owner.ledger.unknown(operation,{"error":str(error)})
            raise
        self.owner.ledger.settle(operation,{"bytes_written":used},failed=used!=len(data))
        if used!=len(data):
            error=OSError("native file write was partial")
            self.owner.remember(error)
            raise error
        return used

    def flush(self):
        if not self.closed and not self.raw.closed:
            self.raw.flush()

    def close(self):
        if self.close_error is not None:
            raise self.close_error
        if self.closed:
            return
        self.cleanup_started=True
        errors=[]
        started=False
        try:
            self.owner.ledger.start_cleanup(self.identity)
            started=True
        except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
            errors.append(error)
        try:
            self.raw.close()
        except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
            errors.append(error)
        if started:
            try:
                self.owner.ledger.session_closed(self.identity,error="; ".join(str(error) for error in errors) if errors else None)
            except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
                errors.append(error)
        if errors:
            self.close_error=errors[0]
            self.owner.remember(errors[0])
            raise errors[0]
        super().close()


class MeteredFileIO:
    """Native private file payloads, using the existing lifetime ledger, not OS/pager accounting."""

    def __init__(self,ledger,root:Path,*,read_paths=()):
        self.ledger,self.root=ledger,Path(root).resolve()
        self.read_paths=frozenset(Path(path).resolve() for path in read_paths)
        self.streams=[]
        self.temporaries={}
        self.temporary_errors=[]
        self.error=None
        owner=self
        class GuardedPath(type(Path())):
            def open(path,mode="r",buffering=-1,encoding=None,errors=None,newline=None):
                return owner.open(path,mode,buffering,encoding,errors,newline)

            def read_bytes(path):
                with owner.open(path,"rb") as stream:
                    return stream.read()

            def read_text(path,encoding=None,errors=None):
                with owner.open(path,"r",encoding=encoding,errors=errors) as stream:
                    return stream.read()

            def write_bytes(path,data):
                with owner.open(path,"wb") as stream:
                    return stream.write(data)

            def write_text(path,data,encoding=None,errors=None,newline=None):
                with owner.open(path,"w",encoding=encoding,errors=errors,newline=newline) as stream:
                    return stream.write(data)

        self.Path=GuardedPath

    def remember(self,error):
        if self.error is None:
            self.error=error

    def reserve(self,identity,kind,bounds):
        try:
            self.ledger.reserve(identity,kind,bounds)
        except (OSError,ValueError,RuntimeError) as error:
            self.remember(error)
            raise

    def checked_path(self,path,*,write=False):
        path=Path(path).absolute()
        if any(part.is_symlink() for part in (path,*path.parents)):
            error=ValueError("native file paths cannot traverse symlinks")
            self.remember(error)
            raise error
        path=path.resolve()
        if not path.is_relative_to(self.root) and (write or path not in self.read_paths):
            error=ValueError("native file access is outside its private run root/declared read inventory")
            self.remember(error)
            raise error
        return path

    def open(self,path,mode="r",buffering=-1,encoding=None,errors=None,newline=None):
        if mode not in ("r","rb","w","wb","x","xb","a","ab"):
            raise ValueError("native files require an explicit read, write, exclusive or append mode")
        write=mode[0]!="r"
        path=self.checked_path(path,write=write)
        if write:
            operation=self.ledger.next_id("native-publication")
            self.reserve(operation,"publication",{"publication_ops":1})
            self.ledger.settle(operation,{"publication_ops":1})
        identity=self.ledger.next_id("native-file")
        self.ledger.session_opening(identity,"native-file")
        try:
            raw=path.open(mode[0]+"b",buffering=0)
        except (OSError,ValueError,RuntimeError) as error:
            self.remember(error)
            self.ledger.session_acquisition_failed(identity,error={"error":str(error)},
                cleanup_proven=True,owned_files_started=False)
            raise
        guarded=_MeteredFile(self,raw,identity)
        self.streams.append(guarded)
        try:
            self.ledger.session_opened(identity)
        except BaseException:
            guarded.close()
            raise
        if "b" in mode:
            return guarded
        return io.TextIOWrapper(guarded,encoding=encoding or "utf-8",errors=errors,newline=newline,write_through=True)

    def read_jsonl(self,path):
        path=self.checked_path(path)
        return [json.loads(line) for line in self.Path(path).read_text().splitlines()] if path.exists() else []

    def write_jsonl(self,path,items):
        path=self.checked_path(path,write=True)
        path.parent.mkdir(parents=True,exist_ok=True)
        temporary=None
        owner=self.ledger.next_id("native-temporary")
        self.ledger.session_opening(owner,"native-temporary")
        self.temporaries[owner]={"path":None,"descriptor":None}
        try:
            descriptor,name=tempfile.mkstemp(dir=path.parent,prefix="."+path.name+".",suffix=".tmp")
            temporary=Path(name)
            self.temporaries[owner].update(path=temporary,descriptor=descriptor)
            os.close(descriptor)
            self.temporaries[owner]["descriptor"]=None
            self.ledger.session_opened(owner)
        except (OSError,ValueError,RuntimeError) as error:
            self.remember(error)
            self.ledger.session_acquisition_failed(owner,error={"error":str(error)},
                cleanup_proven=temporary is None,owned_files_started=temporary is not None)
            if temporary is None:
                self.temporaries.pop(owner)
            else:
                self.temporary_errors.append(error)
            raise
        primary=None
        try:
            with self.open(temporary,"w") as stream:
                for item in items:
                    stream.write(json.dumps(item,default=str)+"\n")
                stream.flush()
                os.fsync(stream.fileno())
            operation=self.ledger.next_id("native-replace")
            self.reserve(operation,"publication",{"publication_ops":1})
            try:
                os.replace(temporary,path)
            except OSError as error:
                self.remember(error)
                self.ledger.unknown(operation,{"error":str(error)},known={"publication_ops":1})
                raise
            self.ledger.settle(operation,{"publication_ops":1})
        except BaseException as error:
            primary=error
            raise
        finally:
            self.ledger.start_cleanup(owner)
            try:
                if temporary.exists():
                    temporary.unlink()
            except OSError as cleanup:
                self.remember(cleanup)
                self.temporary_errors.append(cleanup)
                self.ledger.session_closed(owner,error=str(cleanup))
                if primary is not None:
                    raise OwnershipAcquisitionError(primary,owner=self,cleanup_proven=False,
                        owned_files_started=True,cleanup_error=cleanup) from primary
                raise
            else:
                self.ledger.session_closed(owner)
                self.temporaries.pop(owner)
        return self.Path(path)

    def copy(self,source,destination):
        source=self.checked_path(source)
        destination=self.checked_path(destination,write=True)
        self.Path(destination).write_bytes(self.Path(source).read_bytes())
        shutil.copymode(source,destination)
        return str(destination)

    def close(self):
        errors=list(self.temporary_errors)
        for stream in reversed(self.streams):
            try:
                stream.close()
            except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
                errors.append(error)
        if errors:
            raise errors[0]


@contextmanager
def native_file_scope(modules,files:MeteredFileIO):
    """Patch only pinned native module-local file entry points under the native settings lease."""
    context=modules["context"]
    read,write=context.read_jsonl,context.write_jsonl
    replacements={read:files.read_jsonl,write:files.write_jsonl}
    targets=list(modules.values())+[modules["pipeline"].cliargs]
    changed=[]
    try:
        for module in targets:
            for name,value in list(vars(module).items()):
                replacement=None
                if value is Path:
                    replacement=files.Path
                elif isinstance(value,Path):
                    replacement=files.Path(value)
                elif value is read or value is write:
                    replacement=replacements[value]
                elif name=="shutil":
                    class Copy:
                        copy=files.copy
                    replacement=Copy
                if replacement is not None:
                    changed.append((module,name,value))
                    setattr(module,name,replacement)
        yield
    finally:
        for module,name,value in reversed(changed):
            setattr(module,name,value)
