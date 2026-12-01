# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Native analytical SQL over the same read-only public source; legacy policy is unchanged."""

from decimal import Decimal

from sqlglot import exp

from ...snapshot.query import SAFE_FUNCTIONS, PublicQueryEngine, QueryFailure, _checked_select

_REFLECTIVE = {
    "QUERY", "QUERY_TABLE", "GETENV", "GET_VARIABLE", "SET_VARIABLE", "SET_CONFIG",
    "CURRENT_SETTING", "CURRENT_QUERY", "CURRENT_DATABASE", "CURRENT_SCHEMA",
    "READ_BLOB", "READ_TEXT", "GLOB", "NEXTVAL", "SETVAL", "SETSEED",
}


class NativePublicQueryEngine(PublicQueryEngine):
    def __init__(self, connection, engine, tables, limits, serving_view_id=None, *, _functions=None):
        if engine != "duckdb":
            raise ValueError("secRL agentic qagen v2 uses DuckDB only")
        super().__init__(connection,engine,tables,limits,serving_view_id)
        if _functions is None:
            rows = connection.execute(
                "SELECT function_name FROM duckdb_functions() WHERE internal "
                "AND function_type IN ('scalar','aggregate') AND has_side_effects IS NOT TRUE"
            ).fetchall()
            _functions = frozenset(name.upper() for (name,) in rows) | frozenset(SAFE_FUNCTIONS) | {"UNNEST"}
        self._functions = frozenset(_functions) - _REFLECTIVE

    def with_limits(self, limits):
        return type(self)(self.connection,self.engine,set(self.tables),limits,self.serving_view_id,
                          _functions=self._functions)

    def validate_query(self, query, *, gold=False, allowed_literals=frozenset()):
        tree = _checked_select(query,"duckdb",set(self.tables),gold=False,
                               allowed_literals=frozenset(),functions=self._functions)
        for predicate in tree.find_all(exp.Predicate):
            if (gold and any(c.name.casefold()=="_record_id" for c in predicate.find_all(exp.Column))
                    and predicate.find(exp.Literal)):
                raise QueryFailure("sql_record_shortcut","Literal public record-ID selectors are not permitted.")
        if gold and not any(t.name in self.tables for t in tree.find_all(exp.Table)):
            raise QueryFailure("sql_source_required","Verification SQL must derive its result from public source tables.")
        return tree

    def scalar(self, value):
        if isinstance(value,Decimal) and value.is_finite():
            return str(value)
        return super().scalar(value)
