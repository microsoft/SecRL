# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Private source/cohort validation and observation coverage; no author proof language."""

import json

from sqlglot import exp, parse_one
from sqlglot.errors import OptimizeError, ParseError
from sqlglot.optimizer.merge_subqueries import merge_subqueries
from sqlglot.optimizer.qualify_columns import qualify_columns

from ...snapshot.contracts import PublicCitation
from ...snapshot.query import QueryFailure
from ..protocol import json_digest

SUPPORT_POLICY_VERSION="native-cohort-coverage-v2"

def _canonical(node):
    if node is None:
        return ""
    def normalize(value):
        if isinstance(value,exp.Column):
            return exp.column(value.name.casefold())
        if isinstance(value,exp.Identifier):
            value.set("this",value.this.casefold())
        return value
    node=node.copy().transform(normalize)
    if isinstance(node,exp.Paren):
        return _canonical(node.this)
    if isinstance(node,exp.And):
        values=[]
        def collect(value):
            if isinstance(value,exp.And):
                collect(value.this)
                collect(value.expression)
            else:
                values.append(_canonical(value))
        collect(node)
        return "AND"+json.dumps(sorted(values),separators=(",",":"))
    return node.sql(dialect="duckdb")


def _flat(sql):
    try:
        tree=parse_one(sql,read="duckdb")
    except ParseError:
        return None
    ctes=list(tree.find_all(exp.CTE))
    if ctes:
        if tree.args.get("with_") and tree.args["with_"].args.get("recursive"):
            return None
        for cte in ctes:
            body=cte.this
            if (not isinstance(body,exp.Select) or body.args.get("joins")
                    or any(body.args.get(key) for key in ("group","having","limit","offset","distinct","qualify","order"))
                    or any(not isinstance(node.unalias(),exp.Column) or isinstance(node.unalias().this,exp.Star)
                           for node in body.selects)):
                return None
        try:
            tree=merge_subqueries(qualify_columns(tree.copy(),{},expand_stars=False,infer_schema=True))
        except OptimizeError:
            return None
    tables=list(tree.find_all(exp.Table))
    if (not isinstance(tree,exp.Select) or len(tables)!=1 or tree.args.get("joins")
            or tree.args.get("with") or tree.args.get("with_") or tree.args.get("group")
            or tree.args.get("having") or tree.find(exp.Window) or tree.find(exp.Subquery)
            or tree.find(exp.TableSample) or tree.find(exp.Pivot) or tree.args.get("qualify")
            or tree.args.get("distinct") is not None and tree.args["distinct"].args.get("on") is not None):
        return None
    if any(column.table and column.table.casefold()!=tables[0].alias_or_name.casefold()
           for column in tree.find_all(exp.Column)):
        return None
    return tree,tables[0]


def _scope(tree,table):
    where=tree.args.get("where")
    return {"table":table.name.casefold(),"predicate":_canonical(where.this if where else None)}


def _description(tree,table,selected):
    value=selected.unalias()
    scope=_scope(tree,table)
    if isinstance(value,exp.Count):
        unit=value.this
        distinct=isinstance(unit,exp.Distinct)
        if distinct:
            if len(unit.expressions)!=1 or not isinstance(unit.expressions[0],exp.Column):
                return None
            unit=unit.expressions[0]
        if isinstance(unit,exp.Column):
            return {**scope,"kind":"count","unit":unit.name.casefold(),"distinct":distinct}
        if not distinct and isinstance(unit,(exp.Star,exp.Literal)):
            return {**scope,"kind":"count","unit":None,"distinct":False}
        return None
    if isinstance(value,exp.Sum) and isinstance(value.this,exp.Literal) and value.this.this=="1":
        return {**scope,"kind":"count","unit":None,"distinct":False}
    if not isinstance(value,exp.Column):
        return None
    if tree.args.get("order") is not None:
        limit=tree.args.get("limit")
        order=tree.args["order"]
        if limit is None and tree.args.get("offset") is None:
            return {**scope,"kind":"direct","value":value.name.casefold()}
        if (limit is None or limit.expression.sql()!="1" or tree.args.get("offset") is not None
                or any(not isinstance(item.this,exp.Column) for item in order.expressions)):
            return None
        return {**scope,"kind":"rank","value":value.name.casefold(),"order":_canonical(order)}
    if tree.args.get("limit") or tree.args.get("offset"):
        return None
    return {**scope,"kind":"direct","value":value.name.casefold()}


def scorable_support(validation):
    if validation.get("support_status")=="record_source_validated":
        fields=validation.get("record_fields",{})
        return bool(fields) and all(scorable_support(part["validation"]) for part in fields.values())
    return validation.get("support_status") in ("direct_source_validated","cohort_source_validated")


def scorable_checkpoint(checkpoint):
    return scorable_support(checkpoint.validation)


def derive_support(context,answer,programs):
    if not programs or any(program.get("ok") is not True for program in programs):
        return {"support_status":"unmeasured","support_reason":"checkpoint programs are not independently validated",
                "support_policy_version":SUPPORT_POLICY_VERSION}
    covered=[]
    unsupported=[]
    for index,program in enumerate(programs):
        if _flat(program["sql"]) is None:
            unsupported.append({"program_index":index,"model":program.get("model"),
                                "reason":"compound checkpoint cohort requires additional source coverage",
                                "sql_sha256":json_digest(program["sql"])})
        else:
            covered.append((index,program))
    result=_derive_support(context,answer,[program for _,program in covered]) if covered else {
        "support_status":"unmeasured","support_reason":"compound checkpoint cohort requires additional source coverage"}
    return {**result,"support_policy_version":SUPPORT_POLICY_VERSION,
            "coverage_program_indices":[index for index,_ in covered],"unsupported_programs":unsupported}


def _derive_support(context,answer,programs):
    from .checkpoints import answer_matches
    source=context._secrl_source
    if not programs or any(program.get("ok") is not True for program in programs):
        return {"support_status":"unmeasured","support_reason":"checkpoint programs are not independently validated"}
    receipts=[]
    cohorts=[]
    required=set()
    limited=[]
    for program in programs:
        parsed=_flat(program["sql"])
        if parsed is None:
            return {"support_status":"unmeasured","support_reason":"compound checkpoint cohort requires additional source coverage"}
        tree,table=parsed
        selected=[node for node in tree.selects if node.alias_or_name.casefold()=="answer"]
        if not selected and len(tree.selects)==1:
            selected=list(tree.selects)
        description=_description(tree,table,selected[0]) if len(selected)==1 else None
        names={name.casefold():name for name in source.verifier.tables}
        if description is None or table.name.casefold() not in names:
            return {"support_status":"unmeasured","support_reason":"checkpoint computation/source cohort not yet attributable"}
        if description["kind"]=="count" and (answer.get("type")!="number" or answer.get("kind")!="count"):
            return {"support_status":"unmeasured","support_reason":"aggregate units require explicit native count semantics"}
        value=selected[0].unalias()
        columns={column.name.casefold() for column in value.find_all(exp.Column)}
        if description["kind"]=="rank":
            columns.update(column.name.casefold() for column in tree.args["order"].find_all(exp.Column))
        query=tree.copy()
        for key in ("order","limit","offset","distinct"):
            query.set(key,None)
        expressions=[exp.alias_(exp.column("_record_id",table=table.alias_or_name),"__cp_record")]
        fields=sorted(columns)
        expressions.extend(exp.alias_(exp.column(name,table=table.alias_or_name),f"__cp_field_{i}")
                           for i,name in enumerate(fields))
        if description["kind"]=="rank":
            expressions.append(exp.alias_(exp.Window(this=exp.Rank(),order=tree.args["order"].copy()),"__cp_rank"))
        query.set("expressions",expressions)
        engine=getattr(source,"bulk_engine",source.verifier.engine)
        try:
            result=engine.execute(query.sql(dialect="duckdb"))
        except QueryFailure as error:
            if error.code not in ("row_limit","byte_limit"):
                raise
            limited.append({"code":error.code,"detail":str(error)})
            if description["kind"]=="rank":
                top=f"SELECT * FROM ({query.sql(dialect='duckdb')}) cp_cohort WHERE __cp_rank=1"
                try:
                    result=engine.execute(top)
                except QueryFailure as top_error:
                    if top_error.code not in ("row_limit","byte_limit"):
                        raise
                    return {"support_status":"unmeasured","support_reason":"rank tie cohort exceeds finite evidence bounds",
                            "capture_error":{"code":top_error.code,"detail":str(top_error)}}
                values=[row[1+fields.index(description["value"])] for row in result.rows]
                if not values or any(not answer_matches(context._secrl_modules,answer,item) for item in values):
                    return {"support_status":"unmeasured","answer_validated":False,
                            "support_reason":"top-ranked source cohort has competing native answer values"}
            receipts.append(description)
            cohorts.append(None)
            required.update(fields)
            continue
        records={PublicCitation(table=names[table.name.casefold()],record_id=row[0]) for row in result.rows}
        if description["kind"]=="count":
            unit=description["unit"]
            values=[row[1+fields.index(unit)] for row in result.rows] if unit is not None else [1 for _ in result.rows]
            values=[value for value in values if value is not None]
            got=len({json_digest(value) for value in values}) if description["distinct"] else len(values)
        else:
            values=[row[1+fields.index(description["value"])] for row in result.rows
                    if description["kind"]!="rank" or row[-1]==1]
            if answer.get("type") in ("set","list") or isinstance(answer.get("value"),list):
                got=values
            else:
                got=values[0] if values else None
                if any(not answer_matches(context._secrl_modules,answer,value) for value in values):
                    return {"support_status":"unmeasured","answer_validated":False,
                            "support_reason":"comparison cohort has competing native answer values"}
        if not answer_matches(context._secrl_modules,answer,got):
            return {"support_status":"unmeasured","answer_validated":False,
                    "support_reason":"complete source cohort does not establish the checkpoint answer"}
        receipts.append(description)
        cohorts.append(records)
        required.update(fields)
    units=[{key:value for key,value in receipt.items() if key not in ("table","predicate")} for receipt in receipts]
    execution_only=any(cohort is None for cohort in cohorts)
    if (not receipts or not execution_only and any(cohort!=cohorts[0] for cohort in cohorts[1:])
            or execution_only and any(receipt!=receipts[0] for receipt in receipts[1:])
            or any(unit!=units[0] for unit in units[1:])):
        return {"support_status":"unmeasured","support_reason":"independent source comparison cohorts disagree"}
    collection=answer.get("type") in ("set","list") or isinstance(answer.get("value"),list)
    cohort=collection or any(receipt["kind"]!="direct" for receipt in receipts)
    records=set() if execution_only else cohorts[0]
    return {"support_status":"cohort_source_validated" if cohort else "direct_source_validated",
            "execution_scopes":receipts,"required_columns":sorted(required),
            "cohort_capture":"execution_scope_only_size_limit" if execution_only else "complete_source_rows",
            "capture_limits":limited,
            "cohort_citations":[c.model_dump(mode="json") for c in sorted(records,key=lambda c:(c.table,c.record_id))],
            "eligible_citations":[c.model_dump(mode="json") for c in sorted(records,key=lambda c:(c.table,c.record_id))]}


def _selected_index(selected,ordinal,tree,columns):
    name=selected.alias_or_name.casefold()
    matches=[index for index,column in enumerate(columns) if column.casefold()==name]
    if len(matches)==1:
        return matches[0]
    return ordinal if len(tree.selects)==len(columns) else None


def _execution_support(modules,answer,validation,observation):
    from .checkpoints import answer_matches
    if observation.get("error"):
        return False
    parsed=_flat(observation.get("query",""))
    if parsed is None:
        return False
    tree,table=parsed
    rows=observation.get("rows",[])
    columns=observation.get("columns",[])
    for goal in validation.get("execution_scopes",[]):
        if _scope(tree,table)!={key:goal[key] for key in ("table","predicate")}:
            continue
        for ordinal,selected in enumerate(tree.selects):
            index=_selected_index(selected,ordinal,tree,columns)
            description=_description(tree,table,selected)
            if index is None or description is None:
                continue
            if description==goal:
                values=[row[index] for row in rows]
                collection=answer.get("type") in ("set","list") or isinstance(answer.get("value"),list)
                if (answer_matches(modules,answer,values) if collection else
                        bool(values) and all(answer_matches(modules,answer,value) for value in values)):
                    return True
            if description["kind"]=="direct" and goal["kind"]=="count":
                if tree.args.get("distinct") and not goal["distinct"]:
                    continue
                if goal["unit"] is None:
                    got=len(rows)
                elif description["value"]==goal["unit"]:
                    values=[row[index] for row in rows if row[index] is not None]
                    got=len({json_digest(value) for value in values}) if goal["distinct"] else len(values)
                else:
                    continue
                if answer_matches(modules,answer,got):
                    return True
        if (goal["kind"]=="count" and not rows and not tree.find(exp.AggFunc)
                and tree.args.get("offset") is None
                and (tree.args.get("limit") is None or tree.args["limit"].expression.sql()!="0")
                and answer_matches(modules,answer,0)):
            return True
    return False


def observation_support(modules,checkpoint,observations,cited):
    return _observed_support(modules,checkpoint.answer,checkpoint.validation,observations,cited)


def _observed_support(modules,answer,validation,observations,cited):
    if validation.get("support_status")=="record_source_validated":
        return all(_observed_support(modules,part["answer"],part["validation"],observations,cited)
                   for part in validation["record_fields"].values())
    available={PublicCitation.model_validate(c) for observation in observations for c in observation["citations"]}
    if not cited<=available:
        return False
    if any(_execution_support(modules,answer,validation,observation) for observation in observations):
        return True
    targets={PublicCitation.model_validate(c) for c in validation.get("cohort_citations",
                                                                   validation.get("eligible_citations",[]))}
    fields={}
    for observation in observations:
        if observation.get("error") or not observation.get("query"):
            continue
        parsed=_flat(observation["query"])
        if parsed is None:
            continue
        tree,table=parsed
        names=set()
        record=None
        for index,selected in enumerate(tree.selects):
            value=selected.unalias()
            if isinstance(value,exp.Star):
                names.update(column.casefold() for column in observation["columns"])
                record=next((i for i,column in enumerate(observation["columns"]) if column.casefold()=="_record_id"),None)
            elif isinstance(value,exp.Column):
                names.add(value.name.casefold())
                if value.name.casefold()=="_record_id":
                    record=_selected_index(selected,index,tree,observation["columns"])
        if record is None:
            continue
        observed={PublicCitation.model_validate(c) for c in observation["citations"]}
        for row in observation["rows"]:
            citation=next((c for c in observed if c.table.casefold()==table.name.casefold() and c.record_id==row[record]),None)
            if citation is not None:
                fields.setdefault(citation,set()).update(names)
    required=set(validation.get("required_columns",[]))
    present={citation for citation,columns in fields.items() if required<=columns}
    if validation.get("support_status")=="cohort_source_validated":
        return bool(targets) and targets<=present and bool(cited & targets)
    return bool(cited & targets & present)
