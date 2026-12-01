# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Synthetic source and scripted model clients for the two generation modes."""

import json
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from synthetic_source import ALERT_ID, PARENT_HASH, source_fixture

from secgym.qagen.agentic.snapshot.contracts import PublicScope, TimeWindow, fingerprint
from secgym.qagen.agentic.snapshot.ledger import file_sha256
from secgym.qagen.agentic.snapshot.mysql_serving import open_duckdb_engine
from secgym.qagen.agentic.snapshot.query import QueryLimits
from secgym.qagen.agentic.evidence.verifier import EvidenceVerifier
from secgym.qagen.agentic.v2.gateway.endpoint import GatewayConfig
from secgym.qagen.agentic.v2.gateway.pricing import CopilotCreditTariff, CopilotTariffTier, TokenPrice
from secgym.qagen.agentic.v2.gateway.retry import TeacherRetryPolicy
from secgym.qagen.agentic.v2.gateway.sdk import AzureGenerationConfig
from secgym.qagen.agentic.v2.gateway.spec import TransportSpec
from secgym.qagen.agentic.v2.gateway.tokens import INPUT_POLICY, ResponsesInputBound
from secgym.qagen.agentic.v2.generation.config import NativeRunConfig
from secgym.qagen.agentic.v2.generation.upstream import load_upstream
from secgym.qagen.agentic.v2.protocol import EvaluationProtocol, PanelModel, json_digest
from secgym.qagen.agentic.v2.runtime.budget import RunLimits
from secgym.qagen.agentic.v2.runtime.io import SourceArtifact, SourceSpec
from secgym.qagen.agentic.v2.source.bridge import OwnedSourceBridge
from secgym.qagen.agentic.v2.source.lifecycle import source_identity
from secgym.qagen.agentic.v2.source.sql import NativePublicQueryEngine

UPSTREAM = Path(__file__).resolve().parents[5] / "Excytin_2_0"
WINDOW = TimeWindow.model_validate_json('{"start":"2024-01-01T00:00:00Z","end":"2024-01-10T00:00:00Z"}')



def cohort_sql(public_hash):
    return (
        "SELECT p._record_id AS parent_record,f._record_id AS file_record,c._record_id AS child_record,"
        "n._record_id AS network_record,n.RemoteIP AS answer,f.FileName AS payload,p.ProcessId AS parent_pid,"
        "c.FileName AS child_image "
        "FROM DeviceProcessEvents p JOIN DeviceFileEvents f ON f.DeviceName=p.DeviceName "
        "AND f.InitiatingProcessId=p.ProcessId AND f.InitiatingProcessCreationTime=p.ProcessCreationTime "
        "JOIN DeviceProcessEvents c ON c.SHA256=f.SHA256 "
        "JOIN DeviceNetworkEvents n ON n.DeviceName=c.DeviceName AND n.InitiatingProcessId=c.ProcessId "
        f"AND n.InitiatingProcessCreationTime=c.ProcessCreationTime WHERE p.SHA256='{public_hash}'"
    )


def answer_sql(public_hash, kind):
    return f"WITH cohort AS ({cohort_sql(public_hash)}) SELECT DISTINCT {'answer' if kind == 'set' else 'payload'} FROM cohort"


def protocol():
    return EvaluationProtocol(
        models=tuple(PanelModel(family=family, model_id=f"owned-mock-{family}", settings={"temperature":0})
                     for family in ("Luna", "Astra", "Sol")),
        max_model_turns=30, output_token_limit=1000, model_timeout_seconds=10, wall_limit_seconds=60,
    )


def native_final(source):
    tools=source.tools()
    start=source.start.node
    pattern=r"proc:[^\s|]+\|\d+\|\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+"
    parent=re.search(pattern,tools.call("neighbors",{"key":start,"etype":"IMAGE"})).group(0)
    payload="file:"+"b"*64
    child=re.search(pattern,tools.call("neighbors",{"key":payload,"etype":"IMAGE","direction":"in"})).group(0)
    hops=[]
    for frm,et,to in ((start,"IMAGE",parent),(parent,"FILE",payload),(payload,"IMAGE",child),
                      (child,"CONNECTED","ip:198.51.100.77")):
        ref=re.search(r"Device\w+Events#\d+",tools.call("edges",{"src":frm,"dst":to,"etype":et})).group(0)
        hops.append({"from":frm,"etype":et,"to":to,"ref":ref,"why":"Verified source identity and temporal continuity."})
    refs=[ref for ref,citation in source.references.items() if citation in source.start.citations]
    return {"briefing":source.start.context,
            "question":"Which remote address was recorded for the executable created by activity initiated by the supplied image?",
            "answer":{"type":"entity","kind":"ip","value":"198.51.100.77"},
            "chain":hops,"start_node":start,"start_artifact":"ioc","answer_nodes":["ip:198.51.100.77"],
            "path_spec":None,"analyst_value":"Determine the recorded scope of executable follow-up.",
            "task_type":"T6","domains":["D1","D2","D4"],
            "justification":"The source records establish creation, execution and observed network activity.",
            "briefing_facts":[{"fact":source.start.context,"basis":"start_evidence","refs":refs}]}


def limits(**caps):
    dimensions=("model_requests nonstudent_requests student_requests retries input_tokens output_tokens total_tokens "
                "spend_microusd nonstudent_sql student_sql total_sql sessions_opened publication_ops cleanup_ops "
                "bytes_read bytes_written ledger_transactions").split()
    return RunLimits(run_id="owned-run",wall_seconds=60,cleanup_grace_seconds=10,max_concurrent_sessions=2,
                     caps={key:caps.get(key,1000) for key in dimensions})


def source_spec(bundle):
    report=json.loads((bundle/"serving_report.json").read_bytes())
    ledger=Path(report["ledger_bundle"])
    ledger_report=json.loads((ledger/"ledger_report.json").read_bytes())
    artifacts=[]
    for path in (bundle/"serving_report.json",ledger/"ledger_report.json"):
        artifacts.append(SourceArtifact(path=path,sha256=file_sha256(path),size_bytes=path.stat().st_size,kind="json"))
    for parent,item in ((bundle,report["public_database"]),(bundle,report["private_mapping"]),(ledger,ledger_report["database"])):
        path=parent/item["path"]
        artifacts.append(SourceArtifact(path=path,sha256=item["sha256"],size_bytes=path.stat().st_size,kind="database"))
    return SourceSpec(serving_bundle=bundle,expected=source_identity(SimpleNamespace(report=report)),artifacts=tuple(artifacts),
                      query_limits=QueryLimits(max_rows=100,max_bytes=65536,timeout_ms=3000),allowed_literals=frozenset({"host.test"}))


def transport_spec(model="owned-model",role="student"):
    return TransportSpec(
        generation=AzureGenerationConfig(env_file=Path("/owned-no-credentials"),deployment=model,timeout_seconds=30,
            max_completion_tokens=128,reasoning_effort="medium",gateway=GatewayConfig(
                base_url="http://127.0.0.1:41417/v1",version="owned",image_sha256="a"*64)),
        input_token_limit=4096,context_token_limit=8192,token_counter_identity="b"*64,capability_evidence="c"*64,
        price=TokenPrice(input_microusd_per_million=1000000,cached_input_microusd_per_million=500000,
                         output_microusd_per_million=2000000,evidence="d"*64),
        temperature_policy="explicitly-omit-upstream-temperature",role=role,
    )


class Backend:
    def __init__(self,config,responses):
        self.config=config
        self.responses=list(responses)
        self.calls=[]
        self.closed=False
        self.client=SimpleNamespace(max_retries=0,base_url=config.gateway.base_url,responses=SimpleNamespace(create=self.create))

    def create(self,**kwargs):
        self.calls.append(kwargs)
        result=self.responses.pop(0)
        if isinstance(result,BaseException):
            raise result
        return SimpleNamespace(model_dump=lambda **_:result)

    def close(self):
        self.closed=True


def response(value,model="owned-model"):
    return {"model":model,"status":"completed","error":None,"incomplete_details":None,
            "output":[{"type":"reasoning","id":"owned-r","summary":[],"encrypted_content":"owned-encrypted"},
                      {"type":"message","id":"owned-m","role":"assistant","status":"completed",
                       "content":[{"type":"output_text","text":json.dumps(value)}]}],
            "copilot_usage":{"total_nano_aiu":100001},
            "usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15,
                     "input_tokens_details":{"cached_tokens":2},"output_tokens_details":{"reasoning_tokens":3}}}


def owned_tariff():
    return CopilotCreditTariff(model_id="gpt-5.6-sol",official_pricing_sha256="a"*64,evidence="b"*64,tiers=(
        CopilotTariffTier(name="default",input_threshold=100,input_microusd_per_million=200000,
            cached_input_microusd_per_million=20000,cache_write_microusd_per_million=250000,output_microusd_per_million=1000000),
        CopilotTariffTier(name="long_context",input_threshold=None,input_microusd_per_million=400000,
            cached_input_microusd_per_million=40000,cache_write_microusd_per_million=500000,output_microusd_per_million=1500000),
    ))


class ControllerFixture(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.serving=source_fixture(self.root/"raw",native_schema=True)
        base=open_duckdb_engine(self.serving,QueryLimits(max_rows=100,max_bytes=65536,timeout_ms=3000))
        self.addCleanup(base.connection.close)
        engine=NativePublicQueryEngine(base.connection,"duckdb",set(base.tables),base.limits,base.serving_view_id)
        verifier=EvidenceVerifier(self.serving,engine,frozenset())
        self.addCleanup(verifier.close)
        modules=load_upstream(UPSTREAM)
        specs=tuple({(entry["etype"],entry["tbl"]) for entry in modules["graph"].SPECS
                     if entry["tbl"] in verifier.tables and verifier.tables[entry["tbl"]]["rows"]})
        prototype=OwnedSourceBridge(UPSTREAM,verifier,self.root/"prototype",
            PublicScope(mode="incident",incident_id=5),WINDOW,spec_keys=specs,row_limit=100,
            edge_limit=10000,alert_id=ALERT_ID,native_complete=True)
        self.addCleanup(prototype.close)
        self.final=native_final(prototype)
        self.output=self.root/"workflow"
        p=protocol()
        roles=modules["settings"].get_settings().roles.model_dump()
        roles.update(explore=["owned-author"],fallback="",programs=["owned-a","owned-b"],probes=["owned-a","owned-b"],
            solvers=[model.model_id for model in p.models for _ in range(3)],backtranslate="owned-a",
            rewrite="owned-author",realism="owned-b",refuter="owned-a",salvage="owned-author")
        catalog=[]
        teachers=[]
        students=[]
        for model in ("owned-author","owned-a","owned-b",*(model.model_id for model in p.models)):
            student=model.startswith("owned-mock-")
            output=p.output_token_limit if student else 16384
            entry={"id":model,"supported_endpoints":["/responses"],"capabilities":{
                "tokenizer":"o200k_base","limits":{"max_prompt_tokens":131072,"max_output_tokens":16384,
                                                 "max_context_window_tokens":262144},
                "supports":{"tool_calls":True,"structured_outputs":True,"reasoning_effort":["medium"]}}}
            counter=ResponsesInputBound(entry,output_limit=output)
            data=transport_spec(model,"student" if student else "nonstudent").model_dump(mode="json")
            data["generation"].update(max_completion_tokens=output,timeout_seconds=p.model_timeout_seconds if student else 30)
            data.update(input_token_limit=counter.ceiling,context_token_limit=262144,input_bound_policy=INPUT_POLICY,
                        token_counter_identity=counter.identity,capability_evidence=json_digest(entry))
            spec=TransportSpec.model_validate_json(json.dumps(data))
            (students if student else teachers).append(spec)
            catalog.append(entry)
        student_map={spec.generation.deployment:spec for spec in students}
        data=p.model_dump(mode="json")
        for model in data["models"]:
            model["settings"]["transport_fingerprint"]=fingerprint(student_map[model["model_id"]])
        p=type(p).model_validate_json(json.dumps(data))
        resources=limits(nonstudent_sql=30000,total_sql=30225,sessions_opened=2000,cleanup_ops=2000,
            publication_ops=2000,bytes_read=128*1024*1024,bytes_written=64*1024*1024,ledger_transactions=150000,
            input_tokens=5000000,output_tokens=1000000,total_tokens=6000000,spend_microusd=20000000)
        resources=RunLimits.model_validate_json(json.dumps({**resources.model_dump(mode="json"),
                                                           "wall_seconds":600,"max_concurrent_sessions":64}))
        self.config=NativeRunConfig(execution="owned-native-test",upstream_checkout=UPSTREAM,
            source=source_spec(self.serving),scope=PublicScope(mode="incident",incident_id=5),window=WINDOW,
            alert_id=ALERT_ID,row_limit=100,edge_limit=10000,
            bulk_limits=QueryLimits(max_rows=1000,max_bytes=1024*1024,timeout_ms=3000),roles=roles,
            teacher_specs=tuple(teachers),student_specs=tuple(students),protocol=p,
            catalog={"endpoint":teachers[0].generation.gateway.base_url+"/models","http_status":200,"models":catalog},
            resources=resources,scout_actions=6,scout_revision_actions=0,author_actions=8,author_repairs=1,
            checkpoint_actions=4,max_checkpoints=4,teacher_retry_policy=TeacherRetryPolicy(max_operational_retries=0))
        network=patch("socket.socket.connect",side_effect=AssertionError("network forbidden"))
        network.start()
        self.addCleanup(network.stop)


    def teacher(self,config):
        owner=self
        final=self.final
        card={key:final[key] for key in ("start_node","answer_nodes","start_artifact","task_type")}
        card.update(title="Recorded source follow-up",path=final["chain"],answer_kind="ip",intent="other",
                    hidden_link="Corroborated created-image execution and connection.")
        class Teacher(Backend):
            def __init__(self):
                super().__init__(config,[])
                self.turns={}
            def create(self,**kwargs):
                self.calls.append(kwargs)
                directory=owner.output/"resources"/"transport"/json_digest("nonstudent:"+config.deployment)
                path=max(directory.glob("model-*/request.json"),key=lambda path:int(path.parent.name.split("-")[-1]))
                request=json.loads(path.read_text())
                tag=request["tag"]
                text=json.dumps(request["body"]["input"])
                if tag.startswith(("scout:","explore:","refute:")):
                    scope=tag.rsplit(":",1)[0]
                    self.turns[scope]=self.turns.get(scope,0)+1
                    turn=self.turns[scope]
                    if tag.startswith("refute:"):
                        value=({"action":"sql","args":{"query":"SELECT FileName FROM DeviceProcessEvents"}}
                               if turn<=getattr(owner,"refute_actions",20) else
                               {"final":{"verdict":"sound","briefing_issues":[],"summary":"Owned source review."}})
                    elif turn<=4:
                        hop=final["chain"][turn-1]
                        value={"action":"edges","args":{"src":hop["from"],"dst":hop["to"],"etype":hop["etype"]}}
                    else:
                        value={"final":{"leads":[card]}} if tag.startswith("scout:") else {"final":final}
                elif tag.startswith("secrl-checkpoints"):
                    value={"checkpoints":[{"checkpoint_id":"image","objective":"Which image filename is recorded for the supplied executable?",
                        "answer":{"type":"entity","kind":"file","value":"parent.exe"},"evidence":[final["chain"][0]["ref"]]}]}
                elif tag.startswith("qsql"):
                    value={"sql":f"SELECT FileName AS answer FROM DeviceProcessEvents WHERE SHA256='{PARENT_HASH}'"} \
                        if "Which image filename" in text else {"sql":answer_sql(PARENT_HASH,"set")}
                elif tag=="qback":
                    value={"type":"entity","kind":"ip","ambiguities":[]}
                elif tag=="qprobe":
                    value={"sql":"SELECT RemoteIP AS answer FROM DeviceNetworkEvents WHERE InitiatingProcessId=(SELECT MAX(ProcessId) FROM DeviceProcessEvents)"}
                elif tag=="xreal":
                    value={"realism":4,"finding":"Owned recorded follow-up.","reconstructs":True,"briefing_ok":True,
                           "clear":True,"trivia":False,"issues":[]}
                else:
                    raise AssertionError(tag)
                return type("Response",(),{"model_dump":lambda self,**_:response(value,config.deployment)})()
        return Teacher()


    def student(self,config):
        return Backend(config,[response({"sql":answer_sql(PARENT_HASH,"set")},config.deployment),
                               response({"answer":"198.51.100.77"},config.deployment)])
