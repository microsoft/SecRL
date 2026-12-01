# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Explicit local Responses transport with no SDK, JSON or wrapper retries."""

import asyncio
from copy import deepcopy
import json
import hashlib
import inspect
import re
import sqlite3
from typing import Annotated,Literal,TypedDict

from pydantic import Field,model_serializer,model_validator

from ..azure_generation import AzureGenerationClient,AzureGenerationConfig,replay_output,retry_after_seconds
from ..contracts import Contract,Digest,fingerprint
from .protocol import (BENCHMARK_PURPOSE,BENCHMARK_PURPOSE_POLICY,PROVIDER_422_POLICY,PROVIDER_400_REFUSAL_POLICY,
                       STUDENT_LENGTH_REWRITE_POLICY,json_digest)
from .runtime import publish
from .input_bound import INPUT_POLICY,ResponsesInputBound
from .pricing import CopilotCreditTariff,CopilotReportedUsage
from .resources import ResourceExhausted

NATIVE_JSON_POLICY="responses-native-json-object-v1"
STUDENT_FRAMING_POLICY="student-native-json-framing-v1"
AUTHOR_LENGTH_REWRITE_POLICY="native-author-length-rewrite-v1"
SCOUT_LENGTH_REWRITE_POLICY="native-scout-length-rewrite-v1"
NATIVE_MODEL_TIMING_POLICY="native-sdk-model-timing-v1"


class TokenPrice(Contract):
    input_microusd_per_million: Annotated[int,Field(ge=0)]
    cached_input_microusd_per_million: Annotated[int,Field(ge=0)]
    output_microusd_per_million: Annotated[int,Field(ge=0)]
    evidence: Digest

    @model_validator(mode="after")
    def cached_rate(self):
        if not any((self.input_microusd_per_million,self.cached_input_microusd_per_million,self.output_microusd_per_million)):
            raise ValueError("unknown or credit-denominated pricing cannot be replaced with a zero-USD tariff")
        if self.cached_input_microusd_per_million>self.input_microusd_per_million:
            raise ValueError("the reserved full-input price must cover the cached-input price")
        return self

    def cost(self,inputs,outputs,*,cached=0):
        numerator=((inputs-cached)*self.input_microusd_per_million+
                   cached*self.cached_input_microusd_per_million+outputs*self.output_microusd_per_million)
        return (numerator+999999)//1000000


class TransportSpec(Contract):
    generation: AzureGenerationConfig
    input_token_limit: Annotated[int,Field(gt=0)]
    context_token_limit: Annotated[int,Field(gt=0)]
    token_counter_identity: Digest
    input_bound_policy: Literal["owned-injected-counter","catalog-context-ceiling-o200k-diagnostic-v1"] = "owned-injected-counter"
    capability_evidence: Digest
    price: TokenPrice | CopilotCreditTariff | CopilotReportedUsage
    temperature_policy: Literal["explicitly-omit-upstream-temperature"]
    role: Literal["student","nonstudent"]
    nonstudent_output_policy: Literal["responses-native-json-object-v1"]|None = None
    student_output_policy: Literal["student-native-json-framing-v1"]|None = None
    model_timing_policy: Literal["native-sdk-model-timing-v1"]|None = None
    initial_context_policy: Literal["cyber-security-benchmark-purpose-v1"]|None = None
    provider_422_policy: Literal["same-context-unclassified-http422-once-v1"]|None = None
    provider_400_refusal_policy: Literal["explicit-http400-policy-refusal-terminal-v1"]|None = None

    @model_serializer(mode="wrap")
    def historical_serialization(self,handler):
        result=handler(self)
        if self.nonstudent_output_policy is None:
            result.pop("nonstudent_output_policy",None)
        if self.student_output_policy is None:
            result.pop("student_output_policy",None)
        if self.model_timing_policy is None:
            result.pop("model_timing_policy",None)
        for key in ("initial_context_policy","provider_422_policy","provider_400_refusal_policy"):
            if getattr(self,key) is None:
                result.pop(key,None)
        return result

    @model_validator(mode="after")
    def explicit_local_bound(self):
        if self.initial_context_policy is not None and self.role!="nonstudent":
            raise ValueError("teacher initial context is nonstudent-only; student context belongs to its protocol")
        if self.nonstudent_output_policy is not None and self.role!="nonstudent":
            raise ValueError("native JSON-object output policy is nonstudent-only; student wire must remain unchanged")
        if self.student_output_policy is not None and self.role!="student":
            raise ValueError("native student framing cannot be applied to nonstudent roles")
        if self.generation.gateway is None or self.generation.forward_default is not None:
            raise ValueError("v2 smoke transport requires the preserved explicit local gateway; no provider fallback")
        if self.input_bound_policy==INPUT_POLICY:
            exceeds=max(self.input_token_limit,self.generation.max_completion_tokens)>self.context_token_limit
        else:
            exceeds=self.input_token_limit+self.generation.max_completion_tokens>self.context_token_limit
        if exceeds:
            raise ValueError("input plus output reservation exceeds the reviewed model context")
        if isinstance(self.price,(CopilotCreditTariff,CopilotReportedUsage)) and self.price.model_id!=self.generation.deployment:
            raise ValueError("Copilot tariff and exact deployment identity differ")
        return self


def validate_catalog_binding(spec:TransportSpec,observation:dict):
    """Validate availability metadata only; this does not establish entitlement, tokenizer framing or USD prices."""
    gateway=spec.generation.gateway
    if gateway is None or observation.get("http_status")!=200 or observation.get("endpoint")!=gateway.base_url+"/models":
        raise ValueError("model configuration requires the successful exact preserved-gateway catalog observation")
    models=observation.get("models")
    if not isinstance(models,list) or any(not isinstance(model,dict) for model in models):
        raise ValueError("catalog observation is missing its advertised model inventory")
    matches=[model for model in models if model.get("id")==spec.generation.deployment]
    if len(matches)!=1 or json_digest(matches[0])!=spec.capability_evidence:
        raise ValueError("exact advertised model/capability identity is absent or changed; no alias substitution")
    model=matches[0]
    if isinstance(spec.price,CopilotCreditTariff):
        spec.price.corroborate_catalog(model)
    if isinstance(spec.price,CopilotReportedUsage) and (
            spec.price.evidence!=json_digest(model) or model.get("policy",{}).get("state")!="enabled"
            or model.get("capabilities",{}).get("tokenizer")!="o200k_base"):
        raise ValueError("reported-only testing usage requires the exact enabled catalog model/tokenizer")
    capabilities=model.get("capabilities",{})
    if not isinstance(capabilities,dict):
        raise ValueError("catalog model capabilities must be an object")
    limits=capabilities.get("limits",{})
    supports=capabilities.get("supports",{})
    if not isinstance(limits,dict) or not isinstance(supports,dict):
        raise ValueError("catalog model limits/supports must be objects")
    endpoints=model.get("supported_endpoints",[])
    efforts=supports.get("reasoning_effort",[])
    if not isinstance(endpoints,list) or not isinstance(efforts,list):
        raise ValueError("catalog model endpoints/reasoning efforts must be arrays")
    numbers=tuple(limits.get(key) for key in ("max_prompt_tokens","max_output_tokens","max_context_window_tokens"))
    if any(type(value) is not int or value<=0 for value in numbers):
        raise ValueError("catalog model has incomplete input/output/context limits")
    if ("/responses" not in endpoints or supports.get("tool_calls") is not True
            or supports.get("structured_outputs") is not True
            or spec.generation.reasoning_effort not in efforts
            or spec.input_token_limit>numbers[0] or spec.generation.max_completion_tokens>numbers[1]
            or spec.context_token_limit>numbers[2]):
        raise ValueError("configured Responses/reasoning/input/output/context settings exceed advertised capabilities")
    return {"model_id":model["id"],"advertised_tokenizer":capabilities.get("tokenizer"),"metadata_only":True,
            "entitlement_verified":False,"inference_verified":False,"billing_currency_verified":False}


def _unique_json(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("model JSON contains duplicate keys")
        result[key]=value
    return result


def native_student_json(text):
    offset=len(text)-len(text.lstrip())
    window=text.strip()
    fence=re.search(r"```(?:json)?\s*(.*?)```",window,re.S)
    fenced=fence is not None
    if fence is not None:
        content=fence.group(1)
        offset+=fence.start(1)+len(content)-len(content.lstrip())
        window=content.strip()
    def constant(value):
        raise ValueError("nonfinite model JSON: "+value)
    options={"object_pairs_hook":_unique_json,"parse_constant":constant}
    route="whole"
    start,end=0,len(window)
    try:
        value=json.loads(window,**options)
    except json.JSONDecodeError:
        start=min([i for i in (window.find("{"),window.find("[")) if i>=0],default=-1)
        if start<0:
            raise
        end=max(window.rfind("}"),window.rfind("]"))+1
        try:
            value=json.loads(window[start:end],**options)
            route="envelope"
        except json.JSONDecodeError:
            value,length=json.JSONDecoder(**options).raw_decode(window[start:])
            end=start+length
            route="first-literal"
    json.dumps(value,allow_nan=False)
    begin,finish=offset+start,offset+end
    return value,{"policy":STUDENT_FRAMING_POLICY,"route":("fence/" if fenced else "")+route,
        "received_text_sha256":hashlib.sha256(text.encode()).hexdigest(),"received_text_chars":len(text),
        "selected_start":begin,"selected_end":finish,"offset_unit":"unicode_codepoints",
        "selected_span_sha256":hashlib.sha256(text[begin:finish].encode()).hexdigest(),
        "selected_value_sha256":json_digest(value)}


def _response_text(raw:dict) -> str:
    """Select the completed API answer phase, never a message based on its JSON contents."""
    if raw.get("status")!="completed" or raw.get("error") is not None or raw.get("incomplete_details") is not None:
        raise ValueError("Responses JSON requires a completed, error-free, untruncated envelope")
    output=raw.get("output")
    if not isinstance(output,list) or not output:
        raise ValueError("Responses JSON requires explicit output items")
    messages=[]
    for item in output:
        if not isinstance(item,dict) or item.get("type") not in ("message","reasoning"):
            raise ValueError("unexpected Responses output item; no tool/function action output is accepted")
        if item.get("type")=="reasoning":
            if item.get("status") not in (None,"completed"):
                raise ValueError("incomplete Responses reasoning output")
            continue
        if (item.get("role")!="assistant" or item.get("status")!="completed"
                or item.get("phase") not in (None,"commentary","final_answer") or item.get("refusal") is not None):
            raise ValueError("Responses message has an unsupported role, status, phase or refusal")
        content=item.get("content")
        if not isinstance(content,list) or not content or any(
            not isinstance(part,dict) or part.get("type")!="output_text" or not isinstance(part.get("text"),str)
            or part.get("refusal") is not None for part in content
        ):
            raise ValueError("refused, missing or non-text Responses message")
        messages.append(item)
    if len(messages)==1 and messages[0].get("phase") is None:
        selected=messages[0]
    else:
        finals=[message for message in messages if message.get("phase")=="final_answer"]
        if len(finals)!=1 or any(message.get("phase") is None for message in messages):
            raise ValueError("Responses JSON requires one unambiguous final_answer phase or one legacy unphased message")
        selected=finals[0]
    return "".join(part["text"] for part in selected["content"])


class ProviderRequestCancelled(asyncio.CancelledError):
    pass


class ProviderCompletionError(RuntimeError):
    pass


class LocalModelFailure:
    local_response_origin: dict[str,object] | None = None


class ResponseOutputLimit(LocalModelFailure,ValueError):
    def __init__(self,request_id,input_sha256,response,output_limit,*,role,include_commentary=False):
        self.request_id,self.input_sha256=request_id,input_sha256
        self.response,self.output_limit=response,output_limit
        messages=[item for item in response["output"] if item["type"]=="message"]
        final=[item for item in messages if item.get("phase")=="final_answer"]
        selected=(messages if include_commentary else final if len(final)==1 else
                  messages if len(messages)==1 and messages[0].get("phase") is None else [])
        if include_commentary:
            self.partial_text=json.dumps([{"phase":item.get("phase"),"status":item.get("status"),
                "text":"".join(part["text"] for part in item["content"])} for item in selected],ensure_ascii=False)
        else:
            self.partial_text="".join(part["text"] for item in selected for part in item["content"])
        super().__init__(role+" response is incomplete at its authenticated requested output cap")


class StudentOutputLimit(ResponseOutputLimit):
    def __init__(self,request_id,input_sha256,response,output_limit):
        super().__init__(request_id,input_sha256,response,output_limit,role="student")


class AuthorOutputLimit(ResponseOutputLimit):
    def __init__(self,request_id,input_sha256,response,output_limit):
        super().__init__(request_id,input_sha256,response,output_limit,role="author",include_commentary=True)


class ScoutOutputLimit(ResponseOutputLimit):
    def __init__(self,request_id,input_sha256,response,output_limit):
        super().__init__(request_id,input_sha256,response,output_limit,role="scout",include_commentary=True)


class AuthorLengthRewriteLimit(LocalModelFailure,ProviderCompletionError):
    def __init__(self,message,origin=None):
        self.local_response_origin=origin
        super().__init__(message)


class ScoutLengthRewriteLimit(AuthorLengthRewriteLimit):
    pass


def _bind_local_failure(error,client,path,model,body_hash,fault,receipt):
    def artifact(member):
        body=member.read_bytes()
        return {"path":str(member.resolve()),"sha256":hashlib.sha256(body).hexdigest(),
                "size_bytes":len(body),"kind":"json"}
    error.local_response_origin={"version":"verified-local-model-response-v1","fault":fault,
        "request_id":path.name.replace("model-","model:",1),"model":model,"role":client.spec.role,
        "input_sha256":body_hash,"request":artifact(path/"request.json"),"receipt":artifact(receipt),
        "ledger":str(client.ledger.path.resolve())}
    return error


def length_rewrite_feedback(partial_text,*,visible_label="final-answer"):
    return {"role":"user","content":
        "Your previous response reached the output length limit and was incomplete. "
        "It was not accepted as an action or final answer. Produce one shorter complete JSON object "
        "for your next action or final answer, following the same schema and output limit. "
        "This is only length feedback, not correctness or evidence feedback.\n"
        "Previous incomplete visible "+visible_label+" text, quoted only as a diagnostic:\n"+
        json.dumps(partial_text,ensure_ascii=False)}


def _authenticated_output_limit(raw,model,output_limit,token_actual):
    if (raw.get("model")!=model or raw.get("status")!="incomplete" or raw.get("error") is not None
            or raw.get("incomplete_details")!={"reason":"max_output_tokens"}
            or token_actual.get("output_tokens")!=output_limit):
        return False
    output=raw.get("output")
    if not isinstance(output,list) or not output:
        return False
    for item in output:
        if not isinstance(item,dict) or item.get("type") not in ("message","reasoning"):
            return False
        if item["type"]=="reasoning":
            continue
        if (item.get("role")!="assistant" or item.get("refusal") is not None
                or item.get("phase") not in (None,"commentary","final_answer")
                or item.get("status") not in ("completed","incomplete")
                or not isinstance(item.get("content"),list) or any(
                    not isinstance(part,dict) or part.get("type")!="output_text"
                    or not isinstance(part.get("text"),str) or part.get("refusal") is not None
                    for part in item["content"])):
            return False
    return True


class ResponseHistoryMismatch(ValueError):
    def __init__(self,diagnostics):
        self.diagnostics=diagnostics
        self.retention_errors=[]
        super().__init__("saved Responses reasoning is not attached to its exact assistant context")


class RequestTimeoutDiagnostics(TypedDict):
    request_id: str
    model: str
    tag: str | None
    configured_timeout_seconds: float
    effective_timeout_seconds: float
    elapsed_seconds: float
    deadline_source: Literal["configured_request_timeout","remaining_work_deadline"]
    timeout_source: Literal["local_async_wait","sdk_api_timeout","worker_timeout"]
    worker_joined: bool
    worker_cancelled: bool
    usage_unsettled: bool
    remote_completion: Literal["unknown"]


class RequestRetentionError(TypedDict):
    stage: Literal["unknown_accounting","error_publication"]
    type: str
    detail: str


class OperationalRetryContext(TypedDict):
    request_id: str
    input_sha256: str
    continuation_allowed: bool
    retry_after_seconds: float


class ProviderRequestTimeout(LocalModelFailure,TimeoutError):
    def __init__(self,diagnostics:RequestTimeoutDiagnostics):
        self.diagnostics=diagnostics
        self.retention_errors:list[RequestRetentionError]=[]
        self.retry_context:OperationalRetryContext | None=None
        super().__init__("Responses request timed out; "+json.dumps(diagnostics,sort_keys=True))


class ProviderAPITimeout(LocalModelFailure,ProviderCompletionError):
    def __init__(self,diagnostics:RequestTimeoutDiagnostics):
        self.diagnostics=diagnostics
        self.retention_errors:list[RequestRetentionError]=[]
        self.retry_context:OperationalRetryContext | None=None
        super().__init__("Responses SDK/API timeout; "+json.dumps(diagnostics,sort_keys=True))


class ProviderTransientError(LocalModelFailure,ProviderCompletionError):
    def __init__(self,request_id,model,tag,error_type,status):
        self.request_context={"request_id":request_id,"model":model,"tag":tag,"error_type":error_type,"status":status}
        self.retention_errors:list[RequestRetentionError]=[]
        self.retry_context:OperationalRetryContext | None=None
        super().__init__("Transient provider transport failure; "+json.dumps(self.request_context,sort_keys=True))


class ProviderUnclassified422(ProviderTransientError):
    """Unclassified HTTP422, not evidence of a safety refusal."""


class ProviderPolicyRefusal(ProviderTransientError):
    """Structured provider safety/policy refusal; never a retry target."""


_PROVIDER_REFUSAL_CODES=frozenset({"content_filter","content_filtered","content_policy_violation",
    "safety_violation","safety_refusal","policy_violation","responsible_ai_policy_violation",
    "content_policy_error","model_refusal","refusal"})


def confirmed_provider_refusal(body):
    if not isinstance(body,dict):
        return False
    fields=body.get("error",body)
    codes={value.casefold() for key in ("code","type") if isinstance(fields,dict)
           and isinstance(value:=fields.get(key),str)}
    return bool(codes & _PROVIDER_REFUSAL_CODES)


def explicit_http400_policy_refusal(body):
    if not isinstance(body,dict):
        return False
    if "error" in body:
        if set(body)!={"error"}:
            return False
        fields=body["error"]
    else:
        fields=body
    if (not isinstance(fields,dict) or set(fields)-{"code","type","message","param"}
            or fields.get("param") is not None):
        return False
    code,kind,message=(fields.get(key) for key in ("code","type","message"))
    if any(value is not None and not isinstance(value,str) for value in (code,kind,message)):
        return False
    explicit="Invalid prompt: your prompt was flagged as potentially violating our usage policy."
    messages=(explicit,explicit+" Please try again with a different prompt: "
        "https://platform.openai.com/docs/guides/reasoning#advice-on-prompting")
    if message is not None and message not in messages:
        return False
    if confirmed_provider_refusal(fields):
        return (code is None or code in _PROVIDER_REFUSAL_CODES) and (
            kind is None or kind=="invalid_request_error" or kind in _PROVIDER_REFUSAL_CODES)
    return code=="invalid_request_body" and kind in (None,"invalid_request_error") and message in messages


class TeacherRetryPolicy(Contract):
    max_operational_retries: Annotated[int,Field(ge=0)] = 2
    backoff_seconds: Annotated[float,Field(ge=0)] = 0.25
    max_backoff_seconds: Annotated[float,Field(ge=0)] = 60.0

    @model_validator(mode="after")
    def bounded_backoff(self):
        if self.backoff_seconds>self.max_backoff_seconds:
            raise ValueError("configured teacher backoff exceeds its finite maximum")
        return self


def _temporary_rate_limit(error):
    body=getattr(error,"body",None)
    fields=body.get("error",body) if isinstance(body,dict) else {}
    codes={value.casefold() for key in ("code","type") if isinstance(fields,dict)
           and isinstance(value:=fields.get(key),str)}
    terminal={"insufficient_quota","quota_exceeded","billing_hard_limit_reached","billing_not_active",
              "billing_error","account_deactivated","invalid_api_key","authentication_error",
              "permission_denied","payment_required","organization_quota_exceeded"}
    if codes & terminal:
        return False,0.0
    response=getattr(error,"response",None)
    headers=response.headers if response is not None else {}
    raw_ms=headers.get("retry-after-ms")
    raw=headers.get("retry-after")
    if raw_ms is not None and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?",raw_ms.strip()):
        return False,0.0
    try:
        delay=retry_after_seconds(raw_ms)/1000 if raw_ms is not None else retry_after_seconds(raw) if raw is not None else 0.0
    except (ValueError,TypeError,OverflowError):
        return False,0.0
    return bool(raw_ms is not None or raw is not None or
                codes & {"rate_limit","rate_limit_error","rate_limit_exceeded","requests_per_minute","tokens_per_minute"}),delay


def planned_teacher_envelope(spec:TransportSpec,logical_requests:int,*,output_tokens=None,retry_policy=None):
    policy=retry_policy or TeacherRetryPolicy()
    output=spec.generation.max_completion_tokens if output_tokens is None else output_tokens
    if (spec.role!="nonstudent" or type(logical_requests) is not int or logical_requests<0
            or type(output) is not int or not 0<output<=spec.generation.max_completion_tokens):
        raise ValueError("prospective teacher envelope requires finite role-bound request/output counts")
    attempts=logical_requests*(1+policy.max_operational_retries)
    return {"model_requests":attempts,"nonstudent_requests":attempts,
            "retries":logical_requests*policy.max_operational_retries,
            "input_tokens":attempts*spec.input_token_limit,"output_tokens":attempts*output,
            "total_tokens":attempts*(spec.input_token_limit+output),
            "spend_microusd":attempts*spec.price.cost(spec.input_token_limit,output)}


def _note_provider_retention_error(primary:ProviderRequestTimeout | ProviderAPITimeout | ProviderTransientError,
                                  stage:Literal["unknown_accounting","error_publication"],error:Exception):
    detail=str(error)[:500]
    primary.retention_errors.append({"stage":stage,"type":type(error).__name__,"detail":detail})
    primary.add_note(f"{stage}: {type(error).__name__}: {detail}")


class ProviderContentFiltered(LocalModelFailure,ProviderCompletionError):
    """Explicit content-filter response whose reported usage has already been settled."""


def async_responses_backend(config):
    return AzureGenerationClient(config,asynchronous=True)


def native_input_counter(ledger,spec,advertised):
    if ledger.limits.model_accounting_policy=="pipeline-testing":
        return None
    counter=ResponsesInputBound(advertised,output_limit=spec.generation.max_completion_tokens)
    if counter.identity!=spec.token_counter_identity or counter.ceiling!=spec.input_token_limit:
        raise ValueError("native input bound does not match the catalog/context-reservation policy")
    return counter


class MeteredRoleRouter:
    """Exact nonstudent model routing under one ledger, with no default-model fallback."""

    transport_role="nonstudent"

    def __init__(self,ledger,specs,catalog,*,backend_factory=async_responses_backend,retry_policy=None):
        self.ledger=ledger
        self.specs={spec.generation.deployment:spec for spec in specs}
        if len(self.specs)!=len(specs) or not specs:
            raise ValueError("nonstudent routing needs explicit distinct model configurations")
        self.counters={}
        self.clients={}
        self.backend_factory=backend_factory
        self.retry_policy=retry_policy or TeacherRetryPolicy(max_operational_retries=0)
        self.closed=False
        for model,spec in self.specs.items():
            if spec.role!="nonstudent" or spec.input_bound_policy!=INPUT_POLICY:
                raise ValueError("nonstudent routing requires explicit qualified role/input-bound settings")
            validate_catalog_binding(spec,catalog)
            advertised=next(item for item in catalog["models"] if item["id"]==model)
            self.counters[model]=native_input_counter(ledger,spec,advertised)

    async def achat_json(self,model,messages,**kwargs):
        if self.closed or model not in self.specs:
            raise ValueError("nonstudent role requests an unbound model or closed router; no alias fallback")
        return await self.client_for(model).achat_json(model,messages,**kwargs)

    def client_for(self,model):
        if self.closed or model not in self.specs:
            raise ValueError("nonstudent role requests an unbound model or closed router; no alias fallback")
        if model not in self.clients:
            self.clients[model]=MeteredJSONClient(self.ledger,self.specs[model],session_id="nonstudent:"+model,
                                                 input_counter=self.counters[model],backend_factory=self.backend_factory,
                                                 retry_policy=self.retry_policy)
        return self.clients[model]

    def close(self):
        if not self.closed:
            errors=[]
            for client in self.clients.values():
                try:
                    client.close()
                except (ValueError,RuntimeError,OSError) as error:
                    errors.append(f"{type(error).__name__}: {error}")
            self.closed=True
            if errors:
                raise RuntimeError("nonstudent session cleanup failed: "+"; ".join(errors))

    async def aclose(self):
        if not self.closed:
            errors=[]
            for client in self.clients.values():
                try:
                    await client.aclose()
                except (ValueError,RuntimeError,OSError) as error:
                    errors.append(f"{type(error).__name__}: {error}")
            self.closed=True
            if errors:
                raise RuntimeError("nonstudent session cleanup failed: "+"; ".join(errors))


class ReceivedJSONError(ValueError):
    """A fully charged/persisted response with valid envelope but invalid role JSON."""
    def __init__(self,text,response,cause):
        self.text,self.response,self.cause=text,response,cause
        super().__init__(str(cause))


class MeteredJSONClient:
    def __init__(self,ledger,spec:TransportSpec,*,session_id,input_counter=None,backend_factory=async_responses_backend,
                 operation_id=None,retry_policy=None):
        spec=TransportSpec.model_validate_json(spec.model_dump_json())
        if isinstance(spec.price,CopilotReportedUsage) and ledger.limits.model_accounting_policy!="pipeline-testing":
            raise ValueError("reported-only model usage is pipeline-testing-only; enforced admission requires a tariff")
        if spec.model_timing_policy is not None and ledger.limits.model_accounting_policy!="pipeline-testing":
            raise ValueError("native SDK-only timing requires explicit pipeline-testing mode")
        self.ledger,self.spec,self.session_id=ledger,spec,session_id
        self.input_counter=input_counter
        self._bound_counter=input_counter
        self.operation_id=operation_id
        self.retry_policy=retry_policy or TeacherRetryPolicy(max_operational_retries=0)
        if self.retry_policy.max_operational_retries and (spec.role!="nonstudent" or operation_id is not None):
            raise ValueError("operational retries require a nonstudent role with fresh per-attempt operation identities")
        self.last_response=None
        if ledger.limits.model_accounting_policy!="pipeline-testing" and (
                input_counter is None or spec.input_bound_policy==INPUT_POLICY
                and getattr(input_counter,"identity",None)!=spec.token_counter_identity):
            raise ValueError("qualified input-bound implementation identity differs from the frozen transport")
        self.closed=False
        self._lock=asyncio.Lock()
        self.history={}
        self._request_error:ProviderRequestTimeout | ProviderAPITimeout | ProviderTransientError | None=None
        self.directory=ledger.path.parent/"transport"/json_digest(session_id)
        self.directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        ledger.session_opening(session_id,"responses:"+spec.role)
        try:
            self.backend=backend_factory(spec.generation)
        except (OSError,ValueError,RuntimeError) as error:
            ledger.unknown("session-open:"+session_id,{"error":type(error).__name__})
            raise
        self._bound_backend=self.backend
        self._bound_client=self.backend.client
        self._send=self._bound_client.responses.create
        try:
            self._check_backend()
        except ValueError:
            ledger.session_opened(session_id)
            self.close()
            raise
        try:
            ledger.session_opened(session_id)
        except BaseException:
            self.close()
            raise

    def _check_backend(self):
        gateway=self.spec.generation.gateway
        if (self.backend is not self._bound_backend or self.backend.client is not self._bound_client
                or self.backend.config!=self.spec.generation or self._bound_client.max_retries!=0
                or gateway is None or str(self._bound_client.base_url).rstrip("/")!=gateway.base_url):
            raise ValueError("Responses backend changed effective model/endpoint/client ownership or enabled hidden retries")
        if self.input_counter is not self._bound_counter or (
            self.ledger.limits.model_accounting_policy!="pipeline-testing" and self.spec.input_bound_policy==INPUT_POLICY and
            self.input_counter.identity!=self.spec.token_counter_identity
        ):
            raise ValueError("Responses input-bound implementation or ceiling changed after binding")

    @property
    def transport_fingerprint(self):
        return fingerprint(self.spec)

    @property
    def transport_role(self):
        return self.spec.role

    def remember_response(self,messages,history):
        self.history[json_digest(messages)]=deepcopy(history)

    def _inputs(self,messages):
        inputs=[]
        for index,message in enumerate(messages):
            previous=self.history.get(json_digest(messages[:index]))
            if message.get("role")=="assistant" and previous is not None:
                if (self.spec.initial_context_policy is not None
                        and previous.get("initial_context_policy")!=self.spec.initial_context_policy):
                    raise ValueError("cannot add benchmark purpose to opaque pre-policy assistant history")
                try:
                    matches=(message["content"]==previous["text"] if "text" in previous else
                             json.loads(message["content"])==previous["value"])
                except (ValueError,TypeError):
                    matches=False
                if not matches:
                    output=previous.get("output",previous.get("input_sequence",[]))
                    raise ResponseHistoryMismatch({
                        "model":self.spec.generation.deployment[:160],"assistant_index":index,
                        "prefix_sha256":json_digest(messages[:index]),
                        "assistant_content_sha256":json_digest(message.get("content")),
                        "saved_native_value_sha256":json_digest(previous.get("value",previous.get("text"))),
                        "saved_received_value_sha256":json_digest(previous.get("received_value",previous.get("value",previous.get("text")))),
                        "native_projection":previous.get("native_projection"),
                        "response_item_count":len(output),
                        "response_item_identity_sha256":[json_digest({key:item.get(key) for key in ("type","id","phase")})
                                                         for item in output[:32]],
                        "response_identity_list_truncated":len(output)>32})
                inputs.extend(deepcopy(previous["input_sequence"] if "input_sequence" in previous else
                                       replay_output(previous["output"],preserve_message_phase=True)))
            elif set(message)=={"role","content"} and isinstance(message["content"],str):
                if message["role"]=="assistant" and self.spec.initial_context_policy is not None:
                    raise ValueError("cannot add benchmark purpose to unbound assistant history")
                inputs.append(dict(message))
            else:
                raise ValueError("v2 JSON roles require exact plain-message context, not fabricated tool calls")
        if self.spec.initial_context_policy==BENCHMARK_PURPOSE_POLICY:
            if not inputs or inputs[0].get("role")!="system" or not isinstance(inputs[0].get("content"),str):
                raise ValueError("future teacher purpose requires its initial plain system context")
            if BENCHMARK_PURPOSE not in inputs[0]["content"].splitlines():
                inputs[0]["content"]+="\n"+BENCHMARK_PURPOSE
        return inputs

    async def achat_json(self,model,messages,**kwargs):
        previous=None
        expected_body=None
        last_error=None
        enabled=self.spec.provider_422_policy==PROVIDER_422_POLICY
        maximum=max(self.retry_policy.max_operational_retries,int(enabled))
        original_deadline=asyncio.get_running_loop().time()+min(
            self.spec.generation.timeout_seconds,self.ledger.remaining_seconds)
        request_deadline=None
        retried_422=False
        for attempt in range(maximum+1):
            try:
                return await self._achat_once(model,messages,attempt,previous,expected_body,
                    retry_422_available=enabled and not retried_422 and attempt<maximum,
                    request_deadline=request_deadline,**kwargs)
            except (ProviderRequestTimeout,ProviderAPITimeout,ProviderTransientError) as error:
                retry=getattr(error,"retry_context",None)
                if error.retention_errors or retry is None or not retry["continuation_allowed"]:
                    raise
                if isinstance(error,ProviderUnclassified422):
                    if asyncio.get_running_loop().time()>=original_deadline:
                        raise
                    if self.spec.role=="student":
                        admission=kwargs.get("provider_422_retry_admission")
                        if not callable(admission):
                            raise ValueError("student HTTP422 retry requires original trial turn/deadline admission") from error
                        admission(retry)
                    retried_422=True
                    request_deadline=original_deadline
                previous=retry["request_id"]
                expected_body=retry["input_sha256"]
                last_error=error
                delay=max(self.retry_policy.backoff_seconds,retry["retry_after_seconds"])
                if delay:
                    if request_deadline is not None and asyncio.get_running_loop().time()+delay>=request_deadline:
                        raise
                    if delay>self.retry_policy.max_backoff_seconds or self.ledger.remaining_seconds<=delay:
                        raise RuntimeError("finite teacher retry backoff exceeds remaining work time") from error
                    await asyncio.sleep(delay)
            except ResourceExhausted as error:
                if last_error is not None:
                    raise error from last_error
                raise
        raise RuntimeError("finite teacher retry schedule ended without a retained outcome")

    async def _achat_once(self,model,messages,attempt,retry_of,expected_body,*,
                         retry_422_available=False,request_deadline=None,**kwargs):
        allowed={"max_tokens","temperature","reasoning_effort","use_cache","retries","tag","required","transport_fingerprint",
                 "capture_invalid_json","capture_output_limit","capture_author_output_limit","capture_scout_output_limit",
                 "length_rewrite_of","provider_422_retry_admission"}
        if set(kwargs)-allowed or kwargs.get("use_cache",False) or kwargs.get("retries",0)!=0:
            raise ValueError("no response cache or hidden JSON/transport retries are allowed")
        capture=kwargs.get("capture_invalid_json",False)
        if type(capture) is not bool or capture and self.spec.role!="nonstudent":
            raise ValueError("received JSON repair capture is an explicit nonstudent-only capability")
        capture_limit=kwargs.get("capture_output_limit",False)
        capture_author=kwargs.get("capture_author_output_limit",False)
        capture_scout=kwargs.get("capture_scout_output_limit",False)
        rewrite_of=kwargs.get("length_rewrite_of")
        if (any(type(value) is not bool for value in (capture_limit,capture_author,capture_scout))
                or sum((capture_limit,capture_author,capture_scout))>1
                or capture_limit and self.spec.role!="student"
                or capture_author and (self.spec.role!="nonstudent" or not isinstance(kwargs.get("tag"),str)
                                      or not kwargs["tag"].startswith("explore:"))
                or capture_scout and (self.spec.role!="nonstudent" or not isinstance(kwargs.get("tag"),str)
                                     or not kwargs["tag"].startswith("scout:"))
                or rewrite_of is not None and (not (capture_limit or capture_author or capture_scout)
                                              or not isinstance(rewrite_of,str) or not rewrite_of)):
            raise ValueError("output-limit capture and rewrite lineage require their explicit bound role")
        if model!=self.spec.generation.deployment or self.closed or self.backend is not self._bound_backend:
            raise ValueError("Responses model/session binding changed")
        self._check_backend()
        if kwargs.get("transport_fingerprint",self.transport_fingerprint)!=self.transport_fingerprint:
            raise ValueError("request belongs to a different effective transport configuration")
        if kwargs.get("reasoning_effort",self.spec.generation.reasoning_effort)!=self.spec.generation.reasoning_effort:
            raise ValueError("requested reasoning differs from the frozen effective provider setting")
        output_limit=kwargs.get("max_tokens",self.spec.generation.max_completion_tokens)
        if type(output_limit) is not int or not 0<output_limit<=self.spec.generation.max_completion_tokens:
            raise ValueError("requested output bound exceeds the reviewed effective output setting")
        testing=self.ledger.limits.model_accounting_policy=="pipeline-testing"
        async with self._lock:
            if self._request_error is not None:
                raise self._request_error
            try:
                inputs=self._inputs(messages)
            except ResponseHistoryMismatch as error:
                tag=kwargs.get("tag")
                error.diagnostics["tag"]=tag[:160] if isinstance(tag,str) else None
                identity=self.ledger.next_id("history-mismatch")
                try:
                    publish(self.ledger,self.directory/(identity.replace(":","-")+".json"),error.diagnostics)
                except (OSError,ValueError,RuntimeError,sqlite3.Error) as secondary:
                    error.retention_errors.append({"stage":"history_mismatch_publication",
                                                   "type":type(secondary).__name__,"detail":str(secondary)[:500]})
                    error.add_note("history mismatch diagnostics publication failed: "+type(secondary).__name__)
                raise
            body={"model":model,"input":inputs,"tools":[],"max_output_tokens":output_limit,"store":False,
                  "include":["reasoning.encrypted_content"],"parallel_tool_calls":False}
            self.last_request_inputs=inputs
            if self.spec.generation.reasoning_effort is not None:
                body["reasoning"]={"effort":self.spec.generation.reasoning_effort}
            if self.spec.nonstudent_output_policy==NATIVE_JSON_POLICY:
                body["text"]={"format":{"type":"json_object"}}
            body_hash=json_digest(body)
            if expected_body is not None and body_hash!=expected_body:
                raise ValueError("operational retry changed the exact original request body")
            input_bound=None
            # Unreserved diagnostic slots allow later provider-usage settlement; zero is not a usage estimate.
            token_bounds={"input_tokens":0,"output_tokens":0,"total_tokens":0,"spend_microusd":0}
            if not testing:
                input_bound=self.input_counter(body)
                if type(input_bound) is not int or not 0<input_bound<=self.spec.input_token_limit:
                    raise ValueError("request does not fit its explicitly qualified input-token bound")
                token_bounds={"input_tokens":input_bound,"output_tokens":output_limit,
                    "total_tokens":input_bound+output_limit,"spend_microusd":self.spec.price.cost(input_bound,output_limit)}
            request_id=self.operation_id or self.ledger.next_id("model")
            counted={"model_requests":1,self.spec.role+"_requests":1,"retries":int(attempt>0)}
            bounds={**counted,**token_bounds}
            self.ledger.reserve(request_id,"model:"+self.spec.role,bounds)
            path=self.directory/request_id.replace(":","-")
            path.mkdir(mode=0o700)
            request={"body":body,"spec":self.spec.model_dump(mode="json"),"tag":kwargs.get("tag"),
                     "requested_temperature":kwargs.get("temperature"),"effective_temperature":"omitted",
                     "input_token_bound":input_bound,"automatic_retries":0}
            if testing:
                request["model_accounting_policy"]="pipeline-testing"
                request["local_input_accounting"]={"policy":"disabled-pipeline-testing",
                    "input_tokens":"not_locally_counted","token_and_cost_reservations":"not_applied",
                    "actual_usage":"provider_report_only"}
            if self.retry_policy.max_operational_retries or self.spec.provider_422_policy is not None:
                request["operational_retry"]={"attempt":attempt,"retry_of":retry_of,"input_sha256":body_hash,
                    "maximum_retries":max(self.retry_policy.max_operational_retries,int(self.spec.provider_422_policy is not None))}
            if self.spec.provider_422_policy is not None:
                request["provider_422_policy"]=self.spec.provider_422_policy
            if self.spec.provider_400_refusal_policy is not None:
                request["provider_400_refusal_policy"]=self.spec.provider_400_refusal_policy
            if self.spec.initial_context_policy is not None:
                request["initial_context_policy"]=self.spec.initial_context_policy
            if capture:
                request["capture_invalid_json"]=True
            if capture_limit:
                request["student_length_rewrite_policy"]=STUDENT_LENGTH_REWRITE_POLICY
                request["length_rewrite_of"]=rewrite_of
            if capture_author:
                request["author_length_rewrite_policy"]=AUTHOR_LENGTH_REWRITE_POLICY
                request["length_rewrite_of"]=rewrite_of
            if capture_scout:
                request["scout_length_rewrite_policy"]=SCOUT_LENGTH_REWRITE_POLICY
                request["length_rewrite_of"]=rewrite_of
            if not testing and self.spec.input_bound_policy==INPUT_POLICY:
                request["input_diagnostics"]=self.input_counter.diagnostics(body)
            try:
                publish(self.ledger,path/"request.json",request)
            except BaseException:
                self.ledger.settle(request_id,{key:0 for key in bounds},failed=True,detail={"dispatched":False})
                raise
            remaining=self.ledger.remaining_seconds
            original_request_remaining=(request_deadline-asyncio.get_running_loop().time()
                                        if request_deadline is not None else None)
            timeout=min(self.spec.generation.timeout_seconds,remaining)
            if original_request_remaining is not None:
                timeout=min(timeout,original_request_remaining)
            if timeout<=0:
                self.ledger.settle(request_id,{key:0 for key in bounds},failed=True,detail={"dispatched":False})
                raise RuntimeError("no total run time remains for a Responses request")
            asynchronous=inspect.iscoroutinefunction(self._send)
            native_timing=self.spec.model_timing_policy==NATIVE_MODEL_TIMING_POLICY
            started=asyncio.get_running_loop().time()
            work=self._send(**body,timeout=timeout) if asynchronous else asyncio.to_thread(self._send,**body,timeout=timeout)
            worker=asyncio.create_task(work)
            cancelled=None
            try:
                try:
                    wait_limit=(min(remaining,original_request_remaining) if original_request_remaining is not None
                                else remaining) if native_timing else timeout
                    response=await asyncio.wait_for(worker,wait_limit) if asynchronous else await asyncio.shield(worker)
                except asyncio.CancelledError as stop:
                    cancelled=stop
                    while not worker.done():
                        try:
                            await asyncio.shield(worker)
                        except asyncio.CancelledError:
                            continue
                        except Exception:
                            break
                    response=worker.result()
            except BaseException as error:
                from openai import APIConnectionError,APIError,APITimeoutError

                diagnostic:RequestTimeoutDiagnostics | None=None
                typed_timeout:ProviderRequestTimeout | ProviderAPITimeout | None=None
                if (cancelled is None and isinstance(error,(TimeoutError,APITimeoutError))
                        and (not native_timing or isinstance(error,APITimeoutError) or worker.cancelled())):
                    tag=kwargs.get("tag")
                    global_deadline=(native_timing and request_deadline is None and (not isinstance(error,APITimeoutError)
                                                       or remaining<=self.spec.generation.timeout_seconds))
                    diagnostic={"request_id":request_id[:96],"model":model[:160],
                        "tag":tag[:160] if isinstance(tag,str) else None,
                        "configured_timeout_seconds":self.spec.generation.timeout_seconds,
                        "effective_timeout_seconds":wait_limit if native_timing and not isinstance(error,APITimeoutError) else timeout,
                        "elapsed_seconds":round(asyncio.get_running_loop().time()-started,6),
                        "deadline_source":"remaining_work_deadline" if global_deadline else
                                          "configured_request_timeout" if self.spec.generation.timeout_seconds<=remaining
                                          else "remaining_work_deadline",
                        "timeout_source":"sdk_api_timeout" if isinstance(error,APITimeoutError) else
                                         "local_async_wait" if asynchronous and worker.cancelled() else "worker_timeout",
                        "worker_joined":worker.done(),"worker_cancelled":worker.cancelled(),
                        "usage_unsettled":True,"remote_completion":"unknown"}
                    typed_timeout=(ProviderAPITimeout(diagnostic) if isinstance(error,APITimeoutError)
                                   else ProviderRequestTimeout(diagnostic))
                operational:ProviderRequestTimeout | ProviderAPITimeout | ProviderTransientError | None=typed_timeout
                status=getattr(error,"status_code",None)
                http422=(isinstance(error,APIError) and status==422 and self.spec.provider_422_policy==PROVIDER_422_POLICY)
                http400_refusal=(isinstance(error,APIError) and type(status) is int and status==400
                    and self.spec.provider_400_refusal_policy==PROVIDER_400_REFUSAL_POLICY
                    and explicit_http400_policy_refusal(error.body))
                refusal=http400_refusal or http422 and confirmed_provider_refusal(error.body)
                if (http422 or http400_refusal) and cancelled is None:
                    cls=ProviderPolicyRefusal if refusal else ProviderUnclassified422
                    operational=cls(request_id[:96],model[:160],kwargs.get("tag"),type(error).__name__,status)
                temporary_rate,minimum_delay=(_temporary_rate_limit(error) if status==429 else (False,0.0))
                if operational is None and cancelled is None and (
                    isinstance(error,APIConnectionError) or isinstance(error,APIError) and type(status) is int and
                    (500<=status<=599 or status==429 and temporary_rate)
                ):
                    tag=kwargs.get("tag")
                    operational=ProviderTransientError(request_id[:96],model[:160],
                        tag[:160] if isinstance(tag,str) else None,type(error).__name__,status)
                    if status==429:
                        operational.request_context["retry_after_seconds"]=minimum_delay
                continuation=(operational is not None and not refusal and worker.done()
                              and (retry_422_available if http422 else
                                   self.spec.role=="nonstudent" and attempt<self.retry_policy.max_operational_retries)
                              and minimum_delay<=self.retry_policy.max_backoff_seconds
                              and minimum_delay<self.ledger.remaining_seconds
                              and (request_deadline is None or asyncio.get_running_loop().time()<request_deadline))
                if isinstance(operational,ProviderTransientError) and status==429 and not continuation:
                    operational.request_context["retry_stopped"]="attempt, server-delay, workflow or configured retry bound"
                if operational is not None:
                    operational.retry_context={"request_id":request_id,"input_sha256":body_hash,
                                               "continuation_allowed":continuation,"retry_after_seconds":minimum_delay}
                detail:dict[str,object]={"error":type(error).__name__,"worker_joined":worker.done()}
                retained:dict[str,object]={"type":type(operational).__name__ if operational is not None else type(error).__name__,
                                          "status":getattr(error,"status_code",None),"automatic_retry":False}
                if testing:
                    retained.update(usage_status="unavailable",local_input_accounting_applied=False)
                    detail.update(usage_status="unavailable",local_input_accounting_applied=False)
                    if isinstance(error,APIError):
                        retained["provider_error"]={"code":error.code,"type":error.type,"param":error.param,
                                                    "message":error.message}
                if diagnostic is not None:
                    detail["timeout"]=diagnostic
                    retained.update(cause_type=type(error).__name__,timeout=diagnostic)
                if operational is not None:
                    detail["provider_transient"]=not refusal
                    if http422:
                        detail.update(provider_422_policy=PROVIDER_422_POLICY,provider_422_unclassified=not refusal)
                        retained.update(provider_422_policy=PROVIDER_422_POLICY,provider_error_body=error.body,
                            classification="refused" if refusal else "provider_error_422",
                            cause_type=type(error).__name__)
                    if http400_refusal:
                        body_sha256=json_digest(error.body)
                        detail.update(provider_400_refusal_policy=PROVIDER_400_REFUSAL_POLICY,
                            provider_error_body_sha256=body_sha256)
                        retained.update(provider_400_refusal_policy=PROVIDER_400_REFUSAL_POLICY,
                            provider_error_body=error.body,provider_error_body_sha256=body_sha256,
                            classification="refused",cause_type=type(error).__name__)
                    detail["operational_retry"]=operational.retry_context
                    retained["operational_retry"]=operational.retry_context
                    try:
                        if continuation:
                            self.ledger.unknown(request_id,detail,known=counted,allow_provider_continuation=True)
                        else:
                            self.ledger.unknown(request_id,detail,known=counted)
                    except (OSError,ValueError,RuntimeError,sqlite3.Error) as secondary:
                        _note_provider_retention_error(operational,"unknown_accounting",secondary)
                    if operational.retention_errors:
                        retained["retention_errors"]=operational.retention_errors
                    try:
                        publish(self.ledger,path/"error.json",retained)
                    except (OSError,ValueError,RuntimeError,sqlite3.Error) as secondary:
                        _note_provider_retention_error(operational,"error_publication",secondary)
                    if operational.retention_errors:
                        self._request_error=operational
                    elif diagnostic is None or diagnostic["deadline_source"]=="configured_request_timeout":
                        _bind_local_failure(operational,self,path,model,body_hash,
                            "refused" if refusal else "provider_error_422" if http422 else
                            "request_timeout" if diagnostic is not None else "transient",path/"error.json")
                    raise operational from error
                self.ledger.unknown(request_id,detail,known=counted)
                publish(self.ledger,path/"error.json",retained)
                if cancelled is not None:
                    raise ProviderRequestCancelled(
                        f"Responses cancelled; worker joined; worker failed: {type(error).__name__}; "+
                        ("usage unavailable; local token/cost reservations not applied." if testing else "usage remains reserved.")
                    ) from error
                if isinstance(error,APIError):
                    raise ProviderCompletionError(
                        f"Responses completion failed: {type(error).__name__}; status={getattr(error,'status_code',None)}; "+
                        (f"provider detail={error.message}; usage unavailable." if testing else "usage remains reserved.")
                    ) from error
                raise
            raw=response.model_dump(mode="json")
            self.last_response=raw
            diagnostics=[]
            token_actual={}
            usage=raw.get("usage")
            try:
                if not isinstance(usage,dict):
                    raise ValueError("received Responses usage is missing")
                inputs_used,outputs_used=usage.get("input_tokens"),usage.get("output_tokens")
                details=usage.get("input_tokens_details") or {}
                if not isinstance(details,dict):
                    raise ValueError("received Responses cached-input usage is invalid")
                cached=details.get("cached_tokens",0)
                if any(type(value) is not int or value<0 for value in (inputs_used,outputs_used,cached)) or cached>inputs_used:
                    raise ValueError("received Responses usage is invalid")
                if usage.get("total_tokens",inputs_used+outputs_used)!=inputs_used+outputs_used:
                    raise ValueError("Responses input/output usage does not reconcile")
            except ValueError as error:
                if not testing:
                    self.ledger.unknown(request_id,{"error":str(error)},known=counted)
                    publish(self.ledger,path/"response.json",raw)
                    raise
                diagnostics.append({"metric":"tokens","status":"unavailable","detail":str(error)})
            else:
                token_actual={"input_tokens":inputs_used,"output_tokens":outputs_used,"total_tokens":inputs_used+outputs_used}
            spend=None
            price_detail={"policy":self.spec.price.version if isinstance(self.spec.price,(CopilotCreditTariff,CopilotReportedUsage))
                          else "explicit-flat-token-price","status":"unavailable","cash_invoice_measured":False}
            if token_actual and isinstance(self.spec.price,(CopilotCreditTariff,CopilotReportedUsage)):
                try:
                    spend=self.spec.price.reported_cost(raw)
                except ValueError as error:
                    if not testing:
                        self.ledger.unknown(request_id,{"error":str(error),"copilot_usage":raw.get("copilot_usage")},
                                            known={**counted,**token_actual})
                        publish(self.ledger,path/"response.json",raw)
                        raise
                    diagnostics.append({"metric":"cost","status":"unavailable","detail":str(error)})
                else:
                    price_detail={"policy":self.spec.price.version,"copilot_usage":raw["copilot_usage"],
                                  "credit_equivalent_microusd":spend,"cash_invoice_measured":False}
            elif token_actual:
                spend=self.spec.price.cost(inputs_used,outputs_used,cached=cached)
                price_detail={"policy":"explicit-flat-token-price","cash_invoice_measured":False}
            else:
                diagnostics.append({"metric":"cost","status":"unavailable","detail":"no valid token usage for cost reconciliation"})
            actual={**counted,**token_actual,**({"spend_microusd":spend} if spend is not None else {})}
            price_mismatch=spend is not None and isinstance(self.spec.price,CopilotCreditTariff) and spend>self.spec.price.cost(
                inputs_used,outputs_used,cached=cached
            )
            accounting_detail=({"model_accounting_policy":"pipeline-testing","telemetry_diagnostics":diagnostics,
                                "unavailable_metrics_are_NOT_zero_usage":True,
                                "token_and_cost_reservations":"not_applied"} if testing else {})
            try:
                self.ledger.settle(request_id,actual,detail={"requested_model":model,"reported_model":raw.get("model"),
                                                           "usage":usage,"price_accounting":price_detail,"cancelled":cancelled is not None,
                                                           "tariff_envelope_mismatch":price_mismatch,**accounting_detail},
                                   failed=price_mismatch and not testing,block=price_mismatch and not testing)
            finally:
                publish(self.ledger,path/"response.json",raw)
            if cancelled is not None:
                raise ProviderRequestCancelled("Responses cancelled; worker joined; usage and raw response retained.") from cancelled
            if price_mismatch and not testing:
                raise ProviderCompletionError("reported Copilot charge exceeds the official tariff envelope for reported tokens; actual charge retained and run blocked")
            if testing and token_actual and outputs_used>output_limit:
                raise ProviderCompletionError("reported output tokens exceed the exact effective model output cap")
            if raw.get("model")!=model:
                raise ValueError("gateway reported a different model; no silent alias or substitution is accepted")
            failure=raw.get("error")
            incomplete=raw.get("incomplete_details")
            if (isinstance(failure,dict) and failure.get("code") in ("content_filter","content_filtered")
                    or isinstance(incomplete,dict) and incomplete.get("reason")=="content_filter"):
                raise _bind_local_failure(ProviderContentFiltered(
                    "explicit provider content filter; usage and raw response retained"),
                    self,path,model,body_hash,"content_filter",path/"response.json")
            if capture_limit and _authenticated_output_limit(raw,model,output_limit,token_actual):
                raise StudentOutputLimit(request_id,body_hash,raw,output_limit)
            if capture_author and _authenticated_output_limit(raw,model,output_limit,token_actual):
                raise _bind_local_failure(AuthorOutputLimit(request_id,body_hash,raw,output_limit),
                    self,path,model,body_hash,"output_limit",path/"response.json")
            if capture_scout and _authenticated_output_limit(raw,model,output_limit,token_actual):
                raise _bind_local_failure(ScoutOutputLimit(request_id,body_hash,raw,output_limit),
                    self,path,model,body_hash,"output_limit",path/"response.json")
            if testing and self.spec.role=="nonstudent" and _authenticated_output_limit(raw,model,output_limit,token_actual):
                raise _bind_local_failure(ResponseOutputLimit(request_id,body_hash,raw,output_limit,role="nonstudent"),
                    self,path,model,body_hash,"output_limit",path/"response.json")
            text=_response_text(raw)
            framing=None
            try:
                if self.spec.student_output_policy==STUDENT_FRAMING_POLICY:
                    value,framing=native_student_json(text)
                else:
                    value=json.loads(text,object_pairs_hook=_unique_json,
                                     parse_constant=lambda text:(_ for _ in ()).throw(ValueError("nonfinite model JSON: "+text)))
                if not isinstance(value,dict) or set(kwargs.get("required",()))-value.keys():
                    raise ValueError("model JSON is not the required role object")
            except ValueError as error:
                if self.spec.student_output_policy==STUDENT_FRAMING_POLICY:
                    publish(self.ledger,path/"student-framing.json",{"status":"rejected","policy":STUDENT_FRAMING_POLICY,
                        "received_text_sha256":hashlib.sha256(text.encode()).hexdigest(),
                        "error_type":type(error).__name__,"detail":str(error),**(framing or {})})
                if capture:
                    self.remember_response(messages,{"text":text,"output":raw["output"],
                        **({"initial_context_policy":self.spec.initial_context_policy}
                           if self.spec.initial_context_policy is not None else {})})
                    raise ReceivedJSONError(text,raw,error) from error
                raise
            history={"value":value,"output":raw["output"]}
            if self.spec.initial_context_policy is not None:
                history["initial_context_policy"]=self.spec.initial_context_policy
            if framing is not None:
                publish(self.ledger,path/"student-framing.json",{"status":"accepted",**framing})
                history["student_framing"]=framing
            self.remember_response(messages,history)
            return value

    def close(self):
        if not self.closed:
            if self._lock.locked():
                raise RuntimeError("cannot close a Responses session before its worker is joined")
            if inspect.iscoroutinefunction(self._bound_backend.close):
                raise RuntimeError("the async Responses session must be awaited with aclose")
            self.ledger.start_cleanup(self.session_id)
            try:
                closing=self._bound_backend.close()
                if inspect.isawaitable(closing):
                    closing.close()
                    raise RuntimeError("the async Responses backend requires awaited aclose")
            except (OSError,RuntimeError) as error:
                self.ledger.session_closed(self.session_id,error=type(error).__name__)
                raise
            else:
                self.closed=True
                self.ledger.session_closed(self.session_id)

    async def aclose(self):
        if not self.closed:
            if self._lock.locked():
                raise RuntimeError("cannot close a Responses session before its worker is joined")
            self.ledger.start_cleanup(self.session_id)
            try:
                closing=self._bound_backend.close()
                if inspect.isawaitable(closing):
                    await closing
            except (OSError,RuntimeError) as error:
                self.ledger.session_closed(self.session_id,error=type(error).__name__)
                raise
            else:
                self.closed=True
                self.ledger.session_closed(self.session_id)
