# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Owned raw telemetry only: no finished question, answer key or TaskDraft."""

import json
from pathlib import Path

import duckdb

from secgym.qagen.agentic.snapshot.graph import build_graph
from secgym.qagen.agentic.snapshot.ledger import file_sha256
from secgym.qagen.agentic.snapshot.serving import ServingPolicy, export_public_view

PARENT_HASH = "a"*64
ALERT_ID = "11111111-1111-4111-8111-111111111111"
SPEC_KEYS = (
    ("SPAWNED", "DeviceProcessEvents"), ("IMAGE", "DeviceProcessEvents"),
    ("ON_HOST", "DeviceProcessEvents"), ("RAN_AS", "DeviceProcessEvents"),
    ("FILE", "DeviceFileEvents"), ("CONNECTED", "DeviceNetworkEvents"),
    ("ALERT_ENTITY", "SecurityAlert"), ("INCIDENT_ALERT", "SecurityIncident"),
)

PROCESS_FIELDS = {
    "Timestamp":"TIMESTAMPTZ", "DeviceName":"VARCHAR", "DeviceId":"VARCHAR", "ActionType":"VARCHAR",
    "InitiatingProcessId":"BIGINT", "InitiatingProcessCreationTime":"TIMESTAMPTZ",
    "InitiatingProcessFileName":"VARCHAR", "InitiatingProcessCommandLine":"VARCHAR",
    "InitiatingProcessAccountName":"VARCHAR", "InitiatingProcessAccountSid":"VARCHAR",
    "InitiatingProcessAccountUpn":"VARCHAR", "InitiatingProcessAccountObjectId":"VARCHAR",
    "InitiatingProcessSHA1":"VARCHAR", "InitiatingProcessSHA256":"VARCHAR", "SHA1":"VARCHAR", "SHA256":"VARCHAR",
}
SCHEMAS = {
    table: dict(PROCESS_FIELDS) for table in (
        "DeviceProcessEvents", "DeviceNetworkEvents", "DeviceFileEvents", "DeviceRegistryEvents",
        "DeviceEvents", "DeviceImageLoadEvents",
    )
}
SCHEMAS["DeviceProcessEvents"].update({
    "ProcessId":"BIGINT", "ProcessCreationTime":"TIMESTAMPTZ", "FileName":"VARCHAR", "FolderPath":"VARCHAR",
    "ProcessCommandLine":"VARCHAR", "AccountName":"VARCHAR", "AccountSid":"VARCHAR", "AccountUpn":"VARCHAR",
    "AccountObjectId":"VARCHAR", "Classification":"VARCHAR",
})
SCHEMAS["DeviceFileEvents"].update({"FileName":"VARCHAR", "FolderPath":"VARCHAR", "ActionType":"VARCHAR"})
SCHEMAS["DeviceNetworkEvents"].update({"RemoteIP":"VARCHAR", "RemotePort":"BIGINT", "RemoteUrl":"VARCHAR", "ActionType":"VARCHAR"})
SCHEMAS.update({
    "DeviceInfo":{"DeviceName":"VARCHAR", "DeviceId":"VARCHAR", "AadDeviceId":"VARCHAR"},
    "DeviceLogonEvents":{"Timestamp":"TIMESTAMPTZ", "DeviceName":"VARCHAR", "DeviceId":"VARCHAR",
                         "AccountName":"VARCHAR", "AccountSid":"VARCHAR"},
    "SecurityIncident":{
        "TimeGenerated":"TIMESTAMPTZ", "IncidentNumber":"INTEGER", "Title":"VARCHAR", "Severity":"VARCHAR",
        "FirstActivityTime":"TIMESTAMPTZ", "LastActivityTime":"TIMESTAMPTZ", "CreatedTime":"TIMESTAMPTZ",
        "AlertIds":"VARCHAR", "Classification":"VARCHAR",
    },
    "SecurityAlert":{
        "TimeGenerated":"TIMESTAMPTZ", "SystemAlertId":"VARCHAR", "VendorOriginalId":"VARCHAR", "AlertName":"VARCHAR",
        "ProviderName":"VARCHAR", "ProductName":"VARCHAR", "AlertSeverity":"VARCHAR", "StartTime":"TIMESTAMPTZ",
        "EndTime":"TIMESTAMPTZ", "Tactics":"VARCHAR", "Techniques":"VARCHAR", "CompromisedEntity":"VARCHAR",
        "Description":"VARCHAR", "Entities":"VARCHAR", "AlertLink":"VARCHAR",
    },
    "AlertEvidence":{"AlertId":"VARCHAR", "EntityType":"VARCHAR", "DeviceName":"VARCHAR", "AdditionalFields":"VARCHAR",
                     "AccountName":"VARCHAR", "AccountSid":"VARCHAR", "AccountUpn":"VARCHAR",
                     "AccountObjectId":"VARCHAR", "SHA1":"VARCHAR", "SHA256":"VARCHAR"},
    "SigninLogs":{"TimeGenerated":"TIMESTAMPTZ", "CreatedDateTime":"TIMESTAMPTZ", "AppId":"VARCHAR",
                  "AppDisplayName":"VARCHAR", "UserPrincipalName":"VARCHAR", "UserId":"VARCHAR", "UserDisplayName":"VARCHAR"},
    "AADNonInteractiveUserSignInLogs":{"TimeGenerated":"TIMESTAMPTZ", "CreatedDateTime":"TIMESTAMPTZ", "AppId":"VARCHAR",
                                      "AppDisplayName":"VARCHAR", "UserPrincipalName":"VARCHAR", "UserId":"VARCHAR",
                                      "UserDisplayName":"VARCHAR"},
    "AADServicePrincipalSignInLogs":{"TimeGenerated":"TIMESTAMPTZ", "AppId":"VARCHAR", "ServicePrincipalName":"VARCHAR"},
})


def source_fixture(root: Path, *, addresses=("198.51.100.77",),alert_copies=1,alert_description_bytes=0,
                   device_info_rows=None,logon_rows=(),native_schema=False,extra_process_rows=(),extra_network_rows=(),
                   risk_event_columns=None,risk_event_rows=(),alert_entities=None):
    root.mkdir(parents=True)
    ledger = root / "ledger"
    ledger.mkdir()
    database = ledger / "observations.duckdb"
    parent_time = "2024-01-04T11:59:00Z"
    child_time = "2024-01-08T12:00:00Z"
    parent = {
        "DeviceName":"host.test", "DeviceId":"device-owned", "Timestamp":"2024-01-04T12:00:00Z",
        "ProcessId":100, "ProcessCreationTime":parent_time, "FileName":"parent.exe", "FolderPath":"/usr/bin/parent.exe",
        "SHA256":PARENT_HASH, "AccountName":"analyst", "AccountSid":"S-1-5-21-1-2-3-1001",
        "AccountUpn":"analyst@alpineskihouse.co", "AccountObjectId":"22222222-2222-4222-8222-222222222222",
        "Classification":"private-verdict",
    }
    initiating = {
        "DeviceName":"host.test", "DeviceId":"device-owned", "InitiatingProcessId":100,
        "InitiatingProcessCreationTime":parent_time, "InitiatingProcessFileName":"parent.exe",
        "InitiatingProcessSHA256":PARENT_HASH, "InitiatingProcessAccountName":"analyst",
    }
    rows = {table: [] for table in SCHEMAS}
    rows["DeviceInfo"] = [{"DeviceName":"host.test", "DeviceId":"device-owned",
                           "AadDeviceId":"33333333-3333-4333-8333-333333333333"}]
    schemas={table:dict(columns) for table,columns in SCHEMAS.items()}
    if risk_event_columns is not None:
        schemas["AADUserRiskEvents"]=dict(risk_event_columns)
        rows["AADUserRiskEvents"]=list(risk_event_rows)
    if native_schema:
        schemas["DeviceProcessEvents"]["LogonId"]="VARCHAR"
        schemas["DeviceNetworkEvents"].update(LocalPort="BIGINT",LocalIP="VARCHAR")
        schemas["DeviceFileEvents"].update({field:"VARCHAR" for field in
            ("FileOriginUrl","FileOriginIP","RequestSourceIP","RequestAccountName","PreviousFileName","PreviousFolderPath")})
        schemas["DeviceInfo"].update(Timestamp="TIMESTAMPTZ",PublicIP="VARCHAR",LoggedOnUsers="VARCHAR")
        schemas["SecurityAlert"]["ExtendedProperties"]="VARCHAR"
    if device_info_rows is not None:
        schemas["DeviceInfo"]["AdditionalFields"]="VARCHAR"
        rows["DeviceInfo"]=list(device_info_rows)
    rows["DeviceLogonEvents"]=list(logon_rows)
    rows["DeviceProcessEvents"] = [
        parent,
        {**initiating, "Timestamp":child_time, "ProcessId":200, "ProcessCreationTime":child_time,
         "SHA256":"b"*64, "FileName":"payload.exe", "FolderPath":"/tmp/payload.exe", "AccountName":"analyst",
         "AccountUpn":"analyst@alpineskihouse.co", "AccountSid":parent["AccountSid"]},
        {**parent, "Timestamp":"2024-01-01T01:00:00Z", "ProcessCreationTime":"2024-01-01T01:00:00Z",
         "ProcessId":999, "SHA256":"e"*64, "FileName":"unrelated.exe", "FolderPath":"/tmp/unrelated.exe"},
    ]
    rows["DeviceProcessEvents"].extend(extra_process_rows)
    rows["DeviceFileEvents"] = [{**initiating, "Timestamp":"2024-01-07T12:00:00Z", "ActionType":"FileCreated",
                                 "SHA256":"b"*64, "FileName":"payload.exe", "FolderPath":"/tmp/payload.exe"}]
    rows["DeviceNetworkEvents"] = [
        {**initiating, "InitiatingProcessId":200, "InitiatingProcessCreationTime":child_time,
         "InitiatingProcessSHA256":"b"*64, "InitiatingProcessFileName":"payload.exe", "Timestamp":"2024-01-08T12:02:00Z",
         "ActionType":"ConnectionSuccess", "RemoteIP":address, "RemotePort":443}
        for address in addresses
    ] + [{**initiating, "InitiatingProcessId":999, "InitiatingProcessCreationTime":"2024-01-01T01:00:00Z",
          "Timestamp":"2024-01-02T12:00:00Z", "ActionType":"ConnectionSuccess", "RemoteIP":"203.0.113.9", "RemotePort":443}]
    rows["DeviceNetworkEvents"].extend(extra_network_rows)
    entities = [
        {"$id":"h", "Type":"host", "HostName":"host.test", "MdatpDeviceId":"device-owned"},
        {"$id":"p", "Type":"process", "ProcessId":"100", "CreationTimeUtc":parent_time,
         "ImageFile":{"Name":"parent.exe", "Directory":"/usr/bin",
                      "FileHashes":[{"Algorithm":"SHA256", "Value":PARENT_HASH}]}},
    ]
    if alert_entities is not None:
        entities=list(alert_entities)
    rows["SecurityAlert"] = [{
        "TimeGenerated":"2024-01-04T12:06:00Z", "SystemAlertId":ALERT_ID, "VendorOriginalId":"vendor-owned",
        "AlertName":"Owned executable lineage alert", "ProviderName":"Owned", "ProductName":"Sentinel",
        "AlertSeverity":"Medium", "StartTime":"2024-01-04T12:00:00Z", "EndTime":"2024-01-04T12:05:00Z",
        "Entities":json.dumps(entities), "AlertLink":"https://example.test/alerts/vendor-owned",
    }]
    if alert_copies!=1 or alert_description_bytes:
        original=rows["SecurityAlert"][0]
        rows["SecurityAlert"]=[{
            **original,"SystemAlertId":ALERT_ID if index==0 else f"{index:08x}-1111-4111-8111-111111111111",
            "VendorOriginalId":f"vendor-owned-{index}","AlertLink":f"https://example.test/alerts/vendor-owned-{index}",
            "Description":str(index)+("x"*alert_description_bytes),
        } for index in range(alert_copies)]
    rows["SecurityIncident"] = [{
        "TimeGenerated":"2024-01-04T12:10:00Z", "IncidentNumber":5, "Title":"Owned source incident", "Severity":"Medium",
        "FirstActivityTime":"2024-01-04T12:00:00Z", "LastActivityTime":"2024-01-04T12:05:00Z",
        "CreatedTime":"2024-01-04T12:06:00Z", "AlertIds":json.dumps([row["SystemAlertId"] for row in rows["SecurityAlert"]]),
        "Classification":"private-verdict",
    }]
    with duckdb.connect(str(database), config={"threads":1}) as con:
        con.execute("CREATE TABLE _core_source_references(observation_id VARCHAR,\"table\" VARCHAR,content_sha256 VARCHAR,origins JSON)")
        con.execute("CREATE TABLE _historical_memberships(tenant_id VARCHAR,membership JSON)")
        con.execute("CREATE TABLE _cases(incident_id INTEGER)")
        con.execute("INSERT INTO _cases VALUES (5)")
        con.execute("CREATE TABLE _origins(table_name VARCHAR,observation_id VARCHAR,source_id VARCHAR)")
        for table, columns in schemas.items():
            con.execute(f'CREATE TABLE "{table}"(_observation_id VARCHAR,_source_schema_id VARCHAR,_field_quality VARCHAR,'
                        'TenantId VARCHAR,' + ",".join(f'"{name}" {kind}' for name, kind in columns.items()) + ")")
            for index, row in enumerate(rows[table]):
                observation = f"obs:{table}:{index}"
                con.execute(f'INSERT INTO "{table}" VALUES ({",".join("?" for _ in range(len(columns)+4))})',
                            [observation, "schema:owned", "[]", "owned-tenant", *(row.get(name) for name in columns)])
                con.execute("INSERT INTO _origins VALUES (?,?,?)", [table, observation, "source:owned-fixture"])
    report = {
        "status":"complete", "ledger_id":"ledger:owned-graph", "source_snapshot_id":"snapshot:owned-graph",
        "tables":[{"table":table,"observations":len(rows[table])} for table in schemas],
        "summary":{"observations":sum(map(len, rows.values()))},
        "database":{"path":database.name,"sha256":file_sha256(database),"size_bytes":database.stat().st_size},
    }
    (ledger / "ledger_report.json").write_text(json.dumps(report))
    graph, serving = root / "secrl-graph", root / "serving"
    build_graph(ledger, graph)
    policy = ServingPolicy.model_validate_json(json.dumps({
        "policy_version":"owned-source-projection", "review_ref":"owned:synthetic-only",
        "source_snapshot_id":report["source_snapshot_id"], "source_ledger_sha256":report["database"]["sha256"],
        "tables":[{"table":table,"columns":[
            {"name":name, "action":"drop" if name == "Classification" else "keep", "reason":"Owned raw fixture projection."}
            for name in ("TenantId", *columns)
        ]        } for table, columns in schemas.items()],
    }))
    export_public_view(graph, policy, serving)
    return serving
