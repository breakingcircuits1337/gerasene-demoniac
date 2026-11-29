"""Registry imports, redaction, actual loopback HTTP boundary and read-only views."""
import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import sqlite3
import threading

import pytest

from gerasene_demoniac import artex, cems, dashboard, registry
from gerasene_demoniac.core import canonical
from test_artex import report, guard_event, trust_event, STREAM, WHEN, ART
from test_benchmark import dataset
from gerasene_demoniac import benchmark as b

TOKEN = "a"*64
AUTH = "Basic "+base64.b64encode(("analyst:"+TOKEN).encode()).decode()
SCOPE = "d"*64


def store(tmp_path):
    path=tmp_path/"registry.sqlite"
    registry.initialize(path)
    return registry.Registry(path)


def imported(s):
    raw=canonical(report())
    result=s.ingest(raw,"report",stream=STREAM,observed_at=WHEN)
    return raw,result["document_sha256"]


def test_registry_redaction_replay_and_read_only(tmp_path):
    s=store(tmp_path)
    raw,ident=imported(s)
    assert s.ingest(raw,"report",stream=STREAM,observed_at=WHEN)["status"]=="duplicate"
    assert s.overview()=={"documents":{"report":1},"events":{"finding":1,"report":1},"artifacts":1}
    assert s.artifacts()==[(ART,2)]
    kind,d=s.document(ident)
    assert kind=="report" and d["summary"]["assessment"]=="quarantine_recommended"
    assert len(s.events(document=ident))==2
    for forbidden in ("secret prompt","private_tensor","/secret/path","SECRET_RAW_DATA","secret credential"):
        assert forbidden not in json.dumps(d)
        assert forbidden.encode() not in s.path.read_bytes()
    with pytest.raises(registry.RegistryError):
        s.ingest(raw,"report",stream=STREAM,observed_at=WHEN+1)
    with s.connect() as db:
        with pytest.raises(sqlite3.OperationalError):
            db.execute("DELETE FROM documents")
    assert s.documents("report")==[ident]
    with pytest.raises(FileExistsError):
        registry.initialize(s.path)


def test_events_overlap_graph_and_conflict(tmp_path):
    s=store(tmp_path)
    raw,ident=imported(s)
    rows=artex.export_events(raw,"report",STREAM,observed_at=WHEN)
    envelope=canonical({"version":artex.VERSION,"events":rows})
    assert s.ingest(envelope,"soc")["status"]=="ingested"
    assert len(s.events())==2
    extra=artex.export_events(canonical([guard_event()]),"guardian",STREAM)
    extra+=artex.export_events(canonical([trust_event()]),"trust",STREAM)
    s.ingest(canonical({"version":artex.VERSION,"events":extra}),"soc")
    assert len(s.events(category="guardian"))==1
    assert s.events(category="trust")[0]["status"]=="revoked"
    changed=[{**rows[0],"timestamp":"2025-01-01T00:00:00Z"}]
    before=s.overview()
    with pytest.raises(registry.RegistryError):
        s.ingest(canonical({"version":artex.VERSION,"events":changed}),"soc")
    assert s.overview()==before
    packet=cems.graph(SCOPE,"soc",rows+extra)
    g=s.ingest(canonical(packet),"graph",scope=SCOPE)["document_sha256"]
    body=dashboard.render(s,"/document?id="+g)
    assert b"Relationship preview" in body and b"SUPPORTED_BY" in body
    assert b"publisher claims" in body.lower()
    assert b"Graph" in body
    with pytest.raises(cems.GraphError):
        s.ingest(canonical(packet),"graph",scope="e"*64)
    assert s.document(ident)[0]=="report"


def test_concurrent_import(tmp_path):
    s=store(tmp_path)
    raw=canonical(report())
    def attempt(_):
        return registry.Registry(s.path).ingest(raw,"report",stream=STREAM,observed_at=WHEN)["status"]
    with ThreadPoolExecutor(max_workers=4) as pool:
        result=list(pool.map(attempt,range(4)))
    assert result.count("ingested")==1 and result.count("duplicate")==3


def test_benchmark_recompute_and_display(tmp_path,monkeypatch):
    dest,raw,proto=dataset(tmp_path)
    dp,pp=artex.sha(raw),artex.sha(proto)
    d,p=b.manifest(raw,dp),b.protocol(proto,pp,dp)
    monkeypatch.setattr(b,"worker",lambda *_:(None,"worker_timeout",1.0))
    result=b.evaluate(d,p,dest/"samples","test",dataset_pin=dp,protocol_pin=pp)
    s=store(tmp_path)
    ident=s.ingest(canonical(result),"benchmark")["document_sha256"]
    body=dashboard.render(s,"/document?id="+ident)
    assert b"synthetic numerical correctness only" in body
    assert b"Coverage by class" in body and b"Abstention rate" in body
    assert b"Unavailable" in body
    assert b"s0008" not in body
    result["metrics"]["auroc"]=0.99
    with pytest.raises(registry.RegistryError,match="benchmark_metric_mismatch"):
        s.ingest(canonical(result),"benchmark")


def test_html_escaping():
    assert dashboard.e("<script>alert(1)</script>")=="&lt;script&gt;alert(1)&lt;/script&gt;"
    body=dashboard.page("<script>",dashboard.pairs({"label":"<img src=x onerror=alert(1)>"}))
    assert b"<script>" not in body and b"<img" not in body
    assert b"&lt;img" in body


def request(server,path="/",method="GET",auth=AUTH,headers=None):
    conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=5)
    hdr={"Host":"127.0.0.1:"+str(server.server_port)}
    if auth is not None:
        hdr["Authorization"]=auth
    hdr.update(headers or {})
    try:
        conn.request(method,path,headers=hdr)
        response=conn.getresponse()
        return response.status,dict(response.getheaders()),response.read()
    finally:
        conn.close()


def test_actual_http_boundary(tmp_path):
    s=store(tmp_path)
    _,ident=imported(s)
    before=s.path.read_bytes()
    with dashboard.LocalServer(s,TOKEN,0) as server:
        assert server.server_address[0]=="127.0.0.1"
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            for path in ("/","/documents?kind=report","/document?id="+ident,"/events","/artifacts"):
                status,h,body=request(server,path,auth=None)
                assert status==401 and "WWW-Authenticate" in h and ident.encode() not in body
                assert request(server,path,auth="Basic wrong")[0]==401
                status,h,body=request(server,path)
                assert status==200 and b"GERASENE DEMONIAC" in body
                assert b"No findings is not a model safety certification" in body
                assert h["Cache-Control"]=="no-store" and h["X-Frame-Options"]=="DENY"
                assert "default-src 'none'" in h["Content-Security-Policy"]
                assert "sha256-" in h["Content-Security-Policy"]
                assert "Access-Control-Allow-Origin" not in h
                assert TOKEN.encode() not in body
            for hdr in ({"Host":"evil.example"},{"Origin":"https://evil.example"},{"Sec-Fetch-Site":"cross-site"},
                        {"Content-Length":"1"}):
                assert request(server,headers=hdr)[0]==403
            for method in ("POST","PUT","PATCH","DELETE","OPTIONS","HEAD"):
                assert request(server,method=method)[0]==405
            assert request(server,"/document?id=../../etc/passwd")[0]==400
            assert request(server,"/events?category=trust&category=guardian")[0]==400
            assert request(server,"/?path=secret")[0]==400
            assert request(server,"/missing")[0]==404
        finally:
            server.shutdown()
            thread.join(timeout=5)
    assert s.path.read_bytes()==before


def test_cli_and_missing_registry(tmp_path):
    path=tmp_path/"registry.sqlite"
    raw=tmp_path/"report.json"
    raw.write_bytes(canonical(report()))
    assert dashboard.main(["init","--registry",str(path)])==0
    args=["ingest","--registry",str(path),str(raw),"--kind","report","--stream-id",STREAM,"--observed-at",str(WHEN)]
    assert dashboard.main(args)==0
    assert dashboard.main(args)==0
    assert dashboard.main(args[:-2])==4
    assert dashboard.main(["init","--registry",str(path)])==4
    path.unlink()
    assert dashboard.main(args)==4
    assert not path.exists()
    with pytest.raises(registry.RegistryError):
        dashboard.LocalServer(registry.Registry(path),TOKEN,0)
    assert raw.read_bytes()==canonical(report())


def test_pagination_and_capacity(tmp_path,monkeypatch):
    s=store(tmp_path)
    imported(s)
    monkeypatch.setattr(registry,"PAGE",1)
    first=s.events()
    assert len(first)==1 and len(s.events(after=first[0]["event_id"]))==1
    body=dashboard.render(s,"/events")
    assert b"Next page" in body
    monkeypatch.setattr(registry,"MAX_DOCUMENTS",1)
    rows=artex.export_events(canonical([trust_event()]),"trust",STREAM)
    with pytest.raises(registry.RegistryError,match="registry_capacity"):
        s.ingest(canonical({"version":artex.VERSION,"events":rows}),"soc")
    assert s.overview()["documents"]=={"report":1}


def test_private_registry_directory_required(tmp_path):
    public=tmp_path/"public"
    public.mkdir(mode=0o755)
    public.chmod(0o755)
    with pytest.raises(registry.RegistryError):
        registry.initialize(public/"registry.sqlite")
    assert not (public/"registry.sqlite").exists()


def test_real_scanner_report_and_scalar_projection(tmp_path):
    import numpy as np
    from safetensors.numpy import save_file
    from gerasene_demoniac.scanner import scan
    model=tmp_path/"model"
    model.mkdir()
    save_file({"weight":np.ones((2,2),dtype=np.float32)},str(model/"model.safetensors"))
    s=store(tmp_path)
    raw=canonical(scan(model))
    ident=s.ingest(raw,"report",stream=STREAM,observed_at=WHEN)["document_sha256"]
    body=dashboard.render(s,"/document?id="+ident)
    assert b"no_findings" in body and b"Coverage inventory" in body
    assert b"model safety certification" in body
    assert b"model.safetensors" not in body
    d=report()
    d["detectors"].append({"id":"lazarus.v1","feature_names":list(b.FEATURES),
                          "values":[0.1,0.2,None,1.5,2.0],"validity":[True,True,False,True,True]})
    ident=s.ingest(canonical(d),"report",stream=STREAM,observed_at=WHEN)["document_sha256"]
    body=dashboard.render(s,"/document?id="+ident)
    assert b"Lazarus raw features" in body and b"Unavailable" in body
