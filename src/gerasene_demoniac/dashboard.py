"""Authenticated, loopback-only, read-only evidence dashboard. No remote service."""
import argparse
import base64
import binascii
import getpass
import hashlib
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import re
import secrets
import sqlite3
import sys
from urllib.parse import parse_qs, urlencode, urlsplit

from . import artex, cems, registry
from .artifacts import UnsafeArtifact, UnsupportedArtifact
from .config import LimitError

CSS = """
:root{color-scheme:dark;--bg:#0c1017;--panel:#141b25;--line:#303c50;--text:#e3e9f1;--muted:#a8b5c8;--accent:#aab7fc}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,sans-serif}
header{border-bottom:1px solid var(--line);background:#111823;padding:24px max(22px,calc((100vw - 1220px)/2))}
.brand{font-size:1.65rem;font-weight:800;letter-spacing:.07em;color:#eef2ff}.sub{color:var(--muted);letter-spacing:.13em;font-size:.8rem}
nav{display:flex;gap:14px;flex-wrap:wrap;margin-top:18px}a{color:var(--accent);text-decoration:underline;text-underline-offset:3px}
a:focus-visible{outline:2px solid #e3e9f1;outline-offset:4px}main{max-width:1264px;margin:auto;padding:24px 22px 60px}
h1{font-size:1.8rem;margin:0 0 14px}h2{font-size:1.2rem;margin:24px 0 12px}p{max-width:85ch}
.notice{border:1px solid #826d42;background:#211c15;color:#f2dba8;padding:12px 16px;border-radius:8px;margin:12px 0 24px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:16px 0}
.card,.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px;min-width:0}
.card strong{display:block;font-size:1.6rem;color:#e4e9ff;overflow-wrap:anywhere}.card span,.muted{color:var(--muted)}
.scroll{overflow-x:auto;border:1px solid var(--line);border-radius:8px;margin:12px 0}
table{border-collapse:collapse;width:100%;background:var(--panel)}th,td{padding:11px 12px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line)}
th{background:#1e2836;color:#d3deef;font-size:.8rem;letter-spacing:.05em}td{overflow-wrap:anywhere;max-width:50ch}
code{font-family:ui-monospace,monospace;font-size:.84rem;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere}
.rel{display:grid;grid-template-columns:minmax(0,1fr) minmax(130px,1fr) minmax(0,1fr);gap:8px;align-items:center}
.rel>div{padding:10px;border:1px solid var(--line);border-radius:6px}.rel .arrow{text-align:center;border:0;color:var(--accent)}
meter{width:100%;height:12px;margin-top:8px;accent-color:#aab7fc}footer{border-top:1px solid var(--line);padding:20px;color:var(--muted);text-align:center}
@media(max-width:600px){.rel{grid-template-columns:1fr}.rel .arrow{text-align:left}header{padding:18px}.brand{font-size:1.25rem}main{padding:18px}}
"""
CSP_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
CSP = "default-src 'none'; style-src 'sha256-" + CSP_HASH + "'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
DISCLAIMER = ("Read-only historical evidence. No findings is not a model safety certification. "
              "Quarantine and approval observations are not current deployment authorization. "
              "Imported evidence is not independently authenticated by this registry.")
NAV = (("Overview","/"),("Reports","/documents?kind=report"),("Artifacts","/artifacts"),
       ("Guardian","/events?category=guardian"),("Trust history","/events?category=trust"),
       ("SOC events","/events"),("Benchmarks","/documents?kind=benchmark"),("Graphs","/documents?kind=graph"),
       ("Imported pages","/documents?kind=soc"))
TOKEN = re.compile(r"[0-9a-f]{64}")


def e(value):
    return escape(str(value),quote=True)


def display(value):
    if value is None:
        return "Unavailable"
    if type(value) is float:
        return format(value,".6g")
    if isinstance(value,list):
        return ", ".join(str(v) for v in value)
    return str(value)


def link(label,path,**query):
    href = path + ("?"+urlencode(query) if query else "")
    return '<a href="'+e(href)+'">'+e(label)+'</a>'


def code(value):
    return "<code>"+e(display(value))+"</code>"


def table(headers,rows):
    head = "".join("<th scope='col'>"+e(h)+"</th>" for h in headers)
    body = "".join("<tr>"+"".join("<td>"+cell+"</td>" for cell in row)+"</tr>" for row in rows)
    return '<div class="scroll"><table><thead><tr>'+head+"</tr></thead><tbody>"+body+"</tbody></table></div>"


def pairs(obj):
    return table(("Measure","Observed value"),[(e(k.replace("_"," ")),code(v)) for k,v in obj.items()])


def cards(items):
    return '<div class="grid">'+''.join('<div class="card"><span>'+e(label)+'</span><strong>'+e(display(value))+
                                       '</strong></div>' for label,value in items)+'</div>'


def page(title,body):
    nav = "".join('<a href="'+e(path)+'">'+e(label)+"</a>" for label,path in NAV)
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<title>"+e(title)+" | GERASENE DEMONIAC</title><style>"+CSS+"</style></head><body><header>"
            "<div class='brand'>BC's GERASENE DEMONIAC</div><div class='sub'>TRUST NO WEIGHTS. VERIFY EVERY MODEL.</div>"
            "<nav aria-label='Evidence navigation'>"+nav+"</nav></header><main><h1>"+e(title)+"</h1><div class='notice'>"+
            e(DISCLAIMER)+"</div>"+body+"</main><footer>INSPECT. DETECT. ISOLATE. DEFEND. &middot; Local evidence registry</footer></body></html>").encode("utf-8")


def pagination(path,rows,next_value,**params):
    return '<p>'+link("First page",path,**params)+" &nbsp; "+link("Next page",path,**params,after=next_value)+"</p>" if len(rows)==registry.PAGE else ""


def event_table(rows):
    if not rows:
        return "<p class='muted'>No imported observations in this view.</p>"
    return table(("Observed UTC","Category / source","Assessment or status","Coverage","Rule / severity","Artifact","Evidence"),
        [(code(r["timestamp"]), e(r["category"]+" / "+r["source"]),e(display(r["assessment"] or r["status"])),
          e(display(r["coverage"])),code(r["rule_id"] or "summary")+" / "+e(r["severity"]),
          link(r["artifact_id"],"/events",artifact=r["artifact_id"]) if r["artifact_id"] else "Unavailable",
          code(r["evidence_sha256"])+"<br>Event "+code(r["event_id"])+"<br>Observation "+code(r["observation_sha256"])
          + ("<br>Session "+code(r["session_sha256"]) if r["session_sha256"] else "")
          + ("<br>Policy "+code(r["policy_sha256"]) if r["policy_sha256"] else "")) for r in rows])


def report_detail(data):
    s,d = data["summary"],data["details"]
    out = cards([("Assessment",s["assessment"]),("Coverage",s["coverage"]),("Severity (ordinal)",s["severity"])])
    out += pairs({k:s[k] for k in ("source","timestamp","artifact_id","detectors","evidence_sha256")})
    titles = {"coverage_counts":"Coverage inventory", "lazarus_raw_features":"Lazarus raw features (uncalibrated)",
              "anomaly_raw_summary":"Anomaly cohort evidence (uncalibrated)", "synthetic_behavior":"Synthetic behavioral counts (not execution)",
              "activation_counts":"Activation observation coverage","activation_drift":"Activation drift (median absolute differences)",
              "causal_status":"Causal research status","causal_pairs":"Paired synthetic controls"}
    for key,title in titles.items():
        if key not in d:
            continue
        v=d[key]
        out+="<h2>"+e(title)+"</h2>"
        if isinstance(v,dict):
            out+=pairs(v)
        elif isinstance(v,list):
            if v:
                headers=list(v[0])
                out+=table(headers,[[code(row.get(k)) for k in headers] for row in v])
            else:
                out+="<p>Unavailable</p>"
        else:
            out+="<p>"+e(display(v))+"</p>"
    return out


def benchmark_detail(data):
    m=data["metrics"]
    out="<p>"+e("Tier 0: synthetic numerical correctness only; no real backdoor efficacy." if data["tier"]==0 else
                "Imported evaluator claims; independent labels and protocol provenance not verified here.")+"</p>"
    out+=pairs({k:data[k] for k in ("tier","label_target","split","detector","score","threshold","dataset_sha256","protocol_sha256")})
    out+=cards([("Samples",m["count"]),("Covered",m["covered"]),("Abstention rate",m["abstention_rate"]),
                ("AUROC (covered)",m["auroc"]),("Average precision (covered)",m["auprc_average_precision"])])
    out+="<h2>Coverage by class</h2><div class='grid'>"
    for label,key in (("Overall","coverage"),("Positive","positive_coverage"),("Negative","negative_coverage")):
        v=m[key]
        out+="<div class='card'><span>"+e(label)+"</span><strong>"+e(display(v))+"</strong>"
        if type(v) in (int,float) and 0<=v<=1:
            out+="<meter min='0' max='1' value='"+e(v)+"' aria-label='"+e(label+" coverage")+"'></meter>"
        out+="</div>"
    out+="</div><h2>Confusion and abstention counts</h2>"+pairs(m["confusion"])
    out+="<h2>Covered-case rates</h2>"+pairs({k:m[k] for k in ("covered_prevalence","tpr","fpr","precision","recall","f1","positive_detection_fraction_all","negative_flag_fraction_all")})
    out+="<h2>Descriptive uncertainty (not certification)</h2>"+pairs(m["wilson_95_checkpoint_descriptive"])
    out+="<h2>Family bootstrap intervals</h2>"+pairs(m["family_bootstrap_95"])
    out+="<h2>Observed resource maxima</h2>"+table(("Measure","Observations","Maximum"),
                    [(e(k),code(v["observations"]),code(v["maximum"])) for k,v in data["resources"].items()])
    return out


def graph_detail(data):
    out=cards([("Nodes in packet",data["nodes"]),("Edges in packet",data["edges"])])
    out+=pairs({k:data[k] for k in ("packet_id","scope_id")})
    out+="<h2>Relationship inventory</h2>"+pairs(data["relationship_counts"])
    out+="<h2>Relationship preview</h2><p>Showing "+e(len(data["preview"]))+" of "+e(data["edges"])+" edges. Publisher claims are not independently verified relationships.</p>"
    for row in data["preview"]:
        out+='<div class="panel"><div class="rel"><div>'+e(row["from_label"])+"<br>"+code(row["from"])+"</div>"
        out+='<div class="arrow">'+e(row["type"])+" &#8594;<br>"+e(row["basis"])+"</div>"
        out+="<div>"+e(row["to_label"])+"<br>"+code(row["to"])+"</div></div>"
        out+="<p class='muted'>"+e(row["timestamp"])+" · Evidence "+code(row["evidence_sha256"])+"</p></div>"
    return out


def query(path):
    if len(path)>1024 or not path.startswith("/") or path.startswith("//"):
        raise ValueError("invalid route")
    u=urlsplit(path)
    if u.scheme or u.netloc or u.fragment:
        raise ValueError("invalid route")
    q=parse_qs(u.query,keep_blank_values=True,strict_parsing=True,max_num_fields=5)
    if any(len(v)!=1 for v in q.values()):
        raise ValueError("duplicate parameter")
    return u.path,{k:v[0] for k,v in q.items()}


def render(store,path):
    route,q=query(path)
    allowed={"/":set(),"/documents":{"kind","after"},"/document":{"id"},"/events":{"category","artifact","document","after"},
             "/artifacts":{"after"}}
    if route not in allowed:
        return None
    if not set(q)<=allowed[route]:
        raise ValueError("unexpected parameter")
    if route=="/":
        d=store.overview()
        body=cards([("Imported documents",sum(d["documents"].values())),("Unique events",sum(d["events"].values())),
                    ("Observed artifact digests",d["artifacts"]),("Mock Guardian observations",d["events"].get("guardian",0))])
        body+="<h2>Document inventory</h2>"+pairs(d["documents"])+"<h2>Event inventory</h2>"+pairs(d["events"])
        body+="<p>Import files using the local registry CLI. No browser uploads, scans or deployment actions are available.</p>"
        return page("Security evidence overview",body)
    if route=="/documents":
        kind=q.get("kind","report")
        rows=store.documents(kind,q.get("after",""))
        body=table(("Source document SHA-256","Type"),[(link(v,"/document",id=v),e(kind)) for v in rows])
        body+=pagination(route,rows,rows[-1] if rows else "",kind=kind)
        return page(kind.capitalize()+" documents",body)
    if route=="/document":
        ident=q.get("id","")
        doc=store.document(ident)
        if doc is None:
            return None
        kind,data=doc
        body="<p>Exact source SHA-256: "+code(ident)+"</p>"
        if kind=="report":
            body+=report_detail(data)
        elif kind=="benchmark":
            body+=benchmark_detail(data)
        elif kind=="graph":
            body+=graph_detail(data)
        else:
            body+=pairs(data)
        if kind in ("report","soc"):
            body+="<h2>Associated observations</h2>"+event_table(store.events(document=ident))
            body+="<p>"+link("Browse all associated observations","/events",document=ident)+"</p>"
        return page(kind.capitalize()+" detail",body)
    if route=="/artifacts":
        rows=store.artifacts(q.get("after",""))
        body="<p>Artifact digests observed in imported report and trust events, not a live checkpoint inventory.</p>"
        body+=table(("Artifact digest","Imported observations"),[(link(a,"/events",artifact=a),code(n)) for a,n in rows])
        body+=pagination(route,rows,rows[-1][0] if rows else "")
        return page("Observed artifact registry",body)
    params={k:v for k,v in q.items() if k!="after"}
    rows=store.events(**q)
    body="<p>Historical observations ordered by stable event ID, not current trust state.</p>"+event_table(rows)
    body+=pagination(route,rows,rows[-1]["event_id"] if rows else "",**params)
    return page("Security event observations",body)


class LocalServer(HTTPServer):
    # Single-threaded, bounded per-connection socket inactivity; not a public web server.
    allow_reuse_address = False

    def __init__(self,store,token,port):
        if not isinstance(token,str) or not TOKEN.fullmatch(token):
            raise ValueError("64 lowercase hex access token required")
        if type(port) is not int or not 0<=port<=65535:
            raise ValueError("invalid port")
        store.overview()  # fail before opening socket if registry missing/unreadable
        self.store=store
        self.auth=b"Basic "+base64.b64encode(("analyst:"+token).encode("ascii"))
        super().__init__(("127.0.0.1",port),Handler)
        self.origin="http://127.0.0.1:"+str(self.server_port)

    def get_request(self):
        conn,addr=super().get_request()
        conn.settimeout(3)
        return conn,addr

    def handle_error(self,request,client_address):
        # Do not print attacker-controlled request data or credentials.
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    server_version="GeraseneLocal"
    sys_version=""

    def log_message(self,*args):
        pass

    def reply(self,status,body,auth=False):
        self.close_connection=True
        self.send_response(status)
        self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Cross-Origin-Resource-Policy","same-origin")
        self.send_header("Content-Security-Policy",CSP)
        self.send_header("Connection","close")
        if auth:
            self.send_header("WWW-Authenticate",'Basic realm="Gerasene local evidence", charset="UTF-8"')
        self.end_headers()
        if self.command!="HEAD":
            self.wfile.write(body)

    def send_error(self,code,message=None,explain=None):
        # Do not reflect arbitrary method, request path or parser error.
        self.reply(code,b"Request refused.")

    def do_GET(self):
        host=self.headers.get_all("Host",[])
        origin=self.headers.get_all("Origin",[])
        site=self.headers.get_all("Sec-Fetch-Site",[])
        if (host != [self.server.origin.removeprefix("http://")] or
                origin not in ([],[self.server.origin]) or site not in ([],["none"],["same-origin"]) or
                self.headers.get_all("Transfer-Encoding",[]) or
                self.headers.get_all("Content-Length",[]) not in ([],["0"])):
            self.reply(403,b"Request refused.")
            return
        auth=self.headers.get_all("Authorization",[])
        try:
            authorized=len(auth)==1 and len(auth[0])<256 and secrets.compare_digest(auth[0].encode("ascii"),self.server.auth)
        except UnicodeError:
            authorized=False
        if not authorized:
            self.reply(401,b"Local analyst authentication required.",auth=True)
            return
        try:
            body=render(self.server.store,self.path)
        except (ValueError,TypeError,KeyError,ArithmeticError):
            self.reply(400,b"Invalid evidence request.")
            return
        except (sqlite3.Error,OSError,UnsafeArtifact):
            self.reply(503,b"Local registry unavailable.")
            return
        self.reply(200,body) if body is not None else self.reply(404,b"Not found.")

    def do_POST(self):
        self.reply(405,b"Read-only service.")

    do_PUT=do_PATCH=do_DELETE=do_OPTIONS=do_HEAD=do_POST


def main(argv=None):
    parser=argparse.ArgumentParser(description="Local evidence registry and read-only dashboard")
    subs=parser.add_subparsers(dest="command",required=True)
    for command in ("init","ingest","serve"):
        sub=subs.add_parser(command)
        sub.add_argument("--registry",required=True)
        if command=="ingest":
            sub.add_argument("path")
            sub.add_argument("--kind",choices=registry.KINDS,required=True)
            sub.add_argument("--stream-id")
            sub.add_argument("--observed-at",type=int)
            sub.add_argument("--scope-id")
        if command=="serve":
            sub.add_argument("--port",type=int,default=8765)
    args=parser.parse_args(argv)
    try:
        registry.require("://" not in args.registry,"local_registry_required")
        if args.command=="init":
            registry.initialize(args.registry)
            print("Initialized private local registry.")
        elif args.command=="ingest":
            result=registry.Registry(args.registry).ingest(artex.read_local(args.path),args.kind,
                  stream=args.stream_id,observed_at=args.observed_at,scope=args.scope_id)
            print(result["status"]+" "+result["document_sha256"])
        else:
            if not sys.stdin.isatty():
                raise ValueError("interactive terminal required for access token")
            token=getpass.getpass("Local analyst token (64 lowercase hex characters): ")
            with LocalServer(registry.Registry(args.registry),token,args.port) as server:
                print("Read-only dashboard: "+server.origin,flush=True)
                server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except (ValueError,TypeError,KeyError,ArithmeticError,RecursionError,sqlite3.Error,OSError,
            UnsafeArtifact,UnsupportedArtifact,LimitError,binascii.Error,cems.GraphError):
        print("Dashboard operation refused: invalid input, registry conflict, access or resource failure.",file=sys.stderr)
        return 4
    return 0


if __name__=="__main__":
    raise SystemExit(main())
