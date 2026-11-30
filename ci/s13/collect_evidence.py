"""Read-only guest capture helpers; run only as separately authorized observer.
Outputs contain no credential values. Provenance must be authenticated externally.
"""
import json
import os
import stat
from pathlib import Path
from contextlib import closing
import sqlite3

def file_stamp(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,
            s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def exe_stamp(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def protected_stamp(path, limit):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK),"rb") as f:
        a=os.fstat(f.fileno())
        if not (stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1
                and not a.st_mode&0o022 and 0<a.st_size<=limit):
            raise ValueError("unprotected source")
        raw=f.read(limit+1)
        stamp=file_stamp(a)
        if len(raw)!=a.st_size or stamp!=file_stamp(os.fstat(f.fileno())) or stamp!=file_stamp(Path(path).lstat()):
            raise ValueError("source changed")
        return raw,stamp

def proc_start(pid):
    fields=Path("/proc/%d/stat"%pid).read_text().rsplit(")",1)[1].split()
    if fields[0] in ("Z","X","x"):
        raise ValueError("dead process")
    return int(fields[19])

def exclusive(path, raw):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())

def capture_pin(out,marker_path,evidence_path,pid):
    if os.geteuid()!=0 or type(pid) is not int or pid<=1:
        raise ValueError("independent root collector required")
    out=Path(out)
    st=out.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
        raise ValueError("private root directory required")
    marker,ms=protected_stamp(marker_path,8192)
    evidence,es=protected_stamp(evidence_path,65536)
    start=proc_start(pid)
    path="/proc/%d/exe"%pid
    with open(path,"rb") as f:
        stamp=exe_stamp(os.fstat(f.fileno()))
        if stamp!=exe_stamp(os.stat(path)) or proc_start(pid)!=start:
            raise ValueError("peer changed")
    if protected_stamp(marker_path,8192)!=(marker,ms) or protected_stamp(evidence_path,65536)!=(evidence,es):
        raise ValueError("marker changed")
    exclusive(out/"marker.json",marker)
    exclusive(out/"site-evidence-v1",evidence)
    exclusive(out/"peer-pin.json",json.dumps(dict(marker_stamp=ms,evidence_stamp=es,
              peer_pid=pid,peer_start=start,exe_stamp=stamp)).encode()+b"\n")

def collect_receipts(client_db, output):
    if os.geteuid()!=0:
        raise ValueError("independent root collector required")
    from hosted import observe_receipts
    observe_receipts(client_db,output)

def negative_snapshot(broker_db,client_db):
    # Separate DB transactions; observer/controller must bracket the fault
    # with quiescent stable snapshots, otherwise BLOCKED. No credentials.
    from verify import collect_journals,errors,read_rows,db
    errors.clear()
    _,broker=collect_journals(Path(client_db),Path(broker_db))
    if errors:
        raise ValueError("journal projection incomplete")
    with closing(db(Path(client_db))) as c:
        c.execute("BEGIN")
        outbox=read_rows(c,"SELECT id,ord,receipt,quarantined FROM outbox ORDER BY ord")
        claims=read_rows(c,"SELECT status,leased FROM claims ORDER BY rowid")
    return dict(broker=broker,client_outbox=outbox,client_claims=claims)
