"""Optional, read-only, participant-approved donor files, never mixed with locked dependencies."""
import hashlib
import json
import re


def catalog(inputs):
    root=inputs/"approved-upstream"
    manifest=root/"catalog.json"
    if root.is_symlink() or manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size>64000:
        return None
    data=json.loads(manifest.read_bytes())
    if not isinstance(data.get("files"),dict) or len(data["files"])>100:
        raise ValueError("Invalid approved upstream catalogue")
    return data


def lookup(inputs,package,version):
    data=catalog(inputs)
    if not data or (package,version)!=(data["source_package"],data["source_version"]):
        return None
    files={}
    total=0
    for name,expected in data["files"].items():
        if not name or name in {".",".."} or any(c in name for c in "/\\:"):
            raise ValueError("Unsafe upstream name")
        path=inputs/"approved-upstream"/name
        if path.is_symlink() or not path.is_file() or path.stat().st_size>2_000_000:
            raise ValueError("Invalid upstream file")
        blob=path.read_bytes();total+=len(blob)
        if total>16_000_000 or hashlib.sha256(blob).hexdigest()!=expected:
            raise ValueError("Upstream evidence integrity failure")
        files[name]=blob.decode("utf-8")
    return {"files":files,"importable":set(data["importable"]),
            "provenance":{k:data[k] for k in ("source_version","node","node_url","node_archive_sha256")}}

def unresolved_symbol_sources(inputs,log,identity):
    names=[]
    for row in log.iter_line_excerpts():
        match=re.search(r"undefined reference to [`'‘]([a-zA-Z_]\w*)['’]",row["text"])
        if match and match[1] not in names:
            names.append(match[1])
        if len(names)>=40:break
    if not names:return {}
    donor=lookup(inputs,identity["source_package"],identity["source_version"])
    found={n:[] for n in names}
    for path,content in sorted(donor["files"].items(),key=lambda item:item[0] not in donor["importable"]):
        for n,line in enumerate(content.splitlines(),1):
            for name in names:
                if len(found[name])==4:continue
                if re.search(r'\b'+name+r'\s*\(',line):
                    found[name].append([path,n,line.strip()[:240]])
    return found
