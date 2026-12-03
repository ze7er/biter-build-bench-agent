"""Read optional local driver facts paired with this invocation's exact log."""
import hashlib
import json
import re

def observed_headers(inputs, receipt):
    path=inputs/"generated-headers.json"
    if not receipt or path.is_symlink() or not path.is_file() or path.stat().st_size>512000:
        return {}
    data=json.loads(path.read_bytes())
    if data.get("log_sha256")!=receipt["log_sha256"]:return {}
    outputs={}
    for name,item in data.get("files",{}).items():
        if re.fullmatch(r"[A-Za-z0-9_]+\.h",name) and hashlib.sha256(item["text"].encode()).hexdigest()==item["sha256"]:
            outputs[name]=item["text"][:10000]
    return outputs


def prior_build(input_dir, case_id):
    receipt = input_dir / "prior-build.json"
    log = input_dir / "initial-build.log"
    if not receipt.is_file() or receipt.is_symlink() or receipt.stat().st_size > 24000:
        return None
    try:
        data = json.loads(receipt.read_bytes())
        if not isinstance(data, dict) or data.get("case_id") != case_id or not case_id:
            return None
        if type(data.get("exit_code")) is not int or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(data.get("image_id"))):
            return None
        if not log.is_file() or log.is_symlink():
            return None
        digest = hashlib.sha256()
        with log.open("rb") as stream:
            for block in iter(lambda: stream.read(65536), b""):
                digest.update(block)
        if digest.hexdigest() != data.get("log_sha256"):
            return None
        return {"exit_code": data["exit_code"], "image_id": data["image_id"], "log_sha256": digest.hexdigest()}
    except (OSError, ValueError, UnicodeError):
        return None


def mismatched_emitter(original_log, target):
    return bool(first_emitter_error(original_log, target))


def first_emitter_error(original_log, target):
    if str(target).lower() not in {"aarch64", "arm64", "arm", "riscv64", "ppc64el", "s390x"}:
        return None
    if original_log is None:
        return None
    for row in original_log.iter_line_excerpts():
        match = re.match(r"(?i)([\w./+-]*(?:to_x86|_x86|x86_64|i386)[\w.-]*\.(?:c|cc|cpp)):\d+(?::\d+)?:\s*(?:fatal )?error:", row["text"])
        if match:
            return {"path":match[1], "log_line":row["number"]}
    return None


def emitter_context(box):
    original = first_emitter_error(getattr(box,"original_log",None), getattr(box,"target_arch",""))
    if not original:
        return None
    try:
        unit = box.read(original["path"])
        make = box.read("Makefile")
    except (OSError, ValueError, UnicodeError):
        return None
    generator = re.search(r'^\s*#\s*include\s*[<"]([^>"\n]*(?:gen|emit|backend)[^>"\n]*(?:x86|i386)[^>"\n]*)[>"]',unit,re.M|re.I)
    if not generator:
        return None
    rows = list(enumerate(make.splitlines(),1))
    relevant = {n for n,t in rows if re.search(r"(?:^\s*(?:ifn?def|ifn?eq)|\b(?:cpu|dsl)\b|[\w.]+(?:\.cpu|\.py)|(?:OBJS|CFLAGS).*?(?:[.]o\b|-D))",t,re.I)}
    return {**original, "included_emitter_header":generator[1], "target_arch":box.target_arch,
            "local_generator_evidence": generator_evidence(box, make),
            "build_rule_excerpts":[[n,t[:260]] for n,t in rows if n in relevant and n>0][-150:],
            "investigate":"Confirm whether this selected file emits host instructions for use by the product on the target. If so, pointer casts will not make that code executable. Follow architecture selection, available interpreter objects and generators; retain the supported host path and functionality. Separate guest CPU families when they have different providers. Inventory generated outputs plus every direct/transitive consumer before parallel make. Use the current stage log and preserve prior valid source."}


def generator_evidence(box, make):
    """Resolve only simple file prerequisites. Do not invoke make, a script or any shell."""
    from pathlib import Path
    records = []
    seen = set()
    for n, line in enumerate(make.splitlines(), 1):
        rule = re.match(r"^([\w%.+-]+\.(?:c|h|cc))\s*:\s*([^#\n]+)",line)
        if not rule:
            continue
        for token in rule[2].split():
            if not re.fullmatch(r"(?:%|[A-Za-z0-9_-]+)\.[A-Za-z]+",token):
                continue
            try:
                matches = sorted(box.root.glob(token.replace("%","*")))
            except OSError:
                continue
            for path in matches[:20]:
                if path.name in seen or not path.is_file() or path.is_symlink():
                    continue
                seen.add(path.name)
                try:
                    lines = box.read(path.name).splitlines()
                except (OSError, ValueError, UnicodeError):
                    continue
                directives=[[i,t.strip()[:200]] for i,t in enumerate(lines,1)
                            if re.match(r"^\s*(?:header|include|prefix|opcode_size)\s+\w",t)]
                headers=[x[1].split()[1] for x in directives if x[1].startswith("header ")]
                consumers=[]
                for header in headers:
                    if Path(header).name!=header:
                        continue
                    for f in sorted(box.root.iterdir()):
                        if f.suffix not in {".c",".h"} or f.is_symlink() or not f.is_file():
                            continue
                        try:
                            if re.search(r'^\s*#\s*include\s*"'+re.escape(header)+r'"',box.read(f.name),re.M):
                                consumers.append(f.name)
                        except (OSError, ValueError, UnicodeError):
                            continue
                records.append(dict(rule_line=n,rule=line.strip(),actual_file=path.name,lines=len(lines),
                                    output_declarations=directives[:10],direct_header_consumers=consumers[:14]))
                if len(records)>=20:
                    return records
    return records


def transitive_units(box, header):
    """Follow local quoted includes backwards without invoking the compiler."""
    from pathlib import Path
    from collections import defaultdict
    parents = defaultdict(list)
    paths = sorted(p for pattern in ("*.[ch]", "*/*.[ch]") for p in box.root.glob(pattern)
                   if p.is_file() and not p.is_symlink() and not p.parent.is_symlink())
    for path in paths[:1600]:
        name = path.relative_to(box.root).as_posix()
        try:
            source = box.read(name)
        except (OSError, ValueError, UnicodeError):
            continue
        for inc in re.findall(r'^\s*#\s*include\s*"([\w./+-]+)"',source,re.M):
            relative = (Path(name).parent/inc).as_posix()
            key = relative if (box.root/relative).exists() or relative==header else inc
            parents[key].append(name)
    queue=[header];seen={header};units=[]
    while queue:
        dependency=queue.pop()
        for consumer in parents[dependency]:
            if consumer not in seen:
                seen.add(consumer)
                if consumer.endswith(".c"):
                    units.append(consumer)
                else:
                    queue.append(consumer)
    return sorted(units)


def literal_targets_cover(make, header, obj):
    """Conservative possible coverage via literal targets or recursively referenced object lists."""
    rules = [m[1] for m in re.finditer(r"(?m)^([^\s#][^:=\n]*?)\s*(?:&:|:)\s*([^#\n]+)",make)
             if re.search(r"(?<![\w.])"+re.escape(header)+r"(?![\w.])",m[2])]
    definitions={}
    for k,v in re.findall(r"(?m)^([A-Za-z_][A-Za-z_0-9]*)\s*[+:?]?=\s*([^#\n]+)",make):
        definitions[k]=definitions.get(k,"")+" "+v
    todo=list(rules);visited=set()
    while todo:
        text=todo.pop()
        if obj in text.split() or "%.o" in text:
            return True
        for var in re.findall(r"\$\(([A-Za-z_]\w*)\)",text):
            if var not in visited and var in definitions:
                visited.add(var);todo.append(definitions[var])
    return False


def unchanged_emitter_issue(box, unchanged_sites):
    paths=set(box.modified_paths())
    if len(paths)!=1:
        return []
    facts=emitter_context(box)
    if not facts or paths!={facts["path"]}:
        return []
    site=next((s for s in unchanged_sites if s.get("path")==facts["path"]),None)
    if site is None:
        return []
    return [dict(type="foreign_emitter_original_site_still_present",path=facts["path"],
        line=site.get("line",1),log_line=site.get("log_line",facts["log_line"]),
        hint="Only the emitter source changed, it still imports the ISA-specific generator header, and an original diagnosed expression is untouched. Inspect selection, producers and running-host ISA. A real replacement or source-supported compatible branch is required; address this original site before closing.")]


def generated_header_issues(box):
    paths = set(box.modified_paths())
    if not paths.intersection({"Makefile","debian/rules"}):
        return []
    facts = emitter_context(box)
    if facts is None:
        return []
    make = box.read("Makefile")
    try:
        rules = box.read("debian/rules")
    except (OSError, ValueError):
        rules = ""
    generators = [s["actual_file"] for s in facts["local_generator_evidence"] if s["actual_file"].endswith((".py",".sh",".pl"))]
    if re.search(r"^\s*(?:-?include|sinclude)\s", make, re.M) or any(s in rules for s in generators):
        return []
    issues = []
    for source in facts["local_generator_evidence"]:
        for _, directive in source["output_declarations"]:
            if not directive.startswith("header ") or not source["direct_header_consumers"]:
                continue
            header = directive.split()[1]
            if (box.root / header).is_file():
                continue
            code = re.sub(r"(?m)#.*$","",make)
            generated = source["actual_file"].rsplit(".",1)[0]+".c"
            generated_first = re.search(r"(?m)^[^#\n:]+:\s*[^#\n]*(?:"+re.escape(generated)+r"|(?:generated|GENERATED)[\w$(){}.-]*)\b",code)
            if generated in rules or header in rules:
                continue
            if header in code:
                single = code.replace("\\\n"," ")
                missing=[]
                for unit in transitive_units(box, header):
                    obj=unit[:-2]+".o"
                    if obj in single and not literal_targets_cover(single,header,obj):
                        missing.append([unit,obj])
                if missing:
                    issues.append(dict(type="generated_header_indirect_consumers_unordered",path="Makefile",line=source["rule_line"],
                        detail={"header":header,"uncovered":missing[:12]},
                        hint="A literal target list does not show an ordering edge for these indirect consumers. Prefer an active portable-only pre-generation step before ANY parallel make (including utility targets), or cover actual main/library/render object sets, declaring this rule after the default goal. Preserve normal x86 builds. If another mechanism covers these, cite its exact producer and dependency."))
                continue
            if generated_first or re.search(r"%(?:\.h|\.inc)\s*(?:&:|:)",code):
                continue
            issues.append(dict(type="untracked_generated_header_consumer",path="Makefile",line=source["rule_line"],
                detail={"header":header,"dsl":source["actual_file"],"consumers":source["direct_header_consumers"]},
                hint="The clean source lacks this header. It is a side effect of the generator, yet a direct consumer can compile without the generator's output as prerequisite. Declare the producer and order ALL consumers (including transitive consumers of project headers) or generate before entering parallel make. Preserve make's original default goal; do not install an empty header."))
    return issues
