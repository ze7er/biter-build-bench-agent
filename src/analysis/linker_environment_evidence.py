"""Expose implicit linker environment producers from original locked tools."""
from pathlib import Path
import re
from src.analysis.dependency_files import DependencyFiles
from src.analysis.linker_failure_evidence import failed_rules


def consumer_contracts(toolbox,log,sources):
    result=dict(issues=[],proposals=[],facts=[])
    for rule in failed_rules(log):
        path=rule['rule_path'];text=sources.get(path)
        extension=re.search(r'(\.[A-Za-z0-9_]+)$',rule['target'])
        if not text or not extension:continue
        rows=text.splitlines()
        start=next((i for i,line in enumerate(rows) if re.match(r'^%'+re.escape(extension[1])+r'\s*:',line)),None)
        if start is None:continue
        end=start+1
        while end<len(rows) and end<start+32:
            line=rows[end]
            if line and not line.startswith(('\t','#')) and not re.match(r'^(?:ifneq|ifeq|ifdef|ifndef|else|endif)\b',line):break
            end+=1
        block='\n'.join(rows[start:end])
        isolation=r'env\s+-u\s+ELF_PACKAGE_METADATA\b'
        protected=bool(re.search(isolation,block) or re.search(r'(?m)^\s*unexport\s+ELF_PACKAGE_METADATA\s*$',text))
        for binding in re.finditer(r'(?m)^\s*([A-Za-z_]\w*)\s*[:+?]?=\s*([^\n]+)',text):
            if re.search(isolation,binding[2]) and any(token in block for token in ['$('+binding[1]+')','${'+binding[1]+'}']):protected=True
        result['facts'].append(dict(kind='failed_firmware_recipe_environment_coverage',path=path,
            target=rule['target'],pattern=rows[start],environment_unset_on_actual_consumer=protected))
        if protected:continue
        saved=toolbox.before.get(path)
        if saved is not None and re.search(isolation,text):
            original=saved.decode(errors='replace')
            removed=re.sub(r'env\s+-u\s+ELF_PACKAGE_METADATA\s+','',text)
            if removed==original:
                code='linker_environment_isolation_on_different_recipe'
                result['issues'].append(dict(type=code,code=code,path=path,line=start+1,
                    target=rule['target'],pattern=rows[start],
                    reason='The only source change adds command-local env -u to another recipe. Such a child environment cannot affect the unchanged failed firmware command. Apply the isolation at the make-reported target consumer.'))
    return result


def inspect(toolbox,log,sources):
    report=dict(issues=[],facts=[],unknown=[],next_steps=[],proposals=[])
    if not ('AVR-CC' in log and re.search(r'ld terminated with signal',log,re.I) and '.axf' in log):return report
    cache=getattr(toolbox,'_original_firmware_environment_producer',None)
    if cache is None:
        reader=DependencyFiles(toolbox.root.parents[1]/'input/dependency-file-index.json')
        cache=[]
        try:
            if not reader.load():return report
            path='/usr/bin/dpkg-buildpackage';row=reader.rows.get(path,{})
            if row.get('content_blob'):
                start=1;lines=[]
                for _ in range(20):
                    toolbox.budget.check_time()
                    page=reader.content(path,start,100);lines.extend(page.get('lines',[]))
                    if not page.get('has_more'):break
                    start=page['next_line']
                selected=set()
                for i,item in enumerate(lines):
                    if 'ELF_PACKAGE_METADATA' in item['text']:
                        selected.update(range(max(0,i-3),min(len(lines),i+4)))
                if selected:
                    cache.append(dict(path=path,sha256=row['sha256'],owners=row['owners'],
                        lines=[lines[i] for i in sorted(selected)]))
        except (OSError,ValueError,UnicodeError):return report
        toolbox._original_firmware_environment_producer=cache
    if not cache:return report
    consumer=consumer_contracts(toolbox,log,sources)
    for field in ('issues','facts','proposals'):report[field].extend(consumer[field])
    candidates=[]
    for path,text in sources.items():
        for number,line in enumerate(text.splitlines(),1):
            if 'ELF_PACKAGE_METADATA' in line:candidates.append(dict(path=path,line=number,text=line[:1000]))
    report['facts'].append(dict(kind='original_cross_linker_environment_producer',producers=cache,
        current_isolation_candidates=candidates[:8],
        semantics='The original packaging driver exports ELF_PACKAGE_METADATA even if the AVR gcc/ld argv contains no package-note option. Patched ELF linkers can read it implicitly; displayed flags alone are not the whole link input. This is a host-package .note.package mechanism, distinct from required simulator .mmcu data.',
        scope='Original locked dependency bytes; no current process or compiler executed. Verify the AVR backend version, actual affected consumer and command-local environment policy.'))
    report['next_steps'].append('Trace automatic ELF_PACKAGE_METADATA into the actual firmware linker. If package-note generation is the failing path, isolate that host-package input only for affected non-host links, retaining .mmcu, original relaxation/stubs, garbage collection, host linker metadata and all tests. Removing --relax does not remove the note-producing environment.')
    if not getattr(toolbox,'_firmware_environment_knowledge_delivered',False):
        toolbox._firmware_environment_knowledge_delivered=True
        toolbox.knowledge.lookup('ELF_PACKAGE_METADATA AVR bare-metal linker implicit package note',origin='source',
            source=dict(kind='original_packaging_environment_producer',evidence_priority=3))
    return report
