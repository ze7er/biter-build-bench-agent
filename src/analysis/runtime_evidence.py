"""Bounded observations from THIS log, never from the host or a case lookup.

An installed filename is an observed artifact identity, not execution proof.
Keep conflicting identities and test overrides separate instead of guessing.
"""
from __future__ import annotations
import json
import re

ARTIFACT = re.compile(r'(?P<platform>linux(?:_musl)?|darwin|freebsd|win32)-(?P<arch>[a-z0-9_]+)-(?P<abi>[0-9]{1,9})[/\\][^\s"\']*\.node\b',re.I)
VERSION = re.compile(r'\b(?:Node\.js\s+v?|using\s+node@)(?P<version>[0-9]+\.[0-9]+\.[0-9]+)\b',re.I)
EXPLICIT_ABI = re.compile(r'\bprocess\.versions\.modules\s*[:=]\s*["\']?(?P<abi>[0-9]{1,9})\b')
OVERRIDE = re.compile(r'process\.env\.|(?:[a-z_]*binary_name)\s*=|Object\.defineProperty|\b(?:mock|fixture|override)\b',re.I)
MAX_OBSERVATIONS = 16

class RuntimeObservations:
    def __init__(self, log_file):
        self.log_file=log_file;self.observations=[];self.seen=set();self.truncated=False
    def add(self, kind, number, line, **values):
        key=(kind,tuple(sorted(values.items())))
        if key in self.seen:return
        if len(self.observations)>=MAX_OBSERVATIONS:
            self.truncated=True;return
        self.seen.add(key)
        self.observations.append({'kind':kind,'log_file':self.log_file,'log_line':number,
                                  'text':line[:300],**values})
    def observe(self, number, line):
        override=bool(OVERRIDE.search(line))
        for match in ARTIFACT.finditer(line):
            kind='test_or_override' if override else 'host_artifact' if re.search(r'\bhost\b',line,re.I) else 'installed_native_module' if re.search(r'\bInstalled to\s+',line,re.I) else 'artifact_reference'
            self.add(kind,number,line,platform=match['platform'].lower(),arch=match['arch'].lower(),abi=int(match['abi']))
        for match in VERSION.finditer(line):
            self.add('test_or_override' if override else 'node_version_output',number,line,version=match['version'])
        for match in EXPLICIT_ABI.finditer(line):
            # A source assignment may be test setup. It is retained as a clue only.
            self.add('test_or_override' if override or '=' in match[0] else 'runtime_abi_output',number,line,abi=int(match['abi']))
    def summary(self):
        identities={(o.get('platform'),o.get('arch'),o['abi']) for o in self.observations if o['kind']=='installed_native_module'}
        abis={o['abi'] for o in self.observations if o['kind'] in {'installed_native_module','runtime_abi_output'}}
        versions={o['version'] for o in self.observations if o['kind']=='node_version_output'}
        return {'scope':'current_original_log_observations','observations':self.observations,
                'conflicting_artifact_identities':len(identities)>1,'conflicting_abi_values':len(abis)>1,
                'conflicting_node_versions':len(versions)>1,
                'observations_truncated':self.truncated,
                'semantics':'artifact_names_and_reported_values_not_target_execution_proof'}

def runtime_context(evidence, max_chars=3500):
    """Small, valid JSON packet suitable for repeated delivery and compaction."""
    value={'scope':'current_original_log_runtime_values','logs':[],'truncated':False,
           'instruction':'Use observed values and original line references. Reconcile artifacts with the failing command/source; separate test overrides and host values. Do not infer ABI solely from a Node major version.'}
    for log in evidence.get('logs',[]):
        runtime=log.get('runtime',{})
        prioritized=sorted(runtime.get('observations',[]),key=lambda o:{'installed_native_module':0,'runtime_abi_output':1,'node_version_output':2}.get(o['kind'],3))
        value['logs'].append({'log_file':log.get('log_file'),
            'observations':prioritized[:8],
            'conflicting_artifact_identities':runtime.get('conflicting_artifact_identities',False),
            'conflicting_abi_values':runtime.get('conflicting_abi_values',False),
            'conflicting_node_versions':runtime.get('conflicting_node_versions',False),
            'observations_truncated':runtime.get('observations_truncated',False) or len(runtime.get('observations',[]))>8})
    while len(json.dumps(value,ensure_ascii=False))>max_chars:
        largest=max(value['logs'],key=lambda item:len(item['observations']),default=None)
        if largest is None or not largest['observations']:break
        largest['observations'].pop();largest['observations_truncated']=True;value['truncated']=True
    return value
