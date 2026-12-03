"""Limited Node module ABI counterexamples, inferred from current log/source.

No case names, ABI constants, source execution or new model tool. Only a linked
failed assertion -> CommonJS dispatcher -> pure boolean helper is supported.
Other layouts and conflicting observations return unknown, not a repair failure.
"""
from __future__ import annotations
import hashlib
import json
import posixpath
import re
from src.analysis.js_static import Reader,Unknown,tokens,matching
from src.analysis.relative_modules import ordinary_local_path

def values(ts):return [t.value for t in ts]
def render(ts):return ' '.join(str(t.value) if t.kind!='string' else '__STRING__' for t in ts)

def resolve(root,parent,relative):
    if not relative.startswith(('./','../')):return None
    candidate=posixpath.normpath(posixpath.join(posixpath.dirname(parent),relative))
    if candidate.startswith('../'):return None
    for name in [candidate,candidate+'.js',candidate+'/index.js']:
        if ordinary_local_path(root,name) is not None:return name
    return None

def imports(root,parent,ts):
    """Literal assignment imports, including one materialized ternary branch."""
    result={}
    for i,t in enumerate(ts[:-2]):
        if t.kind!='word' or ts[i+1].value!='=' or (i and ts[i-1].value=='.'):continue
        depth=0;end=i+2
        while end<len(ts):
            value=ts[end].value
            if depth==0 and value in {',',';'}:break
            if ts[end].kind=='punct' and value in {'(','[','{'}:depth+=1
            if ts[end].kind=='punct' and value in {')',']','}'}:depth-=1
            if depth<0:break
            end+=1
        expression=ts[i+2:end];paths=set()
        for j in range(len(expression)-3):
            if values(expression[j:j+2])==['require','('] and expression[j+2].kind=='string' and expression[j+3].value==')':
                path=resolve(root,parent,expression[j+2].value)
                if path:paths.add(path)
        if len(paths)==1:result[t.value]=paths.pop()
    return result

def exports(ts):
    result={}
    for i in range(len(ts)-7):
        if values(ts[i:i+4])!=['module','.','exports','.']:continue
        if ts[i+4].kind=='word' and ts[i+5].value=='=' and ts[i+6].kind=='word' and ts[i+7].value==';':
            if ts[i+4].value in result:raise Unknown('duplicate_export')
            result[ts[i+4].value]=ts[i+6].value
    return result

def outside_function_bodies(reader):
    ranges=[(fn.body[0].offset,fn.body[-1].offset) for fn in reader.functions.values() if fn.body]
    return [(t.kind,t.value) for t in reader.ts if not any(start<=t.offset<=end for start,end in ranges)]

def first_return_string(ts,property_name):
    for i in range(len(ts)-9):
        if values(ts[i:i+6])!=['module','.','exports','.',property_name,'=']:continue
        if values(ts[i+6:i+10])!=['function','(',')','{']:raise Unknown('error_generator_shape')
        end=matching(ts,i+9,'{','}');body=ts[i+10:end]
        if values(body[:2])!=['return','['] or len(body)<3 or body[2].kind!='string':raise Unknown('error_prefix_shape')
        prefix=body[2].value
        if len(prefix.strip())<8 or len(prefix)>200:raise Unknown('error_prefix_limit')
        return prefix
    raise Unknown('error_generator_missing')

def dispatcher(ts,property_name):
    starts=[i for i in range(len(ts)-7) if values(ts[i:i+4])==['module','.','exports','=']]
    if len(starts)!=1:raise Unknown('default_export_count')
    i=starts[0]
    if values(ts[i+4:i+6])!=['function','('] or ts[i+6].kind!='word' or values(ts[i+7:i+9])!=[')','{']:raise Unknown('dispatcher_shape')
    param=ts[i+6].value;end=matching(ts,i+8,'{','}');body=render(ts[i+9:end])
    pattern=(r'if \( ! '+re.escape(param)+r' \. '+re.escape(property_name)+
             r' \( \) \) \{ throw new Error \( (?P<errors>\w+) \. (?P<yes>\w+) \( \) \) ; \} '+
             r'else \{ throw new Error \( (?P=errors) \. (?P<no>\w+) \( \) \) ; \}')
    matches=list(re.finditer(pattern,body))
    if len(matches)!=1:raise Unknown('dispatcher_condition_not_unique')
    if re.search(r'\b(?:Error|'+re.escape(param)+r')\s*=',render(ts)):raise Unknown('dispatcher_shadowing')
    return matches[0].groupdict()

def source(toolbox,path,before=False):
    if before and path in toolbox.before:
        data=toolbox.before[path]
        if data is None:raise Unknown('missing_original_source')
        return data.decode('utf-8')
    return toolbox.read(path)

def one_observed_input(toolbox):
    observations=[]
    for log in toolbox.build_evidence.get('logs',[]):
        runtime=log.get('runtime',{})
        if runtime.get('observations_truncated') or runtime.get('conflicting_abi_values') or runtime.get('conflicting_artifact_identities') or runtime.get('conflicting_node_versions'):
            raise Unknown('conflicting_or_truncated_runtime_observations')
        observations.extend(o for o in runtime.get('observations',[]) if o['kind']=='installed_native_module')
    if len({(o['platform'],o['arch'],o['abi']) for o in observations})!=1:raise Unknown('unique_installed_identity_unavailable')
    item=observations[0]
    aliases={'aarch64':'arm64','x86_64':'x64','x86':'ia32'}
    target=aliases.get(toolbox.target_arch,toolbox.target_arch)
    if not target or item['arch']!=target:raise Unknown('target_arch_not_reconciled')
    if toolbox.target_os and item['platform'].split('_')[0]!=toolbox.target_os:raise Unknown('target_os_not_reconciled')
    return item

def linked_failure(toolbox,provider,property_name,candidates):
    """Require an original failed test stack and its concrete import/call chain."""
    log=toolbox.log
    if 'AssertionError' not in log:raise Unknown('assertion_failure_not_reported')
    for testpath in candidates:
        stack_matches=list(re.finditer(r'(?:\(|\s)'+re.escape(testpath)+r':(?P<line>\d+)(?::\d+)?\)?',log))
        if not stack_matches:continue
        test=source(toolbox,testpath)
        if source(toolbox,testpath,True)!=test:continue
        test_tokens=tokens(test);test_imports=imports(toolbox.root,testpath,test_tokens)
        env_aliases=[name for name,path in test_imports.items() if path==provider]
        for alias,caller in test_imports.items():
            if caller==provider:continue
            calltext=source(toolbox,caller)
            if source(toolbox,caller,True)!=calltext:continue
            call_tokens=tokens(calltext)
            try:branch=dispatcher(call_tokens,property_name)
            except Unknown:continue
            if not any([alias,'(',env,')']==values(test_tokens[i:i+4]) for env in env_aliases for i in range(len(test_tokens)-3)):continue
            errpath=imports(toolbox.root,caller,call_tokens).get(branch['errors'])
            if not errpath:continue
            error_source=source(toolbox,errpath)
            if source(toolbox,errpath,True)!=error_source:continue
            errtokens=tokens(error_source)
            actual_prefix=first_return_string(errtokens,branch['yes'])
            expected_prefix=first_return_string(errtokens,branch['no'])
            # The current caught error must match the false branch; the original
            # assertion must require the alternative branch's literal prefix.
            caught=[m for m in stack_matches if 'AssertionError' in log[max(0,m.start()-1800):m.start()] and
                    'Caught error:' in log[max(0,m.start()-1800):m.start()] and actual_prefix in log[max(0,m.start()-1800):m.start()]]
            if not caught:continue
            if not re.fullmatch(r'[A-Za-z0-9 _-]+',expected_prefix.strip()):raise Unknown('complex_expected_error_prefix')
            literal_match=any(t.kind=='string' and t.value.startswith(expected_prefix.strip()) for t in test_tokens)
            validator=(r'\w+ \. throws \( function \( \) \{ '+re.escape(alias)+r' \( (?:'+
                '|'.join(map(re.escape,env_aliases))+r') \) ; \} , function \( (?P<error>\w+) \) \{ var (?P<regex>\w+) = new RegExp '+
                r'\( __STRING__[\w. +_]{0,300} \) ; if \( \( (?P=error) instanceof Error \) \) '+
                r'\{ return (?P=regex) \. test \( (?P=error) \) ; \} \} \) ;')
            if not literal_match or not re.search(validator,render(test_tokens)):continue
            return {'test_path':testpath,'dispatcher_path':caller,'error_provider_path':errpath,
                    'reported_error_prefix':actual_prefix,'expected_error_prefix':expected_prefix,
                    'failed_test_source_line':int(caught[0]['line']),
                    'condition':'!argument.'+property_name+'()'}
    raise Unknown('current_failure_call_chain_not_established')

def review_runtime_branches(toolbox,modified):
    result={'status':'unknown','scope':'observed_input_source_counterexample_only',
            'items':[],'limitations':[],'repository_code_executed':False,'target_build':'not_run'}
    providers=[p for p in modified[:32] if p.endswith(('.js','.cjs'))]
    if not providers:return result
    try:observed=one_observed_input(toolbox)
    except Unknown as exc:result['limitations']=[str(exc)];return result
    process={'platform':observed['platform'],'arch':observed['arch'],'versions':{'modules':str(observed['abi'])}}
    candidates=[p for p in dict.fromkeys(getattr(toolbox,'current_source_paths',[])+
                                  [key[0] for key in toolbox.recent_reads]) if p.endswith(('.js','.cjs')) and ordinary_local_path(toolbox.root,p) is not None][:32]
    for provider in providers:
        try:
            toolbox.budget.check_time()
            before=source(toolbox,provider,True);after=source(toolbox,provider)
            if 'process.versions.modules' not in before:continue
            if set(modified)!={provider}:raise Unknown('other_changed_files_require_manual_source_review')
            original=Reader(before,process);updated=Reader(after,process)
            if outside_function_bodies(original)!=outside_function_bodies(updated):raise Unknown('top_level_changes_outside_checked_functions')
            mapping=exports(original.ts)
            if mapping!=exports(updated.ts):raise Unknown('public_exports_changed')
            for property_name,fn in mapping.items():
                toolbox.budget.check_time()
                a=Reader(before,process);b=Reader(after,process)
                try:old=a.call(fn);new=b.call(fn)
                except (Unknown,TypeError,KeyError,IndexError):continue
                if type(old) is not bool or type(new) is not bool or not a.runtime_read or old is not False:continue
                changed={name for name in a.functions.keys()|b.functions.keys() if name not in a.functions or name not in b.functions or
                    (a.functions[name].params,[(t.kind,t.value) for t in a.functions[name].body])!=(b.functions[name].params,[(t.kind,t.value) for t in b.functions[name].body])}
                if not changed <= a.visited|b.visited:raise Unknown('other_function_changes_outside_checked_predicate')
                try:chain=linked_failure(toolbox,provider,property_name,candidates)
                except Unknown as exc:
                    result['limitations'].append(str(exc));continue
                fn_before=a.functions[fn];fn_after=b.functions[fn]
                result['items'].append({'status':'confirmed_counterexample' if new is False else 'local_counterexample_resolved',
                    'provider_path':provider,'export':property_name,'observed_input':observed,
                    'before_value':old,'after_value':new,'before_source_line':before[:fn_before.offset].count('\n')+1,
                    'after_source_line':after[:fn_after.offset].count('\n')+1,**chain,
                    'qualification':'Installed identity is used as the explicit source-review input; this is not execution or full-build proof.'})
                break
        except (Unknown,ValueError,UnicodeError,OSError,TypeError,KeyError,IndexError,RecursionError) as exc:
            result['limitations'].append(str(exc)[:120])
    if any(item['status']=='confirmed_counterexample' for item in result['items']):result['status']='confirmed_counterexample'
    elif result['items']:result['status']='local_counterexample_resolved'
    result['limitations']=list(dict.fromkeys(result['limitations']))[:4]
    result['fingerprint']=hashlib.sha256(repr([(i['provider_path'],i['export'],i['observed_input']['abi'],i['after_value']) for i in result['items']]).encode()).hexdigest()[:20]
    result['items'].sort(key=lambda item:item['status']!='confirmed_counterexample')
    result['items_omitted']=max(0,len(result['items'])-1);result['items']=result['items'][:1]
    for field in ['qualification','error_provider_path','dispatcher_path','test_path','reported_error_prefix','expected_error_prefix']:
        if len(json.dumps(result,ensure_ascii=False))<=3500:break
        for item in result['items']:item.pop(field,None)
        result['details_truncated']=True
    return result
