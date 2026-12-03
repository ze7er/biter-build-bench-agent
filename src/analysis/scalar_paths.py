"""Bounded scalar hypothesis calculator. No eval, compiler or repository execution.

Programs are caller-authored models, NOT extracted C and NOT target execution.
Only literals, variables, logical/comparison operators, unary +/- and explicitly
sized assignments are modeled. Unsupported or nonportable behavior stays unknown.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
import math
import re

NUMBER=r'(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?'
TOKEN=re.compile(r'\s*('+NUMBER+r'|[A-Za-z_]\w*|&&|\|\||==|!=|<=|>=|[()!+<>-])')
NAME=re.compile(r'^[A-Za-z_]\w{0,31}$')
PRECEDENCE={'||':1,'&&':2,'==':3,'!=':3,'<':4,'>':4,'<=':4,'>=':4}

class Unknown(ValueError):
    pass

@dataclass(frozen=True)
class Scalar:
    value: int | float
    kind: str | None = None

def numeric(value):
    if type(value) not in (bool,int,float) or abs(value)>2**53 or not math.isfinite(value):
        raise ValueError('Use finite scalar numbers with absolute value <= 2**53.')
    return value

class Expression:
    def __init__(self,text):
        if not isinstance(text,str) or not 1<=len(text)<=160:
            raise ValueError('Each expression must contain 1..160 characters.')
        self.tokens=[];position=0
        while position<len(text.rstrip()):
            match=TOKEN.match(text,position)
            if not match:raise Unknown('unsupported_expression_syntax')
            self.tokens.append(match[1]);position=match.end()
        if len(self.tokens)>64:raise ValueError('Expression token limit exceeded.')
        self.position=0;self.tree=self.parse()
        if self.position!=len(self.tokens):raise Unknown('unsupported_expression_syntax')

    def parse(self,minimum=1):
        if self.position>=len(self.tokens):raise Unknown('incomplete_expression')
        token=self.tokens[self.position];self.position+=1
        if token in ('!','+','-'):
            left=('unary',token,self.parse(5))
        elif token=='(':
            left=self.parse()
            if self.position>=len(self.tokens) or self.tokens[self.position]!=')':raise Unknown('unbalanced_parentheses')
            self.position+=1
        elif re.fullmatch(NUMBER,token):
            left=('value',numeric(float(token) if any(x in token for x in '.eE') else int(token)))
        elif NAME.fullmatch(token):left=('name',token)
        else:raise Unknown('unsupported_expression_syntax')
        while self.position<len(self.tokens):
            op=self.tokens[self.position];priority=PRECEDENCE.get(op,0)
            if priority<minimum:break
            self.position+=1;left=('binary',op,left,self.parse(priority+1))
        return left

    def run(self,values):
        def visit(node):
            if node[0]=='value':return Scalar(node[1],'double' if type(node[1]) is float else None)
            if node[0]=='name':
                if node[1] not in values:raise Unknown('undefined_variable')
                return values[node[1]]
            if node[0]=='unary':
                value=visit(node[2])
                if node[1]=='!':return Scalar(int(not value.value),'int32_t')
                if node[1]=='-' and value.kind=='uint32_t':raise Unknown('unsigned_unary_promotion_not_modeled')
                if node[1]=='-' and value.kind=='int32_t' and value.value==-(2**31):raise Unknown('signed_unary_overflow')
                kind='int32_t' if value.kind in {'bool','char','signed char','unsigned char','int8_t','uint8_t','int16_t','uint16_t'} else value.kind
                return Scalar(-value.value if node[1]=='-' else +value.value,kind)
            op=node[1];left=visit(node[2])
            # Do not evaluate unused variable references in dead branches.
            if op=='&&':return Scalar(int(bool(left.value) and bool(visit(node[3]).value)),'int32_t')
            if op=='||':return Scalar(int(bool(left.value) or bool(visit(node[3]).value)),'int32_t')
            right=visit(node[3])
            # Do not silently apply Python comparison rules to unsupported C
            # signed/unsigned promotions. Comparison with zero is invariant.
            if ((left.kind=='uint32_t' and right.kind!='uint32_t' and right.value!=0)
                    or (right.kind=='uint32_t' and left.kind!='uint32_t' and left.value!=0)):
                raise Unknown('mixed_uint32_comparison_not_modeled')
            a,b=left.value,right.value
            return Scalar(int({'==':lambda:a==b,'!=':lambda:a!=b,
                              '<':lambda:a<b,'>':lambda:a>b,
                              '<=':lambda:a<=b,'>=':lambda:a>=b}[op]()),'int32_t')
        return visit(self.tree)

def convert(value,kind):
    if kind is None:return value
    if kind=='bool':return int(bool(value))
    if kind=='double':return float(value)
    if kind=='char':
        integer=math.trunc(value)
        if 0<=integer<=127:return integer
        raise Unknown('plain_char_signedness_not_established')
    if kind in ('signed char','unsigned char'):
        bits=8;unsigned=kind.startswith('unsigned')
    else:
        bits=int(re.search(r'\d+',kind)[0]);unsigned=kind.startswith('u')
    low=0 if unsigned else -(2**(bits-1));high=2**bits-1 if unsigned else 2**(bits-1)-1
    integer=math.trunc(value)
    if low<=integer<=high:return integer
    # C integer->unsigned conversion is modulo; float->integer out of range
    # and signed narrowing require target evidence and must not be guessed.
    if unsigned and type(value) in (int,bool):return integer % 2**bits
    raise Unknown('float_integer_out_of_range' if type(value) is float else 'signed_narrowing_not_established')

def compile_path(statements):
    if not isinstance(statements,list) or not 1<=len(statements)<=12:
        raise ValueError('Each path needs 1..12 assignments.')
    compiled=[]
    for line in statements:
        if not isinstance(line,str) or len(line)>220:raise ValueError('Assignment length limit exceeded.')
        match=re.fullmatch(r'\s*(?:(bool|double|char|signed char|unsigned char|u?int(?:8|16|32)_t)\s+)?([A-Za-z_]\w{0,31})\s*=(?!=)\s*(.+?)\s*;?\s*',line)
        if not match:raise Unknown('unsupported_assignment_syntax')
        kind,name,expression=match.groups()
        compiled.append((kind,name,Expression(expression.removesuffix(';').rstrip())))
    return compiled

def run_path(program,inputs,result):
    values={k:Scalar(v,'double' if type(v) is float else None) for k,v in inputs.items()};declared={};trace=[]
    try:
        for index,(kind,name,expression) in enumerate(program,1):
            if kind:
                if name in declared:raise Unknown('variable_redeclaration')
                declared[name]=kind
            expression_value=expression.run(values);kind=declared.get(name)
            value=convert(expression_value.value,kind)
            values[name]=Scalar(value,kind or expression_value.kind)
            trace.append({'step':index,'variable':name,'value':value,'type':values[name].kind})
        if not any(step['variable']==result for step in trace):raise Unknown('result_not_assigned')
        return {'status':'modeled','value':values[result].value,'steps':trace}
    except Unknown as exc:
        return {'status':'unknown','reason':str(exc),'steps':trace,'unknown_step':len(trace)+1}

def compare_paths(before,after,samples,result):
    if not NAME.fullmatch(result):raise ValueError('Use a scalar result variable name.')
    if not isinstance(samples,list) or not 1<=len(samples)<=8:raise ValueError('Use 1..8 samples.')
    validated=[]
    for sample in samples:
        if (not isinstance(sample,dict) or not {'inputs','expected'}<=set(sample)
                or set(sample)-{'inputs','expected','sample_id','correction'}):
            raise ValueError('Each sample requires inputs and expected; optional sample_id and correction.')
        if 'sample_id' in sample and (not isinstance(sample['sample_id'],str) or not re.fullmatch(r's\d{4}',sample['sample_id'])):
            raise ValueError('Reuse a sample_id returned by this tool, such as s0001.')
        if 'correction' in sample and 'sample_id' not in sample:
            raise ValueError('A correction must name the existing sample_id.')
        inputs=sample['inputs']
        if not isinstance(inputs,dict) or not 1<=len(inputs)<=12 or any(not isinstance(k,str) or not NAME.fullmatch(k) for k in inputs):
            raise ValueError('Each sample needs 1..12 named input scalars.')
        validated.append(({k:numeric(v) for k,v in inputs.items()},numeric(sample['expected']),
                          {k:sample[k] for k in ('sample_id','correction') if k in sample}))
    unsupported=None
    try:programs=[compile_path(before),compile_path(after)]
    except Unknown as exc:
        unsupported=str(exc)
    rows=[];counterexamples=0;unknown=0;unchanged_failures=0;baseline_failures=0
    for index,(inputs,expected,metadata) in enumerate(validated,1):
        a,b=([{'status':'unknown','reason':unsupported,'steps':[]} for _ in range(2)] if unsupported
             else [run_path(p,inputs,result) for p in programs])
        row={'sample':index,'inputs':inputs,'expected':expected,'before':a,'after':b,**metadata}
        if a['status']=='unknown' or b['status']=='unknown':unknown+=1
        if a['status']=='modeled' and a['value']!=expected:baseline_failures+=1
        if b['status']=='unknown':row['assessment']='unknown'
        elif b['value']!=expected:
            counterexamples+=1;row['assessment']='after_mismatches_expected'
            if a['status']=='modeled' and a['value']==b['value']:
                unchanged_failures+=1;row['assessment']='unchanged_failing_value'
        elif a['status']=='unknown':row['assessment']='after_matches_before_unknown'
        elif a['value']==expected:row['assessment']='both_match_no_failure_reproduced'
        else:row['assessment']='modeled_failure_resolved'
        rows.append(row)
    return {'scope':'caller_authored_scalar_model',
            'status':'model_counterexample' if counterexamples else 'unknown' if unknown else 'model_supports_change' if baseline_failures else 'no_failure_reproduced',
            'result':result,'counterexample_count':counterexamples,'unchanged_failure_count':unchanged_failures,
            'unknown_count':unknown,'baseline_failure_count':baseline_failures,'samples':rows,
            'original_log_reproduction':'not_established','source_equivalence':'not_established','target_tests':'not_run',
            'limitations':'Only the supplied scalar model and samples were evaluated. No array layout, grouping, source equivalence, target compiler behavior or build was verified.'}

def source_versions(toolbox,paths):
    return {p:hashlib.sha256(toolbox.read(p).encode()).hexdigest() for p in paths}

def input_signature(inputs):
    """C input types matter: an integer and a float with equal value may differ."""
    return tuple((k,type(v).__name__,v.hex() if type(v) is float else v) for k,v in sorted(inputs.items()))

def correction_evidence(toolbox,correction,versions):
    if (not isinstance(correction,dict) or set(correction)!={'reason','evidence'}
            or not isinstance(correction['reason'],str) or not 8<=len(correction['reason'].strip())<=600
            or not isinstance(correction['evidence'],list) or not 1<=len(correction['evidence'])<=3):
        raise ValueError('correction requires reason (8..600 characters) and 1..3 source evidence ranges.')
    evidence=[];lines=0
    for item in correction['evidence']:
        if (not isinstance(item,dict) or set(item)!={'path','start_line','end_line'}
                or not isinstance(item['path'],str) or item['path'] not in versions
                or type(item['start_line']) is not int or type(item['end_line']) is not int
                or not 1<=item['start_line']<=item['end_line']):
            raise ValueError('Correction evidence must cite current evidence_paths with valid start_line/end_line.')
        path=item['path'];start=item['start_line'];end=item['end_line'];lines+=end-start+1
        if lines>120:raise ValueError('Correction evidence is limited to 120 source lines.')
        visible=any(key[0]==path and value['version']==versions[path][:20]
                    and (r:=value.get('evidence_range')) and r['start_line']<=start<=end<=r['end_line']
                    for key,value in toolbox.recent_reads.items())
        if not visible:raise ValueError('Read the current correction evidence range first: '+path)
        evidence.append({**item,'source_version':versions[path]})
    return {'reason':correction['reason'].strip(),'evidence':evidence,
            'scope':'caller_model_correction_not_target_verification'}

def remember_comparison(toolbox,report,paths):
    """Stable IDs; validate the entire update before committing any review state."""
    versions=source_versions(toolbox,paths)
    pending=dict(getattr(toolbox,'scalar_path_counterexamples',{}))
    reviews=dict(getattr(toolbox,'scalar_path_samples',{}))
    history=list(getattr(toolbox,'scalar_path_corrections',[]));seen=set();rows=[];events=[]
    next_id=max([int(key[1:]) for key in reviews]+[0])+1
    for original in report.get('samples',[]):
        row=dict(original);key=row.get('sample_id')
        if key is not None and key not in reviews:raise ValueError('Unknown sample_id; use an ID returned by this tool.')
        if key is None:
            matches=[k for k,v in reviews.items() if input_signature(v['inputs'])==input_signature(row['inputs'])
                     and v['result']==report['result'] and set(v['source_versions'])==set(paths)]
            if len(matches)>1:raise ValueError('Ambiguous sample; supply its sample_id.')
            if matches:key=matches[0]
            else:key=f's{next_id:04d}';next_id+=1
        if key in seen:raise ValueError('Duplicate sample_id in one comparison; update each sample once.')
        seen.add(key);old=reviews.get(key);correction=row.pop('correction',None)
        changed=old is not None and (input_signature(old['inputs'])!=input_signature(row['inputs']) or old['expected']!=row['expected'])
        if changed and correction is None:
            raise ValueError('Sample '+key+' facts changed. Supply sample_id and correction with reason and current source evidence.')
        if correction is not None:
            if old is None or not changed:raise ValueError('Use correction only to revise an existing sample input or expected value.')
            event={'sample_id':key,'revision':old['revision']+1,
                   'superseded':old,'superseded_counterexample':pending.get(key),
                   **correction_evidence(toolbox,correction,versions)}
            history.append(event);events.append(event)
            pending.pop(key,None)
        a,b=row['before'],row['after']
        kind=('counterexample' if b['status']=='modeled' and b['value']!=row['expected']
              else 'unknown' if a['status']=='unknown' or b['status']=='unknown'
              else 'supports' if a['value']!=row['expected'] else 'control')
        row['sample_id']=key;row['revision']=(old['revision']+1 if changed else old['revision']) if old else 1
        reviews[key]={'sample_id':key,'revision':row['revision'],'inputs':row['inputs'],'expected':row['expected'],
                      'result':report['result'],'after_value':b.get('value'),'kind':kind,'source_versions':versions}
        if row['after']['status']=='modeled':
            if row['after']['value']==row['expected']:pending.pop(key,None)
            else:pending[key]=dict(reviews[key])
        rows.append(row)
    if len(pending)>128 or len(reviews)>128:raise ValueError('At most 128 scalar review samples; reuse and correct existing samples.')
    if len(history)>128:raise ValueError('At most 128 explicit model corrections; resolve remaining evidence gaps before continuing.')
    report['samples']=rows
    report['source_versions']=versions
    toolbox.scalar_path_counterexamples=pending
    toolbox.scalar_path_samples=reviews
    toolbox.scalar_path_corrections=history
    toolbox.scalar_path_comparison=report
    report['corrections']=events
    return report

def comparison_summary(toolbox):
    report=getattr(toolbox,'scalar_path_comparison',None)
    if report is None:return {'status':'not_run','scope':'caller_authored_scalar_model'}
    result={k:report[k] for k in ('status','scope','counterexample_count','unchanged_failure_count','unknown_count','baseline_failure_count','source_equivalence','target_tests') if k in report}
    cache={}
    def current(versions):
        for p in versions:
            if p not in cache:
                try:cache[p]=hashlib.sha256(toolbox.read(p).encode()).hexdigest()
                except (OSError,ValueError,UnicodeError):cache[p]=None
        return {p:cache[p] for p in versions}
    pending=list(getattr(toolbox,'scalar_path_counterexamples',{}).values())
    active=sum(current(row['source_versions'])==row['source_versions'] for row in pending)
    reviews=list(getattr(toolbox,'scalar_path_samples',{}).values())
    stale=[row for row in reviews if current(row['source_versions'])!=row['source_versions']]
    support=sum(row['kind']=='supports' and current(row['source_versions'])==row['source_versions'] for row in reviews)
    unknown=sum(row['kind']=='unknown' and current(row['source_versions'])==row['source_versions'] for row in reviews)
    if active:
        result.update(status='model_counterexample',latest_status=report['status'])
    elif pending or stale or current(report['source_versions'])!=report['source_versions']:
        result.update(status='stale',previous_status=report['status'])
    elif unknown or report['status']=='unknown':
        result.update(status='unknown',latest_status=report['status'])
    elif support:
        result.update(status='model_supports_change',latest_status=report['status'])
    result.update(pending_counterexamples=len(pending),active_counterexamples=active)
    result.update(counterexample_count=active,modeled_failure_samples=support,
                  stale_review_samples=len(stale),unknown_review_samples=unknown)
    pending_ids={row['sample_id'] for row in pending}
    to_review=pending+[row for row in stale if row['sample_id'] not in pending_ids]
    result['pending_samples']=[{'sample_id':p['sample_id'],'revision':p['revision'],'result':p['result'],
                               'inputs':p['inputs'],'expected':p['expected'],'after_value':p['after_value'],
                               'evidence_paths':list(p['source_versions'])[:2]} for p in to_review[:2]]
    result['model_corrections']=len(getattr(toolbox,'scalar_path_corrections',[]))
    result['review_action']='Refresh each pending sample by sample_id after source changes. Keep the same inputs/expected; to correct a mistaken fact, use correction with a reason and current source evidence ranges. Different passing samples cannot clear it. Include input-consumption boundaries. Unknown or already-correct baseline samples do not support a repair; models are not target tests.'
    while len(json.dumps(result,ensure_ascii=False))>1800 and result['pending_samples']:
        result['pending_samples'].pop()
    result['pending_samples_omitted']=len(to_review)-len(result['pending_samples'])
    return result
