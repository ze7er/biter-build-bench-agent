"""Narrow static Perl hash-string check. Never execute code or claim full syntax."""
from __future__ import annotations
import difflib
from pathlib import Path
import re

PAIR={'(':')','[':']','{':'}','<':'>'}
KEY=re.compile(r'\b[A-Za-z_]\w*\s*=>\s*$')

def scan_hash_strings(text,check_time=lambda:None):
    """Skip ordinary strings, q/qq/qw literals, POD, comments and simple heredocs.

    Only flag a quoted hash value immediately followed by another quoted string
    without an operator. Other constructs and unmatched quotes remain unverified.
    """
    issues=[];heredocs=[];pod=False;state=None;depth=0;hash_value=False
    def result(unverified_line=None):
        return {'issues':issues,'unverified_from_line':unverified_line}
    for number,line in enumerate(text.splitlines(),1):
        if number%128==0:check_time()
        if heredocs:
            if line.strip()==heredocs[0]:heredocs.pop(0)
            continue
        if state is None and re.match(r'^=(?:pod|head\d|over|item|begin|for)\b',line):pod=True
        if pod:
            if re.match(r'^=cut\b',line):pod=False
            continue
        i=0
        while i<len(line):
            char=line[i]
            if state:
                if char=='\\':i+=2;continue
                opening,closing=state
                if opening!=closing and char==opening:depth+=1
                elif char==closing:
                    depth-=1
                    if depth==0:
                        if hash_value and closing=="'" and line[i+1:].lstrip().startswith("'"):
                            issues.append({'line':number,'type':'perl_adjacent_string_literals',
                             'hint':"Adjacent Perl string literals need an operator; escape a literal apostrophe as \\' inside a single-quoted string, or remove the unnecessary quoted comment."})
                            if len(issues)>=24:return result(number)
                        state=None;hash_value=False
                i+=1;continue
            if char=='#':break
            heredoc=re.match(r'<<\s*(?:[\'\"]([A-Za-z_]\w*)[\'\"]|([A-Za-z_]\w*))',line[i:])
            if heredoc:
                heredocs.append(heredoc[1] or heredoc[2]);i+=heredoc.end();continue
            boundary=i==0 or line[i-1] not in '$@%&ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_'
            quote=re.match(r'(qq|qw|qx|qr|q|tr|m|s|y)(\s*)([^\s])',line[i:]) if boundary else None
            if quote and not (quote[2]=='' and re.match(r'\w',quote[3])) and not line[i+len(quote[1]):].lstrip().startswith('=>'):
                # q/qq/qw are skipped. Regexes and other quote operators can
                # have separate grammars; stop rather than diagnose their text.
                if quote[1] not in {'q','qq','qw'} or quote[3]=='\\' or (quote[2] and quote[3]=='#'):
                    return result(number)
                opening=quote[3];state=(opening,PAIR.get(opening,opening));depth=1;hash_value=False;i+=quote.end();continue
            if boundary and re.fullmatch(r'(?:qq|q)\s*',line[i:]):return result(number)
            if line[i:].startswith('//'):
                # Defined-or (including //=) or an empty regex; neither opens
                # a multiline literal. No expression semantics are inferred.
                i+=2;continue
            if char=='/' or line[i:].startswith('<<'):
                # A bare regex/division or unsupported heredoc needs a parser.
                return result(number)
            if char in "'\"":
                state=(char,char);depth=1;hash_value=char=="'" and bool(KEY.search(line[:i]));i+=1;continue
            i+=1
    return result((len(text.splitlines()) or 1) if state or heredocs or pod else None)

def adjacent_hash_strings(text,check_time=lambda:None):
    return scan_hash_strings(text,check_time)['issues']

def review_perl_quotes(changes,check_time=lambda:None):
    issues=[];checked=[];unverified=[]
    for change in changes:
        if Path(change.path).suffix.lower() not in {'.pl','.pm','.pd'}:continue
        check_time()
        before=change.before or '';after=change.after
        changed=set()
        for tag,_,_,start,end in difflib.SequenceMatcher(None,before.splitlines(),after.splitlines(),autojunk=True).get_opcodes():
            if tag!='equal':changed.update(range(start+1,end+1))
        old=adjacent_hash_strings(before,check_time)
        old_signatures={(item['type'],before.splitlines()[item['line']-1]) for item in old}
        scan=scan_hash_strings(after,check_time)
        if scan['unverified_from_line'] is not None:
            unverified.append({'path':change.path,'from_line':scan['unverified_from_line'],
                               'reason':'quote_or_expression_requires_full_perl_parser'})
        for item in scan['issues']:
            if item['line'] in changed and (item['type'],after.splitlines()[item['line']-1]) not in old_signatures:
                issues.append({'path':change.path,**item})
        checked.append(change.path)
    return {'scope':'perl_hash_string_quote_review','status':'source_error' if issues else 'unavailable',
            'issues':issues,'checked':checked,'full_perl_syntax':'not_checked','source_execution':'not_run',
            'unverified_regions':unverified,
            'limitations':['Only newly introduced adjacent quoted hash literals are recognized.',
                           'No Perl parser, template generation or target build was run.']}
