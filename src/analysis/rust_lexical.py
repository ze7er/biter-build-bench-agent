"""Rust delimiter balance outside comments and literals; not a Rust compiler.

Nested block comments, ordinary/raw strings, characters and lifetimes are
distinguished. Balanced tokens say nothing about types, cfg or ABI correctness.
"""
import re


def inspect_rust_lexical(path, text):
    result = dict(path=path, scope='rust_lexical_delimiters_only', status='no_lexical_defect',
                  issues=[], target_build='not_run', full_rust_syntax='not_checked')
    if len(text)>256000:
        result['status']='unavailable'
        return result
    stack=[]; i=0; n=len(text)
    def fail(kind, pos, **details):
        result['status']='source_error'
        result['issues'].append(dict(path=path,line=text.count('\n',0,pos)+1,type=kind,
            hint='Check the actual Rust token boundaries, not the apparent comment formatting. A literal */ ends a block comment even inside prose; prefer // comments for text containing delimiter spellings. Keep nested comments and string/character literals balanced. This check does not compile the source.',**details))
        return result
    while i<n:
        if text.startswith('//',i):
            end=text.find('\n',i+2); i=n if end<0 else end+1
            continue
        if text.startswith('/*',i):
            start=i;depth=1;i+=2
            while i<n and depth:
                if text.startswith('/*',i):depth+=1;i+=2
                elif text.startswith('*/',i):depth-=1;i+=2
                else:i+=1
            if depth:return fail('rust_unterminated_block_comment',start)
            continue
        # A prefix must start at a token boundary. r#ident is not a raw string.
        raw=(re.match(r'(?:br|cr|r)(#*)"',text[i:])
             if i==0 or not (text[i-1].isalnum() or text[i-1]=='_') else None)
        if raw:
            close='"'+raw[1];end=text.find(close,i+raw.end())
            if end<0:return fail('rust_unterminated_raw_string',i)
            i=end+len(close);continue
        if text[i]=='"':
            start=i;i+=1
            while i<n:
                if text[i]=='\\':i+=2
                elif text[i]=='"':i+=1;break
                else:i+=1
            else:return fail('rust_unterminated_string',start)
            continue
        if text[i]=="'":
            # A one-character or escaped character literal, otherwise a
            # lifetime/label apostrophe. Byte chars naturally reach this too.
            char=re.match(r"'(?:[^'\\\n]|\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|[^\n]))'",text[i:])
            if char:i+=char.end();continue
        token=text[i]
        if token in '([{':stack.append((token,i))
        elif token in ')]}':
            expected={')':'(',']':'[','}':'{'}[token]
            if not stack or stack[-1][0]!=expected:
                return fail('rust_unmatched_closing_delimiter',i,delimiter=token,
                            open_delimiter=stack[-1][0] if stack else None)
            stack.pop()
        i+=1
    if stack:return fail('rust_unclosed_delimiter',stack[-1][1],delimiter=stack[-1][0])
    return result
