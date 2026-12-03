"""Observed libuv thread-id types and unsynchronized Lua worker lifetimes."""
import re
from src.domains.portability.simd_inspection import STRINGS, uncomment

DOCUMENTATION='https://docs.libuv.org/en/v1.x/threading.html'


def address_conflict(path, text):
    code=STRINGS.sub(lambda m:' '*len(m[0]),uncomment(text))
    fields=set(re.findall(r'\buv_thread_t\s+(\w+)\s*;',code))
    for match in re.finditer(r'\b(uv_thread_(?:get|set)priority)\s*\(\s*&\s*(\w+\s*(?:->|\.)\s*(\w+))',code):
        if match[3] not in fields:
            continue
        return dict(type='thread_id_address_for_value_api',path=path,
            line=code.count('\n',0,match.start())+1,api=match[1],
            observed_field_type='uv_thread_t',supplied_first_argument='&'+match[2],
            documented_first_parameter='uv_thread_t tid',since_version='1.48.0',
            documentation=DOCUMENTATION,
            reason="The priority APIs take a uv_thread_t value, while uv_thread_join takes a pointer. The actual field is already a uv_thread_t; adding & changes it into the wrong argument type and does not extend the target thread lifetime.")
    return None


def lifetime_examples(box):
    if not (box.root/'tests').is_dir():
        return []
    facts=[]
    for file in sorted((box.root/'tests').glob('**/*.lua'))[:160]:
        box.budget.check_time()
        if file.is_symlink() or file.stat().st_size>256000:
            continue
        path=file.relative_to(box.root).as_posix()
        text=box.read(path)
        if ':setpriority(' not in text or '.thread_self(' not in text:
            continue
        for match in re.finditer(r'\blocal\s+(\w+)\s*=\s*\w+\.new_thread\s*\(\s*function\s*\([^)]*\)([\s\S]{1,1600}?)\bend\s*\)\s*([\s\S]{0,1000}?)\b\1\s*:\s*join\s*\(',text):
            worker,parent=match[2],match[3]
            calls=re.findall(r'\b'+re.escape(match[1])+r'\s*:\s*((?:get|set)priority)\s*\(',parent)
            if not calls or '.thread_self(' not in worker:
                continue
            if re.search(r'\b(?:while|repeat|sleep|wait|barrier|semaphore|receive)\b',worker):
                continue
            facts.append(dict(path=path,type='priority_test_worker_lifetime_unprotected',
                line=text.count('\n',0,match.start())+1,thread_variable=match[1],
                parent_operations=calls,worker_source=worker.strip()[:900],
                documentation=DOCUMENTATION,
                reason="This worker can return without waiting for the parent's priority operations. A later join does not keep it alive during those earlier calls. Keep the complete checks in the live worker or introduce real lifetime synchronization; retain the public specified-thread API."))
    return facts[:4]



def lua_comments(text):
    pattern=r"('(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\")|--(?:\[(=*)\[[\s\S]*?\]\2\]|[^\n]*)"
    return re.sub(pattern,lambda m:m[1] if m[1] else ''.join('\n' if x=='\n' else ' ' for x in m[0]),text)


def lua_api_conflict(box,path,before,after):
    if not path.endswith('.lua') or not hasattr(box,'path'):return None
    module=box.path('src/luv.c')
    if not module.is_file() or module.is_symlink() or module.stat().st_size>512000:return None
    source=box.read('src/luv.c')
    registry=re.search(r'\bluv_functions\[\]\s*=\s*\{([\s\S]*?)^\s*\};',source,re.M)
    if not registry or not re.search(r'\bluaL_newlib\s*\(\s*L\s*,\s*luv_functions\s*\)',source):return None
    exports=set(re.findall(r'\{\s*"([A-Za-z_]\w*)"\s*,',registry[1]))
    clean=lua_comments(after);old=lua_comments(before)
    aliases=set(re.findall(r'\blocal\s+(\w+)\s*=\s*require\s*\(?\s*[\'"]luv[\'"]',clean))
    if not aliases:return None
    quoted=r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|\[(=*)\[[\s\S]*?\]\1\]"
    mask=lambda text:re.sub(quoted,lambda m:''.join('\n' if x=='\n' else ' ' for x in m[0]),text)
    code,previous=mask(clean),mask(old)
    for m in re.finditer(r'\b(\w+)\s*\.\s*(\w+)\s*\(',code):
        alias,name=m.groups()
        if alias not in aliases or name in exports or re.search(r'\b'+re.escape(alias)+r'\s*\.\s*'+re.escape(name)+r'\s*\(',previous):continue
        if re.search(r'\b'+re.escape(alias)+r'\s*\.\s*'+re.escape(name)+r'\s*=',code):continue
        return dict(type='lua_module_member_not_exported',path=path,line=code.count('\n',0,m.start())+1,
            module='luv',member=name,alias=alias,export_registry='src/luv.c:luv_functions',
            reason='This newly added call uses a local alias bound to require("luv"), but the supplied source module does not export that function in its actual Lua registration table. A similarly named filesystem or stream API has its own parameter and handle contract; use the real public interface rather than inventing a module member.')
    docs=box.path('docs.md')
    if not docs.is_file() or docs.stat().st_size>1024000:return None
    text=box.read('docs.md');section=re.search(r'(?m)^###\s+\x60uv\.pipe\([^\n]*([\s\S]*?)(?=^###|\Z)',text)
    if not section or not all(part in section[1] for part in ('**Returns:** \x60table\x60','\x60read\x60','\x60write\x60')):return None
    for m in re.finditer(r'\blocal\s+(\w+)\s*,\s*(\w+)\s*=\s*(?:assert\s*\(\s*)?(\w+)\s*\.\s*pipe\s*\(',code):
        if m[3] not in aliases:continue
        if re.search(re.escape(m[0]),previous):continue
        return dict(type='lua_pipe_table_mistaken_for_two_returns',path=path,line=code.count('\n',0,m.start())+1,
            first_variable=m[1],second_variable=m[2],documentation='docs.md:uv.pipe',
            reason='The supplied binding documentation says uv.pipe returns one table with read/write integer file descriptors, not two handle return values. This multiple assignment leaves the second variable nil on success. Numeric descriptors also use descriptor APIs; a stream handle and its methods require a real stream wrapper.')
    return None
