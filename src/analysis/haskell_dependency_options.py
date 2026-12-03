"""Expose bounded original package metadata for a logged temporary GHC link."""
import re
import json
from src.analysis.dependency_files import DependencyFiles


def inspect(toolbox, log):
    if not (re.search(r'/tmp/[^\s]*\.dyn_o', log) and 'R_X86_64_PC32' in log):return []
    cached = getattr(toolbox, '_haskell_registered_link_options', None)
    if cached is not None:return cached
    reader = DependencyFiles(toolbox.root.parents[1] / 'input/dependency-file-index.json')
    records = []
    try:
        if not reader.load():return []
        inspected = 0
        for path, row in sorted(reader.rows.items()):
            if not (row['kind'] == 'file' and '/package.conf.d/' in path and path.endswith('.conf') and row.get('content_blob')):continue
            toolbox.budget.check_time()
            inspected += 1
            if inspected > 512:break
            content = reader.content(path, 1, 100)
            lines = [x['text'] for x in content.get('lines', [])]
            start = next((i for i, line in enumerate(lines) if line.startswith('ld-options:')), None)
            if start is None:continue
            flags = [lines[start]]
            for line in lines[start+1:]:
                if line and not line[0].isspace():break
                flags.append(line)
            flags = '\n'.join(flags)
            if '-Bsymbolic-functions' not in flags:continue
            records.append(dict(path=path, owners=row['owners'], archive_content_sha256=row.get('sha256'),
                name=next((line.split(':',1)[1].strip() for line in lines if line.startswith('name:')), None),
                ld_options=flags[:1400]))
            if len(records) >= 4:break
    except (OSError, ValueError, UnicodeError):return []
    while len(records) > 1 and len(json.dumps(records, ensure_ascii=False)) > 2400:
        records.pop()
    facts = [dict(kind='original_registered_haskell_link_options', entries=records,
        scope='raw_supplied_archive_metadata_not_a_live_package_DB_query',
        semantics='These original dependency options can reach temporary GHC links. Changing own dpkg LDFLAGS does not rewrite registered dependency metadata. Match the dependency/DB to the original link and verify that a private DB or actual link driver really changes that path.')] if records else []
    if facts:
        excerpts=[]
        for path,row in sorted(reader.rows.items()):
            if not ('/Buildsystem/' in path and '/Haskell/' in path and path.endswith('.pm') and row.get('content_blob')):continue
            picked=[]
            start=1
            for _ in range(20):
                try:
                    content=reader.content(path,start,100)
                    page=content.get('lines',[])
                except (OSError,ValueError,UnicodeError):break
                for item in page:
                    if re.search(r'"--package-db=/|shellwords\(\$ENV\{DEB_SETUP_GHC_CONFIGURE_ARGS|"--with-ghc=|DEB_HADDOCK_OPTS|\$tmp_db, .recache.', item['text']):
                        picked.append(dict(line=item['number'],text=item['text']))
                if not content.get('has_more') or not page:break
                start=content['next_line']
            if picked:excerpts.append(dict(path=path,sha256=row['sha256'],lines=picked[:8]))
            if len(excerpts)>=2:break
        if excerpts:facts[0]['original_build_driver_excerpts']=excerpts
    if facts and re.search(r'Using Cabal-3\.12\.1\.0\b',log) and re.search(r'\bhaddock\b',log):
        facts[0]['versioned_consumer_contract']=dict(
            scope='Cabal 3.12.1.0 shared-way Haddock; branch selection still needs inspection',
            ordinary_configure_options_do_not_prove_haddock_coverage=True,
            reason='mkHaddockArgs sharedOpts replaces ghcOptExtra with hcSharedOptions. fromFlags reads separate haddockProgramArgs; Setup haddock supports GHC program options.',
            next_action='Trace the separate documentation invocation and its actual GHC arguments. If using late user linker options, cover both ordinary build and the original Haddock/TH consumer through supported namespaces; a correctly printed Setup configure option alone is insufficient.',
            reference='https://downloads.haskell.org/~ghc/9.10.3/docs/libraries/Cabal-3.12.1.0-8904/src/Distribution.Simple.Haddock.html')
    toolbox._haskell_registered_link_options = facts
    return facts
