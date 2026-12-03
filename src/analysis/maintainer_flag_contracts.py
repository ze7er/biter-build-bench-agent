"""Check literal dpkg flag export and Cabal/GHC argument boundaries."""
import re
import shlex


def inspect(toolbox,log,sources):
    report=dict(issues=[],facts=[],unknown=[],next_steps=[],proposals=[])
    path='debian/rules'
    if path not in sources or not toolbox.before.get(path):return report
    text=sources[path];before=toolbox.before[path].decode('utf-8',errors='replace')
    if 'recompile with -fPIC' in log and set(toolbox.modified_paths()) == {path}:
        shared_pie = any(' -shared ' in line and re.search(r'\s-f(?:PIE|pie)(?:\s|$)', line)
                         for line in log.splitlines())
        if shared_pie:
            for number, line in enumerate(text.splitlines(), 1):
                flags = re.match(r'^export\s+DEB_(?:C|CXX|LD)FLAGS_MAINT_APPEND\s*[:+]?=\s*(.*)', line)
                if flags and any(f in {'-fPIE', '-fpie', '-pie'} for f in flags[1].split('#')[0].split()):
                    report['issues'].append(dict(type='global_pie_flags_on_shared_link',path=path,line=number,
                        reason='The recorded shared link consumes executable PIE flags and fails with a non-PIC relocation. The rules still export PIE globally. Trace both compilation and linking of module objects; disabling LTO alone leaves these flags in effect. Scope executable flags to executable targets, retaining unrelated hardening.'))
    all_export=bool(re.search(r'^\s*\.EXPORT_ALL_VARIABLES\s*:',text,re.M))
    literal_includes=bool(re.search(r'^\s*-?include\s+',text,re.M))
    architecture_conditions=[]
    for number,line in enumerate(text.splitlines(),1):
        stripped=line.strip()
        if re.match(r'^(?:ifeq|ifneq|ifdef|ifndef)\b',stripped):
            architecture_conditions.append(bool(re.search(r'ARCH|CPU|PROCESSOR|arm64|aarch64',stripped)))
        elif stripped=='endif' and architecture_conditions:architecture_conditions.pop()
        match=re.match(r'^\s*(?:(export)\s+)?(DEB_[A-Z0-9_]+_MAINT_(?:APPEND|STRIP|SET))\s*[:+?]?=\s*(.*)',line)
        if match and line not in before.splitlines():
            exported=bool(match[1] or all_export or re.search(r'^\s*(?:override\s+)?export\s+[^\n=]*\b'+re.escape(match[2])+r'\b',text,re.M))
            if not exported:
                fact=dict(kind='new_dpkg_maintainer_flag_binding',path=path,line=number,variable=match[2],
                    exported_in_current_rules=False,includes_need_review=literal_includes,
                    semantics='dpkg-buildflags runs in a child process; a Make-only variable is not its environment.')
                report['facts'].append(fact)
                if not literal_includes:
                    report['issues'].append(dict(type='dpkg_maintainer_flag_not_exported',code='dpkg_maintainer_flag_not_exported',
                        path=path,line=number,variable=match[2],reason='The new maintainer flag is only a Make variable; this rules file has no export, export-all or include producer to put it in the child dpkg-buildflags environment.'))
                    report['next_steps'].append('Export the maintainer flag at the real packaging entry, or demonstrate an actual explicit environment producer. A source assignment alone is not propagation.')
            if 'gcs-report-dynamic' in match[3] and not any(architecture_conditions):
                try:
                    saved_control=toolbox.before.get('debian/control')
                    control=saved_control.decode('utf-8') if saved_control is not None else toolbox.read('debian/control')
                except (OSError,ValueError,UnicodeError):control=''
                architectures=re.findall(r'^Architecture:\s*(.+)$',control,re.M)
                if any(token in {'any','linux-any','amd64','any-amd64'} for row in architectures for token in row.split()):
                    report['issues'].append(dict(type='AArch64_link_option_not_architecture_scoped',code='AArch64_link_option_not_architecture_scoped',
                        path=path,line=number,reason='This package also supports non-AArch64 builds, but an AArch64-specific GNU ld option is appended unconditionally. The x86 emulation rejects this option. Scope it to the actual target architecture or a supported feature-tested target path.'))
                    report['next_steps'].append('Keep the diagnostic control on its supported AArch64 links; preserve the originally supported source-architecture build as well as the current target.')
        setup=re.match(r'^\s*(?:(export)\s+)?(DEB_SETUP_GHC_CONFIGURE_ARGS|DEB_HADDOCK_OPTS)\s*[:+?]?=\s*(.*)',line)
        if setup and line not in before.splitlines() and '.dyn_o' in log:
            variable,value=setup[2],setup[3]
            exported=bool(setup[1] or all_export or re.search(r'^\s*(?:override\s+)?export\s+[^\n=]*\b'+variable+r'\b',text,re.M))
            if not exported and not literal_includes:
                code='haskell_child_option_not_exported'
                report['issues'].append(dict(type=code,code=code,path=path,line=number,variable=variable,
                    reason='The Haskell driver reads this variable from its child-process environment, but the rules have no export or include producer.'))
            try:words=shlex.split(value)
            except ValueError:
                report['unknown'].append(dict(path=path,line=number,reason='nonliteral_Cabal_argument_string'));continue
            raw=[word for word in words if word in {'-optl','-Bsymbolic','-Bsymbolic-functions',
                '-package-db','-clear-package-db','-global-package-db','-no-global-package-db','-no-user-package-db'}
                 or word.startswith(('-optl-','-package-db='))]
            if raw:
                report['issues'].append(dict(type='GHC_link_option_at_Cabal_argument_level',code='GHC_link_option_at_Cabal_argument_level',
                    path=path,line=number,options=raw,reason='These are raw GHC/link-driver options, but '+variable+' is parsed as Cabal Setup command arguments. They are outside any --ghc-option/--ghc-options value.'))
                report['next_steps'].append('Use the actual supported frontend option namespace and verify final ordering/consumer coverage. Do not append raw -optl arguments directly to Cabal configure arguments.')
            if variable=='DEB_HADDOCK_OPTS' and any(word=='--optghc' or word.startswith('--optghc=') for word in words):
                code='Haddock_option_at_Setup_argument_level'
                report['issues'].append(dict(type=code,code=code,path=path,line=number,variable=variable,
                    reason='This environment variable supplies Setup haddock arguments. --optghc belongs to the underlying Haddock executable, not Setup. Use Setup GHC program options or an explicit Haddock program-option bridge.'))
                report['next_steps'].append('Keep the two documentation frontends distinct: Setup haddock accepts --ghc-option(s), or --haddock-option to forward an actual Haddock option. Do not place raw --optghc directly at Setup level.')
            escaped_space=bool(re.search(r'\\[ \t]',value))
            if variable=='DEB_HADDOCK_OPTS' and (escaped_space or re.search(r'''["'][^"']*\s[^"']*["']''',value)):
                from src.analysis.haskell_dependency_options import inspect as dependency_options
                evidence=dependency_options(toolbox,log)
                driver_lines=[item['text'] for fact in evidence
                    for driver in fact.get('original_build_driver_excerpts',[])
                    for item in driver.get('lines',[])]
                if any('split($SPACE, $ENV{DEB_HADDOCK_OPTS}' in item for item in driver_lines):
                    code='haddock_driver_whitespace_split_escape' if escaped_space else 'haddock_driver_whitespace_split_quotes'
                    report['issues'].append(dict(type=code,code=code,path=path,line=number,variable=variable,
                        reason='The actual supplied driver splits this environment string on whitespace, without shell quote or backslash processing. Quotes or a backslash before a space do not keep a multiword value in one argument.'))
                    report['next_steps'].append('Use supported single-argument program options (or repeated --ghc-option values) that survive the observed driver split; do not rely on shell quotes inside this environment value.')
            # GHC invokes a C compiler driver for its system linker. A bare
            # -Bsymbolic at that boundary is a GCC -B search prefix, not the
            # ld binding flag. Keep all unrelated configure options intact.
            forwarded=re.search(r'-optl\s+-Bsymbolic\b',value)
            if variable=='DEB_SETUP_GHC_CONFIGURE_ARGS' and forwarded and '-pgml' not in value:
                report['facts'].append(dict(kind='C_compiler_linker_option_boundary',path=path,line=number,
                    option=forwarded.group(0),semantics='GHC -optl supplies an argument to the C compiler link driver. GCC -Bprefix changes tool search; use its -Wl, forwarding form for the ld -Bsymbolic option.'))
    return report
