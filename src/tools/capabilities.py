"""Local capability selection by file formats/current diagnostics, never Case ID.

The model sees only the core and enabled groups. Discovery permits independent investigation
when a conservative automatic selection misses a useful capability.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from src.tools.errors import ToolFailure

TEXT_EDIT_TOOLS = frozenset({'replace_text', 'replace_text_group', 'replace_read_lines', 'insert_text', 'create_file'})
WORKTREE_TOOLS = TEXT_EDIT_TOOLS | {'restore_snapshot', 'review_repair_candidate', 'import_simde_headers'}

CORE = (WORKTREE_TOOLS - {'import_simde_headers'}) | frozenset({
    'inspect_dependency_files', 'inspect_dependency_source',
    'list_files', 'read_file', 'search_code', 'search_log', 'read_log',
    'show_diff', 'run_check',
    'inspect_build_configuration', 'record_repair_progress', 'search_repair_knowledge',
    'list_tool_capabilities', 'enable_tool_capability',
    'inspect_build_failure_contracts', 'preview_repair_candidate',
})

GROUPS = {
    'source_interfaces': ('Literal interface occurrence counts and scope evidence', ('inspect_interface_contracts', 'inspect_interface_occurrences', 'record_interface_scope','record_interface_boundary_review')),
    'cmake_imports': ('Static CMake import clues and dependency module paths', ('inspect_cmake_imported_targets',)),
    'make': ('Simple Make includes, variables and source selection', ('inspect_make_configuration',)),
    'autotools': ('Autoconf shell/AC_SUBST to Make template selection', ('inspect_autotools_selection',)),
    'shell': ('Bounded sh/dash compatibility inspection', ('inspect_shell_compatibility',)),
    'perl_build': ('Perl Module::Build source selection', ('inspect_module_build_sources',)),
    'cython': ('Cython declaration/import paths', ('inspect_cython_imports',)),
    'architecture': ('ISA-specific source, flags and bounded Rust cfg/module checks', ('inspect_architecture_dependencies', 'inspect_rust_target_modules')),
    'platform_io': ('OS/port I/O and backend contracts/plans',
                    ('inspect_platform_io', 'inspect_backend_integration', 'record_hardware_plan')),
    'simd': ('SIMD inventory and portability evidence',
             ('inspect_simd_portability', 'import_simde_headers')),
    'debian_abi': ('Debian symbols and evidence-backed LTO/architecture decisions',
                   ('inspect_debian_symbols', 'record_symbol_cause',
                    'inspect_debian_lto', 'list_missing_symbols',
                    'record_symbol_decision', 'record_lto_group_candidate',
                    'inspect_symbol_repair_plan')),
    'scalar_model': ('Optional finite caller-authored scalar model; not source execution',
                     ('compare_scalar_paths',)),
}
TOOL_GROUP = {tool: name for name, (_, tools) in GROUPS.items() for tool in tools}
assert not CORE & TOOL_GROUP.keys()


def bundled_resources():
    manifest=Path(__file__).resolve().parents[1]/'assets/simde-v0.8.2/manifest.json'
    if not manifest.is_file():return []
    try:
        declared=json.loads(manifest.read_text())
    except (OSError,UnicodeError,ValueError):
        return []
    return [dict(name='SIMDe',version=declared.get('version','v0.8.2'),
        status='packaged_manifest_present_inspect_before_import',file_count=len(declared.get('files',{})),
        capability_id='simd',inspection_tool='inspect_simd_portability',import_tool='import_simde_headers',
        requires_case_dependency_index=False,content='Unmodified public upstream headers and license; project integration is authored by the model.')]


class ToolCapabilities:
    def __init__(self, toolbox):
        self.toolbox = toolbox
        self.enabled = set()
        self.configured = False
        # Direct component-level calls retain their old API. Enforcement begins
        # before the first model request, including scripted-model integration.
        self.enforced = False

    def configure(self, profile=None, diagnosis=None):
        profile = profile or {}
        markers = ' '.join(profile.get('build_markers', []))
        languages = ' '.join(profile.get('languages', []))
        clues = json.dumps(diagnosis or {}, ensure_ascii=False)[:16000]
        source_simd = False
        if 'Compatibility with CMake' in clues:
            from src.analysis.repair_evidence import active_cmake_native_inputs
            source_simd = bool(active_cmake_native_inputs(self.toolbox))
        initial = []
        for name, condition in [
            ('source_interfaces', bool(re.search(r'array-parameter|mismatched bound|E0308|E0599|E0600|pasting|preprocessing token|numpy/.*\.h', clues, re.I))),
            ('cmake_imports', bool(re.search(r'CMakeLists|\.cmake\b|Imported target|INTERFACE_INCLUDE_DIRECTORIES', markers+' '+clues, re.I))),
            ('make', bool(re.search(r'makefile|MakeMaker', markers, re.I))),
            ('autotools', bool(re.search(r'configure\.(?:ac|in)|makefile\.am|autotools', markers, re.I))),
            ('shell', bool(re.search(r'bad substitution|dash:|/bin/sh:|shell', clues, re.I))),
            ('perl_build', bool(re.search(r'(?:^|/)Build\.PL\b|Module::Build', markers+' '+clues))),
            ('cython', bool(re.search(r'cython|\.pyx\b|\.pxd\b', languages+' '+clues, re.I))),
            ('debian_abi', bool(re.search(r'dpkg-gensymbols|missing.symbols?|symbols file|symbols.*disappeared', clues, re.I))),
            ('architecture', bool(re.search(r"unsupported architecture|unknown mnemonic|no such instruction|configured out|E043[23]|can't cd to|\bintrinsics?\b|sys/io\.h|[exi]mmintrin|\bSSE[234]?\b|\bNEON\b|inline asm", clues, re.I))),
            ('platform_io', bool(re.search(r'sys/io\.h|/dev/port|hwmon|ioperm|iopl\b|port I/O', clues, re.I))),
            ('simd', source_simd or bool(re.search(r'immintrin|[ex]mmintrin|\bSSE[234]?\b|\bSIMD\b|\bNEON\b', clues, re.I))),
        ]:
            if condition and name not in self.enabled:
                self.enabled.add(name)
                initial.append(name)
        self.configured = True
        self.toolbox.trace.append({'event': 'capabilities_selected', 'groups': sorted(self.enabled),
                                   'new_groups': initial, 'selection': 'formats_and_current_diagnostics',
                                   'case_identity_used': False})

    def activate(self, capability_id, reason):
        if capability_id not in GROUPS:
            raise ToolFailure('capability_unknown', 'Choose a capability_id from list_tool_capabilities.',
                              details={'field': 'capability_id'})
        if not isinstance(reason, str) or not 5 <= len(reason.strip()) <= 400:
            raise ToolFailure('capability_reason_required', 'Explain the current investigation need in 5..400 characters.')
        already = capability_id in self.enabled
        self.enabled.add(capability_id)
        self.toolbox.trace.append({'event': 'capability_enabled', 'capability': capability_id,
                                   'already_enabled': already, 'source': 'model_request'})
        return {'status': 'enabled', 'capability_id': capability_id,
                'tools': list(GROUPS[capability_id][1]),
                'available_from': 'next model request',
                'permissions_changed': False, 'target_build': 'not_run',
                'agent_bundled_resources':bundled_resources()}

    def catalog(self):
        return {'scope': 'local_repair_capability_catalog',
                'agent_bundled_resources':bundled_resources(),
                'capabilities': [{'id': name, 'description': description,
                                  'enabled': name in self.enabled, 'tools': list(tools)}
                                 for name, (description, tools) in GROUPS.items()],
                'note': 'Enable a useful group with a current investigation reason. Selection is advisory, not a root-cause decision. '
                        'Public OS interface facts are retrieved with search_repair_knowledge.'}

    def allowed_names(self):
        return CORE | {name for group in self.enabled for name in GROUPS[group][1]}

    def filter_request(self, request):
        if not self.configured:
            self.configure()
        self.enforced = True
        allowed = self.allowed_names()
        tools = [tool for tool in request.tools if getattr(tool, 'name', None) in allowed]
        self.toolbox.trace.append({'event': 'capability_tools_delivered', 'groups': sorted(self.enabled),
                                   'tool_count': len(tools),
                                   'tools': [tool.name for tool in tools]})
        return request.override(tools=tools)

    def check_execution(self, name):
        if self.enforced and name not in self.allowed_names():
            raise ToolFailure('capability_not_enabled', 'This tool is not enabled for the current model session.',
                              details={'tool': name, 'capability_id': TOOL_GROUP.get(name)},
                              hint='Use list_tool_capabilities and enable_tool_capability. Public interface reference facts use search_repair_knowledge.')


def build_tools(toolbox):
    def list_tool_capabilities() -> dict:
        """List optional local analysis/repair groups and whether they are enabled.

        Automatic selection may be incomplete. Enable a group needed by current
        evidence; this adds schemas, not execution privileges or model budget.
        """
        return toolbox.capabilities.catalog()

    def enable_tool_capability(capability_id: str, reason: str) -> dict:
        """Enable one catalog capability for subsequent requests; give its exact
        id and a short current investigation reason. No repository edit, shell,
        build, network access or extra model call is performed by this tool.
        """
        return toolbox.capabilities.activate(capability_id, reason)

    return {'list_tool_capabilities': list_tool_capabilities,
            'enable_tool_capability': enable_tool_capability}
