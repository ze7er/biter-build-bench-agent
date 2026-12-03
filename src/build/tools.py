"""当前工作区绑定的src.build工具；复用统一权限、预算与轨迹包装。"""
from __future__ import annotations

from src.analysis.original_log import OriginalLog
from src.build.autotools_selection import public_report as autotools_public
from src.build.make_configuration import check_expectations
from src.analysis.project_profile import detect_project_profile
from src.build.autotools_selection import inspect_autotools_selection as inspect_autotools
from src.build.build_entry import inspect_build_entries
from src.build.make_configuration import inspect_make_configuration as inspect_make
from src.build.module_build import inspect_module_sources
from src.build.shell_compatibility import inspect_shell_compatibility as inspect_shell
from src.build.make_configuration import public_report as make_public
from src.analysis.source_adapter import walk_files

def build_tools(self):
    def inspect_build_configuration() -> dict:
        """一次获取仓库概览、构建入口和原始日志命令线索；具体源码按需读取。"""
        profile = detect_project_profile(self.root, {})
        log = self.original_log or OriginalLog.from_text(self.log, self.budget.check_time)
        self.build_entries = inspect_build_entries(profile.build_markers, log.iter_line_excerpts())
        counts = {}
        for path in walk_files(self.root):
            self.budget.check_time()
            relative = path.relative_to(self.root)
            group = relative.parts[0] if len(relative.parts) > 1 else '.'
            counts[group] = counts.get(group, 0) + 1
        return {**self.build_entries, "items": profile.build_markers[:80],
                "total": len(profile.build_markers), "markers_truncated": len(profile.build_markers) > 80,
                'repository_summary': {'total_files': sum(counts.values()),
                    'top_directories': dict(sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:30])}}

    def inspect_make_configuration(entry: str = "Makefile", packaging: str = "debian/rules",
                                   expected_variables: dict[str, str] | None = None,
                                   required_sources: list[str] | None = None, reason: str = "") -> dict:
        """只读跟踪简单 Make include、配置模板复制和架构变量；不调用 make。

            先调查再编辑。显式传 expected_variables/required_sources 可登记模型依据源码
            确认的结构预期，run_check 会回读；登记不是证明目标或 ABI 正确。
            配置复制是静态假设，CLI/环境覆盖、条件和函数不求值；遇到 partial 用通用工具继续。
            expected_variables 使用每个工具真正接受的名称，不自动把所有目标统一为同一字符串。
            重新登记相同 entry/packaging 会替换预期；空字典/列表可清除已有登记，不改源码。
            """
        entry = self.path(entry).relative_to(self.root).as_posix()
        packaging = self.path(packaging).relative_to(self.root).as_posix() if packaging else None
        if expected_variables is not None or required_sources is not None:
            if not reason.strip() or len(reason) > 1000:
                raise ValueError("Cite repository paths/lines and explain the intended target relationship")
            expected = expected_variables or {}
            required = required_sources or []
            if len(expected) > 12 or len(required) > 12:
                raise ValueError("Too many registered Make expectations")
            import re
            if any(len(name) > 64 or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name) or len(value) > 200 for name, value in expected.items()):
                raise ValueError("Expected simple variable names and bounded literal values")
            required = [self.path(p).relative_to(self.root).as_posix() for p in required]
            # 先完成调查，任何路径/读取异常均不留下半份登记。
            report = inspect_make(self.root, self.read, entry, packaging, check_time=self.budget.check_time)
            key = (entry, packaging)
            if expected or required:
                if key not in self.make_target_expectations and len(self.make_target_expectations) >= 8:
                    raise ValueError("Make expectation limit reached")
                self.make_target_expectations[key] = {'expected_variables': expected,
                                                     'required_sources': required, 'reason': reason}
            else:
                self.make_target_expectations.pop(key, None)
        else:
            report = inspect_make(self.root, self.read, entry, packaging, check_time=self.budget.check_time)
        contract = self.make_target_expectations.get((entry, packaging))
        if contract:
            report['registered_check'] = check_expectations(report, contract['expected_variables'], contract['required_sources'])
        return make_public(report)

    def inspect_autotools_selection(configure_path: str = "configure.ac", template: str = "Makefile.in",
                                     os_name: str = "", cpu_name: str = "", object_variable: str = "OBJS",
                                     expected_variables: dict[str, str] | None = None,
                                     required_sources: list[str] | None = None,
                                     forbidden_objects: list[str] | None = None, reason: str = "") -> dict:
        """解释简单 shell 赋值/case、AC_SUBST 和 Make 模板，不运行配置或编译。

            先调查，再按证据登记 expected_variables/required_sources/forbidden_objects。
            OS/CPU 名称必须来自原始案例证据，不能用宿主 uname；没有证据留空。
            required_sources 只支持简单同路径 C/C++ -> .o 的关系；动态规则返回未知。
            同一个 config/template/OS/CPU/对象变量重新登记会替换；全空可清除。
            run_check 回读登记，不验证 C 语法、完整 API、实际链接或硬件功能。
            """
        config = self.path(configure_path).relative_to(self.root).as_posix()
        template = self.path(template).relative_to(self.root).as_posix()
        registering = any(value is not None for value in (expected_variables, required_sources, forbidden_objects))
        if registering and (not reason.strip() or len(reason) > 1000):
            raise ValueError("Cite original/repository evidence for the OS/CPU and backend relationship")
        contract = {'expected_variables': expected_variables or {},
                    'required_sources': required_sources or [], 'forbidden_objects': forbidden_objects or []}
        report = inspect_autotools(self.root, self.read, config, template,
            os_name=os_name, cpu_name=cpu_name, object_variable=object_variable, **contract,
            check_time=self.budget.check_time)
        key = (config, template, os_name, cpu_name, object_variable)
        if registering:
            if any(contract.values()):
                if key not in self.autotools_expectations and len(self.autotools_expectations) >= 8:
                    raise ValueError("Autotools expectation limit reached")
                self.autotools_expectations[key] = {**contract, 'reason': reason}
            else:
                self.autotools_expectations.pop(key, None)
        report['registered'] = key in self.autotools_expectations
        return autotools_public(report)

    def inspect_shell_compatibility(path: str) -> dict:
        """只读检查明确 sh/dash 脚本的有限参数展开，不运行 shell、不猜测修改方案。

            Bad substitution 需结合原始日志和源码判断作者原意；默认值与子串语义不同。
            只检查简单可解释的区域，复杂脚本返回 unavailable；full_shell_syntax 不声称通过。
            本次调查过的脚本会在 run_check 回读，恢复源码后旧问题也会重新出现。
            """
        path = self.path(path).relative_to(self.root).as_posix()
        if path not in self.shell_investigations and len(self.shell_investigations) >= 12:
            raise ValueError("Shell investigation limit reached")
        result = inspect_shell(self.root, self.read, path)
        self.shell_investigations.add(path)
        return result

    def inspect_module_build_sources(config: str = "Build.PL", required_sources: list[str] | None = None,
                                     offset: int = 0, limit: int = 40,
                                     forbidden_sources: list[str] | None = None) -> dict:
        """按需调查 Module::Build 字面 c_source 的递归选中路径。动态配置返回 unavailable。

            先读接口源码，再用 required_sources 指定必须保留的实现文件（最多16个）。
            后续 run_check 回读验证这些路径直接选中或被简单 wrapper 包含；不是完整编译/API检查。
            省略 required_sources 保留已有检查目标；传入列表只补充目标，不清空旧目标。
            forbidden_sources 登记日志/源码已确认不适用的编译单元；检查直接选择及简单 wrapper。
            两类目标都只追加。检查不解释任意嵌套 include 或动态 Perl，不证明完整构建成功。
            """
        config = self.path(config).relative_to(self.root).as_posix()
        required = list(self.module_build_requirements.get(config, []))
        for path in required_sources or []:
            normalized = self.path(path).relative_to(self.root).as_posix()
            if not self.path(path).is_file():
                raise ValueError("required implementation file does not exist")
            if normalized not in required:
                required.append(normalized)
        forbidden = list(self.module_build_forbidden.get(config, []))
        for path in forbidden_sources or []:
            normalized = self.path(path).relative_to(self.root).as_posix()
            if normalized not in forbidden:
                forbidden.append(normalized)
        if set(required) & set(forbidden):
            raise ValueError("A source cannot be both required and forbidden")
        report = inspect_module_sources(self.root, config, self.read, required, offset, limit,
                                        self.budget.check_time, forbidden_sources=forbidden)
        self.module_build_requirements[config] = required
        self.module_build_forbidden[config] = forbidden
        return report
    return {'inspect_build_configuration': inspect_build_configuration, 'inspect_make_configuration': inspect_make_configuration, 'inspect_autotools_selection': inspect_autotools_selection, 'inspect_shell_compatibility': inspect_shell_compatibility, 'inspect_module_build_sources': inspect_module_build_sources}
