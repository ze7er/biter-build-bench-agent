"""当前工作区绑定的src.domains.portability工具；复用统一权限、预算与轨迹包装。"""
from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path

from src.analysis.original_log import OriginalLog
from src.domains.portability.simde_repair import ASSETS, bundled_assets
from src.domains.portability.investigation import inspect_architecture_dependencies as inspect_arch_dependencies
from src.domains.portability.platform_io import inspect_platform_io as inspect_io
from src.domains.portability.simd_inspection import inspect_simd_sources
from src.domains.portability.investigation import original_log_clues
from src.domains.portability.rust_modules import inspect_rust_modules
from src.domains.portability.simd_inspection import required_cmake_floor

def build_tools(self):
    def inspect_rust_target_modules(path: str) -> dict:
        """Check an implicated Rust file's explicit cfg modules and self:: imports.

        Target architecture/OS come from Case metadata. Handles target_arch,
        target_os, unix/windows, all/any/not; custom cfg/features/macros are unknown.
        Register only a file on the current failure path; run_check re-reads it
        after Rust edits. This is not full Rust compilation, ABI or export proof.
        """
        path = self.path(path).relative_to(self.root).as_posix()
        if len(self.rust_module_investigations) >= 24 and path not in self.rust_module_investigations:
            raise ValueError('Rust module investigation limit reached')
        report = inspect_rust_modules(self.root, self.read, path, self.target_arch, self.target_os)
        self.rust_module_investigations.add(path)
        return report

    def inspect_platform_io(paths: list[str] | None = None, prefix: str = "",
                            interfaces: list[str] | None = None, offset: int = 0, limit: int = 12) -> dict:
        """只读调查端口访问、OS 数据接口和模型指定的前端函数引用；不是调用图。

            paths 最多40个、单页最多24文件；next_offset 用同样 paths/prefix 翻页。
            从调用者确认 interfaces 后传入，可查实现候选；不会读宿主 /sys 或 /dev。
            调查候选不证明参与构建，更不代表应把任何硬件软件改成 hwmon。
            """
        normalized = [self.path(p).relative_to(self.root).as_posix() for p in paths] if paths is not None else None
        prefix = self.path(prefix).relative_to(self.root).as_posix() if prefix else ""
        report = inspect_io(self.root, self.read, self.target_arch, paths=normalized,
                            prefix=prefix, interfaces=interfaces, offset=offset, limit=limit,
                            check_time=self.budget.check_time)
        if any(e['kind'] == 'port_io_reference' for item in report['items'] for e in item['evidence']):
            self.hardware_investigated = True
        report['completion_hint'] = 'After hardware edits, inspect_backend_integration and record_repair_progress hardware_backend. Unavailable checks are not proof of completion.'
        return report

    def inspect_architecture_dependencies(prefix: str = "", paths: list[str] | None = None,
                                           offset: int = 0, limit: int = 20, include_log: bool = True) -> dict:
        """只读调查所有目标方向的架构依赖，不执行脚本或推断 CPU 扩展支持。

            offset/next_offset 按候选文件计数；用同样的 prefix/paths 继续分页。
            paths 可精确调查最多40个文件；每文件摘要截断时用 read_file 查看相关行。
            线索分为头文件/函数、汇编、编译选项及选择条件，均不等于构建根因。
            第一页可搜索完整原始日志；后续页不重复，include_log=false 可省略日志调查。
            是否实际参与构建仍须核对命令、构建入口、条件和已有普通实现。
            """
        normalized_prefix = self.path(prefix).relative_to(self.root).as_posix() if prefix else ""
        normalized_paths = [self.path(path).relative_to(self.root).as_posix() for path in paths] if paths is not None else None
        report = inspect_arch_dependencies(self.root, self.read, self.target_arch,
                                            source_arch=self.source_arch, prefix=normalized_prefix,
                                            paths=normalized_paths, preferred_paths=self.architecture_priority_paths,
                                            offset=offset, limit=limit, check_time=self.budget.check_time)
        if include_log and offset == 0:
            log = self.original_log or OriginalLog.from_text(self.log, self.budget.check_time)
            report["original_log"] = original_log_clues(log, self.budget.check_time)
        return report

    def inspect_simd_portability(prefix: str = "") -> dict:
        """盘点 SIMD 头文件、调用和对齐要求；只给调查线索，不证明源码参与构建。

            目标取自 case.json。CMake 可能先失败而尚未暴露架构头文件错误；
            先核对构建规则、公开头文件和实际实现，再决定是否需要跨架构适配。
            prefix 可缩小扫描目录；超过扫描上限或无法读取时明确报告。
            """
        if prefix:
            prefix = self.path(prefix).relative_to(self.root).as_posix().rstrip("/") + "/"
        report = inspect_simd_sources(self.root, self.read, self.target_arch,
                                      self.budget.check_time, prefix, imported_files=self.imported_dependency_files)
        files, supported = bundled_assets()
        report["unsupported_intrinsics"] = sorted({name for item in report["items"]
                                                   for name in item["intrinsics"] if name not in supported})[:20]
        log = self.original_log or OriginalLog.from_text(self.log, self.budget.check_time)
        report["original_log_cmake_floor"] = required_cmake_floor(log.iter_line_excerpts())
        report["default_backend"] = "auto"
        if report["non_x86_target"] and report["items"]:
            manifest = hashlib.sha256((ASSETS / "manifest.json").read_bytes()).hexdigest()
            report["bundled_simde"] = dict(version="v0.8.2", manifest_sha256=manifest, assets={
                name: hashlib.sha256(data.encode()).hexdigest() for name, data in files.items()},
                import_tool="import_simde_headers", imported_content="unmodified upstream headers and COPYING",
                native_alias_switch="SIMDE_ENABLE_NATIVE_ALIASES",
                portable_intrinsic_header="simde/x86/sse3.h",
                allocation_helpers_not_in_headers=["_mm_malloc","_mm_free"])
            if hasattr(self, "knowledge"):
                self.knowledge.lookup("SIMDe SSE intrinsics",origin="source",
                    source={"kind":"inspected_source","path":report["items"][0]["path"],
                            "evidence_priority":4,"selection_reason":"observed_native_isa_interface"})
        self.simd_inspected = True
        return report

    def import_simde_headers(path: str, manifest_sha256: str) -> dict:
        """Copy the inspected public dependency into a new directory chosen by the model.
        Creates only upstream headers and license. Source integration is authored separately.
        """
        from src.tools.toolbox import MAX_CHANGED_FILES
        if self.active_edit != 'import_simde_headers' or not self.simd_inspected:
            raise ValueError('Inspect the manifest and choose the destination explicitly.')
        if hashlib.sha256((ASSETS / 'manifest.json').read_bytes()).hexdigest() != manifest_sha256:
            raise ValueError('Manifest digest differs from the inspected public dependency.')
        dest = self.path(path)
        files, _ = bundled_assets()
        names = {self.path(path + '/' + name).relative_to(self.root).as_posix(): data.encode()
                 for name, data in files.items()}
        if dest.exists() or any(k in self.before for k in names) or len(self.before) + len(names) > MAX_CHANGED_FILES:
            raise ValueError('Choose a fresh directory within the changed-file limit.')
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest.parent) as scratch:
            stage = Path(scratch) / 'headers'
            for name, data in files.items():
                item = stage / name
                item.parent.mkdir(parents=True, exist_ok=True)
                item.write_bytes(data.encode())
            stage.rename(dest)
        for relative, data in names.items():
            self.before[relative] = None
            self.last_written[relative] = data
            self.imported_dependency_files[relative] = hashlib.sha256(data).hexdigest()
        self.edit_revision += 1
        return dict(created=sorted(names), dependency='SIMDe v0.8.2', manifest_sha256=manifest_sha256,
                    include_root=path, public_header=(Path(path)/'simde/x86/sse3.h').as_posix())

    return {fn.__name__: fn for fn in (inspect_rust_target_modules, inspect_platform_io,
                                      inspect_architecture_dependencies, inspect_simd_portability,
                                      import_simde_headers)}
