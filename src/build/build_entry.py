"""构建入口线索：共享文件标记，并从原始日志提取有界的命令证据。

文件存在不等于实际执行；命令回显也不是可信指令，更不能证明错误根因。
本模块不执行构建脚本，不根据错误分类限制模型的后续调查方向。
"""
from __future__ import annotations

import re

from src.analysis.diagnostics import normalize_log_line


BUILD_MARKERS = {
    "makefile": "Make", "gnumakefile": "Make",
    "cmakelists.txt": "CMake",
    "configure": "Autotools", "configure.ac": "Autotools",
    "configure.in": "Autotools", "makefile.am": "Autotools", "makefile.in": "Autotools",
    "meson.build": "Meson", "meson.options": "Meson", "meson_options.txt": "Meson",
    "build.pl": "Perl Module::Build", "makefile.pl": "Perl MakeMaker",
    "pyproject.toml": "Python packaging", "setup.py": "Python packaging",
    "setup.cfg": "Python packaging", "cargo.toml": "Cargo", "build.rs": "Cargo",
    "debian/rules": "Debian packaging", "debian/control": "Debian packaging",
    "pom.xml": "Maven", "build.gradle": "Gradle", "build.gradle.kts": "Gradle",
    "go.mod": "Go modules", "package.json": "Node packaging",
    "cabal.project": "Cabal", "package.yaml": "Haskell packaging", "stack.yaml": "Stack",
}

# 只匹配行首附近的命令形态；结果仍叫 observed，不推断整个仓库只有一种构建方式。
COMMANDS = (
    ("Perl Module::Build", r"(?:\S*/)?perl\s+(?:\./)?(?:\S*/)?Build(?:\.PL)?(?:\s|$)", ("build.pl",)),
    ("Perl MakeMaker", r"(?:\S*/)?perl\s+(?:\./)?(?:\S*/)?Makefile\.PL(?:\s|$)", ("makefile.pl",)),
    ("CMake", r"(?:\S*/)?cmake(?:\s|$)", ("cmakelists.txt",)),
    ("Meson", r"(?:\S*/)?meson(?:\s|$)", ("meson.build",)),
    ("Autotools", r"(?:\S*/)?configure(?:\s|$)", ("configure.ac", "configure.in", "configure")),
    ("Make", r"(?:\S*/)?(?:g?make)(?:\s|$)", ("makefile", "gnumakefile")),
    ("Cargo", r"(?:\S*/)?cargo\s+(?:build|test|rustc|check)(?:\s|$)", ("cargo.toml", "build.rs")),
    ("Python packaging", r"(?:\S*/)?python[\d.]*\s+(?:\S*/)?setup\.py(?:\s|$)", ("setup.py",)),
    ("Debian packaging", r"(?:fakeroot\s+)?(?:\./)?debian/rules(?:\s|$)", ("debian/rules",)),
)


def inspect_build_entries(markers: list[str], rows) -> dict:
    """遍历原始日志的有界行视图，最多保存 12 条命令和 16 个候选入口。

完整日志仍可通过已有 search_log/read_log 查询。相同系统只保留前两条
命令，避免成千上万条 make 命令挤掉配置阶段证据。不把候选路径当作已确认路径。
"""
    observations, counts, active_names = [], {}, set()
    configuration_commands = []
    for row in rows:
        # Normalize presentation prefixes only for recognition; citations keep
        # the exact original text and physical line number.
        text = normalize_log_line(row["text"])
        text = re.sub(r"^(?:\+|\$)\s+", "", text)
        if row.get("text_start_column", 1) != 1:
            continue
        if row.get("text_truncated"):
            continue  # A partial command cannot establish its target/options.
        if len(configuration_commands) < 6 and re.match(r'(?:cp\s+|(?:\S*/)?(?:g?make)\s+.*(?:ARCH|TARGET|QBEFLAGS)=)', text):
            configuration_commands.append({'line': row['number'], 'command': row['text'][:240],
                **({'command_truncated': True} if len(row['text']) > 240 else {}), 'scope': 'original_command_echo_only'})
        for system, pattern, names in COMMANDS:
            if re.match(pattern, text):
                counts[system] = counts.get(system, 0) + 1
                active_names.update(names)
                if counts[system] <= 2 and len(observations) < 12:
                    observations.append({"system": system, "line": row["number"], "command": row["text"][:180],
                        **({'command_truncated': True} if len(row['text']) > 180 else {})})
                break
    preferred = [p for p in markers if p.lower() in active_names or p.rsplit("/", 1)[-1].lower() in active_names]
    preferred.sort(key=lambda p: (p.count("/"), p))
    return {"scope": "original_log_command_clues", "observed_commands": observations, "configuration_commands": configuration_commands,
            "observed_systems": sorted(counts), "candidate_entries": preferred[:16],
            "candidates_truncated": len(preferred) > 16,
            "status": "observed" if observations else "undetermined",
            "note": "Command echoes and file names are clues, not proof of active paths or root cause. Read the cited lines and configuration."}
