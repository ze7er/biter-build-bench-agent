"""Bounded unified-text/Quilt patch refresh and replay; never executes source.

Only bounded LF/CRLF text, -p1 patches and a fully applied, recorded Quilt series
are supported, including verified original /dev/null file additions. Existing
non-UTF8 bytes are preserved for internal replay; generated edits require UTF8.
Same-path Git diff/index envelopes with an unchanged regular-file mode are
validated and discarded when refreshing to plain unified text.
No shell,
fuzzy context, binary/mode/rename edits, unverified new files, deleted files or
guessed baselines. .pc is read-only through a narrow reader;
normal public tool path permissions remain unchanged.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
import hashlib
import json
import re
import stat

from src.analysis.source_adapter import EXCLUDED

MAX_PATCHES = 32
MAX_FILES = 32
MAX_CHARS = 500_000
MAX_TOTAL = 4_000_000
MAX_LINES = 10_000
HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?:[^\n]*)\n?\Z")
GIT_HEADER = re.compile(r"diff --git a/(\S+) b/(\S+)\n\Z")
GIT_INDEX = re.compile(r"index [0-9a-fA-F]{1,64}\.\.[0-9a-fA-F]{1,64}(?: (100644|100755))?\n\Z")


class PatchProblem(ValueError):
    def __init__(self, code, status="unsupported", *, path="", line=None):
        super().__init__(code)
        self.code, self.status, self.path, self.line = code, status, path, line


def text_limits(text, path=""):
    if len(text) > MAX_CHARS or text.count("\n") > MAX_LINES:
        raise PatchProblem("text_limit", path=path)
    if "\x00" in text or re.search(r"\r(?!\n)", text) or (text and not text.endswith("\n")):
        raise PatchProblem("requires_lf_or_crlf_text_with_final_newline", path=path)
    return text


def replay_text(box, path):
    """Read exact bounded text for replay without widening public edit tools.

    Surrogateescape preserves undecodable original bytes, including old hunks
    that deliberately replace legacy text. It never silently substitutes or
    discards bytes. Generated patches still have to encode as strict UTF-8.
    """
    target = box.path(path)
    try:
        if not stat.S_ISREG(target.stat().st_mode) or target.stat().st_size > MAX_CHARS:
            raise PatchProblem("replay_not_bounded_regular_text", path=path)
        with target.open("rb") as stream:
            raw = stream.read(MAX_CHARS+1)
        if len(raw) > MAX_CHARS:
            raise PatchProblem("replay_text_limit", path=path)
        return text_limits(raw.decode("utf-8", "surrogateescape"), path)
    except OSError as exc:
        raise PatchProblem("replay_text_unavailable", path=path) from exc


def name(value):
    p = PurePosixPath(value)
    if (not value or p.is_absolute() or any(x in EXCLUDED or x in {"..", "."} or ":" in x for x in p.parts)
            or any(c.isspace() for c in value) or "\\" in value):
        raise PatchProblem("unsupported_or_unsafe_path", path=value[:160])
    return p.as_posix()


def strip_p1_header(value):
    """Accept safe Quilt -p1 labels (a/b or project.orig/project).

    A prefix is metadata, not part of the destination. Validate it before
    stripping, and require both resulting paths to match; no rename support.
    """
    name(value)
    if '/' not in value:
        raise PatchProblem("p1_header_requires_prefix", path=value)
    return name(value.split('/', 1)[1])


@dataclass
class Chunk:
    old_start: int
    new_start: int
    old: list[str]
    new: list[str]


@dataclass
class Delta:
    path: str
    chunks: list[Chunk]
    added: bool = False


@dataclass
class Patch:
    preamble: str
    files: list[Delta]


def first_patch_row(rows):
    return next((i for i, row in enumerate(rows)
                 if row.startswith(("--- ", "diff --git ", "Index: "))), None)


def parse_patch(text, path=""):
    text_limits(text, path)
    rows = text.splitlines(True)
    for i, row in enumerate(rows, 1):
        if re.match(r"(?:GIT binary patch|Binary files |(?:old|new) mode |(?:new|deleted) file mode |rename (?:from|to) |copy (?:from|to) )", row):
            raise PatchProblem("unsupported_patch_metadata", path=path, line=i)
        if row.startswith("\\ No newline"):
            raise PatchProblem("no_newline_marker_not_supported", path=path, line=i)
    start = first_patch_row(rows)
    if start is None:
        raise PatchProblem("unified_diff_required", path=path)
    # git format-patch may append its signature after the final hunk.
    # Limit recognition to a complete delimiter/version trailer at EOF.
    tail = len(rows)
    while tail and not rows[tail-1].strip():
        tail -= 1
    if (tail >= 2 and rows[tail-2].rstrip("\r\n") == "-- "
            and re.fullmatch(r"\d+\.\d+(?:\.[0-9A-Za-z-]+)*", rows[tail-1].strip())):
        rows = rows[:tail-2]
    i, files = start, []
    while i < len(rows):
        if not rows[i].strip():
            i += 1
            continue
        git_path = None
        index_path = None
        if rows[i].startswith("Index: "):
            index_path = name(rows[i][7:].strip())
            i += 1
            if i >= len(rows) or not re.fullmatch(r"=+\n", rows[i]):
                raise PatchProblem("malformed_index_envelope", "invalid", path=path, line=i+1)
            i += 1
            if i >= len(rows):
                raise PatchProblem("index_envelope_missing_unified_diff", "invalid", path=path, line=i+1)
        if rows[i].startswith("diff --git "):
            envelope = GIT_HEADER.fullmatch(rows[i])
            if not envelope:
                raise PatchProblem("unsupported_git_diff_header", path=path, line=i+1)
            left, right = envelope.groups()
            git_path = name(left)
            if name(right) != git_path or left != right:
                raise PatchProblem("git_rename_or_path_change_not_supported", path=path, line=i+1)
            i += 1
            if i < len(rows) and rows[i].startswith("index "):
                if not GIT_INDEX.fullmatch(rows[i]):
                    raise PatchProblem("unsupported_git_index_or_file_mode", path=path, line=i+1)
                i += 1
        if i >= len(rows):
            raise PatchProblem("git_envelope_missing_unified_diff", "invalid", path=path, line=i+1)
        if not rows[i].startswith("--- ") or i+1 >= len(rows) or not rows[i+1].startswith("+++ "):
            raise PatchProblem("malformed_file_header", "invalid", path=path, line=i+1)
        old = rows[i][4:].split("\t", 1)[0].rstrip("\n")
        new = rows[i+1][4:].split("\t", 1)[0].rstrip("\n")
        if git_path is not None and (old != "a/"+git_path or new != "b/"+git_path):
            raise PatchProblem("git_envelope_unified_path_mismatch", "invalid", path=path, line=i+1)
        added = old == "/dev/null"
        if added:
            if not new.startswith("b/"):
                raise PatchProblem("addition_requires_safe_p1_destination", path=path, line=i+1)
            target = name(new[2:])
        else:
            left, right = strip_p1_header(old), strip_p1_header(new)
            if left != right:
                raise PatchProblem("only_same_path_edits_or_recorded_additions_supported", path=path, line=i+1)
            target = left
        index_names = ({index_path, strip_p1_header(index_path)} if index_path and '/' in index_path else {index_path})
        if index_path is not None and target not in index_names:
            raise PatchProblem("index_envelope_path_mismatch", "invalid", path=path, line=i+1)
        if target.startswith("debian/"):
            raise PatchProblem("recursive_packaging_patch_not_supported", path=target)
        if any(f.path == target for f in files):
            raise PatchProblem("duplicate_file_section", path=path)
        i += 2
        chunks = []
        while i < len(rows) and rows[i].startswith("@@ "):
            header = HUNK.fullmatch(rows[i])
            if not header:
                raise PatchProblem("malformed_hunk_header", "invalid", path=path, line=i+1)
            a, ac, b, bc = header.groups()
            ac, bc = int(ac or 1), int(bc or 1)
            i += 1
            left, right = [], []
            while len(left) < ac or len(right) < bc:
                if i >= len(rows) or not rows[i] or rows[i][0] not in " +-":
                    raise PatchProblem("hunk_line_count_mismatch", "invalid", path=path, line=i+1)
                row = rows[i]
                if row[0] in " -":
                    left.append(row[1:])
                if row[0] in " +":
                    right.append(row[1:])
                if len(left) > ac or len(right) > bc:
                    raise PatchProblem("hunk_line_count_mismatch", "invalid", path=path, line=i+1)
                i += 1
            chunks.append(Chunk(int(a), int(b), left, right))
        if not chunks:
            raise PatchProblem("hunk_required", "invalid", path=path, line=i+1)
        if added and (len(chunks) != 1 or chunks[0].old_start != 0 or chunks[0].old
                      or chunks[0].new_start != 1 or not chunks[0].new):
            raise PatchProblem("addition_requires_complete_zero_preimage", "invalid", path=target)
        files.append(Delta(target, chunks, added))
        if len(files) > MAX_FILES:
            raise PatchProblem("file_count_limit", path=path)
    return Patch("".join(rows[:start]), files)


def apply_text(text, delta, reverse=False, strict_positions=False):
    rows, out, cursor = text.splitlines(True), [], 0
    for chunk in delta.chunks:
        old, new = (chunk.new, chunk.old) if reverse else (chunk.old, chunk.new)
        start = chunk.new_start if reverse else chunk.old_start
        pos = start-1 if old else start
        if not (cursor <= pos <= len(rows) and rows[pos:pos+len(old)] == old):
            if strict_positions:
                raise PatchProblem("exact_preimage_context_mismatch", "conflict", path=delta.path)
            if not old:
                raise PatchProblem("context_conflict", "conflict", path=delta.path)
            matches = [j for j in range(cursor, len(rows)-len(old)+1) if rows[j:j+len(old)] == old]
            if len(matches) != 1:
                raise PatchProblem("context_conflict_or_ambiguous", "conflict", path=delta.path)
            pos = matches[0]
        out.extend(rows[cursor:pos])
        out.extend(new)
        cursor = pos+len(old)
    out.extend(rows[cursor:])
    return "".join(out)


def apply_patch(state, patch, reverse=False, strict_positions=False):
    state = dict(state)
    for delta in patch.files:
        if delta.added:
            added_text = "".join(delta.chunks[0].new)
            if reverse:
                if delta.path not in state or state[delta.path] != added_text:
                    raise PatchProblem("added_file_postimage_mismatch", "conflict", path=delta.path)
                del state[delta.path]
            else:
                if delta.path in state:
                    raise PatchProblem("added_file_already_exists", "conflict", path=delta.path)
                state[delta.path] = added_text
            continue
        if delta.path not in state:
            raise PatchProblem("baseline_file_missing", path=delta.path)
        state[delta.path] = apply_text(state[delta.path], delta, reverse, strict_positions)
    return state


def quilt_metadata(box, relative):
    """Read only a validated, non-symlink Quilt metadata path, byte faithfully."""
    parts = name(relative).split("/")
    path = box.root
    for part in [".pc", *parts]:
        path = path / part
        if path.is_symlink():
            raise PatchProblem("metadata_symlink_forbidden", path=".pc/"+relative)
    try:
        if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_size > MAX_CHARS:
            raise PatchProblem("metadata_not_bounded_regular_text", path=".pc/"+relative)
        with path.open("rb") as stream:
            raw = stream.read(MAX_CHARS+1)
        if len(raw) > MAX_CHARS:
            raise PatchProblem("metadata_text_limit", path=".pc/"+relative)
        return text_limits(raw.decode("utf-8", "surrogateescape"), ".pc/"+relative)
    except OSError as exc:
        raise PatchProblem("quilt_baseline_metadata_unavailable", path=".pc/"+relative) from exc


class Context:
    def __init__(self, box):
        self.box, self.total = box, 0
        self.series_path = "debian/patches/series"
        series = box.read(self.series_path)
        if self.series_path in box.before and box.before[self.series_path] != series.encode():
            raise PatchProblem("series_changed_during_invocation", path=self.series_path)
        self.names = []
        for row in series.splitlines():
            words = row.split("#", 1)[0].split()
            if not words:
                continue
            if words[1:] not in ([], ["-p1"]):
                raise PatchProblem("unsupported_series_options", path=self.series_path)
            self.names.append(name(words[0]))
        if not self.names or len(self.names) > MAX_PATCHES or len(set(self.names)) != len(self.names):
            raise PatchProblem("series_empty_duplicate_or_limit", path=self.series_path)
        applied = self.meta("applied-patches").splitlines()
        if applied != self.names:
            raise PatchProblem("series_not_fully_applied_or_state_mismatch", path=".pc/applied-patches")
        self.paths = ["debian/patches/"+p for p in self.names]
        self.original = []
        for path in self.paths:
            try:
                initial=parse_patch(self.initial(path),path)
            except PatchProblem as exc:
                if path in box.before and exc.status=='invalid':
                    # A valid current patch cannot be blamed for a malformed predecessor.
                    parse_patch(self.read(path),path)
                    raise PatchProblem('previous_patch_preimage_unavailable',path=path,line=exc.line) from exc
                raise
            self.original.append(initial)
        files = {f.path for patch in self.original for f in patch.files}
        self.created = {f.path for patch in self.original for f in patch.files if f.added}
        if len(files) > MAX_FILES:
            raise PatchProblem("file_count_limit")
        self.final = {p: self.initial(p) for p in sorted(files)}
        self.base = dict(self.final)
        # Validate the pristine baseline against every saved pre-patch snapshot.
        # Original text comes from first-write snapshots, not a mutated patch.
        for index in reversed(range(len(self.paths))):
            self.box.budget.check_time()
            self.base = apply_patch(self.base, self.original[index], reverse=True)
            for delta in self.original[index].files:
                expected = self.meta(self.names[index]+"/"+delta.path)
                # Quilt records an empty pre-patch backup for a /dev/null
                # creation. Its original patch supplies the absence contract;
                # an empty ordinary source file must never stand in for absence.
                if delta.added:
                    if expected != "" or delta.path in self.base:
                        raise PatchProblem("added_file_snapshot_not_empty", path=delta.path)
                elif self.base[delta.path] != expected:
                    raise PatchProblem("baseline_snapshot_mismatch", path=delta.path)

    def bounded(self, value, path):
        text_limits(value, path)
        self.total += len(value)
        if self.total > MAX_TOTAL:
            raise PatchProblem("total_text_limit", path=path)
        return value

    def initial(self, path):
        try:
            if path not in self.box.before:
                return self.read(path)
            value = self.box.before[path]
            if value is None:
                raise PatchProblem("new_file_not_supported", path=path)
            if len(value) > MAX_CHARS:
                raise PatchProblem("replay_text_limit", path=path)
            return self.bounded(value.decode("utf-8", "surrogateescape"), path)
        except (OSError, UnicodeError, ValueError) as exc:
            if isinstance(exc, PatchProblem):
                raise
            raise PatchProblem("baseline_file_unavailable", path=path) from exc

    def read(self, path):
        return self.bounded(replay_text(self.box, path), path)

    def meta(self, relative):
        # This is the sole exception to the public .pc exclusion: read only
        # applied-patches or a validated patch-name/source-path snapshot.
        return self.bounded(quilt_metadata(self.box, relative), ".pc/"+relative)

    def current(self, substitute=None):
        patches = []
        for index, path in enumerate(self.paths):
            self.box.budget.check_time()
            patch = substitute.get(path) if substitute and path in substitute else parse_patch(self.read(path), path)
            patches.append(patch)
            for delta in patch.files:
                if delta.added and delta.path not in self.created:
                    raise PatchProblem("unverified_new_file_addition", path=delta.path)
                if delta.path not in self.base and delta.path not in self.created:
                    self.base[delta.path] = self.initial(delta.path)
                    self.final[delta.path] = self.base[delta.path]
            if len(set(self.base) | self.created) > MAX_FILES:
                raise PatchProblem("file_count_limit")
        return patches


def problem_report(exc, patch_path="", box=None):
    if exc.status not in {"invalid", "conflict"}:
        action = ("Investigate the reported path/baseline or use another supported method; do not retry identical input. "
                  "If unavailable, record this scope as unverified/unresolved; unsupported is not a proven source error.")
    elif getattr(box, 'canonical_worktree_delivery',False):
        action = ("The runner captures direct edits to the effective worktree. Compare this changed historical "
                  "patch with its initial snapshot. If introduced while mirroring a source edit, restore its initial bytes.")
    elif getattr(box, "delivery_auto_commit", False) and getattr(box, "published_patch_hashes", {}):
        action = ("Compare the changed series with its published baseline and inspect the effective source. "
                  "The source packager records upstream working-tree edits in a new patch.")
    else:
        action = "Inspect the baseline and author the matching patch hunk with the text editor."
    return {"scope": "source_patch_replay", "status": exc.status,
            "reason": exc.code, "path": exc.path or patch_path,
            **({"line": exc.line} if exc.line else {}),
            "next_tool": "read_file",
            "next_action": action,
            "repository_code_executed": False, "target_build": "not_run"}


def sync_next_step(box, source_paths, patch_paths):
    """Describe observed edits without choosing a repair or applying a patch."""
    sources, patches = sorted(set(source_paths)), sorted(set(patch_paths))
    modified = set(box.modified_paths())
    source_edits, patch_edits = sorted(modified & set(sources)), sorted(modified & set(patches))
    if not sources:
        state, tool, kind = "source_scope_unknown", "read_file", "inspect_patch_state"
        instruction = ("The source scope could not be established. Inspect the patch metadata and available baseline "
            "to identify the actual source before choosing an edit. Do not guess a source path or discard pending patch text.")
    elif patch_edits and not source_edits:
        state, tool, kind = "patch_only", "replace_text", "edit_effective_source"
        instruction = ("Only the maintenance patch changed in this invocation; the selected effective source did not. "
            "Inspect and edit the source to implement the intended behavior, then explicitly edit its owning patch. "
            "If the patch-only edit was unintended, use restore_snapshot on that owned patch instead.")
    elif source_edits and not patch_edits:
        state, tool, kind = "source_only", "replace_text", "edit_maintenance_patch"
        instruction = "The effective source changed; author the matching change in its owning maintenance patch, then run_check."
    elif source_edits and patch_edits:
        state, tool, kind = "both", "read_file", "review_source_and_patch"
        instruction = ("Both representations changed. Inspect the reported source/patch differences and confirm "
            "the complete intended source; refresh from that source, then run_check. Do not assume stale metadata.")
    else:
        state, tool, kind = "no_selected_edits", "read_file", "inspect_patch_state"
        instruction = "No selected edit is established. Inspect the reported baseline and patch state before choosing a method."
    direction = "effective_source_to_maintenance_patch"
    target_paths = patches if state == "source_only" else (sources or patches)
    if getattr(box,'canonical_worktree_delivery',False):
        direction = 'canonical_worktree_delta'
        tool,kind,target_paths='read_file','verify_scope_of_historical_patch_change',patches or sources
        instruction = ("The worktree diff already includes effective source edits. Determine whether changing the original "
            "patch itself fixes a reported patch-application error. A redundant mirror edit can be reverted by the model "
            "using restore_snapshot on that patch path. Keep the effective producer edit and verify it with run_check.")
    if getattr(box, "delivery_auto_commit", False) and getattr(box, "published_patch_hashes", {}):
        direction = "published_series_plus_worktree_delta"
        tool, kind, target_paths = "read_file", "compare_published_series_and_worktree", patches or sources
        instruction = ("External dpkg-source delivery records effective source edits as a new patch. "
            "Check the reported historical patch against the published bytes and inspect the live producer. "
            "A model-owned unintended change can be reverted with its matching snapshot. "
            "Verify the working source contains the required behavior and run_check on that state.")
    return {"edit_state": state, "source_paths": sources[:MAX_FILES], "patch_paths": patches[:MAX_PATCHES],
            "source_edits": source_edits, "patch_edits": patch_edits, "next_tool": tool,
            "next_action": {"kind": kind, "paths": target_paths[:8],
                            "instruction": instruction},
            "direction": direction, "target_build": "not_run"}


def known_patch_sources(box, patch_paths):
    """Use an original patch for diagnostics if its current text is malformed."""
    sources = set()
    for path in patch_paths:
        try:
            original = box.before.get(path)
            text = original.decode("utf-8") if original is not None else box.read(path)
            sources.update(f.path for f in parse_patch(text, path).files)
        except (OSError, UnicodeError, ValueError):
            continue
    return sorted(sources)


def review_changed_patch_preimages(box, patch_edits):
    """Partial evidence when an unrelated original patch prevents full replay.

    Never infer a preimage from the edited working tree. The old patch must
    apply exactly to its saved snapshot, and every preceding patch must still
    be unchanged. Passing this local check cannot establish full-chain sync.
    """
    report = {"scope": "changed_patch_preimage_application", "status": "partial",
              "checked": [], "issues": [], "unverified": [], "full_chain_source_sync": "not_verified",
              "repository_code_executed": False, "target_build": "not_run"}
    total = 0

    def bounded(text):
        nonlocal total
        total += len(text)
        if total > MAX_TOTAL:
            raise PatchProblem("total_text_limit")
        return text

    try:
        series_path = "debian/patches/series"
        series = bounded(replay_text(box, series_path))
        if series_path in box.before and box.before[series_path] != series.encode("utf-8", "surrogateescape"):
            raise PatchProblem("series_changed_during_invocation", path=series_path)
        names = []
        for row in series.splitlines():
            words = row.split("#", 1)[0].split()
            if not words:
                continue
            if words[1:] not in ([], ["-p1"]):
                raise PatchProblem("unsupported_series_options", path=series_path)
            names.append(name(words[0]))
        if not names or len(names) > MAX_PATCHES or len(set(names)) != len(names):
            raise PatchProblem("series_empty_duplicate_or_limit", path=series_path)
        if bounded(quilt_metadata(box, "applied-patches")).splitlines() != names:
            raise PatchProblem("series_not_fully_applied_or_state_mismatch", path=".pc/applied-patches")
        paths = ["debian/patches/"+p for p in names]
        modified = set(box.modified_paths())
    except (OSError, UnicodeError, ValueError) as exc:
        report["unverified"].append({"reason": exc.code if isinstance(exc, PatchProblem) else "baseline_unavailable"})
        return report
    for patch_path in sorted(patch_edits):
        box.budget.check_time()
        try:
            if patch_path not in paths:
                raise PatchProblem("patch_not_in_applied_series", path=patch_path)
            index = paths.index(patch_path)
            if modified & set(paths[:index]):
                raise PatchProblem("preceding_patch_changed_snapshot_not_current", path=patch_path)
            raw = box.before.get(patch_path)
            if raw is None or len(raw) > MAX_CHARS:
                raise PatchProblem("original_patch_snapshot_unavailable", path=patch_path)
            original = parse_patch(bounded(raw.decode("utf-8", "surrogateescape")), patch_path)
            current = parse_patch(bounded(replay_text(box, patch_path)), patch_path)
            if any(f.added for p in (original, current) for f in p.files):
                raise PatchProblem("partial_replay_only_existing_file_edits", path=patch_path)
            originals = {f.path for f in original.files}
            if not {f.path for f in current.files} <= originals:
                raise PatchProblem("changed_patch_new_paths_lack_verified_preimage", path=patch_path)
            state = {p: bounded(quilt_metadata(box, names[index]+"/"+p)) for p in sorted(originals)}
            try:
                apply_patch(state, original, strict_positions=True)
            except PatchProblem as exc:
                raise PatchProblem("original_patch_does_not_verify_saved_preimage", path=patch_path) from exc
            try:
                apply_patch(state, current)
            except PatchProblem as exc:
                if exc.status != "conflict":
                    raise
                report["issues"].append({"path": patch_path, "source_path": exc.path,
                    "type": "source_patch_preimage_context_missing", "reason": "current_patch_exact_replay_failed_on_verified_preimage",
                    "detail": exc.code,
                    "preimage_windows": preimage_conflict_windows(state, current, exc.path),
                    "hint": "Context lines describe the unchanged preimage; editing context does not encode a source change. "
                            "Refresh actual source edits against the verified pre-patch baseline. Earlier patches and series are unchanged; "
                            "this finding is local to the changed patch, not a full-chain sync result. Unsupported refresh is not a reason "
                            "to rewrite context. If this invocation only accidentally changed context in an owned maintenance patch, "
                            "restore_snapshot can undo that patch edit; then inspect the effective source again. Do not revert correct "
                            "source edits or claim the full chain was verified. Compare the bounded preimage windows with the "
                            "hunk's old/context lines, including duplicate context rows. Fix the actual mismatch; merely adjusting "
                            "hunk counts cannot supply a missing or duplicated preimage line."})
                continue
            report["checked"].append({"path": patch_path, "application": "exact_text_replay_passed",
                                      "baseline": "original_patch_verified_saved_preimage"})
        except (OSError, UnicodeError, ValueError) as exc:
            report["unverified"].append({"path": patch_path,
                "reason": exc.code if isinstance(exc, PatchProblem) else "baseline_unavailable"})
    if report["issues"]:
        report["status"] = "failed"
    return report


def preimage_conflict_windows(state, patch, path):
    """Show literal conflict context; requested positions are not inferred matches."""
    windows = []
    rows = state.get(path, '').splitlines(True)
    for delta in patch.files:
        if delta.path != path:
            continue
        for chunk in delta.chunks:
            if ''.join(chunk.old) in state.get(path, ''):
                continue
            lo = max(0, chunk.old_start-4)
            hi = min(len(rows), lo+min(len(chunk.old)+6, 32))
            windows.append(dict(source_path=path, requested_old_start=chunk.old_start,
                preimage_start_line=lo+1, preimage_end_line=hi,
                verified_preimage_excerpt=''.join(rows[lo:hi])[:4000],
                preimage_excerpt_truncated=len(''.join(rows[lo:hi]))>4000,
                candidate_old_lines=''.join(chunk.old[:32])[:4000],
                candidate_old_lines_truncated=len(chunk.old)>32 or len(''.join(chunk.old))>4000,
                semantics='Literal saved preimage near the requested hunk position, not a guessed matching location.'))
            if len(windows) == 3:
                return windows
    return windows


def load_published_series(inputs,case_id,log_sha256):
    record=inputs/'source-delivery.json'
    if record.is_symlink() or not record.is_file() or record.stat().st_size>100000:
        return {}
    try:
        data=json.loads(record.read_bytes())
        hashes=data['hashes']
        if (data['policy']!='dpkg-source-auto-commit' or data['case_id']!=case_id
                or data['log_sha256']!=log_sha256 or not isinstance(hashes,dict) or len(hashes)>256
                or 'debian/patches/series' not in hashes):
            return {}
        if not all(p.startswith('debian/patches/') and '..' not in PurePosixPath(p).parts and
                   isinstance(h,str) and re.fullmatch('[0-9a-f]{64}',h) for p,h in hashes.items()):
            return {}
        return hashes
    except (ValueError,TypeError,KeyError,OSError):
        return {}


def published_series_unchanged(box):
    expected=getattr(box,'published_patch_hashes',{})
    if not getattr(box,'delivery_auto_commit',False) or not expected:
        return False
    folder=box.root/'debian/patches'
    if (folder.is_symlink() or folder.parent.is_symlink() or not folder.is_dir()
            or not folder.resolve().is_relative_to(box.root.resolve())):
        return False
    seen=set()
    total=0
    for file in folder.rglob('*'):
        if file.is_symlink():
            return False
        if file.is_dir():
            continue
        path=file.relative_to(box.root).as_posix()
        if path not in expected or not file.is_file():
            return False
        total+=file.stat().st_size
        if total>16*1024*1024 or hashlib.sha256(file.read_bytes()).hexdigest()!=expected[path]:
            return False
        seen.add(path)
    return seen==set(expected)


def canonical_source_delivery(box):
    if getattr(box, 'canonical_worktree_delivery', False):
        return True
    if box.root.as_posix() != '/workspace/work/repo':
        return False
    metadata = box.root.parents[1] / 'input' / 'case.json'
    try:
        import json
        return metadata.stat().st_size < 65536 and json.loads(metadata.read_text()).get('schema_version') == 'buildbench.case.v0.1'
    except (OSError, ValueError, AttributeError):
        return False


def effective_edit_preview(box, path, current, proposed):
    """Project a proposed edit to an already-applied patch onto its effective source."""
    if not current or not path.startswith('debian/patches/') or path.endswith('/series') or not canonical_source_delivery(box):
        return None
    from src.analysis.failure_contracts import original_lines
    if re.search(r'hunk .*failed|malformed patch|does not apply|could not apply|patch .* FAILED',original_lines(box)['text'],re.I):
        return None
    try:
        prior = parse_patch(current.decode(), path)
        applied = quilt_metadata(box,'applied-patches').splitlines()
        if path.removeprefix('debian/patches/') not in applied:
            return None
        sources = [d.path for d in prior.files if box.path(d.path).is_file()]
        if not sources:
            return None
        data = dict(path=path, applied_patch=True, effective_sources=sources[:8],
                    delivery='canonical changes to the effective worktree')
        try:
            updated = parse_patch(proposed, path)
            ctx = Context(box)
            patches = ctx.current({path:updated})
            state = dict(ctx.base)
            for patch in patches:
                state = apply_patch(state,patch)
            import difflib
            differences=[]
            for name in sorted({d.path for d in updated.files}):
                old=ctx.read(name).splitlines(True)
                new=state[name].splitlines(True)
                differences.extend(difflib.unified_diff(old,new,fromfile=name,tofile=name,n=2))
            data['source_delta_preview']=''.join(differences)[:5000]
        except (PatchProblem,OSError,KeyError,UnicodeError,ValueError) as exc:
            data['preview_status']=getattr(exc,'code',type(exc).__name__)
        return data
    except (PatchProblem,UnicodeError,OSError,ValueError):
        return None



def preflight_applied_patch_edit(box,path,current):
    """Report an applied patch's effective source before exact-text recovery starts."""
    if not current or not path.startswith('debian/patches/') or path.endswith('/series'):
        return
    preview=effective_edit_preview(box,path,current.encode('utf-8'),current)
    if preview:
        from src.tools.errors import ToolFailure
        raise ToolFailure('edit_targets_applied_patch',
            'This patch is already applied; edit the reported effective source for canonical worktree delivery.',
            details=preview,
            hint='Use effective_sources and read their current text. No edit was applied to the patch or source.')

def review_source_patches(box):
    result = {"scope": "source_patch_replay", "status": "not_applicable", "checked": [], "issues": [],
              "reports": [], "repository_code_executed": False, "target_build": "not_run"}
    modified = set(box.modified_paths())
    if not modified or not (box.root / "debian/patches/series").is_file():
        return result
    if canonical_source_delivery(box) and not any(p.startswith('debian/patches/') for p in modified):
        result.update(status='worktree_delta_pending_source_delivery',checked=sorted(modified),
            reports=[dict(status='existing_series_unmodified',source_delivery='canonical worktree diff',
                          remaining_check='Apply the canonical patch to a clean tree and validate the build.')])
        return result
    if published_series_unchanged(box):
        result.update(status='worktree_delta_pending_source_delivery',checked=sorted(box.published_patch_hashes),
            reports=[dict(status='published_series_verified',source_delivery='dpkg-source --auto-commit',
                original_series='matches all supplied release digests',
                remaining_check='Package the working tree, re-extract it and compare contents in external validation.')])
        return result
    patch_edits = {p for p in modified if p.startswith("debian/patches/") and p != "debian/patches/series"}
    # Check known malformed edits even when the baseline metadata is unavailable.
    for path in sorted(patch_edits):
        try:
            parse_patch(box.read(path), path)
        except PatchProblem as exc:
            report = problem_report(exc, path, box)
            result["reports"].append(report)
            if exc.status == "invalid":
                result["issues"].append({"path": path, "type": "source_patch_malformed",
                    "line": exc.line, "reason": exc.code, "hint": "Inspect the original baseline and adjust the changed hunk and its counts."})
        except (OSError, UnicodeError, ValueError):
            result["reports"].append(problem_report(PatchProblem("patch_text_unavailable", path=path), box=box))
    if result["issues"]:
        result["status"] = "failed"
        guidance = sync_next_step(box, known_patch_sources(box, patch_edits), patch_edits)
        result["reports"].append(guidance)
        for issue in result["issues"]:
            issue["hint"] = guidance["next_action"]["instruction"]
        return result
    try:
        context = Context(box)
        owned = {f.path for patch in context.original for f in patch.files}
        for paths in getattr(box, "source_patch_contracts", {}).values():
            owned.update(paths)
        if not patch_edits and not (modified & owned):
            return result
        patches = context.current()
        for patch in patches:
            owned.update(f.path for f in patch.files)
        replay = dict(context.base)
        for patch in patches:
            replay = apply_patch(replay, patch)
        mismatches = [p for p in sorted(owned) if replay.get(p) != context.read(p)]
        if mismatches:
            result["status"] = "failed"
            owning = [p for p,patch in zip(context.paths,context.original)
                      if set(mismatches) & {f.path for f in patch.files}]
            owning += [p for p,patch in zip(context.paths,patches)
                       if set(mismatches) & {f.path for f in patch.files}]
            guidance = sync_next_step(box, mismatches, owning)
            result["issues"] = [{"path": p, "type": "source_patch_source_mismatch",
                "hint": guidance["next_action"]["instruction"],
                "reason": "clean_series_replay_differs_from_working_source"} for p in mismatches[:8]]
            result["reports"].append({"status": "failed", "reason": "source_sync_mismatch",
                "paths": mismatches[:8], **guidance})
        else:
            result["status"] = "passed"
            result["checked"] = sorted(patch_edits | (set(context.paths) if modified & owned else set()))
            result["reports"].append({"status": "passed", "format": "unified_text_p1",
                "application": "passed", "source_sync": "passed", "source_paths": sorted(owned)})
    except PatchProblem as exc:
        report = problem_report(exc, box=box)
        result["reports"].append(report)
        result["status"] = "failed" if exc.status in {"invalid", "conflict"} else "unsupported"
        if result["status"] == "failed":
            result["issues"].append({"path": exc.path, "type": "source_patch_application_failed",
                "line": exc.line, "reason": exc.code, "hint": "Inspect the conflicting patch and baseline and author the correct hunk."})
    except (OSError, UnicodeError, ValueError):
        result["status"] = "unsupported"
        result["reports"].append(problem_report(PatchProblem("patch_baseline_unavailable"), box=box))
    if result["status"] == "unsupported" and patch_edits:
        partial = review_changed_patch_preimages(box, patch_edits)
        result["reports"].append(partial)
        if partial["issues"]:
            result["status"] = "failed"
            result["issues"].extend(partial["issues"])
    if result["reports"] and any(r["status"] == "unsupported" for r in result["reports"]) and result["status"] in {"not_applicable", "passed"}:
        result["status"] = "unsupported"
    return result
