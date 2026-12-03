"""Read-only evidence for contradictions between the current source and original log."""
def build_tools(toolbox):
    def inspect_build_failure_contracts() -> dict:
        """Inspect bounded original-log/current-source contradictions and affected locations."""
        from src.analysis.failure_contracts import compact
        return compact(toolbox.build_failure_contracts(), max_chars=12000)

    return {'inspect_build_failure_contracts': inspect_build_failure_contracts}
