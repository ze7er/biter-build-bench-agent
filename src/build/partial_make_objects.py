"""Keep known whole object tokens when other Make contributions are unknown.

No Make/shell code is executed. This is an assumed source view: environment/CLI
overrides and actual targets are not proven. Unknowns never establish absence.
"""
from __future__ import annotations

import re

from src.build.make_configuration import ASSIGN
from src.build.make_configuration import VARIABLE
from src.build.make_configuration import logical_lines

UNKNOWN = '\0'
SLOT = re.compile(r'@[A-Za-z_]\w*@')
OBJECT = re.compile(r'[A-Za-z0-9_./+\-]+\.o\Z')


class PartialLimit(ValueError):
    pass


def inspect_partial_objects(text, object_variable='OBJS', check_time=lambda: None):
    """Bounded unconditional assignments, aliases and append operations only.

    Conditional replacements poison their variable. A conditional append keeps
    only the earlier contribution. Includes, eval/call and target-specific
    assignments can change the whole view and therefore suppress this fallback.
    """
    variables, consumers, limits = {}, [], []
    conditions, defining, steps = [], None, 0

    def result(objects=(), values=None, complete=False):
        return {'scope': 'partial_literal_make_objects', 'known_objects': list(dict.fromkeys(objects))[:256],
                'complete': complete, 'known_values': values or {}, 'consumer_lines': consumers[:8],
                'limitations': list(dict.fromkeys(limits))[:12], 'commands_executed': False,
                'target_build': 'not_run'}

    if len(text.encode('utf-8')) > 128_000 or len(text.splitlines()) > 5000 or '\0' in text:
        limits.append('partial_make_input_limit')
        return result()
    if not re.fullmatch(r'[A-Za-z_]\w{0,63}', object_variable):
        raise ValueError('Expected a simple object-list variable')

    def expand(expression, stack=()):
        nonlocal steps
        steps += 1
        check_time()
        if steps > 4000 or len(stack) > 16 or len(expression) > 32_000:
            raise PartialLimit('partial_make_expansion_limit')
        if '\\' in expression:
            return UNKNOWN

        def substitute(match):
            name = match[1] or match[2]
            if name in stack:
                raise PartialLimit('partial_make_variable_cycle')
            if name not in variables:
                return UNKNOWN
            value, immediate = variables[name]
            return value if immediate else expand(value, (*stack, name))

        value = VARIABLE.sub(substitute, expression)
        # Unsupported Make functions/automatic variables cannot be interpreted
        # as ordinary token fragments. Never scrape object names out of them.
        if '$' in value:
            return UNKNOWN
        value = SLOT.sub(UNKNOWN, value)
        if len(value) > 32_000:
            raise PartialLimit('partial_make_expansion_limit')
        return value

    consumer = re.compile(r'\$\(' + re.escape(object_variable) + r'\)|\$\{' + re.escape(object_variable) + r'\}')
    try:
        for number, recipe, body in logical_lines(text):
            check_time()
            if body is None:
                raise PartialLimit('partial_make_unfinished_line')
            clean = re.split(r'(?<!\\)#', body, maxsplit=1)[0].strip()
            if not clean:
                continue
            if defining is not None:
                if clean == 'endef':
                    defining = None
                elif re.match(r'(?:override\s+)?define\b', clean):
                    raise PartialLimit('partial_make_nested_define')
                continue
            if re.search(r'\$[({]\s*(?:eval|call|file)\b', clean):
                raise PartialLimit('partial_make_side_effect_syntax')
            if recipe:
                if not conditions and consumer.search(clean):
                    consumers.append(number)
                continue
            if re.match(r'override\b', clean):
                raise PartialLimit('partial_make_override_precedence')
            definition = re.fullmatch(r'(?:override\s+)?define\s+([A-Za-z_]\w*)', clean)
            if definition:
                defining = definition[1]
                variables[defining] = (UNKNOWN, True)
                continue
            if re.match(r'(?:ifeq|ifneq|ifdef|ifndef)\b', clean):
                if len(conditions) >= 64:
                    raise PartialLimit('partial_make_condition_limit')
                conditions.append(False)
                continue
            if re.match(r'else\b', clean):
                if not conditions or conditions[-1] or clean != 'else':
                    raise PartialLimit('partial_make_branch_unknown')
                conditions[-1] = True
                continue
            if clean == 'endif':
                if not conditions:
                    raise PartialLimit('partial_make_branch_unknown')
                conditions.pop()
                continue
            if re.match(r'(?:-?include|sinclude|undefine)\b', clean):
                raise PartialLimit('partial_make_include_or_undefine')
            if re.search(r':\s*(?:(?:override|private|export)\s+)*[A-Za-z_]\w*\s*[?:+!]*=', clean):
                raise PartialLimit('partial_make_target_specific_assignment')
            assignment = ASSIGN.fullmatch(clean)
            if not assignment:
                if (clean.startswith(('$', '.SECONDEXPANSION', '.RECIPEPREFIX'))
                        or re.match(r'(?:override|private|export|unexport|define|endef)\b', clean)
                        or re.match(r'[A-Za-z_]\w*\s*:{2,3}=', clean)
                        or re.search(r'^[^:]*[?:+!]?=', clean)):
                    raise PartialLimit('partial_make_dynamic_syntax')
                if not conditions and ':' in clean and consumer.search(clean):
                    consumers.append(number)
                continue
            name, operator, value = assignment.groups()
            if len(variables) >= 256 and name not in variables:
                raise PartialLimit('partial_make_variable_limit')
            prior = variables.get(name)
            if operator == '?=' and prior is not None:
                continue
            if conditions:
                if operator == '+=' and prior is not None:
                    variables[name] = (prior[0] + ' ' + UNKNOWN, prior[1])
                else:
                    variables[name] = (UNKNOWN, True)
                continue
            if operator == '?=':
                variables[name] = (UNKNOWN, True)  # External definition is unknown.
                continue
            immediate = operator == ':=' or (operator == '+=' and prior is not None and prior[1])
            value = expand(value) if immediate else value
            if operator == '+=' and prior is not None:
                value = prior[0] + ' ' + value
            variables[name] = (value, immediate)
        if conditions or defining is not None:
            raise PartialLimit('partial_make_unclosed_structure')
        expression = expand('$(' + object_variable + ')')
        words = expression.split()
        if len(words) > 256:
            raise PartialLimit('partial_make_object_limit')
        objects = [word for word in words if OBJECT.fullmatch(word)]
        values = {}
        for name in ('DEFS', 'CPPFLAGS', 'CFLAGS'):
            value = expand('$(' + name + ')')
            if UNKNOWN not in value and '@' not in value:
                values[name] = value
        complete = bool(words) and all(OBJECT.fullmatch(word) for word in words)
        if not complete:
            limits.append('partial_make_unknown_object_contributions')
        return result(objects, values, complete)
    except PartialLimit as exc:
        limits.append(str(exc))
        return result()
