"""Template syntax:
{{name}}  {{name|default}}      HTML-escaped text
{{url:name|default}}            http(s), mailto, tel, relative or #anchor links only
{{color:name|default}}          hex colours or CSS colour names only
{{#name}}...{{/name}}           kept only when the variable is non-empty (no nesting of the same name)
"""
import json
import re
from html import escape

SECTION = re.compile(r"{{#(\w+)}}(.*?){{/\1}}", re.ASCII | re.DOTALL)
VARIABLE = re.compile(r"{{(?:(url|color):)?(\w+)(?:\|([^}]*))?}}", re.ASCII)

VALID = {
    "url": re.compile(r"(?:https?://|mailto:|tel:|/(?![/\\])|#)[^\x00-\x20\\]*", re.I | re.ASCII),
    "color": re.compile(r"#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})|[a-z]+", re.I | re.ASCII),
}


def to_text(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return json.dumps(value, ensure_ascii=False)  # true, 42, ... as written in JSON


def list_fields(template):
    """The variables a template uses, in order, with their type and default."""
    fields = {}
    for match in re.finditer(rf"{{{{#(\w+)}}}}|{VARIABLE.pattern}", template, re.ASCII):
        section, kind, name, default = match.groups(default="")
        name = section or name
        field = fields.setdefault(name, {"name": name, "type": "text", "default": ""})
        if kind:
            field["type"] = kind
        field["default"] = field["default"] or default
    return list(fields.values())


def render(template, variables):
    def section(match):
        return match[2] if to_text(variables.get(match[1])) else ""

    def variable(match):
        kind, name, default = match.groups(default="")
        value = to_text(variables.get(name))
        ok = value and (not kind or VALID[kind].fullmatch(value))
        return escape(value if ok else default)

    return VARIABLE.sub(variable, SECTION.sub(section, template))
