"""Find the interface message ids: ``_()``/``ngettext()`` in templates,
``gettext()``/``ngettext()``/``N_()`` calls in the Python sources."""

from __future__ import annotations

import ast
from pathlib import Path

from jinja2 import Environment, nodes

SRC = Path(__file__).resolve().parents[1] / "src" / "paperwoob"
TEMPLATES = SRC / "web" / "templates"
_PY_FUNCS = {"gettext", "N_", "_"}
#: Modules outside ``web/`` whose messages reach the interface.
_PY_FILES = {"configure.py", "notifications.py", "interactions.py"}


def _template_ids(env: Environment, path: Path) -> set[str]:
    tree = env.parse(path.read_text("utf-8"))
    found: set[str] = set()
    for call in tree.find_all(nodes.Call):
        if not isinstance(call.node, nodes.Name):
            continue
        args = [
            a.value for a in call.args if isinstance(a, nodes.Const) and isinstance(a.value, str)
        ]
        if call.node.name == "_" and args[:1]:
            found.add(args[0])
        elif call.node.name == "ngettext" and len(args) >= 2:
            found.add(f"{args[0]}|{args[1]}")
        elif call.node.name == "back" and len(call.args) >= 2:
            label = call.args[1]
            if isinstance(label, nodes.Const) and isinstance(label.value, str):
                found.add(label.value)
    for getattr_node in tree.find_all(nodes.Call):
        # m.back("/x", "Label") is a macro call through an attribute.
        target = getattr_node.node
        if (
            isinstance(target, nodes.Getattr)
            and target.attr == "back"
            and len(getattr_node.args) >= 2
        ):
            label = getattr_node.args[1]
            if isinstance(label, nodes.Const) and isinstance(label.value, str):
                found.add(label.value)
        if isinstance(target, nodes.Getattr) and target.attr == "badge" and getattr_node.args:
            label = getattr_node.args[0]
            if isinstance(label, nodes.Const) and isinstance(label.value, str):
                found.add(label.value)
    return found


def _python_ids(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text("utf-8"))):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        strings = [
            a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)
        ]
        if name in _PY_FUNCS and strings[:1] and len(node.args) >= 1 and node.args[0] is not None:
            if isinstance(node.args[0], ast.Constant):
                found.add(strings[0])
        elif name == "ngettext" and len(strings) >= 2:
            found.add(f"{strings[0]}|{strings[1]}")
    return found


def message_ids() -> set[str]:
    env = Environment(autoescape=True)
    ids: set[str] = set()
    for path in TEMPLATES.rglob("*.html"):
        ids |= _template_ids(env, path)
    for path in SRC.rglob("*.py"):
        if "web" in path.parts or path.name in _PY_FILES:
            ids |= _python_ids(path)
    return ids


if __name__ == "__main__":
    for message in sorted(message_ids()):
        print(message)
