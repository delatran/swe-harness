"""Pin intentionally duplicated hook utility blocks so standalone copies do not drift."""
import ast
import importlib
import inspect
import os
import sys
import unittest

HOOKS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "hooks")
sys.path.insert(0, HOOKS_DIR)
dh = importlib.import_module("deep_hooks")
eh = importlib.import_module("enforcement_hooks")
mh = importlib.import_module("memory_hooks")
lh = importlib.import_module("ledger_hooks")


def strip_docstrings(tree):
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if (
            isinstance(body, list)
            and body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body.pop(0)
    return tree


class LockNormalization(ast.NodeTransformer):
    def __init__(self, stale):
        self.stale = stale

    def visit_Name(self, node):
        if node.id == "LOCK_STALE_S":
            return ast.copy_location(ast.Constant(value=self.stale), node)
        return node


class StateNames(ast.NodeTransformer):
    def visit_Name(self, node):
        if node.id in {"f", "handle"}:
            node.id = "fileobj"
        return node


def plain_ast(func):
    return ast.dump(strip_docstrings(ast.parse(inspect.getsource(func))), include_attributes=False)


def lock_ast(module, stale):
    tree = strip_docstrings(ast.parse(inspect.getsource(module.Lock)))
    tree = LockNormalization(stale).visit(tree)
    return ast.dump(tree, include_attributes=False)


def state_ast(func):
    tree = strip_docstrings(ast.parse(inspect.getsource(func)))
    tree = StateNames().visit(tree)
    if func.__name__ == "load_state":
        try_node = tree.body[0].body[0]
        with_node = try_node.body[0]
        if isinstance(with_node.body[-1], ast.Return):
            try_node.body.insert(1, with_node.body.pop())
    return ast.dump(tree, include_attributes=False)




class WorkspaceFallbackRemoval(ast.NodeTransformer):
    def visit_Tuple(self, node):
        self.generic_visit(node)
        node.elts = [
            elt for elt in node.elts
            if not (
                isinstance(elt, ast.Call)
                and isinstance(elt.func, ast.Attribute)
                and elt.func.attr == "get"
                and elt.args
                and isinstance(elt.args[0], ast.Constant)
                and elt.args[0].value == "workspace"
            )
        ]
        return node


def ledger_project_dir_ast():
    tree = strip_docstrings(ast.parse(inspect.getsource(lh.project_dir)))
    tree = WorkspaceFallbackRemoval().visit(tree)
    return ast.dump(tree, include_attributes=False)


class HookUtilitySyncTests(unittest.TestCase):
    def test_check_and_failure_regexes_are_identical(self):
        self.assertEqual(mh.TEST_CMD_RE.pattern, dh.TEST_RE.pattern)
        self.assertEqual(mh.TEST_CMD_RE.flags, dh.TEST_RE.flags)
        self.assertEqual(mh.FAIL_RE.pattern, dh.FAIL_RE.pattern)
        self.assertEqual(mh.FAIL_RE.flags, dh.FAIL_RE.flags)

    def test_shell_lexing_helpers_are_identical(self):
        for name in ("heredoc_delimiters", "without_heredoc_bodies", "shell_tokens", "shell_segments"):
            self.assertEqual(plain_ast(getattr(dh, name)), plain_ast(getattr(mh, name)), name)

    def test_project_dir_fallback_is_identical(self):
        deep = plain_ast(dh.project_dir)
        self.assertEqual(deep, plain_ast(mh.project_dir))
        self.assertEqual(deep, plain_ast(eh.project_dir))
        self.assertEqual(deep, ledger_project_dir_ast())

    def test_atomic_write_helpers_are_identical_across_hardened_families(self):
        for name in ("ensure_private_dir", "harden_private_file", "atomic_write_text"):
            memory = plain_ast(getattr(mh, name))
            self.assertEqual(memory, plain_ast(getattr(dh, name)), name)
            self.assertEqual(memory, plain_ast(getattr(eh, name)), name)
            self.assertEqual(memory, plain_ast(getattr(lh, name)), name)

    def test_apply_patch_path_regex_is_identical(self):
        self.assertEqual(eh.PATCH_PATH_RE.pattern, dh.PATCH_PATH_RE.pattern)
        self.assertEqual(eh.PATCH_PATH_RE.flags, dh.PATCH_PATH_RE.flags)

    def test_lock_logic_is_identical_modulo_stale_constant_spelling(self):
        self.assertEqual(dh.LOCK_STALE_S, mh.LOCK_STALE_S)
        deep = lock_ast(dh, dh.LOCK_STALE_S)
        self.assertEqual(deep, lock_ast(mh, dh.LOCK_STALE_S))
        self.assertEqual(deep, lock_ast(eh, dh.LOCK_STALE_S))

    def test_state_helpers_are_identical(self):
        deep = state_ast(dh.load_state)
        self.assertEqual(deep, state_ast(mh.load_state), "load_state")
        self.assertEqual(deep, state_ast(eh.load_state), "load_state")
        self.assertEqual(state_ast(dh.save_state), state_ast(mh.save_state), "save_state")
        self.assertEqual(state_ast(dh.save_state), state_ast(eh.save_state), "save_state")


if __name__ == "__main__":
    unittest.main()
