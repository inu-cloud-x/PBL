"""Deterministic source-to-source isolation of web3.py 7.13.0 CCIP HTTP calls.

The output is a derived module, never a modification to installed upstream files.
"""

import ast
import hashlib
import importlib.util
import json
from importlib.metadata import distribution
from pathlib import Path

import web3

SDK_VERSION = "7.13.0"
EXPECTED_SOURCE_HASHES = {
    "sync": "9fe32d3b92cdcc90d5cc74f33baa25cdf6f6fea115b5546f8a79348b1b3083e6",
    "async": "3a829b2cdc16718f5dc4b09b39fc5c40f481d4ec56ada36a730f15d195fe25a4",
}
SOURCES = {
    "sync": ("web3.utils.exception_handling", "web3.eth.eth", "handle_offchain_lookup"),
    "async": ("web3.utils.async_exception_handling", "web3.eth.async_eth", "async_handle_offchain_lookup"),
}


class UnsupportedSDK(RuntimeError):
    pass


def module_path(name):
    spec = importlib.util.find_spec(name)
    if spec is None or spec.origin is None:
        raise UnsupportedSDK(f"missing module {name}")
    return Path(spec.origin)


def calls_name(function: ast.AST, name: str):
    return any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == name
               for node in ast.walk(function))


def discover():
    if web3.__version__ != SDK_VERSION:
        raise UnsupportedSDK(f"SDK version {web3.__version__} != {SDK_VERSION}")
    found = {}
    for mode, (source, caller, target_name) in SOURCES.items():
        source_text = module_path(source).read_text()
        if hashlib.sha256(source_text.encode()).hexdigest() != EXPECTED_SOURCE_HASHES[mode]:
            raise UnsupportedSDK(f"upstream source fingerprint changed: {source}")
        source_tree = ast.parse(source_text)
        caller_tree = ast.parse(module_path(caller).read_text())
        targets = [n for n in source_tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and n.name == target_name]
        callers = [n for n in ast.walk(caller_tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and n.name == "_durin_call" and calls_name(n, target_name)]
        if len(targets) != 1 or len(callers) != 1:
            raise UnsupportedSDK(f"call graph changed: {source} -> {caller}")
        function = targets[0]
        if mode == "async" and not isinstance(function, ast.AsyncFunctionDef):
            raise UnsupportedSDK("async target is not async")
        if mode == "sync" and not isinstance(function, ast.FunctionDef):
            raise UnsupportedSDK("sync target is not synchronous")
        method_calls = [n for n in ast.walk(function) if isinstance(n, ast.Call)
                        and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                        and n.func.value.id == "session" and n.func.attr in ("get", "post")]
        if sorted(n.func.attr for n in method_calls) != ["get", "post"]:
            raise UnsupportedSDK(f"unsupported HTTP shape in {source}")
        for node in method_calls:
            if len(node.args) != 1 or not isinstance(node.args[0], ast.Name) or node.args[0].id != "formatted_url":
                raise UnsupportedSDK("HTTP URL argument changed")
            keys = {k.arg for k in node.keywords}
            if keys != ({"timeout"} if node.func.attr == "get" else {"json", "timeout"}):
                raise UnsupportedSDK("HTTP keyword arguments changed")
        found[mode] = (source_text, source_tree, function, method_calls, caller)
    return found


class ReplaceCalls(ast.NodeTransformer):
    def __init__(self, mode):
        self.mode = mode
        self.count = 0

    def visit_Call(self, node):
        self.generic_visit(node)
        if not (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "session" and node.func.attr in ("get", "post")):
            return node
        payload = next((keyword.value for keyword in node.keywords if keyword.arg == "json"), ast.Constant(None))
        timeout = next(keyword.value for keyword in node.keywords if keyword.arg == "timeout")
        if self.mode == "async":
            if not (isinstance(timeout, ast.Call) and isinstance(timeout.func, ast.Name)
                    and timeout.func.id == "ClientTimeout" and len(timeout.args) == 1):
                raise UnsupportedSDK("async timeout shape changed")
            timeout = timeout.args[0]
        self.count += 1
        return ast.copy_location(ast.Call(func=ast.Name(id=f"fetch_{self.mode}", ctx=ast.Load()),
                                          args=[node.args[0], payload, timeout], keywords=[]), node)


def generate(output: Path):
    found = discover()
    output.mkdir(parents=True, exist_ok=True)
    sdk_dist = distribution("web3")
    licenses = [item for item in (sdk_dist.files or []) if str(item).endswith("licenses/LICENSE")]
    if len(licenses) != 1:
        raise UnsupportedSDK("upstream license file not found")
    (output / "LICENSE.web3.txt").write_text(sdk_dist.locate_file(licenses[0]).read_text())
    manifest = {"sdk": SDK_VERSION, "analyzed_functions": 2, "discovered": 2,
                "transformed": 0, "upstream_license": "MIT", "call_graph": {}, "files": {}}
    for mode, (source_text, tree, function, calls, caller) in found.items():
        transformer = ReplaceCalls(mode)
        tree = transformer.visit(tree)
        if transformer.count != len(calls):
            raise UnsupportedSDK("transformation count mismatch")
        tree.body.insert(0, ast.ImportFrom(module="pbl.worker_client",
                    names=[ast.alias(name=f"fetch_{mode}")], level=0))
        ast.fix_missing_locations(tree)
        generated = "# Derived from web3.py 7.13.0 (MIT). Generated; do not edit.\n" + ast.unparse(tree) + "\n"
        compile(generated, f"generated/{mode}_ccip.py", "exec")
        (output / f"{mode}_ccip.py").write_text(generated)
        manifest["transformed"] += 1
        manifest["call_graph"][mode] = f"{caller}._durin_call -> {SOURCES[mode][0]}.{function.name}"
        manifest["files"][mode] = {"source_sha256": hashlib.sha256(source_text.encode()).hexdigest(),
                                   "generated_sha256": hashlib.sha256(generated.encode()).hexdigest(),
                                   "http_calls_replaced": transformer.count}
    (output / "__init__.py").write_text("")
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


if __name__ == "__main__":
    print(json.dumps(generate(Path("generated")), indent=2))
