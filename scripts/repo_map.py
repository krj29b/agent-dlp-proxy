"""List Python symbols and source locations without importing modules."""

import argparse
import ast
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
import sys
import tokenize


ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Symbol:
    name: str
    line: int
    kind: str
    is_test: bool = False


def _symbols(body: list[ast.stmt], prefix: str = "", *, test_class: bool = False) -> Iterator[Symbol]:
    for node in body:
        if isinstance(node, ast.ClassDef):
            name = prefix + node.name
            is_test = not prefix and any(ast.unparse(base) == "unittest.TestCase" for base in node.bases)
            yield Symbol(name, node.lineno, "class", is_test)
            yield from _symbols(node.body, name + ".", test_class=is_test)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            kind = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            yield Symbol(prefix + node.name, node.lineno, kind, test_class and node.name.startswith("test"))


def unit_sources(runner: Path) -> Iterator[Path]:
    """Include standalone unit suites and the split package, excluding live integration."""
    for path in sorted(runner.parent.glob("test_*.py")):
        if path.name != "test_integration.py":
            yield path
    yield from sorted((runner.parent / "unit").rglob("*.py"))


def read_symbols(path: Path) -> tuple[Symbol, ...]:
    try:
        with tokenize.open(path) as stream:
            tree = ast.parse(stream.read(), filename=str(path))
    except (SyntaxError, UnicodeError) as error:
        # A parser exception can include a source line containing secrets.
        line = error.lineno if isinstance(error, SyntaxError) else None
        location = f"{path}:{line}" if line else str(path)
        raise ValueError(f"{location}: could not parse Python source") from None
    return tuple(_symbols(tree.body))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path, help="Python files relative to the repository root")
    parser.add_argument("--symbol", help="Match a simple or qualified symbol name")
    args = parser.parse_args(argv)
    failed = False
    for path in args.paths:
        source = (ROOT / path).resolve()
        try:
            relative = source.relative_to(ROOT).as_posix()
            symbols = read_symbols(source)
        except (OSError, ValueError) as error:
            print(error, file=sys.stderr)
            failed = True
            continue
        for symbol in symbols:
            if args.symbol in (None, symbol.name, symbol.name.rsplit(".", 1)[-1]):
                print(f"{relative}:{symbol.line} {symbol.kind} {symbol.name}")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
