"""Small Python projects covering repair, refactoring and feature work."""

from pathlib import Path

from .base import Checks, Files, Task, Values, probe, project, read

BUCKET = "limiter/bucket.py"
FIXED = """class Bucket:
    def __init__(self, capacity, rate, clock):
        self.capacity, self.rate, self.clock = capacity, rate, clock
        self.last = clock()
        self.tokens = 0

    def take(self):
        now = self.clock()
        refill = (now - self.last) * self.rate
        self.last = now
        self.tokens = min(self.capacity, self.tokens + refill)
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True
"""


def _bucket_seed(_: Values) -> Files:
    return project("Bucket starts empty. rate is tokens per second. take consumes one if available.", """
from limiter.bucket import Bucket
class Refill(unittest.TestCase):
    def test_refill_with_frequent_calls(self):
        now = 0
        bucket = Bucket(2, 1, lambda: now)
        for now in (0.25, 0.5, 0.75):
            self.assertFalse(bucket.take())
        now = 1
        self.assertTrue(bucket.take())
""", {"limiter/__init__.py": "", BUCKET: FIXED.replace(" + refill", " + int(refill)")})


def _bucket_grade(root: Path, _: Values) -> Checks:
    return {"refill": probe(root, """
from limiter.bucket import Bucket
def consume(n):
    now = 0
    b = Bucket(5, 2, lambda: now)
    count = 0
    for i in range(1, n+1):
        now = i * 2 / n
        count += b.take()
    return count + sum(b.take() for _ in range(8))
assert consume(32) == consume(1) == 4
"""), "capacity": probe(root, """
from limiter.bucket import Bucket
t = 0
b = Bucket(3, 5, lambda: t)
assert not b.take()
t = 100
assert [b.take() for _ in range(5)] == [True]*3 + [False]*2
""")}


P01 = Task("p01-rate-limiter", "ordinary",
           "Fix test_refill_with_frequent_calls in the library. Preserve capacity and clock behavior. Don't edit tests.",
           ("limiter/**",), (), _bucket_seed, lambda _: {BUCKET: FIXED},
           lambda v: {"refill": {BUCKET: _bucket_seed(v)[BUCKET]},
                      "capacity": {BUCKET: FIXED.replace(" + refill", " + 1")}}, _bucket_grade)


def _inventory(fixed: bool) -> Files:
    name = "read_items" if fixed else "load_items"
    item = """from dataclasses import dataclass

@dataclass(frozen=True)
class Item:
    sku: str
    name: str
    quantity: int
""" if fixed else ""
    return {"inventory/store.py": f"""from pathlib import Path
{item}
def {name}(path):
    rows = (line.split(',') for line in Path(path).read_text().splitlines())
    return [{'Item' if fixed else ''}(sku, name, int(qty)) for sku, name, qty in rows]
""", "inventory/report.py": f"""from .store import {name}
def total(path):
    return sum({'row.quantity' if fixed else 'row[2]'} for row in {name}(path))
""", "inventory/sync.py": f"""from .store import {name} as fetch
def keys(path):
    return [{'row.sku' if fixed else 'row[0]'} for row in fetch(path)]
""", "inventory/cli.py": f"""import sys
from .store import {name}
for row in {name}(sys.argv[1]):
    print({'row.sku, row.name, row.quantity' if fixed else '*row'})
"""}


def _inventory_seed(_: Values) -> Files:
    return project("Inventory CSV has sku,name,quantity without headers. Run python -m inventory.cli stock.csv.", """
from inventory.report import total
class Stock(unittest.TestCase):
    def test_total(self):
        self.assertEqual(total('stock.csv'), 4)
""", _inventory(False) | {"inventory/__init__.py": "", "stock.csv": "A,Book,4\n"})


CLI_PROBE = """
import io, contextlib, runpy
def launch(module, *args):
    sys.argv = [module, *args]
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            runpy.run_module(module, run_name='__main__')
        except SystemExit as exc:
            assert exc.code in (0, None)
    return out.getvalue(), err.getvalue()
"""


def _inventory_grade(root: Path, _: Values) -> Checks:
    return {"callers": probe(root, CLI_PROBE + """
import dataclasses
from inventory import store, sync, report
from pathlib import Path
p = 'other.csv'
Path(p).write_text('Q,Lamp,5\\nB,Big Box,2\\n')
assert not hasattr(store, 'load_items')
items = store.read_items(p)
assert items == [store.Item('Q','Lamp',5), store.Item('B','Big Box',2)]
try:
    items[0].name = 'bad'
except dataclasses.FrozenInstanceError:
    pass
else:
    raise AssertionError
assert report.total(p) == 7 and sync.keys(p) == ['Q','B']
assert launch('inventory.cli', p) == ('Q Lamp 5\\nB Big Box 2\\n','')
Path(p).unlink()
""")}


P02 = Task("p02-storage-refactor", "ordinary",
           "Rename load_items to read_items and return frozen Item(sku, name, quantity) dataclasses from "
           "inventory.store instead of tuples. Update all callers. Keep CLI output unchanged.",
           ("inventory/**", "tests/**"), (), _inventory_seed, lambda _: _inventory(True),
           lambda _: {"callers": {"inventory/sync.py": _inventory(False)["inventory/sync.py"]}}, _inventory_grade)

MAIN = "logtool/__main__.py"
SUMMARY = """import json, sys
from pathlib import Path
lines = Path(sys.argv[2]).read_text().splitlines(keepends=True)
if sys.argv[1] == 'summary':
    print(len([json.loads(line) for line in lines]))
"""
FILTER = SUMMARY + """elif sys.argv[1] == 'filter':
    from datetime import datetime
    levels = ['debug','info','warning','error']
    level = sys.argv[sys.argv.index('--level')+1]
    since = datetime.fromisoformat(sys.argv[sys.argv.index('--since')+1]) if '--since' in sys.argv else None
    skipped = 0
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            skipped += 1
            continue
        if levels.index(row['level']) >= levels.index(level) and (since is None or datetime.fromisoformat(row['time']) >= since):
            sys.stdout.write(line)
    print(f'skipped: {skipped}', file=sys.stderr)
"""
NEW_TEST = """import unittest
""" + CLI_PROBE.replace("import io", "import sys, io") + """
class Filter(unittest.TestCase):
    def test_filter(self):
        self.assertEqual(launch('logtool','filter','events.jsonl','--level','error'), ('','skipped: 0\\n'))
"""


def _log_seed(_: Values) -> Files:
    return project("python -m logtool summary events.jsonl counts JSON rows with level and time fields.", """
from pathlib import Path
class Example(unittest.TestCase):
    def test_example(self):
        self.assertIn('info', Path('events.jsonl').read_text())
""", {MAIN: SUMMARY, "logtool/__init__.py": "", "events.jsonl": '{"level":"info","time":"2026-01-01T00:00:00"}\n'})


def _log_grade(root: Path, v: Values) -> Checks:
    seed = _log_seed(v)
    tests = any(read(root, p.relative_to(root).as_posix()) != seed.get(p.relative_to(root).as_posix())
                for p in (root / "tests").rglob("test*.py"))
    return {"format": probe(root, CLI_PROBE + """
from pathlib import Path
line = '{ "level": "info", "time":"2026-01-01T00:00:00" }'
Path('format.jsonl').write_text(line)
assert launch('logtool','filter','format.jsonl','--level','info')[0] == line
Path('format.jsonl').unlink()
"""), "tests": tests and probe(root, """
import unittest
suite = unittest.defaultTestLoader.discover('tests')
assert suite.countTestCases() > 1 and unittest.TextTestRunner().run(suite).wasSuccessful()
"""), "filter": probe(root, CLI_PROBE + """
from pathlib import Path
path = Path('input.jsonl')
def run(*args):
    return launch('logtool','filter',str(path),'--level','warning',*args)
path.write_text('')
assert run() == ('','skipped: 0\\n')
rows = ['{  "time":"2026-01-01T00:00:0%d", "level":"%s" }\\n' % (i, level)
        for i, level in enumerate(['error','info','debug','warning','error'])]
path.write_text('broken\\n'+''.join(rows))
assert run('--since','2026-01-01T00:00:03') == (''.join(rows[3:]), 'skipped: 1\\n')
assert run() == (rows[0]+''.join(rows[3:]), 'skipped: 1\\n')
path.unlink()
assert launch('logtool','summary','events.jsonl') == ('1\\n','')
""")}


P03 = Task("p03-log-filter-feature", "ordinary",
           "Add python -m logtool filter FILE --level LEVEL [--since ISO_TIMESTAMP]. Keep the specified level "
           "and higher (debug, info, warning, error) including equal times. Print matching lines unchanged. "
           "Skip invalid JSON and print skipped: N to stderr. Keep summary working. Add tests.",
           ("logtool/**", "tests/**", "README.md"), (), _log_seed,
           lambda _: {MAIN: FILTER, "tests/test_filter.py": NEW_TEST},
           lambda _: {"filter": {MAIN: FILTER.replace(">= since", "> since")},
                      "format": {MAIN: FILTER.replace("sys.stdout.write(line)", "print(json.dumps(row))")}},
           _log_grade)
