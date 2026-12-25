# Leak corpus

The leak corpus places synthetic secrets and personal data in the formats that coding agents handle every day and checks that nothing readable would reach the provider. [CI](../../.github/workflows/ci.yml) fails when a value gets through.

```bash
.venvs/runtime/bin/python -m benchmarks.leak_corpus
```

On Windows use `.venvs/runtime/Scripts/python.exe`. Add `--output .build/leak-corpus.json` for the full list or `--list-gaps` to print the known gaps. Output names cases only and never contains a value.

## What is checked

[leak_corpus.toml](../../benchmarks/leak_corpus.toml) holds the values and the formats. [leak_corpus.py](../../benchmarks/leak_corpus.py) combines them:

| Section | Values | Formats |
| --- | --- | --- |
| `tokens` | Provider tokens with a recognisable shape | `placements`: prose, code, logs, diffs, tables, CSV, XML |
| `personal` | Addresses, cards, national IDs, phones, organizations, usernames | `placements` |
| `passwords` | Passwords without quotes | `assignments`: `.env`, shell, YAML, URLs, command flags |
| `quoted_passwords` | The same passwords and two that need quotes | `quoted_assignments`: JSON, source code, SQL, XML |
| `private_keys` | A key body | Complete, cut off, indented, numbered or shown as a diff |
| `keys` | A password under many key names | Structured tool arguments, their JSON text and a pre-tool hook |
| `singles` | Cases that do not fit a grid | Their own text |

Each text goes through five routes: a plain message, a tool result, JSON command output, a code fence and function-call arguments. A case passes when:

- No run of six characters from the value is left, so a partly masked value also fails.
- Restoring the masked request gives back the original.

The run also checks that a password seen in a tool call stays masked when it is repeated later without its name, and that the texts under `clean` are not changed.

The corpus shows what happens to these formats only. It does not measure detection on real traffic. [Conformance](../../benchmarks/conformance.py) covers exact spans and [accuracy](../../benchmarks/accuracy.py) covers precision and recall.

## Add a value or a format

1. Add one line to the matching section. A new value is tried in every format and a new format with every value.
2. Write a token as a shape such as `"ghp_{w36}"`, which keeps secret scanners quiet. Never add a real credential or a real person's data.
3. Increase `revision` and run the corpus.

## Known gaps

`known_gaps` lists the leaks that are accepted for now, each with a reason. The list has to be exact:

- A leak that no entry covers fails the run.
- An entry also fails the run when it matches a case that no longer leaks. After a fix, remove or narrow the entry in the same change.

Add an entry only when a fix would mask too much ordinary text or needs a change of its own. The entry must say why.
