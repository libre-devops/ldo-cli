# JSON and YAML

[Back to the docs](README.md)

`ldo json` works with JSON from anywhere: `az rest`, curl, a file, or a folder of them. Each
command reads one document, or several one after another (JSON Lines, or pretty-printed
documents written back to back, as jq reads them). Nothing here touches the network.

```bash
az rest --url "https://graph.microsoft.com/v1.0/me" | ldo json show
ldo json show response.json --sort-keys
ldo graph get me -o json | ldo json show --yaml         # as YAML
ldo json show events.jsonl --compact                    # one line each
ldo json show big.json --colour | less -R               # keep the colour through a pager
pbpaste | ldo json show --repair                        # nearly JSON, fixed, each fix noted
ldo json get rule.json query | ldo xdr hunt             # one value, as plain text, piped on
ldo json get export.json properties.definition --expand # JSON held in a string, unpacked
ldo json get exports/ properties.state                  # each file under a folder: a table
ldo json check exports/                                 # what is not JSON, and what readers lose
```

## Showing

`show` indents JSON, and colours it on a terminal: keys, strings, numbers and booleans each
have a colour, and brackets take the banner's rainbow by how deeply they nest. Piped on, it is
plain JSON. `--yaml` writes YAML instead, quoting any string a YAML reader could take for
something else (`yes`, `no`, `null`, `010`, `1.0`, `12:30`, `2026-09-24`, `@odata.context`),
so YAML 1.1 readers (PyYAML, so yamllint and Ansible) and YAML 1.2 readers (yq, Terraform)
read back exactly what the JSON held, and writing multi-line strings as blocks that keep
their ending exactly.

## Repairing

JSON that is nearly JSON is refused, saying where it broke and whether `--repair` would fix
it. `--repair` (on `show` and `get`) fixes what people paste and tools half-write, and notes
each fix on stderr as `file:line:column`:

| Written | Becomes |
| --- | --- |
| `// comments` and `/* block comments */` | nothing |
| a trailing comma: `[1, 2,]` | `[1, 2]` |
| `'single-quoted strings'` | `"double-quoted strings"`, with `\'` read as a quote |
| unquoted keys: `{name: 1}` | `{"name": 1}` |
| Python's `True`, `False`, `None`, and JavaScript's `undefined` | `true`, `false`, `null`, `null` |
| `NaN`, `Infinity`, `-Infinity` (JSON cannot hold them) | `null` |
| documents run together on one line: `{"a":1}{"b":2}` | two documents |

Nothing inside a string is touched, so `"https://example.com"` keeps its `//`. Anything else
(two commas in a row, an unquoted value) is still an error, at its place in the text as given.

`--expand` unpacks strings that hold a JSON object or array, however deep, as a Logic App's
definition or an ARM property often arrives. A string that only looks like one (an ARM
expression such as `[concat('a', 'b')]`) is left as it is.

## Getting values

`get` takes a source (a file, a folder, or `-` for stdin) and a path:

| Path | Gets |
| --- | --- |
| `alert.severity` (or `.alert.severity`) | a key inside a key |
| `alert.mitre[0]`, `items[-1]` | an item of a list, from 0; a negative one counts from the end |
| `alert.mitre[].tactic` | each item's tactic; `[]` on an object takes each value |
| `["@odata.context"]`, `['display name']` | a key a plain name cannot spell |
| `.` | the whole document |

From a file or stdin, each value comes out on its own: text as it is, with no quotes or
escapes, so it pipes straight into another command, and anything else as JSON (indented when
there is one value, one per line when there are several). From a folder (every `.json` file
under it), or with `-o`, it is a table of `FILE`, `PATH` and `VALUE`; `-o json` writes
`file`, `path` and `value`, the value being whatever is at the path. When nothing is there,
the error says what is: the keys of the object, or the length of the list.

## Checking

`check` takes files, folders (every `.json` file under each) or `-`, and lists each problem
with its line and column. It exits 3 on an error, or with `--strict` on a warning, so a build
step can gate on it.

| Rule | Severity | What it finds |
| --- | --- | --- |
| `comment`, `trailing-comma`, `single-quote`, `bare-key`, `literal`, `non-finite`, `run-together` | error | what `--repair` fixes (the table above) |
| `not-json` | error | anything else that is not JSON |
| `duplicate-key` | warning | a key given twice in one object: readers keep one, most often the last, and say nothing |
| `case-only-key` | warning | keys that differ only in case: PowerShell's `ConvertFrom-Json` refuses them |
| `byte-order-mark` | warning | a byte order mark at the start: Python's `json` and Go's `encoding/json` refuse it |

`-o json` writes `file`, `line`, `column`, `severity`, `rule` and `message` for each.
