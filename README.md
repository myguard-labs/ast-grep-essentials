# ast-grep-essentials

Use this [ast-grep](https://ast-grep.github.io/) rule pack to check your code
for common mistakes and security problems. Each rule comes with examples of
code it should catch and code it should leave alone.

## Run a scan

From the root of this repository, install the pinned version of ast-grep and
run a scan. Replace `/path/to/source` with the directory you want to check.

```sh
npm ci
npx ast-grep scan -c sgconfig.yml /path/to/source
```

A match tells you where to look. It doesn't prove the code is vulnerable.
If a match surprises you, look up the rule ID in [`tests/`](tests/). In the
YAML fixture, examples under `invalid` should match. Those under `valid`
should pass without a match.

Warnings and informational findings are advisory. Before you let a rule block
a commit or fail a build, try it on examples of both kinds from your project.

Read more about [the ast-grep security rules pack](https://deb.myguard.nl/articles/ast-grep-security-rules-pack/).

## Use the rules in your project

The default configuration covers Bash, C, C++, C#, Go, HTML, Java, JavaScript,
Kotlin, Lua, PHP, Python, Ruby, Rust, Scala, Swift and TypeScript. It includes
checks for nginx code. The pinned engine has no built-in Perl parser, so the
pack skips Perl.

If you already have an ast-grep configuration, copy the `ruleDirs` and
`utilDirs` entries from [`sgconfig.yml`](sgconfig.yml) and adjust the paths
to point to this checkout. For PHP, copy `languageGlobs` too so ast-grep
parses both `.php` and `.phtml` files as PHP.

Keep the individual language directories in `ruleDirs`. Pointing ast-grep at
all of `rules/` also loads the PowerShell rules. Without their parser, the
whole scan fails.

We support ast-grep 0.45.2 and later. The
[`host-loadability` CI job](.github/workflows/validate-rules.yml) loads every
rule in the default configuration with 0.45.2.

### PowerShell

PowerShell needs a compiled Tree-sitter parser. Put a trusted build of the
library at the path for your platform in
[`sgconfig.powershell.yml`](sgconfig.powershell.yml). Allow ast-grep to load
it each time you run a PowerShell test or scan.

```sh
node_modules/.bin/ast-grep test -c sgconfig.powershell.yml --custom-languages allow
node_modules/.bin/ast-grep scan -c sgconfig.powershell.yml --custom-languages allow /path/to/source
```

Without `--custom-languages allow`, ast-grep ignores the library and can't
load the PowerShell rules. The default configuration needs no extra flag.

## Enriched SARIF for code scanning

The pinned version of ast-grep omits `tool.driver.rules[]` from its SARIF
output. GitHub code scanning uses those rule descriptions to label and rank
alerts.

To add the missing descriptions, you need `sarif-enrich.py` from a checkout
of the private `ast-grep-harness` repository. Essentials CI skips this step.

```sh
npx ast-grep scan -c sgconfig.yml --json --include-metadata /path/to/source > scan.json
python3 /path/to/ast-grep-harness/tools/sarif-enrich.py scan.json \
  --min-severity warning -o enriched.sarif
```

Use `--min-severity` to choose which results to keep. The default is `info`
(all results). The example keeps warnings and errors. Use `error` for errors
alone. The filter leaves rule descriptions intact.

The script reads each rule's metadata and notes to fill in `properties.tags`.
Tags can include `security`, `external/owasp/aNN-2025` and `external/cwe/cwe-N`.
If the rule has no tags, it still gets a description. Upload `enriched.sarif`
with `github/codeql-action/upload-sarif`.

## Contribute a rule

Give each rule a stable ID that's unique across the pack. Keep each pull
request to one rule, its fixture and its snapshot. Use matching paths for the rule
and its examples.

- `rules/<language>/<category>/<id>.yml`
- `tests/<language>/<category>/<id>.yml`

Start with an example the rule should catch. Then write the closest example
you can think of that it should leave alone. Include lookalikes in comments
and strings, along with any relevant boundary cases. Keep the examples inert.
The tests parse them but never run them.

If the rule still misses a case, save it in `metadata.todo_cases`. This field
takes 1 to 16 non-empty snippets in the rule's language. The harness runs
`tools/rule-todo-cases.py <corpus>/rules --check` on the pinned rules. It
reports the rule ID and snippet index if an entry is malformed or starts
matching. Once a snippet matches, move it to `invalid` in the fixture and
remove it from `metadata.todo_cases`. The test will catch a regression.

## Reviewed packs

If you need a reviewed pack, pin the commit behind a signed, annotated
`reviewed-YYYYMMDD-N` tag. The counter `N` starts at 1 each day. The tip of
`main` can be newer than the latest reviewed pack.

### Check a pack

The checks need the engine installed by `npm ci` and Python with PyYAML.

```sh
python3 ci/promote.py check            # Check the working tree
python3 ci/promote.py check --rev REF  # Check a specific commit
```

[`ci/promote.py`](ci/promote.py) runs the tests and compares the results
with the [promotion baseline](ci/baselines/promotion.json). To pass, a pack
must meet these conditions.

- The ast-grep snapshot tests and `python -m unittest discover -s ci/tests`
  pass. PowerShell snapshots run only when the parser is available.
- Every rule added or changed since the previous reviewed tag has a fixture
  with both `valid` and `invalid` examples. This includes PowerShell rules.
  The first review covers all rules. The report lists rules missing either
  kind of example as withheld.
- The engine version matches both `package.json` and the baseline. The
  digest of `ci/corpus` matches the baseline too.
- Each rule's finding count stays within its baseline count plus
  `fp.new_rule_threshold`. A new rule starts at zero. To accept a higher
  count, record at least that count for the rule in `fp.acknowledged`.
- The median scan time stays within
  `median_seconds * (1 + tolerance_ratio) + tolerance_seconds`. By default,
  that allows 50% over the baseline plus 0.25 seconds.

The corpus contains [MyGuard source files](ci/corpus/SOURCES.md) and
[small samples](ci/corpus/samples/). The checks scan this code with
`sgconfig.yml` and never build or run it. PowerShell contributes neither
findings nor time to the corpus scan.

### Update the baseline or tag a pack

Scan times depend on the machine. When you need a new baseline, run
`python3 ci/promote.py baseline` on the host you use for tagging. It records
the current counts and timings, keeps the tolerances and threshold, and
clears acknowledgements.

To tag a pack, start with a clean working tree and `HEAD` at `origin/main`.
Run `python3 ci/promote.py tag`. It checks that commit again, creates a
signed tag with the results in its message and prints the push command.
It leaves the tag local until you push it.

## Rule sources

We maintain 184 rules from
[CodeRabbit's archived ast-grep-essentials repository](https://github.com/coderabbitai/ast-grep-essentials).
We copied them at commit `73120109bf45c284d0cd8a37bdd7082e80e92e87`.
Each rule's opening comments and `metadata` record its source, its Apache-2.0
notice and any changes MyGuard made.

These rules remain under the
[Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). The
[original license text](LICENSES/CodeRabbit-ast-grep-essentials-Apache-2.0.txt)
is included verbatim.

## License

The [MyGuard Internal Use License 1.0](LICENSE) covers rules written for this
pack. It allows internal use, including internal commercial use, and prohibits
distribution to third parties outside GitHub. GitHub users retain their
on-service rights. The license also lets you create a fork or branch on
GitHub to prepare and submit a pull request to this repository.
