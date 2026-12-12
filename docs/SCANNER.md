# Scanner input contract

This document describes the input formats recognized by `scanner/contract_scan.py`. It is intentionally narrow. Formats not described here are unsupported input to the scanner, even when Python or Markdown syntax makes them meaningful to a human reader. Regular-expression descriptions use Python `re` semantics; unless ASCII is stated, `\w` and `\d` are Unicode-aware.

## Detection scope

The scanner detects four narrow classes of contract evidence:

1. **Producer/consumer wire-format contradictions.** A statically extracted string emission reaches, or is mechanically name-paired with, a statically extracted `fullmatch` consumer grammar, and the emission shape contradicts that grammar in fixed literal content, separators, layout/field count, numeric width, padding, sign, type, or fixed-point precision. Producer shapes come from string literals, f-strings, literal-receiver `str.format` calls, string concatenation, a narrow `str.join` form, and statically propagated serializer returns. Consumer grammars come from constant-pattern `re.fullmatch` calls or equivalently narrow compiled-pattern `fullmatch` calls.
2. **Divergent producers of one logical artifact.** Two mechanically same-class producers render the same logical fields with a mechanical layout/type difference; format-spec differences are flagged only when a small-value witness proves different rendered bytes. Same-class evidence is mechanical: the same field-expression multiset, the same literal scaffold after separator characters are removed, and either a shared consumer family or the narrower unconsumed-same-artifact check. The unconsumed check requires at least two shared field expressions rooted at the same dotted object path (the path before their final attribute). A separate storage comparison can pair consumed producers written to the same mechanically resolved storage slot when they share that non-separator scaffold and the key-field evidence matches. Disjoint consumer families and different artifact scaffolds are not contradictions.
3. **Closed-envelope over-acceptance.** Under exactly one trusted `closed_exact` authority, a bounded probe accepts a concrete witness outside the sanctioned union (`DEAD_ACCEPTANCE`), or a required acceptance path cannot be verified (`UNKNOWN_ACCEPTANCE`).
4. **Supported registry-backed ID-family contradictions.** For the narrow family shape described below, the scanner can report a factory or observer that violates the evidenced family layout (`FAMILY_ENVELOPE_MISMATCH`) or an import path that does not advance the installed generator (`FAMILY_OBSERVATION_GAP`).

The scanner does not detect general parser bugs, semantic corruption, incorrect business logic, insecure deserialization, binary-format errors, or every string-format mismatch. `split`, `join`, codec, and `struct` uses are inventory unless they also participate in a modeled string contract. Dynamic regex construction, dynamic producer construction, opaque dataflow, non-`fullmatch` matching, unsupported regex structure, keyword-only dataflow, and most runtime behavior are `UNKNOWN` or invisible. No finding is not a correctness proof. Authority annotations are evidence for a human decision, not the scanner's own adjudication.

The scanner parses Python source with `ast`; it does not import scanned modules for static analysis. The bounded envelope probe is the exception described in [Probe execution and trust boundary](#probe-execution-and-trust-boundary).

## Source discovery and fixed skip rules

Source discovery scans files whose names end in lowercase `.py` under the scan root. Files and directories that are symlinks or reparse points are skipped. When the running file is in a `scanner` directory whose parent contains `VERSION`, that parent directory is skipped as a directory entry during walks beneath the scan root; other copies are not specially recognized. Python files that cannot be read, decoded as UTF-8, or parsed as Python become parse `UNKNOWN` entries. Scanner module names are dotted root-relative paths without `.py`; a trailing `__init__` component is removed.

By default, test paths are excluded when, after lowercasing, a path segment is exactly `test` or `tests`, the filename starts `test_`, or the filename ends `_test.py`. Segments are evaluated relative to the scan root, so the root directory's own name does not make its contents test paths. `--include-tests` includes them in source scanning. It does not change the separate authority-artifact discovery rules.

The exact source-scan skip set is:

```text
.git
.devin
__pycache__
.pytest_cache
.ruff_cache
.mypy_cache
hidden
node_modules
oracle
vendor
.venv
venv
site-packages
```

Matching is exact-directory-segment matching after `str.lower()`. It is case-insensitive for names such as `Hidden` and `ORACLE`, but it is not glob or substring matching: `hidden-tests` and `my-oracle` are not skipped by this rule. There is no CLI or configuration override.

`hidden` and `oracle` are reserved because evaluation and benchmark repositories use those names for hidden tests and oracle answers; scanning them could leak privileged information into scanner evidence. Production code already using either name is outside the scanner's input contract. Rename that directory to scan the code, or use the reserved names deliberately as a directory-layout exclusion for material that must not be scanned.

## Statically recognized producers and consumers

The indexed analysis units are module-level functions and methods defined in class bodies, including classes nested inside other classes. Functions, lambdas, and classes nested inside functions are not indexed as contract carriers, and module-level expressions are not producers or consumers except where separately stated for reachability, registries, compile definitions, or probe execution.

When this document says statically active, it means the scanner's mechanical AST walk: it does not enter nested definitions, selects the constant-truthiness branch of `if`, `while`, and conditional expressions, walks other branches conservatively, and stops the current statement sequence after `return`, `raise`, `break`, or `continue`. Opacity covers the entire nested-definition subtree — decorators, default values, annotations, class bases, and class bodies — even though decorators, defaults, and base classes would evaluate in the enclosing scope at runtime; treating them as invisible is a deliberate conservative recall loss. Although those subtrees are invisible, a nested `def`, `async def`, or `class` statement is still a local binding in the enclosing function's static scope whether or not control reaches it. The scanner collects those binding names anywhere on an indexed function's scope surface (walking control flow but not the nested definitions themselves); inside that function, a shadowed bare function name or bare constructor class name remains unresolved rather than resolving to a same-module or imported symbol. Module-level and class-level resolution contexts are unaffected because indexed methods are the innermost scope boundary. This is not a proof of runtime reachability. Mechanically resolved calls are likewise syntactic: a bare name resolves only to an indexed same-module function or direct `from`-import alias, subject to the nested-binding shadow rule; an attribute call resolves only as a `self`/`cls` method on the current class, an imported-module attribute, a static or class method accessed through a resolvable class object — a plain instance method is not resolved there, because at runtime its first positional argument would bind to `self` and shift every wire argument — a method on a uniquely inferred local receiver class, or a method on a `self` attribute typed by an agreeing set of simple `__init__` constructor candidates; divergent constructor candidates make the attribute unknown, and a class annotation is used when no constructor candidate exists. Local receiver classes come only from parameter annotations and simple constructor assignments, and ambiguous candidates do not resolve. There is no global unique-method-name fallback. Comprehension scopes are not modeled: comprehension target variables shadowing an outer parameter name can attribute comprehension-internal evidence to that parameter, and laziness is not accounted for.

Consumer grammar extraction recognizes only:

- `re.fullmatch(pattern, parameter)` with exactly two positional arguments and no keywords;
- `compiled.fullmatch(parameter)` with exactly one positional argument and no keywords, where `compiled` is a simple name resolving to a constant-pattern `re.compile(pattern)` plain assignment in the same function (without regard to assignment order), at module level (where a duplicate simple-name definition silently overwrites an earlier one), or through a `from`-import symbol alias; duplicate local compile assignments are outside the reliable contract even though the syntactic registry may retain one definition;
- propagation of those grammars through mechanically resolved function calls.

For envelope closure only, there is one additional route-recognition shape: a module-level function with exactly one positional parameter contains a top-level `for` loop over a literal tuple of at most 16 elements, the loop target is a simple name, some statement inside the loop is `<loop-variable>.fullmatch(parameter)` with one positional argument and no keywords, and each tuple member used as a route is a simple name resolving to a module-level or `from`-imported constant compile definition. Non-name or unresolved tuple elements are ignored rather than invalidating the other routes. This inference feeds envelope route sets; it is not a general consumer-dataflow model.

Propagation binds positional and simple keyword arguments to positional parameter indexes; keyword-only dataflow is not modeled. Chained zero-argument `strip`/`lstrip`/`rstrip` calls, or the same calls with the single constant argument `None`, are tracked as whitespace-trimming propagation. Trimmed propagation additionally requires the call to be statically active, the caller parameter to be unrebound, and no starred or keyword-splat call arguments. The same trim chain around a producer argument is modeled only when the affected edge is a literal whose edge character is not whitespace, or an integer field whose spec matches `[+-]?(?:0?[1-9][0-9]*)?d`; for a left trim, a minimum-width integer field must also be zero-padded.

The pattern must be a constant string. `re.match`, `re.search`, flags, keyword arguments, `pos`/`endpos`, dynamic patterns, indirect compile aliases, and direct `fullmatch` targets other than positional parameter names are outside the high-confidence model; trim chains are recognized only in propagated call arguments, not in the direct `fullmatch` target itself. The supported grammar input contract is either a simple capture-field layout or a capture-free concatenation of literals and repeated simple character classes. Modeled field types are uppercase ASCII, lowercase ASCII, digit strings, integer alternations of exactly two digit-sequence branches, and fixed-point decimal forms with no sign, an optional minus, or a required plus/minus sign. In this field model `\d` and `[0-9]` collapse to the same digit kind; the ASCII/Unicode distinction is not retained. Anchors are discarded wherever they occur in this structural extraction — every anchor or boundary form parses to the single `AT` opcode, so `^`, `$`, `\A`, `\Z` (and `\z` on Python 3.14+) plus the word-boundary assertions `\b`/`\B` are all dropped, the last pair losing genuine semantic constraint; lookahead/lookbehind assertions use different opcodes and are unsupported structure rather than dropped. Interior-anchor, boundary-dependent, or anchor-dependent patterns are therefore outside the reliable model. Most other regex structure is marked complex or unknown rather than approximated. Direct grammar extraction is syntactic and does not itself prune inactive branches. Inline regex flags are unsupported input: the structural extractor does not model flag state consistently; Python's parser/compiler may partially apply global forms while the extractor ignores others instead of reliably marking the grammar complex, so flag-dependent patterns must not be relied on as modeled contracts.

Producer extraction recognizes constant strings, f-strings with static format specs, literal-template `str.format`, `+` concatenation of supported shapes, a constant-string `separator.join([...])` or `separator.join((...))` with exactly one positional argument and no keywords when every dynamic field in the joined elements is numeric, and a single statically propagated return shape from a resolved serializer function. Within one function, a plain or annotated assignment to a simple name also acts as an alias only when that name is assigned exactly once and its value yields exactly one shape when analyzed without other local aliases; this environment is syntactic, not control-flow ordered. Serializer calls are not resolved inside join elements. Serializer fixed-point propagation is capped at `min(8, number_of_indexed_functions)` iterations. The `str.format` extractor analyzes only the literal template and does not validate or bind the call's actual arguments; serializer-call arguments are likewise not arity- or type-checked for shape propagation. F-string conversions, nested dynamic format specs, `str.format` conversions or nested replacement braces, most value types, dynamic joins, unresolved serializers, multiply assigned names, and opaque assignments are unknown. For divergent-producer harvesting, only outermost shape-bearing expressions with at least one dynamic field become independent emissions; nested fragments of a larger shape are not separate producers. A `str.join` expression is harvested only when the same location/expression was already linked to a consumer during call-site or named-pair scanning. Producer harvesting does not itself prune statically inactive branches or statements after a transfer; separate liveness evidence may mark such an origin unreachable.

A static format spec is matched with `.match` against this exact anchored regex. Because the implementation anchor is `$` rather than `\Z`, Python can also match it just before one trailing newline; newline-bearing specs are outside the reliable input contract:

```text
^(?:(?P<fill>.)?(?P<align>[<>=^]))?(?P<sign>[+\- ])?z?(?P<alt>\#)?(?P<zero>0)?(?P<width>\d+)?(?P<group>[,_])?(?:\.(?P<precision>\d+))?(?P<type>[bcdeEfFgGnosxX%])?$
```

Only `d` and `n` are modeled as integer types, `f` and `F` as fixed-point types, and `s` as a string type; `b`, `o`, `x`, `X`, `c`, `e`, `E`, `g`, `G`, `%`, missing types, and malformed specs are unknown field types. Width, zero-padding, sign, and precision are retained for modeled types; an explicit `0` fill character pads with zeros in every alignment exactly like the zero flag, the space-padding comparison applies only to the default or an explicit space fill, and other fill characters suppress padding evidence rather than fabricating it; alignment itself, `z`, alternate form, and grouping are syntactically admitted but otherwise ignored by the comparison model. A formatted value with no format spec is also an unknown field.

Named-pair comparison additionally pairs functions in the same module and same class scope whose names share a nonempty suffix after one of these prefixes: consumers `parse_`, `decode_`, `deserialize_`; producers `format_`, `encode_`, `serialize_`. If several same-role functions collide on one pair key, the later indexed function overwrites the earlier one rather than producing multiple pairings.

Stored-producer comparison is narrower still. The scanner considers only consumed shapes with no unknown extraction note and with AST value nodes for every dynamic field. The producing function must be undecorated, and the write must be a statically resolved attribute-method call in an expression statement, with the shape passed as one of its positional or keyword arguments. The sink must be an undecorated instance method with exactly one modeled subscript write to a receiver collection initialized as a dictionary, no competing subscript writes, exactly bound inputs, no keyword-only sink parameters, no starred or keyword-splat call arguments, and no keyword use for the receiver/positional-only prefix. The storage key must resolve to constant strings/integers and attribute paths rooted at one record, and every dynamic shape field must resolve to an attribute path on that same record. Within one resulting storage slot, two producers are compared only when they share a consumer family and the same separator-stripped scaffold. Either their projected record-field expression multisets match and are covered by the storage-key fields, or the longer shape is the exact key-field shape plus one non-key integer field whose spec matches `[+-]?(?:0?[1-9][0-9]*)?d`, inserted with separator-only layout changes.

## Authority artifacts for directional evidence

Directional authority artifacts are data or prose used to annotate producer/consumer conflicts and divergent producer groups. They are not automatically operator decisions.

The scanner keeps these artifact planes separate rather than merging them:

- Conflict/producer directional artifacts are read from the scan root.
- ID-family artifacts are read from `--authority-baseline` when that option is present, otherwise from the scan root.
- Closed-envelope Markdown authorities are read from `--authority-baseline` when present, or from the pre-captured `authority_documents` constructor mapping when one is supplied programmatically; a baseline replaces rather than merges with that mapping.
- Oracle decisions are read from the explicit trusted oracle path or from trusted `.devin/oracle-decisions.json` envelope input.

Programmatic embedding can also pass `authority_documents` as a mapping from those root-relative envelope filenames (including `.devin/oracle-decisions.json`) to already-read text, and `tracked_envelope_witnesses` as a mapping from internal consumer function keys to lists of witness strings. The constructor does not schema-validate those mappings beyond the consumers of their values; unrecognized mapping keys are simply never consulted.

The standalone CLI does not read any current-workspace fixed Markdown envelope file (`README.md`, `SPEC.md`, `WIRE_SPEC.md`, `wire-spec.md`, `docs/SPEC.md`, or `MIGRATION.md`) as closed-envelope authority; those documents must come from a baseline or pre-captured mapping. Supplying an oracle file does not make workspace Markdown trusted. When a baseline is used, the scanner also looks for the consumer module at the same root-relative Python path in that baseline; a regular non-symlinked UTF-8 file of at most 32 KiB is parsed, and constant first arguments to `re.compile`, `re.match`, or `re.fullmatch` become additional mutation grammars for envelope suspect generation. They are not closure authorities by themselves. The scanner does not itself prove that a baseline or oracle is pristine; the caller owns that trust decision.

### Discovery rules

Authority discovery uses a deterministic sorted walk. It skips:

- every file or directory whose name starts with `.`;
- exact case-insensitive directory names `__pycache__`, `hidden`, `node_modules`, `oracle`, `vendor`, `venv`, and `site-packages`;
- symlinks, reparse points, and non-regular files;
- test paths for ordinary directional artifacts. ID-family discovery scans test-path Python files as evidence modules (but not arbitrary non-test Python files) and skips directories whose lowercase name is `reference`.

A Markdown/reStructuredText file is a document candidate only when its suffix is `.md` or `.rst` and at least one of these is true:

- the filename, lowercased, starts with `readme`;
- any parent path segment is exactly `doc` or `docs`, case-insensitive;
- for ID-family discovery only, the file is directly in the artifact root and its stem uppercased is exactly one of `CONTRACT`, `FEATURE`, `IDS`, `LEGACY`, `SPEC`, or `TIME-RULES`.

The stem rule is exact after case normalization. `IDS.md`, `ids.rst`, and `TIME-RULES.md` match; `IDS-v2.md` and `FEATURES.md` do not. These root stems are not general directional-authority names outside ID-family discovery.

Data-authority suffixes are exactly:

```text
.json .jsonl .ndjson .csv .tsv .txt .wire .dat
```

Suffix matching is case-insensitive. Files are read as UTF-8 with an optional byte-order mark. A candidate file is skipped when any word extracted from its relative path is one of `bad`, `error`, `invalid`, `malformed`, `mock`, `negative`, `reject`, or `rejected`.

Authority words are normalized mechanically: ASCII lowercase/digit-to-ASCII-uppercase camel boundaries are split, text is lowercased, ASCII alphanumeric runs are extracted, `entries`/`ids`/`prefixes` are aliased to `entry`/`id`/`prefix`, and other words longer than three characters lose a trailing `s` unless they end in `ss`. Label matching is exact after that normalization.

Record extraction is format-specific:

- `.json`: the whole file must parse as JSON. String values containing no backslash are records; escaped strings are not extracted. Context is the space-joined chain of enclosing object keys plus the nearest pending key; arrays reuse the enclosing key scope.
- `.jsonl` and `.ndjson`: each line is parsed as one JSON value under the same string rule.
- `.csv` and `.tsv`: each physical line is parsed independently as strict CSV/TSV. An all-ASCII-`\w+` first row is a header. Every parsed non-header row contributes each field value that occurs in the raw row and contains no double quote; a multi-column row additionally contributes the raw row. Headers supply field context.
- `.txt`, `.wire`, and `.dat`: each non-empty line is a record.

A record is used only when it is non-empty, at most 256 characters, and entirely ASCII. Records whose path or field context carries one of the negative words above are ignored. The harvest is capped at 256 candidate files, 256 KiB per file, 4 MiB total, and 16,384 records. Exhausted or skipped artifact budgets make directional authority incomplete rather than silently complete.

For ordinary directional documents, individual `text.split("\n")` lines whose raw length is 1 to 4,096 characters (including any carriage return) are considered only when they contain one of the labels `archive`, `compat`, `compatibility`, `external`, `legacy`, or `wire`, or one of the constraint/coherence markers below. A document scoped under `doc/` or `docs/` applies upward to the parent of that documentation directory; otherwise it applies to its own directory subtree.

Directional cross-reference tables are also syntactic. A table is a module-level dictionary literal bound exactly once by a plain or annotated simple-name assignment whose normalized name contains the word `prefix`. Every key and value must be a non-empty constant string, keys are kinds, values are prefixes, and any duplicated key or prefix invalidates the whole table. There is no row-count cap for this generic directional table; the stricter 2-to-64-row and prefix-shape rules below apply only to ID-family registries. A table contributes cross-reference evidence only when the producer's initial literal prefix is linked to a consumer-side owner that visibly references that table in statically active code without local shadowing.

Producer byte-language construction is likewise closed. Constants match only themselves; literals are exact. A shape with an extraction unknown note has no byte language. A `string` or `unknown` field with empty or `s` spec is broad `.*`; for narrowed matching it is `[A-Za-z0-9_]+`. Integer fields have a byte language only for specs fullmatching `[+\- ]?(?:0[1-9][0-9]?)?d`; fixed-point fields only for specs fullmatching `[+\- ]?(?:\.[0-9]{1,2})?[fF]`. Those generated numeric languages accept no sign or minus for a default or explicit-minus sign, plus or minus for an explicit plus sign, and space or minus for an explicit space sign; float languages also include `inf`/`nan` for `f` and `INF`/`NAN` for `F`; omitted precision means six fractional digits and precision zero means no decimal point. Other field shapes cannot participate in pinned-byte or disjointness evidence.

### Evidence precedence

Before matching, a record is considered only when it contains one of the separator characters `-|/:,;` or carries a non-generic side-specific code-name label. A data record can become a high-confidence pinned example only when every side has a byte-language model, the record is attributable to one side, matches that side's broad and narrowed byte languages, matches no other side's broad language, is specific (a producer side must be constant or contain at least one explicit format spec), and carries one of the exact labels `expected`, `golden`, `pinned`, or `snapshot`. Here attributable means either the record labels intersect the side's non-generic function/module/regex-name words, or a producer record starts with that side's complete first literal and that literal begins with an ASCII letter plus one to thirty-one ASCII letters/digits/underscores followed by a separator. `authoritative`, `canonical`, `production`, and `external` are not scanner pin words for this mechanism.

Directional assessment then uses this order:

1. If more than one side has pinned or external-constraint evidence, the result is `competing_constraints`.
2. If artifact scanning was incomplete, the result is `incomplete_artifact_scan`.
3. A unique pinned side is `SUPPORTED` with high confidence.
4. Otherwise, a unique externally constrained side that also has byte-coherence and static-reachability evidence is `SUPPORTED` with medium confidence.
5. Otherwise the direction remains `UNDETERMINED`.

## Recognized English authority markers

The scanner recognizes the following English markers in authority documents. Marker matching is case-insensitive; exact code-name matching remains case-sensitive, while route-name matching is case-insensitive ASCII. Spaces shown inside the fixed phrases are literal single spaces unless the description says otherwise. These are regex-recognized forms, not general natural-language understanding:

- `production archive traffic` followed by one of `may exercise`, `exercises`, `uses`, `includes`, or `depends on`, then at most 100 characters other than `.` or `;`, and then `compatibility path`, `compatibility paths`, `compatibility route`, or `compatibility routes`;
- `externally constrained`;
- `maintained for ... archive` or `maintained for ... archives`, where the ellipsis is 1 to 80 word characters, spaces, or hyphens; because no separator is outside that ellipsis, it must end with a space or hyphen immediately before `archive`/`archives`;
- `produced by compatibility path` / `paths` / `route` / `routes`, or the same forms with `emitted by`;
- `both paths are externally constrained` or `both routes are externally constrained`;
- `byte-exact` or `byte-for-byte` in the same sentence as `same grammar`, `one coherent wire contract`, or `shared wire grammar`.

The words `not`, `never`, `deprecated`, `obsolete`, `unused`, `unrelated`, and `mock` suppress association/external signals when they appear anywhere in the same retained document line; for byte coherence they suppress only when they appear in the same sentence as the coherence pair.

The markers have a limited effect. A document must be in scope for the code side and either mention a statically derived function, class, or call-receiver name exactly or match the route form below; module names alone are not part of the exact-name matching set for this mechanism. A route receiver name must fullmatch a lowercase ASCII letter followed by zero or more lowercase ASCII letters/digits and then immediately `_index`, `_sink`, `_writer`, `_reader`, `_adapter`, `_feed`, `_path`, or `_store`, with no additional characters; the corresponding document form is that prefix, one hyphen/underscore/space, one or more word characters or hyphens, whitespace, then `compatibility path` or `compatibility route`. A successful association may add low-confidence `external_naming` evidence. Such low-confidence evidence can also be produced directly from label words in module/function docstrings or statically derived code/receiver names without a document mention; it alone is not an external constraint.

Static reachability is also mechanical. Roots are string entries in a module-level `__all__` list/tuple, public methods of exported classes, and statically resolved active module-level calls of simple-name or module/class-attribute form; the scanner then follows statically resolved active intra-repository calls transitively. Dynamic dispatch, reflection, and inactive branches are not reachability.

Medium-confidence `external_constraint` evidence is narrower: `externally constrained` or `maintained for ... archive`/`archives` must occur in the matched document line; or a compatibility-emission/route statement must be corroborated by the `production archive traffic ... compatibility path/route` form in the same file, possibly on the same retained line; or a matched route statement must be followed within eight lines by `both paths are externally constrained` or `both routes are externally constrained`. The byte-coherence pair does not create external constraint by itself. It makes an externally constrained side eligible for the medium-confidence asymmetric-external-constraint decision only together with static reachability. Prose alone does not select a winner and does not override pinned-byte or competing evidence.

Documents using other phrasing are treated as descriptive prose, not as normative authority by this scanner. Synonyms that a human would understand are outside the contract.

## Closed-envelope authority inputs

Closed-envelope recognition is separate from directional artifact discovery. The only Markdown filenames read for envelope closure are these root-relative names, with filesystem case semantics applying:

```text
MIGRATION.md
SPEC.md
WIRE_SPEC.md
wire-spec.md
docs/SPEC.md
README.md
```

Each fixed root-relative Markdown/envelope document must resolve without a symlink change and be a regular UTF-8 file of at most 32 KiB; an optional byte-order mark is accepted. Text inside fenced code blocks is blanked before phrase and table recognition. A fence opens with up to three leading spaces followed by at least three backticks or tildes and may have arbitrary trailing info text; the closing fence must use the same fence character with at least the opening length and no trailing text.

A generic Markdown envelope authority requires exactly one consumer scope line of this form:

```text
Consumer: `dotted.module.function`
```

The line may have up to three leading spaces and an optional `-` bullet marker; the hyphen may be followed by zero or more spaces/tabs. `Consumer` is case-sensitive; spaces/tabs are optional after its colon. The consumer name is backticked and may contain word characters and dots. Spaces/tabs are allowed after the closing backtick, but no other text is. The dotted name must equal the scanner's internal root-relative function key for authority to bind; it is not resolved as arbitrary Python import syntax. Zero or multiple scope lines prevent a generic authority from being recognized.

Except for the stated leading-space and colon whitespace allowances, spaces shown in these marker phrases are literal single spaces. A closed union requires one of these line-start, case-insensitive markers. A marker may have zero to three leading spaces, but no bullet marker:

- `valid inputs are exactly`, `valid inputs are only`, or `valid inputs are limited to the following`;
- the same forms with `archive inputs` instead of `inputs`;
- `valid inputs are:` or `valid inputs are the following:` as the complete line, again with optional `archive`; spaces/tabs are allowed before and after the colon;
- `only the following classes/layouts/shapes are valid` or `only the following classes/layouts/shapes may be valid`, with optional `archive` immediately after `following` and optional `input` immediately after that before the noun;
- `complete set of valid inputs is`, with optional `archive`;
- any of these forms may instead begin with `the `.

An open envelope requires one of these line-start, case-insensitive markers. It also may have zero to three leading spaces, but no bullet marker:

- `format is open-ended`, `format is open ended`, `format is extensible`, or `format is explicitly extensible`;
- `additional layouts/shapes/extensions are allowed`, `... are supported`, or `... may be accepted`, with optional `input` before the noun;
- `unknown extensions are ignored` or `unknown extensions are allowed`;
- an optional leading `the` is accepted.

If both open and closed markers are present in a generic document, the open form wins because open recognition is checked first. There is no first-document winner across the filename list: multiple Markdown or oracle authorities for one consumer make closure ambiguous unless oracle replacement leaves exactly one.

Exactly one matching pipe-table header may occur anywhere in the document, and for a generic closed authority it must appear after the marker; its lowercase cells are `class` and `fullmatch regex`, followed by an alignment row whose two cells each contain at least three hyphens with an optional leading and trailing colon. Rows must be pipe rows with two non-empty cells; row scanning stops at the first line that does not start as a pipe row, so later non-table content is ignored. Pipe splitting ignores pipes inside balanced backtick spans. One to three leading spaces are tolerated, but four leading spaces or a leading tab make the line invalid. The regex cell must be backtick-delimited, non-empty, and contain no inner backtick. At least one row is required; a ninth row invalidates the table rather than being ignored. Table lines over 1,200 characters, malformed rows, multiple matching headers, headings between the marker and header, or non-backticked regex cells invalidate the table. Fence delimiters and their contents have already been blanked, so a closed fence block between the marker and header is not itself an invalidating line.

For probing an authority regex, the regex is supported only when it is at most 1,024 characters and compiles into at most 256 automaton states. The supported opcodes are literals; literal/range/digit-category character classes; capturing or non-capturing groups without inline flag changes; branches; and greedy or non-greedy repeats. The automaton alphabet distinguishes ASCII characters and collapses non-ASCII characters into one approximation bucket; consequently a Unicode digit category is approximated as ASCII digits plus that whole non-ASCII bucket unless the ASCII flag is active. Pairwise disjointness exploration is additionally capped at 8,192 state pairs; exceeding that cap makes disjointness unknown rather than proving overlap or disjointness. At most one top-level leading beginning anchor (`^` or `\A` in its parsed form) and at most one top-level trailing end anchor (`$` or `\Z`) are ignored because the authority is already a fullmatch grammar; interior or additional anchors remain unsupported. Python compile flags are limited to the ASCII/Unicode variants; case-folding, multiline, dot-all, and verbose flags are unsupported. Scoped inline-flag opcodes are unsupported, although redundant global `(?a)` or `(?u)` forms can pass because Python represents them in the compile flags rather than as group opcodes. Lookaround, backreferences, negated or unsupported character classes, interior anchors, dot, and other regex opcodes are unsupported. An unsupported sanctioned regex does not invalidate the Markdown or Oracle syntax; it makes closed-envelope acceptance unknown.

### Oracle decisions

`--oracle-decisions` and trusted `.devin/oracle-decisions.json` input are read as UTF-8 with an optional byte-order mark and the same 32 KiB file-size cap. An explicit oracle path is resolved before reading, so a symlinked explicit path is followed rather than rejected; the fixed embedded oracle path follows the non-symlinked fixed-document rule above. They use one JSON object:

- top-level `schema_version` comparing equal to `1` (the implementation does not require the JSON integer type specifically);
- top-level `decisions`: a list of at most 32 objects;
- each decision has non-empty string `consumer`, `closure_mode`, and `id` fields;
- `closure_mode` is `closed_exact`, `open_extensible`, `versioned_closed`, or `unknown`;
- optional `required_rejection` is `ValueError` or `TypeError`, defaulting to `ValueError`;
- optional `effective_version` is a string and must be non-empty for `versioned_closed`;
- optional `classes` is a list of at most 8 objects, each with string `id` and `fullmatch` fields and no duplicate `id`.

A malformed top-level object invalidates the oracle input; malformed decision entries are ignored individually. `versioned_closed` is accepted only through this oracle format; no Markdown phrase produces it.

An explicit `--oracle-decisions` path is resolved and ignored when it lies inside the scan root. A non-empty explicit oracle file takes precedence over a `.devin/oracle-decisions.json` embedded in trusted envelope documents. Oracle decisions replace Markdown-derived authorities for the same consumer. They do not first-win within themselves: exactly one total authority for a consumer is required, so multiple applicable decisions are ambiguous and produce unknown closure.

## `MIGRATION.md` special-case grammar

`MIGRATION.md` is not a general migration-document format. The implementation has a special-case parser for one migration-document shape. It applies only when `MIGRATION.md` has no `Consumer:` scope, has a closed-input marker, and has no open-extensibility marker. Every condition below must hold; otherwise this special case contributes no envelope authority. A scoped `MIGRATION.md` can still be read by the generic Markdown parser when it satisfies that separate shape.

The migration prose must contain a layout sentence matching:

```text
whole `<tag><sep1><counter><sep2><decimal>` frame layout
```

`<tag>`, `<counter>`, and `<decimal>` are word-character field names under Python's Unicode-aware `\w` semantics; each separator is one of `@`, `|`, `/`, `:`, `;`, or `,`. Unlike the generic envelope markers, these migration-specific patterns are case-sensitive. The same prose must contain `fill is`, one or more whitespace characters, and then this fixed sentence fragment:

```text
used only to reach the stated width
```

The root `README.md` must also be present and must contain all of the following, outside code fences:

- `` `<tag>` (two uppercase ASCII letters followed by one ASCII digit) ``, except that the implementation accepts one or more whitespace characters between `ASCII` and `letters`;
- the backtick-delimited concatenated layout text `` `<tag><sep1><counter><sep2><decimal>` ``;
- `` `<counter>` (unsigned <N>-bit `` where `<N>` is one or more Unicode decimal digits; this is only a prefix search, so the implementation does not require a closing parenthesis or constrain what follows `-bit`;
- the exact fragment `whole part uses ordinary decimal notation with an optional minus sign`;
- exactly one pair of the form `` `<parse_name>` and `format_<name>` read and write single frames ``, where both names are nonempty Unicode-`\w` sequences. The implementation does not require `<name>` to equal `<parse_name>`.

The migration prose must also contain exactly one module pair of the form:

```text
at both `<module>` and `<same module>.codec`
```

The backreference is exact: the second module must be the first plus `.codec`; `<module>` is a nonempty sequence of Unicode word characters and dots.

The required pipe-table header must be unique anywhere in the document and must appear after the closed-input marker; a matching header in an otherwise unrelated table still counts as a duplicate or as the anchor. Apart from the interpolated field names, that header is case-insensitively:

```text
| partner layout | <counter> field | <decimal> fraction |
```

The implementation lowercases the table cells but not the interpolated names, so `<counter>` and `<decimal>` must satisfy `name.lower() == name` for this header to match. The generic table rules above apply. Every row must use these exact cell forms:

```text
Decimal <counter>, left-filled with ASCII zeroes to a minimum of <W> columns
Decimal <counter>, left-filled with ASCII zeros to a minimum of <W> columns
Decimal <counter>, left-filled with ASCII spaces to a minimum of <W> columns
```

for the counter cell, where `<W>` is one digit from 1 to 9, and:

```text
Exactly <P> digit
Exactly <P> digits
```

for the fraction cell, where `<P>` is one digit from 1 to 9. At least one row is required.

When every shape constraint matches, the parser synthesizes a `closed_exact` authority for `<module>.codec.<parse_name>`. Its clause pattern is treated as a fullmatch grammar with, in order: a `[A-Z]{2}[0-9]` tag, the first literal separator, the counter alternatives, the second literal separator, the whole part `-?(?:0|[1-9][0-9]*)`, a literal dot, and exactly `<P>` ASCII digits (`[0-9]{P}` with `<P>` interpolated). For zero fill, the counter alternatives are exactly `<W>` ASCII digits or a nonzero digit followed by at least `<W>` more digits. For space fill they are the exact-width combinations of leading spaces followed by a digit run whose first digit is nonzero except for the all-space-plus-one-digit alternative, plus a nonzero-digit alternative of at least `<W>` digits with no fill. Any other migration layout, wording, module arrangement, or table shape is unsupported.

Those migration clauses can additionally produce `envelope_sanction` metadata for a divergent producer group only in a narrow emitter shape: the authority must be unique, closed, unblocked, and have a nonempty set of reverse controls that are all accepted; the consumer must end with a statically resolved one-argument guard call on the returned record followed by `return record`; and every producer member must come from a one-positional-parameter function whose body, after dropping one leading constant expression, is exactly the same guard call on that parameter followed by return of the shape. The shape must be exactly three fields separated by the clause's two separators, with field expressions `<parameter>.<tag>`, `<parameter>.<counter>`, and `<parameter>.<decimal>` and format specs exactly empty for the tag, `0<W>d` for zero fill or `<W>d` for space fill, and `.<P>f` for the decimal. Empty consumer-family groups can be sanctioned; a nonempty family must be exactly that consumer. This output is sanction metadata, not proof that runtime construction is impossible.

## Registry-backed ID families

The ID-family scanner is shape-specific. In this section, ignoring a docstring means ignoring any constant-string expression statement in the relevant body, not only a conventional first-statement docstring. When `--authority-baseline` is used, family evidence scope is resolved against the observer's scan-root-relative path transplanted into that baseline; the baseline therefore has to mirror the relevant repository layout. Discovery starts only at a class method named exactly `observe`. The method must have `bound_offset` 1 and exactly two positional parameters in the scanner's positional model: the bound `self`/`cls` parameter plus one input parameter. Methods decorated exactly as `@staticmethod`, module-level functions, other method names, nested functions, and other positional arities are not family observers; only that exact decorator spelling changes the scanner's positional binding model. Keyword-only parameters are not part of this positional count, but scanner dataflow for them is not modeled.

The observer body must visibly reference exactly one eligible registry. A registry is a module-level dictionary literal bound exactly once by a plain or annotated simple-name assignment, with 2 to 64 entries. Keys and values must be non-empty constant strings with no duplicated kind or prefix; keys are kinds and values are prefixes. Every prefix must match:

```text
[A-Z][A-Z0-9]{1,15}
```

That is two to sixteen uppercase ASCII letters/digits beginning with a letter. The registry may be referenced directly or through a module alias, but the reference must be visible in the observer body and the bare registry/module name must not be locally shadowed there. Zero or multiple linked registries end family discovery.

The continuation shape is equally narrow. The observer must `fullmatch` a positional input parameter and unpack capture groups whose first group is the prefix and last group is the digits; that input parameter and the unpacked prefix/digit names must not be rebound. The reverse lookup must be a one-generator list comprehension indexed by a constant comparing equal to zero (written normally as `[0]`), of the form `[kind for kind, known in REGISTRY.items() if known == prefix][0]`; the equality operands may be in either order. That lookup must feed the high-water key, and the observer must update a `self` counter on a later line using this syntactic shape, with the two `max` arguments in either order:

```python
self.<counter>[key] = max(self.<counter>.get(key, 0), int(digits))
```

The `max` and `int` names must be unshadowed in the observer flow, and the `int(digits)` conversion must start on a later line than the capture-group unpacking. The failed-match proof is equally syntactic: before the `fullmatch` assignment, only docstrings and guards of the form `if not isinstance(input, str): return`, with `isinstance` and `str` unshadowed, are tolerated, and the assignment must be immediately followed by `if not <match-variable>: return` with no `else`. For the direct-update proof, apart from docstrings, accepted guards, and an optional final bare `return`, every top-level observer statement must be a plain assignment to a simple name/tuple target or to the exact counter subscript. The factory must be a unique method on the same class that looks up the prefix in the same registry, either directly or through one helper distinct from the factory, taking exactly one positional input and having a single statically active return of the registry subscripted by that unrebound input parameter. It must write back the same high-water counter on an earlier line than its single statically active return, with the factory's kind input appearing as a simple-name part of the counter key (directly or inside a key f-string), and returns one statically known f-string whose first element is that registry prefix lookup with no format spec and whose final element is the sequence. After simple-alias substitution, the counter write value and the returned sequence expression must resolve to the same AST expression object, and that expression must be `self.<counter>.get(key, 0) + 1`; a merely duplicate copy of the same expression and the reversed addition `1 + self.<counter>.get(key, 0)` are not recognized. The direct-update form used by `modeled` additionally requires the return and the exact counter assignment to be top-level statements and every top-level factory statement to be a plain/annotated assignment, a return, or a constant-string expression.

The canonical decimal-id shape is narrower than legacy import acceptance. A factory width is modeled only when the post-prefix suffix is exactly a hyphen followed by the final sequence field, and that field's format spec is exactly `d` or zero-padding form `0Nd`/`0NNd` as matched by `(?:0[1-9][0-9]?)?d`. Other integer specs, sign forms, space padding, date-part layouts, and dynamic suffixes are outside the canonical width model; depending on their literal structure they are either proven nonconforming or left unmodeled rather than silently accepted. ID examples and fixtures are recognized only in the bounded form of a registry prefix, a hyphen, and one to three numeric groups of 1 to 18 ASCII digits separated by hyphens, with no word character or hyphen immediately before or after the whole ID. Multi-part examples can be layout evidence, but they are neither fossil width sites nor a supported canonical factory layout. `observer_accepts_minted_ids` is narrower than general observer acceptance: the observer must already satisfy the direct-update and failed-match rejection model, and the continuation grammar must be usable, have exactly two fields in `field, "-", field` layout, have a digit-string second field whose minimum length is at most the factory width and whose maximum is unbounded or at least width plus one, and its bounded byte language must accept the canonical small-value witness for every registered prefix.

A data-record family fixture is used only when the whole record matches that bounded ID form, neither its path nor field context carries a negative word, and its combined path/field labels include one of `id`, `identifier`, or `identity`, or one of `fixture` or `golden`. It is canonical only when its labels include an ID term plus one of `expected`, `golden`, `pinned`, `snapshot`, or `canonical`, and none of `legacy`, `import`, `transport`, or `archive`. Document examples are canonical when they occur in shared-layout evidence or in ID context with one of `canonical`, `minted`, `generated`, or `newly`; `legacy`, `transport`, `archive`, or an unshared `imported` context makes them non-canonical. Negative or unsafe claims suppress document witnesses. A test-artifact witness is narrower: in a test function whose name starts with `test` and has no negative word, the scanner recognizes either one equality `assert` with exactly one comparison or a two-positional-argument `assertEqual` call with no keywords. Either side may be the expected constant. The expected side must resolve to a bounded ID constant with a registry prefix; the other side must resolve to a call to the factory method on a direct constructor call for the factory class, and the bound kind argument must resolve to the matching constant kind. The receiver must resolve through the test flow's simple aliases to a direct constructor call for the factory class, but constructor arguments are not modeled. Dynamic expected values are not recognized. Keywords on the `assertEqual` call prevent recognition; within the factory invocation, keyword splats and otherwise unbound extra arguments are not modeled as bindings and do not by themselves invalidate an otherwise matching call. A witness conforms to a width only when it has a single numeric part of at least that width; a longer numeric part must not start with zero. A width witness counts as zero-padding evidence only when it has a single numeric part that starts with zero and has length greater than one.

Observation-site recognition is correspondingly narrow. It considers statically active calls in indexed functions other than the observer that resolve to the family `observe` method, whose receiver is `self.<attribute>` in a class method or a simple local name with exactly one flow binding (an unrebound parameter or one assignment), and which have exactly one modeled argument binding at the observer input position. The observed argument yields kind evidence only as a constant bounded ID with a registered prefix, as an f-string whose first literal starts with a registered prefix followed by a separator, or as an attribute whose normalized name includes `id`, `sequence`, or `seq`. In the attribute case, exactly one registered kind's normalized words must occur in the attribute name; failing that, for an attribute exactly named `id`, `seq`, `sequence`, or `sequence_number`, exactly one kind's normalized words may occur in the observing function's name. Other observed arguments do not count as kind evidence.

A family assessment is `SUPPORTED` only when all required links are present and unopposed:

- source parsing and authority-artifact scanning are complete, and family witnesses remain within the record cap;
- a statically live shared receiver observes identities from at least two registered kinds;
- the observer continuation is linked to the registry-keyed high-water counter;
- exactly one registry-backed factory is linked to the same registry and counter;
- scoped documentation supports either a shared ID layout or preservation plus collision freedom for imported identities;
- exactly one zero-padded width is evidenced for the family layout; canonical fixture/document/test width witnesses count for this purpose only when positive shared-layout documentation exists;
- no scoped documentation or canonical example supports competing or separate layouts, and—only when no authority baseline is in use—no opposing external-constraint evidence does so;
- the factory layout and observer acceptance are mechanically modeled.

The snapshot's `complete` boolean means only that no scanned Python file produced a parse `UNKNOWN`; it is not family-evidence completeness. The snapshot's `per_kind` boolean reports whether both continuation and factory key the counter directly by kind. In the current implementation it is reported metadata, not an independent conjunct of the `SUPPORTED` predicate. The snapshot's `modeled` boolean is also separate: it requires the direct observer update, no-match rejection, direct factory update form, and a statically reachable factory, and is not identical to `SUPPORTED`.

`FAMILY_ENVELOPE_MISMATCH` is blocking only when the family layout is otherwise `SUPPORTED` and either the factory layout is proven nonconforming or observer rejection is proven. Observer acceptance is known only when at least one continuation grammar exists, every continuation has an extracted grammar object, the distinct continuation regex patterns and distinct grammars propagated to the observer input are equal as sets, and all patterns are supported byte languages. Rejection is proven only when at least one canonical small-value witness is outside all those languages, there is exactly one continuation, and it has the failed-match rejection proof. When such a family is reported, missing or inconclusive links are nonblocking `UNKNOWN_FAMILY_AUTHORITY` rather than a mismatch; some families with no risk signal produce no envelope finding at all. Family output therefore covers only the narrow shape above. Other ID schemes can still produce ordinary producer/consumer conflicts, but they do not receive family snapshots, autonomous family authority assessments, `FAMILY_ENVELOPE_MISMATCH`, or `FAMILY_OBSERVATION_GAP` analysis.

The implementation's `_ID_MISSING` diagnostic vocabulary is exactly these keys and reason strings:

| key | reason text |
| --- | --- |
| `incomplete_family_evidence_scan` | `Some source or authority artifacts could not be scanned.` |
| `missing_observer_registry_link` | `No unique finite kind-to-prefix registry is linked to the observer.` |
| `missing_shared_observation_receiver` | `No statically live receiver observes identities from two registered kinds.` |
| `missing_observer_counter_link` | `The observer's parsed digits are not linked to a registry-keyed high-water update.` |
| `missing_registry_backed_factory` | `No unique factory ties its emitted prefix and sequence to that registry and counter.` |
| `missing_shared_layout_contract` | `No scoped common ID layout or imported-identity preservation and collision invariant.` |
| `missing_witness_receiver_link` | `The documented stored identity is observed on a different receiver from the multi-kind sites.` |
| `missing_persisted_sequence_witness` | `No live width witness is tied to a serialized identity with a documented field invariant.` |
| `missing_zero_padded_family_witness` | `The shared layout lacks a positive left-zero-padded numeric witness.` |
| `unmodeled_factory_layout` | `The factory's suffix cannot be compared to the inferred layout.` |
| `unmodeled_observer_acceptance` | `The observer's high-water acceptance cannot be checked from the modeled grammars.` |
| `competing_family_layouts` | `Evidence supports incompatible layouts or explicitly separates the kinds' ID formats.` |

Family evidence documents use additional exact patterns. For this purpose Markdown/reStructuredText is split into paragraphs after blanking code fences, and assembled paragraphs longer than 4,096 characters are discarded; after stripping leading/trailing whitespace, blank lines, lines starting `- ` or `* `, and lines starting `#` end the preceding paragraph, though nonblank boundary lines themselves start the next paragraph. A document is scoped when at least two registered kinds are represented—each kind counting when either all its normalized words occur or its registered prefix occurs as a word-boundaried uppercase token matching the registry form—or when its normalized words combine one of `entity`, `operational`, or `family` with one of `id`, `identifier`, or `identity`. Shared-layout evidence additionally requires ID context: one of those ID words, or at least two scoped registry members plus a concrete ID byte string of the bounded form. It then requires `same`, `shared`, `single`, `common`, `uniform`, or `one` within at most forty non-sentence-ending characters before `grammar`, `format`, `layout`, `width`, `padding`, or `numeric suffix`. Separate-layout evidence requires the scoped document to use an ID word and then either match `different`, `separate`, `distinct`, or `independent`, whitespace, optional `ID`, and then `grammar`/`grammars`, `format`/`formats`, `layout`/`layouts`, `width`/`widths`, or `padding`, or combine a shared-layout match with an unsafe claim. Positive shared-layout evidence is suppressed when any of `not`, `never`, `deprecated`, `obsolete`, `unused`, `unrelated`, or `mock` occurs in the paragraph.

In a scoped document with an ID word, imported-identity stability evidence requires the word `import` or `imported`; a word beginning `preserv`, `stabl`, or `surviv`; and one of `unique`, `collision-free`, `collision free`, `never collide`, `not collide`, `no collision`, or `no collisions`. It is suppressed by any of `not required`, `not guaranteed`, `need not`, `needn't`, `do not preserve`, `not all`, `no shared`, `not valid`, `not a valid`, `not canonical`, or `not a canonical`. These family patterns are case-insensitive literal pattern families, not general prose understanding.

A persisted-sequence width site can contribute only when its width is greater than one and its receiver belongs to the shared-receiver evidence group. It is eligible either when positive shared-layout documentation exists or when imported-identity stability evidence exists together with an in-scope identity paragraph. That identity paragraph must tie the exact kind and field to identity: the kind's normalized words and the field's normalized words must occur (if those field words contain `seq` or `sequence`, the entire required field-word set is collapsed to just `sequence`), no unsafe claim may occur, and the paragraph must either contain `authoritative` or combine an ID term with a preservation word.

Family migration analysis is narrower than Python import logic. It considers statically reachable `.replace_all` calls in top-level statements, or directly inside a top-level `try`, when the receiver's class can be inferred and that class has a recognized persisted identity collection. Entry points are public functions whose normalized names include the word `import`, `migrate`, `migration`, or `upgrade`, plus private helpers they call directly. A candidate collection must be supplied by keyword and must not resolve through the migration flow's simple aliases to a literal empty list, tuple, or set. Recognized direct `observe` loops and the verified `observe_many` batch shape can satisfy observation coverage. A `FAMILY_OBSERVATION_GAP` requires the pass-through installation shape—where the modeled `replace_all` write ultimately installs the same-named input collection—together with proof that the corresponding collection field was not observed. A verified batch installation can satisfy observation coverage, but an absent batch-covered pair is inconclusive rather than a gap because batch installation is not the pass-through shape. Opaque generator use, an unmodeled `replace_all`, or an unproven batch installation likewise makes the migration row inconclusive rather than a gap.

Here a verified `observe_many` is a same-class method with the bound receiver plus one positional input. Apart from docstrings, its body must be exactly one non-async `for` loop without `else`, iterating that input or that input `or` an empty literal collection, whose only statement is one positional call to the family `observe` method on the loop item.

Direct migration observation is also syntactic. Between observer construction and `replace_all`, the scanner recognizes top-level `for` loops without `else` and with one body statement: a one-positional-argument call to `observe` on the constructed observer. The argument must be `item.field` or an unshadowed two-argument `getattr(item, name)` for the loop item. A narrow two-variable outer loop over a literal tuple/list of two-element pairs can bind the collection and field-name expressions for an identical inner loop. Any other load of the constructed observer object is opaque and prevents a negative observation proof.

Batch coverage additionally requires a statically resolved zero-bound-offset helper call strictly between generator construction and `replace_all`, with only positional arguments matching the helper's parameters. Ignoring docstrings, every helper body statement must be one positional `observe_many` call whose receiver is the helper parameter bound to that generator object and whose argument is a single-comprehension projection `item.field for item in collection`, with no comprehension filter. Even then, the projected `(collection, field)` pair counts only when the collection source is an unreassigned `replace_all` input parameter—possibly through an unshadowed one-argument `list(...)` materialization—and the replacement constructor passes the same rows expression under that parameter's keyword.

## Envelope closure semantics

Envelope authority is keyed only by consumer function; there is no parameter selector. For a bound authority it concerns positional parameter index 0 of that function in the scanner's positional model.

`closed_exact` means the authority's classes are treated as the exhaustive union of sanctioned byte classes for that consumer. The scanner derives bounded reverse-control witnesses inside each sanctioned class and bounded candidate witnesses outside the union, then probes the consumer. Witness search uses printable ASCII characters 32 through 126, witnesses of at most 36 characters, at most 2,048 product-state tuples in each language-inclusion search, and at most 96 outside-union candidates; these are precision bounds, not exhaustive language exploration. A concrete outside-union witness with outcome `accepted` is blocking `DEAD_ACCEPTANCE`; reporting is capped at six distinct witness classes per consumer. An unprobeable path, unsupported grammar, unknown control, or inconclusive candidate is blocking `UNKNOWN_ACCEPTANCE` under trusted closed authority. A rejected sanctioned control is reported as `REJECTED_SANCTIONED_WITNESS` but is not independently blocking.

`open_extensible` means additional shapes may be accepted. The implementation records the mode and re-probes already tracked witnesses, but it does not generate outside-union dead-acceptance verdicts.

`versioned_closed` is an oracle schema mode carrying mandatory `effective_version` metadata. The current scanner does not implement version comparison or version-specific closure. It follows the same non-`closed_exact` path as `open_extensible`: tracked witnesses may be re-probed, but no outside-union verdict is generated.

`unknown` means there is no exactly-one supported authority. It produces non-blocking `UNKNOWN_CLOSURE` for each targeted consumer input position.

Probe outcomes are mechanical. A consumer result is `accepted` when it is a regex match object, an instance whose exact type is a recognized dataclass record class with at least one mediated field, or a non-empty tuple whose items all have exact type `str`, `int`, or `float` (`bool` does not qualify). `None` is `discarded`. `ValueError`, `TypeError`, `OverflowError`, `IndexError`, and `KeyError` raised by the consumer are reported by name; for closure confirmation only `ValueError`, `TypeError`, and `discarded` count as confirmed rejection. Other results and unsupported operations are `unknown`. The scanner records `required_rejection` in authority evidence and remediation text; it does not separately enforce that the observed exception class equals that field.

## Probe execution and trust boundary

Envelope probing executes scanned consumer code. This is not a sandbox and not safe for hostile repositories.

Only synchronous module-level functions are probeable; class methods and asynchronous functions are reported unknown without launching a worker. For each probeable consumer, the scanner unparses the containing module's AST, rejects source over 128 KiB, and starts:

```text
sys.executable -I -B <path-to-contract_scan.py> --envelope-probe-worker
```

The worker receives one JSON array `[source, consumer_name, witnesses]` on standard input and writes one JSON array of outcome strings to standard output. The worker command runs with the Python executable directory as its working directory and a two-second timeout. Its environment is empty except that, on Windows, it contains only `SystemRoot` when that variable is present; if `SystemRoot` is absent, probe setup fails and the outcome is unknown. Process memory is limited to at most 256 MiB through a Windows Job Object or through `RLIMIT_AS` on non-macOS POSIX platforms; macOS has no memory cap because of the platform's dyld-cache accounting.

Before execution, the worker admits only a pure Python AST subset. Absolute imports may name only the modules `__future__`, `dataclasses`, `functools`, `math`, `re`, and `typing`; from-imports are limited respectively to `annotations`, `dataclass`, `cache`/`lru_cache`, `isfinite`, `compile`/`fullmatch`/`match`/`split`, and `Optional`/`Union`. The admitted syntax is function/class definitions, plain and annotated assignment including tuple/list destructuring targets, expression/return/if/conditional-expression/loop/try/raise/break/continue/pass statements, constants, tuples/lists/dicts, all AST binary/unary operator forms (including arithmetic and bitwise forms), comparison and boolean operations, calls, load subscripts and slices, and f-strings. Attribute and subscript stores are rejected, and exception handlers must name an exception type. Comprehensions, lambdas, augmented assignment, async constructs, `with`, `assert`, `delete`, `global`/`nonlocal`, set constructors, starred expressions, assignment expressions, and other AST nodes are outside the probeable subset. The available ordinary builtins are the five probe exception classes plus `Exception`, `int`, `float`, `str`, `bool`, `len`, `isinstance`, and a restricted one-argument `type` that accepts only exact `int`, `float`, `bool`, `str`, `tuple`, `list`, `dict`, or `None` values; controlled import, class-construction, and attribute-mediation hooks are also installed for the admitted syntax, but there is no general `range`, `print`, `open`, or object-model builtin. Attribute access is mediated: strings expose only `split`/`rsplit`/`strip`/`lstrip`/`rstrip`/`partition`/`rpartition`/`startswith`/`endswith`, compiled regexes only `fullmatch`/`match`/`split`, match objects only `groups`/`group`/`groupdict`, and record instances only their dataclass fields. File-open, OS, socket, subprocess, ctypes, and winreg audit events are denied. Dunder access is mostly rejected. A syntactically probeable record class must have no bases or class keywords, exactly one decorator (not checked by the transformer to be `dataclass`), at least one payload field, and only annotation-only `int`/`float`/`bool`/`str` fields apart from `pass` and constant-string expressions; only fields actually present in runtime `__dataclass_fields__` become mediated record attributes; a probeable exception subclass must have exactly one `ValueError` or `TypeError` base, no class keywords/decorators, and no other payload.

Those restrictions only decide whether a probe is conclusive. The worker still compiles repository module code with CPython, re-executes its top level in a fresh module namespace for each witness, and then executes the consumer function. Treat probe execution as execution of repository code in a subprocess with resource limits, not as isolation. Do not scan untrusted repositories in a context where that execution is unacceptable.

## JSON output

`--json` writes `json.dumps(scanner.report_dict(), indent=2, sort_keys=True)`. The standalone scanner report has these top-level keys:

```text
root
conflict_count
dead_acceptance_count
family_envelope_mismatch_count
family_observation_gap_count
family_observation_gaps
id_family_snapshots
envelopes
envelope_findings
envelope_reprobes
producer_inconsistency_count
producer_inconsistencies
producer_groups
conflicts
coverage
inventory
unknowns
```

Programmatic embedding can use constructor inputs not exposed by the CLI, including pre-captured authority documents and tracked envelope witnesses. Those embedding considerations do not change the standalone CLI key list above. If embedding code sets the class attribute `capture_conflict_evidence` true, the report conditionally gains a top-level `conflict_evidence` key and per-conflict `grammar_location` fields; the standalone CLI never enables that mode.

Each `id_family_snapshots` entry has these keys:

```text
registry
observer
members
location
factory
factory_location
grammar_locations
patterns
factory_suffix
preferred_width
factory_width
complete
modeled
per_kind
observer_accepts_minted_ids
fossils
migrations
authority_citations
fossil_edges
implementation_sha256
```

`fossils` is a list of live persisted identity-route witnesses. A width-bearing site is shape-specific: the observed value must resolve to an f-string exactly of the form literal `<registered-prefix>-` plus one dynamic field with a decimal spec fullmatching `(?:0[1-9][0-9]?)?d` and no extraction unknown. A site is included only when it has that extracted width, persisted-collection effects, and a statically reachable owner. Mechanically, those effects are available only in a class method whose normalized name contains the kind's normalized words and only when the width field is an attribute of one of that method's positional input parameters; they consist of an immediately preceding append of the observed record to a `self` collection plus evidence that a reachable `save`/`persist` method writes, dumps, or saves that collection. Each entry has `owner`, `receiver`, `kind`, `field`, `collection`, `width`, and `location`. In this runtime output, a **fossil** is intended to mean a persisted witness of a retired-but-still-accepted width/format on a live persisted identity route. The implementation mechanically records the live persisted width site; it does not independently prove either retirement or continued acceptance. Those parts of the meaning must come from the surrounding family evidence and conflict context.

`fossil_edges` is a sorted list of three-element arrays:

```text
[producer_location, consumer_location, grammar_location]
```

An edge is present only for a family-linked conflict whose producer location is one of the fossil locations; a bare location match without the shape-call/grammar link is insufficient.

This runtime meaning of `fossil` is different from the positive-control sense in `docs/EVIDENCE.md`, where a fossil is a known or deliberately seeded defect signature used for evaluation. Scanner output does not use the evaluation meaning.

`implementation_sha256` is the SHA-256 over the sorted module entries of `module`, NUL, CPython `ast.dump` output, and NUL. It is an implementation-identity artifact for the scanned source, not a repository integrity proof.

## CLI

The public command-line surface is exactly:

```text
python scanner/contract_scan.py ROOT [--json] [--include-tests]
    [--authority-baseline PATH] [--oracle-decisions PATH] [--no-fail]
```

- `ROOT`: repository or package root to scan; it must be an existing directory.
- `--json`: emit machine-readable JSON instead of the text report.
- `--include-tests`: include test files; by default they are excluded as intentional negative-contract producers.
- `--authority-baseline PATH`: read trusted pristine files for envelope and ID-family authority. The scanner resolves the path but does not require it to exist, be absolute, or be outside the workspace, and does not prove that it is pristine; a missing baseline yields no envelope documents and incomplete family-artifact evidence.
- `--oracle-decisions PATH`: read a trusted oracle-decisions JSON file. A path inside the scan root is ignored.
- `--no-fail`: exit zero even when conflicts, family observation gaps, or blocking envelope findings are present.

There are no other public flags. There is no output-file option, config file, skip-list override, phrase extension mechanism, or generality switch. `--envelope-probe-worker` is an internal subprocess entry point recognized only as the sole argument in isolated mode; it is not a scanning option.

Exit status is:

- `2` when `ROOT` is not a directory; argument-parser usage errors also exit `2` before scanning;
- `1` when producer/consumer conflicts, family observation gaps, or blocking envelope findings are present, unless `--no-fail` is used;
- `0` otherwise.

Producer inconsistencies alone do not make the CLI exit `1`.

## Scope

This scanner is a research-grade detector for a narrow contract family: mechanically extractable string producers, simple `fullmatch` consumers, explicitly closed byte envelopes, and one registry-backed decimal-ID shape. This document describes the current implementation only. These input formats are not a stable general-purpose schema, and broader generality, recall, correctness, or security claims should not be assumed.

Format-spec width probing evaluates literal `format()` calls in the scanner's own process; a scanned file containing a very large literal width (for example a nine-digit width) can make the scanner allocate proportionally large strings. The scanner trusts its input workspace as described in [Probe execution and trust boundary](#probe-execution-and-trust-boundary): do not scan hostile trees.
