# What stays stable in PQSee 1.x

PQSee follows [semantic versioning](https://semver.org/) from 1.1.0 on. A
script that uses the parts in the first table keeps working with each 1.x
release. A change that breaks one of them needs version 2.0.0.

## Stable

| Part | What stays the same |
|---|---|
| Commands | The names `analyze`, `live`, `contribute`, `capture` and `enrich`, their options and short forms, and the order of their arguments |
| Output files | The names of the CSV files and of their columns, and what each column counts. The [guide](../src/getting-started/DETAILS.md#7-output-files) describes them |
| Labels | The values of the `transition` column, such as `transition-quickly` |
| Exit status | 0 for success, 3 when `pqsee contribute` could not send its report, and another value for other errors |
| Privacy | Only `pqsee contribute` sends a report. The other commands keep their results on your computer |

A 1.x release may add commands, options, files and labels. It may add columns
after the existing ones, so read columns by name.

## Can change in a 1.x release

- **The catalog.** Projects and standards bodies add, rename and withdraw
  identifiers. A new identifier can raise a PQC count for the same traffic. The
  release notes say when the default counts change. To compare results over
  time, analyze the older data again with the same version.
- **Transition priorities.** They follow the U.S. guidance, which NIST revises.
  The column `rules_date` gives the date of the rules.
- **Corrections.** A fix to a parser can change a count that was wrong.
- **Text for people.** This covers the live view, the printed summary, and
  messages. Use the CSV files in scripts.
- **Logs in the form of another program.** With `--zeek 9`, the logs follow
  Zeek 9.
- **The Rust library.** The crate contains one for the program's own use. Its
  functions can change in any release. Use the `pqsee` command instead.
- **Links and capital letters in input files.** PQSee does not support them.
  What it does with such files can change in any release.
  [Prepare the input files](../src/getting-started/DETAILS.md#prepare-the-input-files)
  says what it expects.
- **Systems.** An OpenBSD program runs on one OpenBSD release, so its file name
  changes with it.

Stable describes the interface. It does not mean that PQSee finds all
post-quantum traffic: [limits](LIMITS.md) lists what it cannot read, and most of
the national algorithms in the [catalog](../CATALOG.md) are still experimental.
