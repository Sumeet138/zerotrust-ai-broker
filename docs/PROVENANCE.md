# Provenance of this repository's history

## How the project was developed

Swapnil Patil, Sumeet Gond and Ayush built their components locally and shared the changes by file. Sumeet
integrated them into this repository from 2 to 8 December 2026. Each ticket went through a pull request (#29-#57),
and every commit was made from Sumeet's account. The original history therefore records **integration**, not
individual authorship.

## What was reconstructed, and how

On 8 December 2026 the history of `main` was rebuilt so that it shows who developed each part. The method:

- **Authorship** comes from the owner of each GitHub issue (`owner:*` labels on #2-#49), which matches the files
  each commit touches. All three contributors confirmed it (see below). The five documentation commits of 2-7
  December have no ticket and keep their original author.
- **Granularity:** consecutive commits of one ticket branch were combined into one commit. The 30 merge commits
  (Sumeet's integration of each pull request) are kept one for one.
- **Content is unchanged.** Every reconstructed commit has the same files as its original, apart from internal
  documents removed from the whole history:
  - `CLAUDE.md`
  - `docs/TICKETS.md`
  - `docs/PRD.md`, `docs/PRD.pdf`
  - the problem-statement PDF (its text ships in the kit at
    `sandbox/sentinel-sandbox/docs/contest/ZeroTrust_AI_Problem_Statement.md`)
  - the duplicate `sandbox/sentinel-sandbox-v1.1.zip`

  This was checked by script for all 63 commits, and the tests (592 passed) and `sentinel check --suite bronze`
  (PASS) were re-run on the result.
- **Dates:**
  - Each commit's **author date** is the original commit's date: the verifiable time that state was integrated.
  - The **committer date** is when the reconstruction was made.
  - No date was moved earlier than the original.
- **Traceability:** every commit names its original(s) in `Original-commit:` trailers and its integrator in
  `Integrated-by:`. The full mapping (original SHA, subject, date and author, to new SHA, subject and author, plus
  the basis for the attribution) is in [provenance/mapping.csv](provenance/mapping.csv).

## The original history is preserved

| Reference | What it points to |
|---|---|
| tag `v1.0.0` | the original `ae9e9f4` |
| tag `v1.0.1` | the original `32f590c`, the submitted version, unchanged |
| tag `original/main` | the original `b0ce75f`: the last original `main`, including every original commit |
| pull requests #29-#57 | their original commits, as GitHub keeps them |

SHAs quoted inside files belong to the original history and resolve through these tags. For example, the commit
in `docs/submission/bronze/COMMIT` (`dde1625`) and the "at cddabc8" note in `docs/redteam-results.md` both do.

## AI assistance

The project was built with AI-assisted coding (Claude Code), as disclosed in the README credits and the technical
proposal. The original commits carried a `Co-Authored-By: Claude` trailer; the reconstructed commits do not. The
disclosure above and in the README stands for the whole project.

## Confirmed by

All three contributors consented to this restructuring and its attribution (consent relayed by Swapnil Patil on
9 December 2026):

- Swapnil Patil (`swapnilsubhashpatil`)
- Sumeet Gond (`Sumeet138`)
- Ayush (`ayuxy027`)

Where authorship could not be established beyond the issue ownership (the five documentation commits of 2-7
December), the original attribution is kept.
