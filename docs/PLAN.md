# Plan

What is wrong or unfinished in this repository, the most urgent first. Last compared with the code on 28 December 2026.

**Keep it true.** You found a problem and don't fix it now: add it. You fixed one: delete it in the same commit. Then pass this page on to the central docs (`UnboundTechCo/docs`), as [AGENTS.md](../AGENTS.md) says.

**This repository is public.** A security problem never goes in here: it goes straight into the central docs, which are private.

The apps read the lists on the `export` branch. Don't rename a key, change the format or close this repository before they have another way.

## Open problems

| Problem | When | Who |
|---|---|---|
| [No checks before it goes live](#no-checks-before-it-goes-live) | Next | anyone |
| [Some sources give nothing](#some-sources-give-nothing) | Next | a maintainer |

**Now:** people, money or safety are at risk, or it is a quick check. **Next:** when somebody works here next. **Later:** nothing breaks without it.

### No checks before it goes live

The lists are built and published from `main` every two hours, and nothing runs the tests first. On `dev` nothing runs either.

- **Where:** `.github/workflows/normalize.yml`.
- **Fix:** A workflow that runs `go vet ./...` and `go test ./...` on pushes to `dev` and on pull requests.
- **Done when:** a push to `dev` shows a result on GitHub.

### Some sources give nothing

On 28 December 11 sources answered *404* (the ten `location/…` ones and `psgV6`), `darkProxy` was empty, and no config of `code3Vless` and `masirSefid` could be reached. They cost time in every run.

- **Where:** The Actions variable `XRAY_SUBREFINER_CONFIG`. The state of each source: `sources.json` on the `export` branch.
- **Fix:** Correct their addresses or take them out.
- **Done when:** every source in `sources.json` is *ok*, or it is out.

## Small things

| What | Where | Fix |
|---|---|---|
| 2 files are longer than 200 lines, the longest 553 | `cmd/xraysubrefiner/` | Split one when you touch it |
