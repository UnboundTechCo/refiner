# Plan

What is wrong or unfinished in this repository, the most urgent first. Last compared with the code on 31 December 2026.

**Keep it true.** You found a problem and don't fix it now: add it. You fixed one: delete it in the same commit. Then pass this page on to the central docs (`UnboundTechCo/docs`), as [AGENTS.md](../AGENTS.md) says.

**This repository is public.** A security problem never goes in here: it goes straight into the central docs, which are private.

Our apps use the lists on the `export` branch. Don't rename a key, change the format or close this repository before they have another way.

## Open problems

| Problem | When | Who |
|---|---|---|
| [The lists are not being renewed](#the-lists-are-not-being-renewed) | Now | a maintainer |
| [No checks before it goes live](#no-checks-before-it-goes-live) | Next | anyone |
| [Some sources give nothing](#some-sources-give-nothing) | Next | a maintainer |

**Now:** people, money or safety are at risk, or it is a quick check. **Next:** when somebody works here next. **Later:** nothing breaks without it.

### The lists are not being renewed

*Normalize Subscriptions* is switched off since 31 December 2026: it connected to about 26,000 server addresses in half a minute, which looks like a network scan. The apps keep getting the lists of that day, which slowly go out of date. The fix is on `main` since the same day: a run is now slow, small and spread over address ranges (README, *Limits*). It has not run on the real lists yet.

- **Where:** `.github/workflows/normalize.yml`, on GitHub under Actions.
- **Fix:** Switch the workflow on again once the runner is back. Better first give it a runner of its own.
- **Done when:** the workflow runs from the new code, and `generated_at` in `index.json` is of today.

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
| 1 file is longer than 200 lines: 279 | `cmd/xraysubrefiner/validate.go` | Split it when you touch it |
