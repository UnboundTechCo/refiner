# XraySubRefiner

A Go tool that merges many Xray subscription sources, tests the configs they list, a part of them in each run, and writes ranked lists for each source.

It runs locally or as a GitHub Actions workflow (every two hours, and on demand).

## How it works

1. **Fetch** each subscription URL from `config.yaml` (`subscriptions` and `locations`, each with a `key`). Base64 payloads are decoded.
2. **Filter** to `allowed_schemes` (`vless`, `vmess`, `ss`, `trojan`, `hysteria2`) and drop lines that can't be parsed. A `#name` after a legacy `vmess://<base64 JSON>` link is cut off: its name is inside the Base64, and a reader that decodes everything after `vmess://` can't use the link with one.
3. **Deduplicate by fingerprint.** A config's fingerprint covers its scheme, server, credentials and transport, but not its remark or the order of its query parameters. The same server posted under different names counts once, in a source and across sources, so each config is tested once however many sources list it.
4. **Test the configs whose turn it is** (see [Limits](#limits)). The others keep the result of their last test. The test has two steps:
   - **TCP:** a connect to its server. Configs that share a server address share one connect. Hysteria2 runs over UDP, so it skips this step.
   - **Through the proxy:** a request to `-probe-url` sent through the config itself, using Xray. libXray builds the Xray outbound from the share link. Legacy `vmess://<base64 JSON>` links are rewritten to the standard VMess URL first, because libXray no longer reads them.
     Xray's JSON builder refuses VLESS and Trojan without TLS to a public address. The DefyxVPN core runs them anyway, so they are built the way it builds them and tested like the rest.
5. **Rank and write** four lists per key, best first (see [Ranking](#ranking)).
6. **Record state** in `index.json` and `sources.json` for the next run.

Each config ends up in one of these states:

| Status | Meaning | Exported |
|---|---|---|
| `working` | The request through it answered | yes, first |
| `untested` | Its server answered, but it wasn't tested through: the proxy test is off, or Xray couldn't start for it. Also a config that last worked over 7 days ago | yes |
| `proxy_failed` | Its server answered, but the request through it failed from the runner. It may still work from elsewhere | yes |
| `unsupported` | Xray can't build it: a mislabelled or malformed link, or a cipher Xray dropped. Apps on the same Xray can't run it either | yes, last |
| `unreachable` | Its server can't be reached at all | no |
| `waiting` | It was never tested; its turn comes in a later run | no |

Only `unreachable` and `waiting` configs are left out. A Hysteria2 config whose request fails counts as unreachable, unless no Hysteria2 config worked at all. That usually means the runner's network drops UDP, so they are kept as `proxy_failed`.

## Limits

Connecting to tens of thousands of servers at once is a network scan to the provider of the machine this runs on, and it can lock the machine for it. So a run is slow and small on purpose:

- **Pace:** at most `-rate` new connections a second, for both test steps together, never in a burst.
- **Size:** at most `-max-connections` in a run. At the defaults that is 15 minutes.
- **Address ranges:** at most `-per-network` server addresses in one IPv4 /24 or IPv6 /48. A domain name counts as a range of its own.

Don't raise these without a reason: they are what keeps the machine online. Within them, configs are tested in this order:

1. the working configs of every `lite` list, which the apps try first: in every run
2. then in turns, until a limit is reached:
   - configs that were never tested, newest first
   - other working configs, 6 hours or more after their last test
   - failed ones, a day after the first failure, then 2 days, 4 days and at most 7

## Ranking

Configs are ordered by:

1. status: `working`, then `untested`, then `proxy_failed`, then `unsupported`
2. newest first, by when the config was first seen (a recent config is less likely to be blocked yet)
3. fastest first: the delay through the proxy, else the TCP connect time

The connection core tries the first configs of a list first, so order matters.

## Outputs

All four lists are Base64-encoded, one config per line, with no file extension.

```
export/<key>/normal   # every exported config, ranked
export/<key>/lite     # the best lite.max_total configs (100 by default), ranked
export/<key>/ipv4     # ranked configs whose server is an IPv4 address or a domain name
export/<key>/ipv6     # ranked configs whose server is an IPv6 address
export/index.json     # per config fingerprint: first_seen, last_seen, last_tested, fails, status, delays, sources
export/sources.json   # per source: status, counts, last good run (no URLs)
```

### lite

```yaml
lite:
  strategy: per_host   # cap configs per server
  per_host_limit: 1    # at most this many configs per server, at first
  max_total: 100       # size of the list
```

With `strategy: per_host`, the list first takes at most `per_host_limit` configs per server, so one server can't fill it. Any places left are then filled in rank order. Without it, lite is the top `max_total` configs. `n` is accepted for older configs and is not used.

### State between runs

`-prev <dir>` points at the previous export. The workflow fetches the `export` branch for this.

- `index.json` keeps each config's `first_seen` and the result of its last test. A run without it knows only the configs it tests itself, so its lists are much shorter; the workflow therefore stops when it can't fetch the previous export. A config that disappears stays in it for 7 days, so if it comes back it keeps its age.
- `sources.json` keeps each source's `last_ok`. When a source fails to fetch, has no valid configs or none reachable, its last good lists are copied over for up to `-carry-over` (24 h by default). Its status is then `carried_over`. Without this, the source's files would 404 for every app until a later run succeeds.

## Requirements

- **Go 1.27+.** libXray needs it. `GOTOOLCHAIN=auto` downloads it when an older Go is installed.

## Local usage

```bash
go run ./cmd/xraysubrefiner -config config.yaml -out export
```

### Flags

| Flag | Default | |
|---|---|---|
| `-config` | `$XRAY_SUBREFINER_CONFIG` | YAML file path or YAML content |
| `-out` | `export` | Output directory |
| `-prev` | none | The previous export (for earlier results, `first_seen` and carrying over) |
| `-timeout` | `20s` | Timeout for fetching a source |
| `-tcp-timeout` | `2s` | TCP connect timeout |
| `-tcp-workers` | `64` | Concurrent TCP connects |
| `-proxy-test` | `true` | Send a request through every reachable config |
| `-probe-url` | `https://www.gstatic.com/generate_204` | URL requested through each config; any 2xx or 3xx answer counts |
| `-proxy-timeout` | `6s` | Timeout of a request through a config |
| `-proxy-workers` | `64` | Concurrent requests through configs |
| `-proxy-batch` | `1000` | Configs per Xray instance |
| `-rate` | `10` | New connections a second, both test steps together; `0` is no limit |
| `-max-connections` | `9000` | Connections a run may open; `0` is no limit |
| `-per-network` | `4` | Server addresses a run may contact in one /24 or /48; `0` is no limit |
| `-carry-over` | `24h` | How long a failing source keeps its last good lists |

## GitHub Actions

`.github/workflows/normalize.yml` runs every two hours and on demand. It:

1. builds the tool
2. fetches the previous `export` branch into `prev/`
3. runs the tool
4. force-pushes `export/` to the `export` branch

It reads the config from the Actions variable `XRAY_SUBREFINER_CONFIG`.

A manual run with **publish** unticked doesn't push anything. It keeps the result as a run artifact for three days, so a change can be checked against real sources first.

`.github/workflows/check.yml` builds, vets and tests the code on every push to `dev` and on pull requests. It runs on GitHub's own runners and tests no subscription sources.

## Note

The tests run from the runner's network, not from the networks the apps are on. `working` means the server and the config work. It doesn't mean the config gets through a particular country's filtering.

## More

- [Plan](docs/PLAN.md): known problems and open work
- Rules for this repository: [AGENTS.md](AGENTS.md)
