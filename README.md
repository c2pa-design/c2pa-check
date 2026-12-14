# c2pa-check

Verify Content Credentials (C2PA) in files and URLs, and fail a build when provenance disappears.

```bash
brew install c2pa-design/tap/c2pa-check      # macOS / Linux
npx c2pa-check photo.jpg                      # no install
cargo install c2pa-check                      # from source
```

```console
$ c2pa-check image.jpg
image.jpg
  Content Credentials   PRESENT
  Manifest              VALID
  Trust                 TRUSTED (2026-08-13-a1b2c3d4e5f6)
  Signer                OpenAI Inc. · DigiCert
  Digital source        trainedAlgorithmicMedia (AI generated)
  Actions               c2pa.created
```

```bash
c2pa-check 'dist/**/*.{jpg,png,webp}' --coverage 100     # CI gate
c2pa-check https://cdn.example.com/hero.jpg --expect trusted
c2pa-check photo.jpg --format json | jq .result.credential.status
c2pa-check inspect photo.jpg                              # manifest tree
c2pa-check trust status                                   # which list judged it
c2pa-check mcp                                            # stdio MCP server
c2pa-check 'dist/**/*.jpg' --format junit --output c2pa-check.xml  # report to a file
c2pa-check doctor                                         # key, quota, network, webhook secret, Node
```

`--format text|json|ndjson|junit` (default `text`) and `--output PATH` (default: stdout) apply
to the check command. JUnit marks every target that is not `valid_trusted` as a failure.

| Exit | Meaning |
|---|---|
| `0` | pass |
| `1` | expectation, coverage or baseline failed · `apply --wait` ended with a domain pending · `doctor` found a failing check · `carry --strict` found an unpaired, ambiguous or unsigned original |
| `2` | usage or I/O error |
| `3` | unreadable asset (missing or unreadable local file, over 64 MiB, malformed manifest) |
| `4` | a URL could not be fetched · `register` could not reach the API · c2pa.design could not sign for `carry` (`code` in `--json`) |
| `5` | `carry` refused (rule in `--json`) |

## Check your setup

```console
$ npx -y c2pa-check doctor
ok    api_key         live key c2pa_live_AbC…
ok    network         https://api.c2pa.design/v1 answered HTTP 200
ok    whoami          live key, organization Acme, plan team, signatures 940 of 1000 left until 2026-11-01
ok    webhook_secret  valid (whsec_ + base64)
ok    node            Node.js 22.11.0
```

| Check | Reads | Fails when |
|---|---|---|
| `api_key` | `C2PA_API_KEY` (deprecated fallback `C2PA_DESIGN_API_KEY`) | not `c2pa_live_` / `c2pa_test_` + 32 letters and digits (unset is a warning) |
| `network` | `C2PA_API_BASE` (deprecated fallback `C2PA_DESIGN_API_URL`, default `https://api.c2pa.design/v1`) | no HTTP answer |
| `whoami` | `GET {C2PA_API_BASE}/whoami` | the key is refused (the reason the API gave is printed: `revoked`, `unknown`, `malformed`, a missing scope) or its project is archived; prints `project <name>`, `(default)` when the organization's default is used; an exhausted quota is a warning |
| `webhook_secret` | `C2PA_WEBHOOK_SECRET` | not `whsec_` + standard base64 (unset is skipped) |
| `node` | the Node.js running `npx` | older than 18 |

`doctor --json` prints `{ok, api_base, checks: [{name, state, detail, data?}]}` with `state`
`ok | warn | fail | skip`; the `whoami` check carries the API answer in `data`.

## One file, no scripts

`c2pa.json` at the repository root (every section optional, unknown keys are errors):

```json
{
  "project": "Storefront",
  "checks": [
    { "name": "shipped", "paths": ["public/**/*.{jpg,png,webp}"], "coverage": 100, "coverage_metric": "traced", "baseline": "c2pa-baseline.json" },
    { "name": "sources", "paths": ["design/**/*.png"], "coverage": 39, "git_tracked": true },
    { "name": "icons", "paths": ["public/icons/*.svg"], "expect": "absent" }
  ],
  "webhooks": [{ "url": "https://hooks.example.com/c2pa", "events": ["asset.lost", "monitor.regression"] }],
  "monitors": [{ "name": "CDN", "schedule": "hourly", "checkpoints": [{ "name": "hero", "url": "https://cdn.example.com/hero.jpg", "expect": "present_trusted" }] }],
  "domains": ["example.com"]
}
```

```bash
c2pa-check                      # every check, each with its own threshold; names the one that failed
c2pa-check --update-baseline    # write the baselines (path → status); commit them
c2pa-check register             # check, POST /assets/sync, POST /assets for new hashes only
c2pa-check apply --ping         # webhooks by URL, monitors by name, domains by host; deletes nothing
c2pa-check doctor --require api_key,webhook_secret
```

| Key or flag | Meaning |
|---|---|
| `"organization"` | organization slug; picks its key from the `organization:key` lines `login` writes to `~/.config/c2pa-check/credentials` when `C2PA_API_KEY` is unset. `C2PA_ORG` wins; a named organization without a saved key means no key. Without either, the latest login is used |
| `"project"` | project name, 1–64 characters; found or created on the first run (`PUT /projects`, once per run) and sent with `register`, `--register`, `apply` and hosted `carry`. `C2PA_PROJECT_ID` wins when set; with neither, nothing is sent and the server uses the key's project or `Default` |
| `"coverage_metric"`, `--coverage-metric` | what `coverage` counts: `trusted` (default, signer on the trust list), `traced` (valid, and the chain of ingredients reaches a signer on the trust list) or `valid` (any intact credential). Text, JSON (`coverage {metric, expected, covered}` per file) and JUnit (`coverage_metric`, `coverage` properties) name it |
| `"expect": "absent"` | the files are outside every coverage denominator and are registered with `expects_credential: false` |
| `--baseline PATH` | fail when a file that had a valid credential in the baseline has lost it |
| `--git-tracked` | only files git tracks, so local and CI runs count the same set |
| `--format F --output P` (repeatable) | several reports from one run, paired by position |
| `--register` | register the checked files after the gate |
| `apply --secret-out PATH` | keep the webhook secret in a file (created once, owner-only, never printed) instead of `C2PA_WEBHOOK_SECRET` |
| `apply --wait SECONDS` | keep checking domain ownership; exit `1` if still pending |

Without `c2pa.json`, pass targets and flags as before.

**Error reports.** When a command ends with an error (exit 2–4 or a crash; never for exit 1 or a
carry refusal, exit 5) c2pa-check sends
`{version, os, arch, command, exit_code, code, mime, ci}` to `POST /cli-reports` from a detached
process (the command does not wait for it) and prints what it sends. No file names, paths, URLs, hashes or keys, and no API key. `C2PA_TELEMETRY=0`,
`DO_NOT_TRACK=1` or `--offline` turn it off.

## In CI

```yaml
- uses: c2pa-design/c2pa-check/action@v0.7.0
  with:
    paths: "public/**/*.{jpg,png,webp}"
    coverage: 100
    format: junit
    output: c2pa-check.xml
```

The action installs the release named by `version` (default `v0.7.0`) and checks it against the
release's `SHA256SUMS` before running it. Every release publishes `SHA256SUMS` and a GitHub
build-provenance attestation (`gh attestation verify c2pa-check-<target>.tar.gz -R
c2pa-design/c2pa-check`); the npm packages are published with npm provenance
(`npm audit signatures`).

Outside GitHub Actions, any image with Node.js 18+ runs `npx -y c2pa-check@0.7.0`
(`node:22-bookworm-slim` is the smallest that also has the glibc tools most pipelines expect;
the binary itself is static musl, so `node:22-alpine` works too). Pin the version so `npx` hits
its cache instead of resolving `latest` on every run, and cache `~/.npm` between jobs; or skip
Node entirely and download the static binary from the release.

Add `urls:` to check what your CDN actually serves after a deploy — that is where credentials
usually disappear.

## Keep the credential through conversion

Re-encoding, resizing or compressing a file drops its manifest, and copying the old manifest back
does not help: the signature covers the old bytes. `carry` writes a new manifest into the
converted copy with the original as its `parentOf` ingredient, so the chain back to the
generator survives.

```bash
npx -y c2pa-check carry --from hero.png --to hero.webp            # one pair, in place
npx -y c2pa-check carry 'public/**/*.{webp,avif}' --from-dir src/  # pairs by file name
c2pa-check carry --from clip.mov --to clip.mp4 --force            # non-picture media
c2pa-check keygen --out-dir .c2pa                                  # cert.pem + key.pem for CI
c2pa-check carry --from hero.png --to hero.webp --json            # machine-readable result
c2pa-check carry --from gen.png --to cut.png --edited             # carry, or an edit if the picture changed
c2pa-check carry --from hero.png --to tmp.webp --out public/hero.webp   # a rerun keeps the signed file
c2pa-check carry --from hero.png --to hero.webp --watermark      # also an invisible TrustMark (C2PA_API_KEY)
```

| Signer (first that is set) | Signed as | Verifies as |
|---|---|---|
| `C2PA_SIGN_CERT` + `C2PA_SIGN_KEY` (PEM, a path, or `*_FILE`) | your certificate | `valid_trusted` if your CA is on the C2PA trust list |
| `C2PA_API_KEY` (deprecated fallback `C2PA_DESIGN_API_KEY`) | "<your verified domain> via c2pa.design" | `valid_untrusted` |
| nothing | a local key in `~/.config/c2pa-check/identity` | `valid_untrusted` |

Pictures are compared first by perceptual hash; a different picture or an original without a
credential is refused with exit `5`. With an API key, c2pa.design checks the carry again and
signs only an honest one.

One signer signs the whole run. When it cannot (rejected or test key, spent quota, no network),
`carry` writes nothing and exits `4`; it never signs with another identity. Only a run with
nothing configured uses the local key, and warns. `--signer own|hosted|local` names the signer,
so a secret missing from CI is exit `2` instead of a local signature. `--offline` with an API key
is exit `2` too: add `--signer local`.
Never `COPY` or `ARG` a key into a Docker image: use `RUN --mount=type=secret`.

| Case | Result |
|---|---|
| `--edited` and the output is not the same picture (`different_picture`, `low_quality`, `not_comparable`) | signed as an edit of the source: `parentOf`, `c2pa.opened` + `c2pa.edited`, status `composed`, exit `0` |
| `--out` already holds a valid credential from the same sources and the same pixels as `--to` | `skipped`: the file is untouched, nothing is sent, no signature is spent |
| The output was signed with the local key and a key or certificate is now set | signed again |
| `--from-dir` and an original holds no credential | `unsigned`, passed over, exit `0` (`--strict`: exit `1`) |
| `--watermark` (needs `C2PA_API_KEY`) | c2pa.design embeds an Adobe TrustMark with an identifier issued to your organization and the manifest gets a `c2pa.soft-binding` assertion, so a copy that loses its credential is matched to the original. JPEG, PNG, WebP only (`watermark_unsupported`, exit `5`); not with `--compose`; a rerun with `--out` keeps the watermarked file |
| Size | a credential adds about 6 KB plus the manifest store of each signed source (22 KB in a generator PNG we measured) |

`carry --json` prints one object (an array for several files):

```json
{"status": "refused", "rule": "different_picture", "message": "the two files are not the same picture",
 "source": "hero.png", "derived": "hero.webp"}
```

`status` is `carried | composed | skipped | refused | unavailable | error | unpaired | ambiguous |
unsigned`; `code` is the API error code of an `unavailable` signer (`unreachable` without an answer);
`output` is the file written; `credential_status` is how the written file verifies. `rule` is set on a
refusal: `different_picture`, `source_unsigned`, `low_quality`, `not_comparable`, or the rule
c2pa.design returned with `carry_rejected` (`source_invalid`, `ingredient_mismatch`,
`action_not_allowed`, `generator_changed`, `certificate_mismatch`, …). Refusals exit `5`.

### Composites and generated assets

An atlas, sprite sheet or collage is a new work, not a conversion. `--compose` signs the
rendered file with every source attached as a `componentOf` ingredient (each keeps its own
manifest) and a `c2pa.created` action (digital source type `composite`), plus `c2pa.placed`
per source:

```bash
c2pa-check carry --compose a.png b.png c.png --to atlas.webp
c2pa-check carry --compose base.png logo.png --to banner.webp --edited   # base.png is parentOf
```

`--edited` records `c2pa.opened` on the first source (as `parentOf`), `c2pa.edited`, and
`c2pa.placed` for the rest. The signer order is the same as for a carry. With an API key
c2pa.design signs a composite for an organization with a verified domain when every component
credential validates and at least one source has one (refusals: `component_invalid`,
`component_unsigned`, `ingredient_mismatch`, `action_not_allowed`, `generator_changed`). Without
a verified domain it is not signed: exit `4`, `signing_disabled`. That the pixels
come from the listed sources is your statement; c2pa.design vouches for the account.

## For AI agents

The agent skill lives in [c2pa-design/skills](https://github.com/c2pa-design/skills):

```bash
npx skills add c2pa-design/skills
```

MCP only: `claude mcp add c2pa-check -- npx -y c2pa-check mcp`. `initialize` echoes the client's
`protocolVersion` when supported (`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`), else `2026-07-28`.

## How trust works

A signature proves the bytes have not changed since signing. It says nothing about *who*
signed. "Trusted" means the signer's certificate chains to the official
[C2PA trust list](https://github.com/c2pa-org/conformance-public/tree/main/trust-list), which is
compiled into every release; `c2pa-check trust status` prints the snapshot date and whether
upstream has moved, `trust update` fetches a newer one, and `--offline` pins CI to the bundled
copy. `docs/TRUST.md` has the details.

Absence of a credential proves nothing: most files on the internet carry none.

## Library

`c2pa-check-core` produces the same normalized document (schema v1,
`crates/c2pa-check-core/schema/result.v1.json`) that the browser tools and the c2pa.design API
return, so a local check and a hosted check never disagree.

```rust
let bundle = c2pa_check_core::TrustBundle::bundled();
let report = c2pa_check_core::verify(&bytes, "image/jpeg", &bundle, &Default::default())?;
println!("{}", report.credential.status.as_str());
```

## Licence

[MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE). Contributions under DCO, no CLA.

---

Monitor production provenance across your whole pipeline at **[c2pa.design](https://c2pa.design)**.
