# git and the GitHub API through the proxy

`gitrules.rs`, called from `rules::route` before the provider rules. Credential: the PAT stored by
`agentbox login github`; the sandbox only has a placeholder, swapped on these hosts only.

## git over HTTPS (github.com)

- **Fetch/clone** (`info/refs?service=git-upload-pack`, `git-upload-pack`): allowed from any repo.
- **Push** (`git-receive-pack`): only to `origin` (the project's remote, resolved on the host at
  session start). The request body is buffered (at most `MAX_PUSH`, 512 MiB) and its ref commands parsed:
  - the **default branch** (from the API at start) is never deleted, and an update must be a
    fast-forward. New commits are not on GitHub yet, so the pushed pack is parsed (commits, OFS/REF
    deltas resolved) and parents walked from the new tip; where the walk leaves the pack, the Compare
    API (`old...boundary`) must answer `ahead` or `identical`. Anything unparsable is refused.
  - default branch unknown (API down at start): every branch is treated as the default branch.
  - other branches: create, update, force and delete are allowed.

## GitHub API (api.github.com)

Reads (GET) as the session's integrations allow. Writes only on `origin`:

- REST: create/update pull requests, comment on PRs and issues (`POST issues/{n}/comments`,
  `PATCH issues/comments/{id}`, review comments). Merging, branch deletion, repo settings: refused.
- GraphQL (body at most `MAX_GRAPHQL`, 1 MiB): queries pass; mutations only `createPullRequest`,
  `updatePullRequest`, `addComment`, each with a single `input: $var`. The repo is resolved from the
  input's node IDs through the API (`node_repo`) and must be `origin`.

Copilot's own requests to api.github.com with its placeholder go to the Copilot provider's rules.
Every decision is a line in the proxy log (`ALLOW|BLOCK <method> <host><path> (reason)`).
