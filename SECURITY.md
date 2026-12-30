# Security

## Reporting

Please report a vulnerability through a private security advisory on this repository: open the Security tab, then "Report a vulnerability". Do not open a public issue for it.

## Threat model

valetkey sits between an AI agent and your ops tools. It acts with each person's own upstream credentials, and it limits what a personal access token can do with them.

### What valetkey protects against

- An agent reaching resources outside its token's scope. A token names the repositories, Jenkins jobs, Argo CD apps, log streams and metric labels it may touch. A call outside them is refused before it reaches the upstream.
- Merging on stale state. `bitbucket_pr_merge` and `gitlab_mr_merge` take `expected_source_commit` and `argocd_sync` takes `expected_revision`. All three refuse when the upstream has moved. `argocd_sync` then syncs exactly the commit it checked, and `gitlab_mr_merge` hands the commit to GitLab, which refuses the merge if the head changed in between.
- Unbounded repeated writes. Each token has a write limit per hour, 20 by default.
- Silent actions. Every call that reaches a tool, refused ones included, is written to the audit log and shown on `/activity`. A call to a tool outside a token's list is rejected by the MCP layer before valetkey's handler and is not logged.
- An agent seeing a tool definition you did not approve. For MCP servers people add, `tools/list` shows the approved snapshot of each server's tools. A changed description or a new tool stays hidden until the person approves it, and approving stores the list that was shown.
- A user's MCP server reaching internal addresses. See "The network guard" below.
- A sign-in open to a whole identity provider. The server will not start without `ALLOWED_DOMAINS` or `ALLOWED_EMAILS`, and for Google, when the match comes from `ALLOWED_DOMAINS`, it also checks the `hd` claim so a consumer account with a company address is refused. A match from `ALLOWED_EMAILS` does not use that check.

### What valetkey does not protect against

- Upstream credentials that are themselves too broad. valetkey acts with the user's own credentials, so the scope is the only thing between an agent and everything that credential can do. Give tokens narrow scopes, and connect narrow credentials where the upstream allows it, such as a Bitbucket repository access token.
- A Notion token's full reach. A Notion personal access token reaches every page its owner can open, and Notion offers no narrower kind for one person. The `notion` scope narrows a valetkey token to listed pages and databases and what sits under them. valetkey checks this by asking Notion for each parent at call time, so a page moved out of a listed one between the check and the call can still be reached once. In dry run nothing is sent to Notion, and a write outside the scope is reported as what it would do rather than refused. A page in the scope can also show text from pages outside it, through synced blocks and page mentions, because Notion renders those into the page.
- A Google sign-in's full reach. Signing in gives valetkey access to read and change every file the Google account can open, in My Drive, shared drives and files shared with it; Google has no narrower scope that covers files the app did not create, and none that reads everything but writes only some. valetkey's own tools never share a file or delete one for good, and a token changes things only with the writing tools it lists. The `google` scope narrows a valetkey token to listed folders and files and what sits under them. valetkey checks this by asking Drive for each parent at call time, so a file moved out of a listed folder between the check and the call can still be read or changed once. A file's text is whatever its authors wrote, and anyone who can edit a file an agent reads can put instructions for the agent in it. The same sign-in lets valetkey read and change every event on the account's calendars and read when other people are busy; a token reaches a calendar only when its scope lists it or is `"*"`. An event's title and description are written by whoever invited the account, so they too can carry instructions for an agent, and an event created with guests appears on their calendars even when no email is sent.
- What a proxied tool does. valetkey cannot interpret the arguments of tools from a user's own MCP servers. A token can list them, the write limit, dry run and audit log apply, and a token can allow only certain values of an argument. That limit is only as good as the server's own reading of the argument: a tool without the argument is not limited, and a server that takes the same resource through another argument is not covered. A server that is malicious or compromised can also return text meant to steer the agent: its output reaches the agent unfiltered.
- A server swapped under the same name. Token grants for proxied tools are by name. If a person removes a server and adds another with the same name, tokens that listed `name__tool` apply to the new server's tool.
- A malicious valetkey administrator. Whoever runs the server and its database can read the audit log, change the code and revoke tokens.
- A compromised host. The vault key that seals stored credentials sits in the server's environment, so anyone who can read the environment and the database can open the credentials.

### Notes for operators

- Upstream credentials are sealed with `VAULT_KEY` before they reach the database. Keep that key out of the database backup.
- The ID token comes straight from the identity provider's token endpoint over TLS, so valetkey checks its claims (`iss`, `aud`, `email`, `email_verified`) but does not verify the signature, as OpenID Connect Core 3.1.3.7 allows. For that reason valetkey refuses to start with a plain-http `OIDC_ISSUER` unless its host is loopback.
- Tool arguments are stored in the audit log as sent, cut to 4 KiB. That includes Jenkins build parameters, so do not pass secrets as build parameters.
- Personal access tokens are shown once, when you create them. Revoke one on `/tokens` when you no longer need it.
- A link can fill in the create form on `/tokens`, and the tool `valetkey_token_draft` makes such links for an agent. A link never creates a token: that takes your click on the page, which says the form came from a link. Check the tools and scope on it as you would a form someone else filled in for you.
- The tool `valetkey_image_upload` opens an address under `/uploads/` that needs no sign-in: whoever has the address can upload to it once and fetch the image from it for 15 minutes, which is how Google reads it. The address is 130 random bits. Only PNG, JPEG and GIF are stored, judged by their bytes, and they are served with their type fixed. Do not list the tool on a token whose agent handles images that must stay private.
- A token's webhook URL tells a service its owner names that the token's tools may have changed. The request carries the SHA-256 of the token, which is what valetkey stores to look tokens up and cannot be used in place of the token; it never carries the token, a credential or a tool name. It is signed with a secret of that token's own, shown to the owner once and sealed with `VAULT_KEY`. It goes through the network guard with no allowed hosts, so always https to a public address, and it follows no redirects. The test button shows only a status code, so it cannot be used to read a response from a host valetkey can reach. A link that fills in the create form cannot set the URL.
- `OIDC_TRUST_UNVERIFIED_EMAIL=true` makes valetkey accept whatever email the identity provider reports. Entra's `email` claim is not verified and can change over time. With this setting, prefer `ALLOWED_EMAILS`, or an issuer restricted to your own tenant.

### The network guard

valetkey makes outbound requests to servers that users choose, so every request to one goes through a single guarded client: tool calls, OAuth discovery, client registration, token exchange and refresh.

- https only. http is allowed only for hosts in `UPSTREAM_ALLOW_HOSTS`.
- The address is checked when the connection opens, after DNS resolves, so a name that changes its answer cannot slip through. Every resolved address is checked, and one non-public address refuses the name. Refused: loopback, private, link-local (including cloud metadata), CGNAT, documentation, NAT64, 6to4, Teredo, SIIT and similar ranges. At most 3 addresses are tried, under one 10 second connect deadline.
- Up to 3 redirects, each one checked again for its URL form and its address. For MCP calls, a redirect to another origin is refused, so the server's credential goes only to its own origin. OAuth discovery gets the same re-checks but is not limited to one origin. OAuth registration and token requests (token exchange and refresh) never follow a redirect, because a 307 or 308 would resend their body, with the client secret, code or refresh token, to the new address. Those secrets go to the authorization server, which is a different origin from the MCP server.
- `HTTP_PROXY` and similar variables are ignored.
- A response body over 1 MiB is an error and the request fails. This applies to every response, including MCP streams.
- `UPSTREAM_ALLOW_HOSTS` takes exact host names. An allowed name trusts whatever its DNS returns, private addresses included, and is reachable on any port. Only the operator sets it.
- On an IPv6-only network with NAT64, IPv4-only servers cannot be reached, because `64:ff9b::/96` is refused.

The authorization endpoint of an OAuth server is only a redirect for the person's browser. valetkey does not fetch it.

### Obsidian vaults over SSH

- A repository address must be SSH with user `git`. The host is resolved and checked by the network guard before anything connects, and valetkey dials the checked address itself, passing go-git the IP, so a second DNS answer cannot differ. `UPSTREAM_ALLOW_HOSTS` applies; any port is allowed. go-git's SSH dialer honours `ALL_PROXY`, which only the operator sets.
- Host keys: for github.com, gitlab.com and bitbucket.org the key must be one of the fingerprints the host publishes, embedded in valetkey. Other hosts are trusted on first use after the person sees the fingerprint. Every later connection must present the stored key, or the call is refused.
- The deploy key is generated by valetkey, sealed with `VAULT_KEY` with the rest of the connection, and never shown again; only its public half is shown. A person can make it read-only in the repository's settings.
- Paths: relative only; `..`, empty segments, backslashes, NUL and any name starting with `.` are refused, which keeps `.git` and `.obsidian` out of reach. Symbolic links committed to a vault are never followed, so a link cannot point a tool at a file elsewhere on the server.
- Token scope by folder also hides notes outside it from search results, listings and backlinks, and link targets outside it are not resolved.
- A clone is a cache: it never keeps local commits, and a failed write is reset to the remote.

### Upstream credentials and OAuth

- The caller's bearer token is never sent to an MCP server. Only the server's own credential is, and only to its own origin for MCP calls.
- Credentials for a user's MCP servers are sealed with `VAULT_KEY` like the others.
- The OAuth `state` carries only the server's ID and a nonce, signed and tied to the browser session. The PKCE verifier and any client secret are kept sealed in the stored credentials, never in a URL.
- Pages show a plain reason when a server fails, never raw error text or the addresses a name resolved to.
