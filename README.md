# valetkey

Every Tool. Your Rules.

valetkey is a self-hosted MCP server that lets AI agents do operations work (open and merge pull requests, trigger deploys, wait for builds, read logs and metrics) inside limits you set. The name comes from a car's valet key: it starts the engine but does not open the trunk.

A token does not only name the tools an agent may call. It names the resources those tools may reach: this repository, these Jenkins jobs, that log stream. Write tools refuse to act on stale state and hand back something to wait on. Each token has a write limit per hour and an optional dry run, and every call to a tool on the token's list is logged, refused ones included.

valetkey is not a general MCP gateway. It can put the remote MCP servers each person adds behind the same front door (see [Your own MCP servers](#your-own-mcp-servers)), but it can only limit those tools by the values of their arguments. If you want a gateway with policy for many MCP servers, [Obot](https://github.com/obot-platform/obot), [Bifrost](https://github.com/maximhq/bifrost) and [IBM ContextForge](https://github.com/IBM/mcp-context-forge) do that. Choose valetkey when your concern is what an agent can reach and change in Jenkins, Argo CD, Loki, Prometheus, Bitbucket Cloud and Notion, and you want that written down per token.

## Quickstart

You need an OIDC client from your identity provider (see [Sign-in setup](#sign-in-setup)) with the redirect URI `https://valetkey.example.com/oauth/oidc/callback`, replacing the host with your own.

```sh
touch .env && chmod 600 .env
grep -q '^VAULT_KEY=' .env || printf 'VAULT_KEY=%s\nSESSION_KEY=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" >> .env

docker run -d --name valetkey -p 8080:8080 -v valetkey:/data --env-file .env \
  -e PUBLIC_URL=https://valetkey.example.com \
  -e OIDC_ISSUER=https://accounts.google.com \
  -e OIDC_CLIENT_ID=your-client-id \
  -e OIDC_CLIENT_SECRET=your-client-secret \
  -e ALLOWED_DOMAINS=example.com \
  ghcr.io/rahmadafandi/valetkey
```

Keep `.env`. It holds `VAULT_KEY` and `SESSION_KEY`, and if you lose `VAULT_KEY`, every stored upstream credential becomes unreadable. Generating the keys inline with `-e VAULT_KEY=$(openssl rand -hex 32)` would make a new key each time you recreate the container, which is why they go into a file. You can move the other variables into the same file too, starting from [.env.example](.env.example).

`PUBLIC_URL` is the address people and agents use to reach the server, with no path and no trailing slash. Put TLS in front of it with your usual reverse proxy.

Open `PUBLIC_URL` and sign in. Then add valetkey to an MCP client:

```sh
claude mcp add --transport http valetkey https://valetkey.example.com/mcp
```

The client opens a browser window for you to sign in and approve it. For a bot that cannot do that, create a personal access token instead (see [Personal access tokens](#personal-access-tokens)).

Postgres instead of SQLite: [compose.yaml](compose.yaml) starts valetkey with a Postgres container. Run `docker compose up -d` next to a `.env` file.

Without Docker: `go install github.com/rahmadafandi/valetkey/cmd/valetkey@latest` builds the binary with Go 1.26 or newer, no cgo needed. Set the same variables and run `valetkey`.

## Sign-in setup

valetkey signs people in through any OpenID Connect provider that publishes a discovery document. In every case:

- The redirect URI is `<PUBLIC_URL>/oauth/oidc/callback`.
- Set `ALLOWED_DOMAINS`, `ALLOWED_EMAILS`, or both. The server does not start without one of them, so an instance cannot be open to every account at your provider.
- valetkey asks for the scopes `openid email`.

| Provider | `OIDC_ISSUER` | Notes |
|---|---|---|
| Google | `https://accounts.google.com` | Create an OAuth client of type Web application in Google Cloud. For `ALLOWED_DOMAINS`, valetkey also requires the `hd` claim to match the email's domain, so a personal Google account with a company address is refused. |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | Register an app, add the redirect URI as a Web platform, and create a client secret. Entra does not send `email_verified`, so set `OIDC_TRUST_UNVERIFIED_EMAIL=true`. Check that the ID token carries an `email` claim, and add the `email` optional claim to the app registration if it does not. |
| Keycloak | `https://keycloak.example.com/realms/<realm>` | Create an OpenID Connect client with client authentication on and the redirect URI above. |

The issuer must match the `issuer` field of the provider's discovery document exactly. If it does not, or the document cannot be fetched, the server stops at start and says why.

## Connecting upstreams

An upstream is on when its `<SYSTEM>_URL` is set. Each person then connects their own account on the server's `/connect/<system>` page, and valetkey acts with that person's credentials. The connect page explains where to find each token.

| System | Variable | Value |
|---|---|---|
| Jenkins | `JENKINS_URL` | Base URL, for example `https://jenkins.example.com` |
| Argo CD | `ARGOCD_URL` | Base URL, for example `https://argocd.example.com` |
| Bitbucket Cloud | `BITBUCKET_URL` | API root, `https://api.bitbucket.org/2.0` |
| GitLab | `GITLAB_URL` | Instance URL without `/api/v4`, for example `https://gitlab.com`. Needs GitLab 15.7 or later |
| Loki | `LOKI_URL` | API base URL, see below |
| Metrics | `METRICS_URL` | API base URL, see below |
| Notion | `NOTION_URL` | API root, `https://api.notion.com/v1` |

**Notion.** Each person pastes a Notion personal access token, made at [notion.so/developers/tokens](https://www.notion.so/developers/tokens). It acts as that person and reaches every page they can open. Whether members may create one depends on the plan: on Free and by default on Business, only workspace owners can; on Plus everyone can; admins can widen it on Business and Enterprise. A token reaches one workspace, so the connect page takes up to three, one per workspace. Search looks in each and labels every result with its workspace; the other tools take an ID and use whichever token can open it. The tools search, read pages as markdown, query databases, create pages and add content to the end of a page. Nothing deletes, moves or edits existing content.

**Obsidian.** Turned on by `OBSIDIAN_DIR` rather than a URL, since each person brings their own vault: a git repository holding an Obsidian vault, reached over SSH. On **Obsidian** (`/connect/obsidian`) a person pastes the repository's SSH address (`git@github.com:you/vault.git` or `ssh://git@host:port/path`; https is not accepted). valetkey reads the host's SSH key, makes an ed25519 deploy key for that vault, and shows its public half. The person adds it to the repository's deploy keys, with write access if agents should write, and presses connect; valetkey then clones the default branch. For github.com, gitlab.com and bitbucket.org the host key must be one the host publishes; for any other host the page shows its fingerprint for the person to check. Later connections must present the same host key.

The clone lives in `OBSIDIAN_DIR/<user id>` and is only a cache of the repository. Reads fetch when the last fetch is older than 30 seconds; writes fetch, commit and push at once, to the default branch. A commit's author is the person, its committer `valetkey`, and its message names the tool, the note and the calling token. When the repository moved in between, valetkey starts over from it once, so `obsidian_replace` is refused when the note changed since the agent read it. The tools search notes by words, list folders, read a note with its hash and links, show links and backlinks, create a note, add to the end of one, and replace a note's text. Nothing deletes or moves notes, and only `.md` files are read or written. Paths are relative to the vault; `..`, names starting with `.` (such as `.git` and `.obsidian`) and symbolic links are refused.

Limits: one vault per person; a clone over `OBSIDIAN_MAX_MB` (default 200) is refused; a note written by a tool is at most 256 KiB. The clone and its lock are local, so run one valetkey process when Obsidian is on.

**Google Drive and Calendar.** Turned on by `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` together, since nobody pastes a Google secret: each person signs in with Google. When both are empty and `OIDC_ISSUER` is `https://accounts.google.com`, Drive is on with the login's own client (`OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`), which then needs the steps below too. The operator makes one OAuth client for the whole instance, in the [Google Cloud console](https://console.cloud.google.com/apis/credentials):

1. In a Google Cloud project, enable the Google Drive API, the Google Docs, Google Sheets and Google Slides APIs for the tools that edit those files, and the Google Calendar API for the calendar tools.
2. Set up the OAuth consent screen. Choose **Internal** when the project belongs to a Google Workspace organization, so only its accounts can sign in and Google asks for no verification. With **External**, Google treats the Drive scope as restricted: the app stays in testing, limited to the test users you list and with sign-ins that end after seven days, until Google verifies it.
3. Create an OAuth client of type **Web application** with the redirect URI `<PUBLIC_URL>/connect/google/callback`, and put its ID and secret in the two variables.

On **Google Drive and Calendar** (`/connect/google`) a person presses **Sign in with Google** and approves access to their Drive files and calendars. valetkey asks for `drive`, which covers reading and changing files, and for three Calendar scopes, `calendar.events`, `calendar.calendarlist.readonly` and `calendar.freebusy`, which cover reading and changing events, listing calendars and reading busy times, but not sharing a calendar or deleting one. It keeps only the refresh token, encrypted like every other credential; access tokens live in memory. The page then shows which Google account is connected, which need not be the address the person signs in to valetkey with. **Disconnect** also ends the access at Google. Google stops honouring a sign-in that goes unused for six months, or when the person or their admin removes valetkey's access; the tools then answer with a link to sign in again.

Six tools only read: `google_drive_search` finds files by the words in them, `google_drive_list` shows what is directly in a folder, `google_drive_read` returns one file as text, a Google Doc as markdown, a Sheet as CSV (the first sheet), Slides as plain text, and text files as they are, up to 10 MB, `google_sheets_read` lists a Sheet's tabs or returns one tab or range as CSV, and `google_slides_read` returns a presentation slide by slide, each with its number. `google_structure_read` returns the raw structure of a Doc, Sheet or presentation as the API's JSON, up to 256 KiB a call, for the positions and IDs that `google_batch_update` needs. PDF, Office files and images are not read yet. Files in shared drives are included.

The rest change things, and a token calls one only when it lists it:

- `google_drive_create` makes a Doc from markdown, a Sheet from CSV, an empty Slides presentation or a folder.
- `google_drive_move` moves a file or folder, renames it, or both. `google_drive_copy` copies a file with its formatting, for example a template to fill in; a Word, Excel or PowerPoint file is copied as a Google Doc, Sheet or Slides presentation. `google_drive_trash` moves one to the trash, where its owner can restore it for 30 days. No tool shares a file or deletes one for good.
- `google_docs_append` adds plain text at the end of a Doc. `google_docs_replace` and `google_slides_replace` replace every exact, case-sensitive occurrence of a text and refuse when there is none.
- `google_docs_insert` adds paragraphs after one paragraph of a Doc, as normal text or a heading. `google_docs_delete_section` removes a heading and everything under it, up to the next heading of its level or above. `google_docs_table_row` inserts a row below a table row, with its cells' text, or deletes that row. Each finds its place by text that must single out one paragraph, heading or row, and none adds or replaces an image; `google_batch_update` does, with an address from `valetkey_image_upload`. In a Doc with tabs each takes the tab's title and works in the first tab without one.
- `google_sheets_write` overwrites cells from a starting cell, and `google_sheets_append` adds rows after a table. Cells are read the way typing them would be, so `=SUM(A1:A3)` is a formula. `google_sheets_rows` inserts empty rows, which take the format of the row above, or deletes rows.
- `google_slides_add` adds a slide with a title and body at the end of a presentation. `google_slides_arrange` duplicates a slide with its design, deletes one, or moves one, by slide number.
- `google_batch_update` sends a list of `batchUpdate` requests to a Doc, Sheet or presentation as the Google API documents them, for changes no tool above makes, such as formatting, link targets and renaming a sheet tab. Nothing checks those requests but Google, so list it on a token only when the narrower tools are not enough. It refuses requests that embed or refresh a chart from another spreadsheet, add or change an outside data source, or protect a range, since those reach beyond the file or change who may edit it.

The Docs and Slides tools that work by position refuse when the file changed between their reading it and their change, and the call can simply be made again.

A token reaches only the folders and files its `google` scope lists and what is under them, for writing as for reading; a shortcut counts as the file it points at. A new file must go in a folder within the scope, and a move must end in one. A sign-in from before valetkey asked Google for write access keeps reading, and the writing tools answer with a link to sign in again.

Six tools work on calendars. `google_calendar_list_read` lists the calendars the account can open. `google_calendar_events_read` returns a calendar's events between two times, the next seven days by default, or one event in full; a repeating event shows as its occurrences. `google_calendar_freebusy_read` returns when up to 50 people are busy, without what their events are. `google_calendar_event_create` makes an event, timed or all-day, with guests and a Google Meet link if asked. `google_calendar_event_update` changes only what it is given, and adds or removes guests without touching the others' answers. `google_calendar_event_delete` deletes an event. A change to an event with guests shows on their calendars at once, but emails nobody unless the call says `notify`. Times carry their UTC offset, such as `2026-12-30T09:00:00+07:00`.

A token whose `google` scope lists entries reaches a calendar only when one of them is `calendar:` and that calendar's ID, compared as written: `calendar:primary` is the account's own calendar when the call names none or says `primary`. A scope of Drive folders alone reaches no calendar. A sign-in from before valetkey asked for calendars keeps working for files, and the calendar tools answer with a link to sign in again.

*Vault conventions.* Without embeddings, agents find their way by structure. A frontmatter `description:` line on each note shows in folder listings, and an index note per topic that links to the rest gives agents a place to start.

**Argo CD.** Each person signs in through Argo CD's own SSO, the way `argocd login --sso` does. The connect page links to Argo CD's login with the CLI's Dex client. The browser lands on `http://localhost:8085/auth/callback?code=…`, which does not load, and the person pastes that address back. The login lasts about a day. An API token that does not expire, such as a project role token, can be pasted instead. A username and password are not accepted.

Add `<SYSTEM>_INSECURE=true` to skip TLS verification for an endpoint with a self-signed certificate, for example `JENKINS_INSECURE=true`.

**Loki.** `LOKI_URL` is the base of the Loki HTTP API. Use one of:

- Loki directly, or a gateway in front of it: `https://loki.example.com`.
- A Grafana datasource proxy: `https://grafana.example.com/api/datasources/proxy/uid/<uid>`. To find the uid, open Grafana, go to Connections, then Data sources, and open your Loki data source. The address bar ends with `/connections/datasources/edit/<uid>`.

**Metrics.** `METRICS_URL` takes the same two forms. Directly, it accepts any Prometheus-compatible API: Prometheus, Mimir, Thanos or VictoriaMetrics, for example `https://prometheus.example.com`. Through Grafana, use the proxy address of your Prometheus data source, found the same way as for Loki.

Limit in v0.1: multi-tenant Loki that needs an `X-Scope-OrgID` header is not supported yet. valetkey has no setting to send that header.

## Your own MCP servers

Each person can put remote MCP servers of their own behind valetkey, next to the built-in tools. An agent then needs one connection to valetkey instead of one per server, and a token can list the proxied tools like any other. Open **Servers** (`/upstreams`) to add one.

Add a server with a name, its URL and a login kind:

- **Token.** A header name (`Authorization` by default) and its value. valetkey stores the value only after it has fetched the server's tools with it.
- **OAuth.** valetkey signs in to the server the way an MCP client does. It finds the server's authorization server from the `WWW-Authenticate` header of the 401 answer, or from the well-known address, and it needs `S256` in `code_challenge_methods_supported`, so it refuses a server without it. If the server offers dynamic client registration, valetkey registers itself. If not, the page asks for a client ID, and a secret if the client has one, and names the token endpoint's host, the only place the secret is sent. valetkey uses PKCE and sends `resource` with the authorization, token and refresh requests. It requests the scopes the server lists in its protected-resource metadata. To sign in again, use **Sign in again** on the server's page: the old login keeps working until the new one finishes.
- **None.** For a server that needs no login.

The name starts with a lowercase letter or digit, followed by up to 23 lowercase letters, digits or hyphens. It cannot be a built-in scope key (`argocd`, `bitbucket`, `gitlab`, `google`, `jenkins`, `loki`, `metrics`, `notion`, `obsidian`). Agents see each tool as `<server>__<tool>`, so a tool `search` on a server named `docs` appears as `docs__search`.

### Approving tools

valetkey fetches the server's tool list and shows every tool with its full description and input schema. Nothing reaches an agent until you press **Approve these tools**, and approving stores exactly the list you were shown. The server writes those descriptions and agents follow them, so read them first.

Servers change. **Check for changes** (on the server's page, or **Review tools** when nothing is approved yet) fetches the list again and shows what is new, changed or removed. Until you approve, your agents keep the list you approved before, with one exception: when a review finds that the server no longer lists a tool, valetkey drops that tool right away, since a call to it would fail.

valetkey also compares each server with your approved list about once an hour. When a tool you approved has changed or gone, the server is marked on the dashboard and on **Servers** until you review it. Tools the server added are not marked, since you may have left them out on purpose.

An argument that the server's schema marks as required but that also accepts `null` is shown to agents as optional, and when a call leaves it out valetkey sends `null`. Some servers, Metabase's among them, require every argument yet refuse a value for one that does not apply to the chosen action, so an agent made to fill each one would be refused.

valetkey keeps at most 200 tools per server, and you can add at most 20 servers. A tool is skipped, and listed on the review page, when its input schema is not a JSON object schema or when its prefixed name is not 1 to 64 letters, digits, `_` or `-`. Tools that the MCP SDK drops for an invalid `x-mcp-header` annotation never appear.

### What a token can limit

A token lists proxied tools by name, in their own group on the token form. A token without a tool cannot see or call it. A proxied tool counts as one that changes things when the server sets `destructiveHint: true` or does not set `readOnlyHint: true`. So the write limit and dry run apply to proxied tools. When a review finds that a tool you approved as read-only now changes things, it names the tokens that can already call it; approving keeps them able to. valetkey cannot know what the arguments of a tool you added mean, so it limits them only by value. On the token form, under a server, pick an argument such as `database_id` and list the values allowed for it. Nested arguments appear by dotted path, such as `query.database_id`. The rules:

- Every listed argument a call sends must hold an allowed value, whichever tool of that server it calls. `5` and `"5"` count as the same value.
- An allowed value that ends in `/`, such as `notes/team/`, is a folder: it allows that folder and every path under it. A path that is absolute or has a `..` segment or a backslash is refused. Any other allowed value has to match exactly as written.
- A tool whose schema has a listed argument must be sent at least one of them. With several rows, any one of them is enough.
- A tool of that server whose schema has none of the listed arguments is not limited. The form marks each tool as limited or not.
- A call is refused when a listed argument sits under a value that is not an object, or when a key differs from a listed argument only in case.
- The server receives the arguments exactly as they were checked.

When a re-approval would take away every argument a token limits a tool by, the review page names the token, and approving removes that tool from it, so a schema change never quietly lifts a limit.

Token grants are by name. If you remove a server and add another with the same name, a token that listed `name__tool` applies to the new server's tool of that name. Check your tokens after you replace a server.

### Reaching internal servers

valetkey calls a server only over https and refuses addresses that are not on the public internet: loopback, private ranges, link-local (including cloud metadata), and similar. `UPSTREAM_ALLOW_HOSTS` is a list of exact host names that skip that check and may use plain http, for an MCP server on your own network:

```sh
UPSTREAM_ALLOW_HOSTS=mcp.internal.example.com,tools.corp.example.com
```

An allowed name trusts whatever its DNS returns, private addresses included, and is reachable on any port. List only names you control. On an IPv6-only network with NAT64, a server that only has an IPv4 address cannot be reached, because `64:ff9b::/96` is refused. [SECURITY.md](SECURITY.md) has the full list.

### Not proxied

stdio servers, resources, prompts, sampling, elicitation and roots. valetkey declares no client capabilities, so a server cannot ask it for them. It sends `User-Agent: valetkey/<version>` on every request to a server. OAuth token refresh is coordinated within one valetkey process, so running several replicas is not supported for this.

## Personal access tokens

OAuth sign-in suits a person at a keyboard, and an OAuth session is not scoped. For an agent or a bot, create a personal access token on `/tokens`. Tokens start with `vk_` and are shown once. Send one as `Authorization: Bearer vk_...` to `<PUBLIC_URL>/mcp`.

The form asks for:

- **Tools.** The tools the token may see and call. Tools that change things are marked.
- **Scope.** What each tool family may reach, one value per line. A family you leave empty reaches nothing, and a call to it is refused. Tools of your own MCP servers are limited by argument instead (see [What a token can limit](#what-a-token-can-limit)).
- **Expiry.** 7, 30 or 90 days, or never.
- **Write limit per hour.** How many calls that change things the token may make in an hour. The default is 20. Use 0 for no limit.
- **Dry run.** Tools that change things report what they would do and never contact the upstream.

**Edit** on `/tokens` changes all of these but the expiry. The token's value stays, and the change applies from its next call, so narrowing a scope or dropping a tool takes effect without handing the bot a new token.

A token with under 7 days left is marked on `/tokens`. **Renew**, on a token's edit page, sets a new expiry (7, 30 or 90 days from now, or never) and keeps the value, tools and scope, so the bot keeps its token. An expired token cannot be used, but it stays on `/tokens` for 30 days so it can still be renewed; after that it is deleted.

**Duplicate** on `/tokens` opens the create form filled in with another token's name, tools, scope, write limit and dry run. The new token gets its own value, and the original keeps working until you revoke it.

### Drafting a token from an agent

The tool `valetkey_token_draft` lets an agent prepare a token for you. It takes a name, the tools, a scope in the form shown under [Scope keys](#scope-keys), and optionally `expiry_days`, `max_writes_per_hour` and `dry_run`. It checks them against your tools and servers, creates nothing, and answers with a link to the create form on `/tokens`, filled in. You open the link, check what the agent asked for, and press **Create token**. The token's value shows only in your browser and never reaches the agent.

The tool `valetkey_image_upload` gives an agent an address to put one image at, so that a picture can go into a Google Doc or a slide, which take pictures only by URL. The agent uploads the file itself with an HTTP `PUT`, so the bytes never pass through the model, and passes the address to `google_batch_update` in a `replaceImage`, `insertInlineImage` or `createImage` request. The address takes one PNG, JPEG or GIF of up to 10 MB, serves it to anyone who has the address, and ends after 15 minutes; a person holds at most 20 at a time. Nothing in Drive is shared for this.

The page marks a form that was filled in by a link. Read it before you create: an agent that was misled can draft a token wider than the task needs. A personal access token can call the tool only when it lists it, and the tool needs no scope.

### Telling an agent's runtime that a token changed

Some agent runtimes read an MCP server's tool list once and keep it until they restart, so an agent does not see tools you tick on its token later. A token can carry a **Webhook URL**, set in the create form or under **Edit**: the address of the service that runs the agent. valetkey sends it a request when the token's tools may have changed, and that service reloads the agent:

```
POST <the token's webhook URL>
Content-Type: application/json
X-Valetkey-Signature: sha256=<hex HMAC-SHA256 of the body>

{"token_sha256":"<hex SHA-256 of the token>","event_id":"<uuid>","at":"2026-01-02T15:04:05Z"}
```

- Sent when you save the token, and when a tool of one of your own MCP servers is approved or removed. A token without a webhook URL, or one that has expired, sends nothing. Connecting or disconnecting an integration sends nothing, because it does not change the list. valetkey does not check that the list really changed, and does not say what changed: the receiver calls `tools/list` again.
- Setting the URL shows a signing secret once (`whsec_...`), with the new token or after saving the edit. The HMAC key is that string exactly as shown. Each token has its own secret. Saving with the same URL keeps it; changing the URL makes a new one, and clearing the URL removes the webhook. To rotate a secret, clear the URL, save, and set it again.
- The receiver finds the token by hashing the bearer tokens it holds. The token and the names of your tools are never sent. Check `at` against your clock to refuse replays; a retry repeats the same body, so `event_id` tells it from a new event.
- The URL must be https on the public internet, and redirects are not followed. An attempt times out after 10 seconds; a network error, `429` or `5xx` is tried again after 5 and 30 seconds and then dropped, and any other answer that is not `2xx` is dropped at once. Events for one token within 2 seconds become one. Events waiting when valetkey restarts are lost, so keep a manual reload.
- **Send a test event**, on the token's edit page, sends one event for that token and shows the receiver's status code and nothing else.
- A link that fills in the create form, such as one from `valetkey_token_draft`, cannot set the webhook URL. **Duplicate** copies it, and the new token gets its own secret.

### Scope keys

The form stores the scope as a JSON object with these keys. Each of your own servers that you limit adds a key with its name, holding an object of argument to allowed values, such as `"metabase": {"database_id": ["5", "7"]}`.

| Key | Value | Example | A call is refused when |
|---|---|---|---|
| `bitbucket` | One repository, `workspace/slug`, or a list | `"bitbucket": ["acme/web", "acme/api"]` | the `repo` argument is not listed |
| `gitlab` | One project by its full path, or a list | `"gitlab": ["group/app", "group/team/api"]` | the `project` argument is not listed, compared exactly as written |
| `jenkins` | A job path, or a list of them | `"jenkins": ["deploy-web", "folder/deploy-api"]` | the job in `jobURL` is not in the list |
| `loki` | One stream selector, or a list | `"loki": ["{app=\"web\"}", "{app=\"api\"}"]` | a stream selector in the query is not listed, or the query has none |
| `argocd` | An app name, or a list of them | `"argocd": ["web", "api"]` | the `app` argument is not in the list |
| `notion` | A page or database ID or link, or a list of them | `"notion": ["https://www.notion.so/acme/Runbooks-1a2b..."]` | the page or database is neither listed nor inside a listed one, which valetkey asks Notion by walking up to 12 parents; search hides results outside it. In dry run a write is not checked, since nothing is sent |
| `obsidian` | A folder or note path, or a list of them; `"/"` is the whole vault | `"obsidian": ["work/", "shared/index.md"]` | the note or folder is outside every listed one. Search, listings, backlinks and resolved links leave out notes outside the scope |
| `google` | A Drive folder or file ID or link, `calendar:` and a calendar ID, or a list of them; `"*"` is the whole Drive and every calendar | `"google": ["https://drive.google.com/drive/folders/1AbC...", "calendar:primary"]` | the calendar is not listed as written, or the file or folder is neither listed nor inside a listed one, which valetkey asks Drive by walking up to 20 parents. A shortcut is judged by the file it points at. A file whose parent the account cannot see, such as one shared from someone else's Drive, counts only when listed itself. Search leaves out results outside the scope, and `google_drive_list` on the top of My Drive needs `"*"` |
| `metrics` | One set of `label="value"` matchers | `"metrics": "{namespace=\"web\"}"` | any series selector in the query lacks one of the matchers, including a bare `sum(up)`, or the query cannot be parsed |

A whole scope for a token that deploys one service looks like this:

```json
{
  "bitbucket": "acme/web",
  "jenkins": ["deploy-web"],
  "argocd": "web",
  "loki": "{app=\"web\"}",
  "metrics": "{namespace=\"web\"}"
}
```

A built-in key must belong to an upstream you have turned on. If you later turn that upstream off, the token stops working: `/mcp` answers 401 and the server log names the token id.

### Write limit and dry run

The write limit counts a token's calls to tools that change things (`bitbucket_pr_create`, `bitbucket_pr_merge`, `bitbucket_pr_comment`, `gitlab_mr_create`, `gitlab_mr_merge`, `gitlab_mr_update`, `gitlab_mr_comment`, `jenkins_deploy`, `jenkins_rebuild`, `argocd_sync`, `notion_page_create`, `notion_page_append`) over the last hour. Calls that ended in `ok`, `error` or `dry_run` count, and so does a write that is still running (`pending` on the activity page). When the limit is reached, the next write is refused until older calls fall out of the hour. A limited write is stored as pending before it is counted, so the limit holds across several replicas on one database: of two parallel writes, the later always counts the earlier. Two writes racing on different replicas for the last place may both be refused. Within one replica, a token's limited writes run one at a time, and a write waits while an earlier one on the same token is still running. OAuth sessions have no write limit.

A dry-run token goes through the scope and limit checks, then answers `dry-run: would call <tool> with <args>` without contacting the upstream. Read tools run as usual.

### Refusals

A refused call comes back as a tool result marked as an error, not as a protocol error, so the agent can read it and change course:

```
refused: jenkins_deploy: job "deploy-api" is outside this token's scope; it allows deploy-web
refused: bitbucket_pr_merge: write limit of 20/hour reached for this token
```

These refusals are also recorded in the audit log. A call to a tool that is not on the token's list is different: the MCP server that token sees does not list the tool, so the client gets a protocol error, the call never reaches valetkey's tool handler, and it is not in the audit log.

## Activity log and retention

Every call that reaches a tool handler is recorded: refused calls, dry runs and upstream errors as well as successes. `/activity` lists the newest 200 calls with time, token, tool, outcome, message and arguments. Filter by token name, tool or outcome in the page. People see their own calls. Emails in `ADMIN_EMAILS` see everyone's and can also filter by the user's email. `/tokens` shows when each token was last used.

Arguments are stored cut to 4 KiB and messages to 1 KiB. Credentials are not tool arguments, so they do not reach the log. Jenkins build parameters are tool arguments, so they are stored as sent: do not pass secrets as build parameters.

`AUDIT_RETENTION_DAYS` sets how long rows are kept, 90 by default. A cleanup runs every ten minutes. Use 0 to keep rows forever.

## Operations

valetkey runs its database migrations at start. `valetkey migrate status` prints which migrations are applied and which are pending. With the Docker image: `docker exec valetkey /valetkey migrate status`.

valetkey takes a migration lock on every start. If the process dies in the middle of a migration, a row can stay in the `bun_migration_locks` table and block the next start. To recover, stop valetkey and delete the rows: `DELETE FROM bun_migration_locks;`. On Postgres, run that with `psql`. On SQLite, run it with `sqlite3` against `valetkey.db` from the host or another container, since the image has no `sqlite3`, for example `docker run --rm -it -v valetkey:/data alpine sh -c 'apk add --no-cache sqlite && sqlite3 /data/valetkey.db "DELETE FROM bun_migration_locks;"'`. Then start valetkey again.

## Configuration

Names and defaults match [.env.example](.env.example).

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `PUBLIC_URL` | yes | | Public origin of the server, no path and no trailing slash |
| `OIDC_ISSUER` | yes | | OIDC issuer URL; https is required except on localhost, 127.0.0.1 or ::1 |
| `OIDC_CLIENT_ID` | yes | | OIDC client ID |
| `OIDC_CLIENT_SECRET` | yes | | OIDC client secret |
| `ALLOWED_DOMAINS` | one of the two | | Email domains allowed to sign in, comma-separated |
| `ALLOWED_EMAILS` | one of the two | | Exact emails allowed to sign in, comma-separated |
| `OIDC_TRUST_UNVERIFIED_EMAIL` | no | `false` | `true` accepts ID tokens without `email_verified` |
| `ADMIN_EMAILS` | no | | Emails that may see every user's activity |
| `AUDIT_RETENTION_DAYS` | no | `90` | Days to keep the audit log, 0 keeps it forever |
| `VAULT_KEY` | yes | | 64 hex characters or base64 of 32 bytes, seals stored credentials |
| `SESSION_KEY` | yes | | At least 32 characters, signs login sessions |
| `ADDR` | no | `:8080` | Listen address |
| `DATABASE_URL` | no | `sqlite://./valetkey.db` | `sqlite://` path or `postgres://` URL. The image sets `sqlite:///data/valetkey.db` |
| `ACCESS_TOKEN_TTL` | no | `1h` | Lifetime of an OAuth access token |
| `REFRESH_TOKEN_TTL` | no | `720h` | Lifetime of an OAuth refresh token |
| `SESSION_TTL` | no | `12h` | How long a sign-in to the web pages lasts |
| `CATALOG_FILE` | no | `catalog.json` | JSON list of other MCP servers shown on the home page |
| `TZ` | no | `UTC` in the image | Zone for query times written without an offset. The `loki_query` and `metrics_query` descriptions name it, so agents see which zone applies |
| `JENKINS_URL`, `JENKINS_INSECURE` | no | | Turns Jenkins on, `true` skips TLS verification |
| `ARGOCD_URL`, `ARGOCD_INSECURE` | no | | Turns Argo CD on, `true` skips TLS verification |
| `LOKI_URL`, `LOKI_INSECURE` | no | | Turns Loki on, `true` skips TLS verification |
| `METRICS_URL`, `METRICS_INSECURE` | no | | Turns metrics on, `true` skips TLS verification |
| `BITBUCKET_URL`, `BITBUCKET_INSECURE` | no | | Turns Bitbucket on, `true` skips TLS verification |
| `GITLAB_URL`, `GITLAB_INSECURE` | no | | Turns GitLab on, `true` skips TLS verification |
| `NOTION_URL`, `NOTION_INSECURE` | no | | Turns Notion on, `true` skips TLS verification |
| `OBSIDIAN_DIR` | no | | Turns Obsidian on; the directory holding vault clones, for example `/data/obsidian` in the image |
| `OBSIDIAN_MAX_MB` | no | `200` | The most one vault clone may take |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | no | | Turn Google Drive and Calendar on, together (default: the `OIDC_*` client when `OIDC_ISSUER` is Google); the OAuth client people sign in to Google through, with the redirect URI `<PUBLIC_URL>/connect/google/callback` |
| `UPSTREAM_ALLOW_HOSTS` | no | | Exact host names of MCP servers that may use http and skip the address check, comma-separated |

## More

- [SECURITY.md](SECURITY.md): how to report a problem, and what valetkey does and does not protect against.
- [CONTRIBUTING.md](CONTRIBUTING.md): running the tests and adding an integration.
- [LICENSE](LICENSE): Apache License 2.0.
