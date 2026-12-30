# Service Tokens

A service token lets another service call the HTTP API without a browser session.

## Managing Tokens over the API

A workspace owner manages tokens with a login session under
`/api/v1/workspaces/{workspaceId}/service-tokens`:

| Method | Path | Effect |
| --- | --- | --- |
| `GET` | `…/service-tokens` | List the tokens, revoked ones too |
| `POST` | `…/service-tokens` | Create a token |
| `DELETE` | `…/service-tokens/{tokenId}` | Revoke a token |

The body of the `POST` takes `name`, `role` (`admin`, `member` or `viewer`) and
optionally `expiresInDays` (90 by default, 365 at most).

## Managing Tokens on the Command Line

Without a dashboard there is no login, so the CLI manages the tokens. It needs
`SWELLFIN_DATABASE_URL` only.

```sh
swellfin token create --workspace default --name tidefly --role owner --token-file ./tidefly.token
swellfin token list --workspace default
swellfin token revoke --workspace default <token-id>
```

A new instance is set up without a user and without a terminal:

```sh
swellfin setup --headless --workspace Default --slug default \
  --token-name tidefly --token-role owner --token-file ./tidefly.token
```

Without `--token-file` the token goes to standard output. A token file must not
exist yet and is created with mode `0600`.

See [Headless Installation](headless.md) for running without the dashboard.

## Using a Token

```http
Authorization: Bearer sfst_v1_…
```

A token is shown once; only its SHA-256 hash is stored. With an `Authorization`
header, a session cookie is ignored. Tokens work for the HTTP API only, not for
`/api/auth` or the event stream. Send them over TLS only.

## Rights

A token belongs to one workspace and has one role, with the same rights as a
user of that role.

Only the command line issues `owner` tokens, which can also delete projects,
environments and secrets. Whoever has shell and database access can do that
anyway. Keep such a token as safe as an owner's password. No token can manage
tokens over the API.

Revocation and expiry take effect with the next request.

## Audit

Events caused by a service have the actor type `service` and the ID of the token.
Tokens made or revoked on the command line have the actor type `system`.
