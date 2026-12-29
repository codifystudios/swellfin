# Service Tokens

A service token lets another service call the HTTP API without a browser session.

## Issuing and Revoking

A workspace owner manages tokens with a login session under
`/api/v1/workspaces/{workspaceId}/service-tokens`:

| Method | Path | Effect |
| --- | --- | --- |
| `GET` | `…/service-tokens` | List the tokens, revoked ones too |
| `POST` | `…/service-tokens` | Create a token |
| `DELETE` | `…/service-tokens/{tokenId}` | Revoke a token |

The body of the `POST` takes `name`, `role` and optionally `expiresInDays`
(90 by default, 365 at most). The response is the only place the token appears.
Only its SHA-256 hash is stored.

## Using a Token

```http
Authorization: Bearer sfst_v1_…
```

With an `Authorization` header, a session cookie is ignored. Tokens work for the
HTTP API only, not for `/ws` or `/api/auth`. Send them over TLS only.

## Rights

A token belongs to one workspace and has the role `admin`, `member` or `viewer`,
with the same rights as a user of that role. No token is an owner, so it cannot
delete projects, environments or secrets, or manage tokens.

Revocation and expiry take effect with the next request.

## Audit

Events caused by a service have the actor type `service` and the ID of the token.
