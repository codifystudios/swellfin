# Live Updates

The dashboard learns of changes over Server-Sent Events. The headless mode has
no live updates.

## Stream

`GET /api/v1/workspaces/{workspaceId}/events` needs a login session and
membership of the workspace. One stream per tab follows the selected workspace.

| Event | Data | Meaning |
| --- | --- | --- |
| `ready` | `{"secrets": true}` | Load everything. `secrets` says whether secret changes follow (owner and admin). Sent at the start, when the role changes and when events may have been missed. |
| `workspace` | `{"type": "project.created"}` | A resource changed. |
| `secret` | `{}` | Secrets changed. |
| `end` | `{}` | The session or the membership is gone. |

Events carry no resource data: the client reads it over the HTTP API, which
authorizes every request.

The server checks session and role every 30 seconds. The dashboard uses secrets
only while the stream is open and has granted them, and removes cached secret
metadata otherwise. A comment is sent every 20 seconds to keep the connection
open; reverse proxies must not buffer this path.

## Between servers

A change is announced after its transaction has committed, with PostgreSQL
`NOTIFY` on the channel `swellfin_events`. Every server listens on a connection
of its own and hands events to its streams, so several servers can run against
one database. After a lost connection it tells every stream to load again. A
connection pooler in front of PostgreSQL has to keep this session, as `LISTEN`
does not work with transaction pooling.
