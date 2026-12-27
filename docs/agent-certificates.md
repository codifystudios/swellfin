# Agent certificates

The control plane runs its own certificate authority for deployment agents. The CA, the
certificate signing requests and the client certificates use ML-DSA-65. The agent transport
offers only TLS 1.3 with `X25519MLKEM768`.

The TLS certificate of the agent server is not issued by this CA and may come from a public
certificate authority with a classical algorithm.

## Create the authority

The target directory must be accessible to its owner only. The path must be absolute, and an
existing file is never overwritten.

```bash
go run ./cmd/cli agent ca init --file /absolute/path/agent-ca.pem
go run ./cmd/cli agent ca inspect --file /absolute/path/agent-ca.pem
```

## Replace an Ed25519 authority

Authority files created before [#64](https://github.com/codifystudios/swellfin/issues/64) hold an
Ed25519 key and are rejected as an invalid authority. They cannot be converted.

1. Move the old file away.
2. Run `agent ca init` for the same path.
3. Remove the old file once nothing else refers to it; it contains a private key.

Every certificate issued by the old CA stops being valid. No released binary serves the agent
endpoints yet, so there are no enrolled agents to migrate.
