# SSF Receiver Demo (caep.dev)

A Go demo that receives security event tokens (SETs) from the [caep.dev](https://caep.dev/) SSF/CAEP transmitter (by SGNL) using **poll delivery (RFC 8936)**. It uses only the Go standard library.

- Discovers the transmitter via `.well-known/ssf-configuration`
- Creates / deletes streams and requests Verification Events
- Polls periodically, verifies each SET's RS256 signature and issuer against the JWKS, and acks on the next poll
- Shows events in real time in a browser UI (`http://localhost:3000`) over SSE

## Architecture

```
+----------------------------------------------------------------+
| Browser  (web/index.html)                                      |
|   - create / delete stream, request verification               |
|   - show received SETs with verification result                |
+----------------------------------------------------------------+
        |                          ^
        |  REST  /api/*            |  SSE  /events
        v                          |
+----------------------------------------------------------------+
| Receiver  (this repo, Go)                                      |
|   main.go  HTTP server, SSE hub, poll loop                     |
|   ssf.go   SSF client, SET verification                        |
|            (RS256 signature + issuer, keys from JWKS)          |
+----------------------------------------------------------------+
        |                          ^
        |  HTTPS + Bearer token    |  SETs (signed JWTs)
        v                          |
+----------------------------------------------------------------+
| caep.dev transmitter (SGNL)  https://ssf.caep.dev              |
|   /.well-known/ssf-configuration   discovery                   |
|   /.well-known/jwks.json           signing keys                |
|   /ssf/streams                     stream CRUD                 |
|   /ssf/verify                      verification event          |
|   /ssf/streams/poll                poll delivery (RFC 8936)    |
+----------------------------------------------------------------+

Every transmitter call carries:  Authorization: Bearer $CAEP_ACCESS_TOKEN
```

### Event flow

```
  caep.dev site          Transmitter                                    Receiver                 Browser
        |                     |                                             |                       |
        |-- send test event ->|                                             |                       |
        |                     |<-- POST /ssf/streams/poll  (every N ms) ----|                       |
        |                     |---------- { sets: { jti: JWT } } ---------->|                       |
        |                     |                                             | verify SET            |
        |                     |                                             |------ SSE "set" ----->|
        |                     |<-- POST poll { ack: [jti] }  (next poll) ---|                       |
        |                     |                                             |                       |
```

## Usage

1. Issue an access token at https://caep.dev (requires interacting with the site).
2. Set the environment variable and start the server (Go 1.25+):

```sh
CAEP_ACCESS_TOKEN=<token> go run .
```

| Variable | Default | Description |
|---|---|---|
| `CAEP_ACCESS_TOKEN` | (required) | caep.dev access token |
| `STREAM_ID` | auto-detected | Use an existing stream |
| `PORT` | 3000 | UI port |
| `POLL_INTERVAL_MS` | 5000 | Poll interval |

3. In the UI, click "Create stream" and then "Request verification event". Events sent from the caep.dev site will show up in the UI.

Run the tests with `go test ./...`.

## Notes

- caep.dev is an external service. If it is not already used within Mercari, using it beyond this demo may require the internal "External Service Review" process.
- Never commit your access token to the repository.
