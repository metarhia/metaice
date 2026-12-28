# Changelog

## Unreleased

- TURN usernames now include the issued lifetime in seconds as
  `expiry:peer:ttl`. Update the issuer and relay together and obtain
  fresh credentials. Relays reject the old format and lifetimes above
  their configured maximum, even after part of the lifetime has passed.
- Add `revoke([{ peer, time }])` to `IceServer` and to the result of `start`.
  It refuses the credentials issued to a peer up to that second and closes
  their relays. Later credentials work. A revocation is kept in memory for
  the server's maximum credential lifetime (`credentialTtl`).
- `credentials` and `iceServers` reject invalid peers when issuing TURN
  credentials. Peers must contain 1 to 128 characters from `A-Z`, `a-z`,
  `0-9`, `_` and `-`.
- `IceServer` and `start` refuse options of a wrong type or out of range,
  and keep a frozen copy. `relayPorts` are two integers with
  `1 <= first <= last <= 65535`. Listener `port: 0` selects a free port.
- `credentials` refuses an empty secret and a lifetime that the server
  could not accept.
- Export `isPrivate(address)`, the private address policy of relay peers,
  from the package and its typings. It refuses IPv6 forms of private IPv4
  addresses and checks the IPv4 address inside the NAT64 prefix.
- Add an impress provider: `start` with `context.thread` returns
  `{ connection, datagram, revoke, stop }` without binding, slices relay ports,
  honors `context.protocols`, and sweeps allocations while TURN is on.
  Export `protocols` and declare the same list in `package.json`.
- Add a `metaice` CLI that loads `.js` or `.json` options, logs the bound
  ports, and closes once on SIGINT or SIGTERM.
- Add `start(options, context)` for the CLI: without `context.thread` it
  listens and returns `{ revoke, stop }`.
- Add TURN over TCP and TLS with stream framing, padded ChannelData,
  allocation removal when the connection closes, and PEM certificates.
  Close misframed connections, stop reading a connection while its request
  is pending or its replies are not read, drop relayed packets for a slow
  client, and limit connections in total with `maxConnections`.
  A connection without an allocation closes 10 seconds after it opens or
  after its latest request with valid credentials, whatever it sends, and
  a TLS handshake must finish within 5 seconds. `connectionsPerAddress`
  bounds connections without an allocation and defaults to 32.
- Add a Chrome relay test: a data channel and selected relay candidates
  over TURN UDP, then TCP.
- Add authenticated UDP TURN allocations, permissions, channels, Send/Data
  indications, refresh, Allocate retransmissions, expiry, quotas and rate
  limits. The private address policy is checked when a permission is
  granted. CreatePermission ignores the port of a peer. CreatePermission
  and ChannelBind share the limit of 1024 live permissions for an
  allocation. Relays refuse the listeners of the server at every address of
  the host, also those that impress owns, and keep relay ports of other
  allocations reachable. Teredo peers are refused.
- Requests without USERNAME, REALM or NONCE receive 400, a Refresh for
  another address family 443, and DONT-FRAGMENT 420.
- Add TURN REST credentials, stateless nonces bound to the client address
  and port, browser ICE server lists and TypeScript helper and server option
  declarations.
- Track pending relay opens and already-closing allocations through awaited
  shutdown and listener failures; report live allocation stats and safe logs.
- Port TURN security and UDP relay tests with selected free relay ranges,
  and add credential, Allocate replay and shutdown race regressions.

- Add `IceServer` with owned UDP4, UDP6, and TCP listeners, STUN Binding,
  shared ephemeral ports, bind failure cleanup, idempotent shutdown, and
  TypeScript declarations. Messages with more than 64 attributes are
  dropped, and a `420` response is never larger than its UDP request.
- Add Binding tests for addresses, unknown attributes, TCP framing, live
  connection cleanup, and listener port reuse.
- Add the STUN codec with message types, ordered attributes, IPv4 and IPv6
  XOR addresses, MESSAGE-INTEGRITY, FINGERPRINT, and long-term keys.
  `decode(buffer, maxAttributes)` can bound the number of attributes.
- Add TypeScript declarations, RFC 5769 vector tests, and package tooling
  for Node.js 22 and later.
