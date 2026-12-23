<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Chase Fiore
-->

# The HTTP and WebSocket client

What `anyway-http`'s feature `client` does and why. Written 2026-12-22,
before it was built, and kept to what was built. Its first user is Anyway Control's NMOS controller
(a registry, a Node, an IS-05 device, a transport file); the fetching of
an authorization server's keys (`auth`) moves onto the same reader.

**Shape.** Off by default. `client` needs `tokio`, `ring` (random bytes and
the hash of the WebSocket handshake) and `base64ct`; with `tls` on as well
it speaks `https` and `wss`. One request, one future, one deadline:

```text
let client = Client::new(admits);              // which addresses it may call
let answer = client.send(Request::get(url).limit(1 << 20).within(5 s)).await?;
let opened = client.websocket(Request::get(url)).await?;   // the stream, and bytes read past the head
```

There is no hidden pool. A `Session` keeps one connection to one origin for
a caller that asks many times (a walk of 100 pages against a listener that
takes 10 TLS handshakes a second). It repeats a `GET` once if a kept
connection turns out closed before a byte of the answer (and uses none on
which anything came unasked, which it asks the system itself); anything that
changes something always gets a new connection, which is not used again,
and is never sent twice.

| Rule | How |
|---|---|
| Every read bounded | Head 16 KiB and 64 fields, at most four interim (1xx) answers, the body by the call's own limit. Over it: `TooLarge`, **with the head**, since a mirror goes on by its `X-Paging-Until`. No compression is asked for, and an answer with any is refused |
| Every wait bounded | One deadline for the whole call, look-up to last byte; the connection has its own, shorter one. `send_telling` says when the connection stands and when the first byte comes |
| Where it connects | Every address passes the caller's `admits` right before the connection, after any look-up, so a name cannot lead inside. An address literal is used as given, with the zone of its link, and the filter gets the zone |
| Never this machine | Loopback and this machine's own addresses are refused before `admits` is asked, and `admits` may well say yes: `PeerFilter` is made for a listener's peers and admits loopback, so a `PATCH` to a URL that a registry wrote was carried out by the program's own API (found in review). Opened by name only (`with_loopback`, `with_own_addresses`); a program knows its own Node and takes that way for it. When the list of own addresses cannot be read, nothing is admitted; and a connection whose two ends have one address is dropped before a byte is sent. Unspecified (`0.0.0.0/8`, `::`), multicast, broadcast, `240.0.0.0/4` and `::/96` are never connected to |
| Early answers | The answer is read while the request is being sent. For a change "I don't know" is the worst answer, and a server that refuses 8 MB at once and reads none of it was a timeout. A connection that carried a body, or anything but a `GET` or `HEAD`, is not used again, whatever came back: whether the server read it cannot be told (Windows takes 8 MB into its own buffers at once, any system a small body), and what followed would wait behind it, or get the answer to what the server made of it (found on real Windows, 12-23) |
| Names | A `Url` may carry the address found for it (DNS-SD gives both); then nothing is looked up. Otherwise the caller's `Names`; without one a name is refused. `SystemNames` asks the system and refuses `.local`. Resolved once, and pinned for the request |
| `Host` and SNI | From the URL, never from the address connected to; an IP literal sends no SNI and must be in the certificate |
| Redirects | **None is followed**, not to the same host either: the caller gets the 3xx. A device's API has none, and "same host" has too many edges. An NMOS caller follows one itself: AMWA IS-04 v1.3 (`docs/APIs.md`, "URLs: Approach to Trailing Slashes") lets a server answer a `GET` or `HEAD` with a 301 to the same path with, or without, its closing slash |
| TLS | rustls with ring, 1.2 and 1.3 as the server; only the roots, or the pins (SHA-256 of a certificate's public key, for one host), that the operator names. Never the system's list. No session is resumed: rustls keeps them by name alone, for every port, and does not look at the certificate again; a `Session` keeps its connection instead |
| Tokens | A `Secret`; refused before connecting unless the URL is `https` or `wss`, and never printed |
| Logs | `Debug` of a request, an answer and an error hides the values of fields that may carry a secret, an `access_token` in any link, and bodies |
| Proxies | The environment is not read |
| Request smuggling | Method, target and header values are checked as the server checks them; `Host`, `Content-Length` and `Connection` are written here only |
| Ambiguous answers | Two lengths, a length and `Transfer-Encoding`, any coding but `chunked`, a short body: refused |
| The end | `close_notify` and shutdown, for at most 250 ms and within the call's deadline; a dropped future closes the socket |

**WebSocket.** The client makes the connection and the handshake (a random
key, `Sec-WebSocket-Accept` checked, only a subprotocol that was asked for,
no extension taken) and gives the stream and what was read past the head.
Frames are the caller's, as on the server's side (`tokio-tungstenite` in
Control), and so are their limits.

**What the caller owes.** JSON is weighed before it becomes a tree of
values; how many calls run at once is the caller's.

**Shared.** `auth/keys.rs` has a small client of its own today (URL, answer,
chunked). Its reader becomes the module `answer`, used by both.

**Not here.** HTTP/2, cookies, proxies, client certificates, a general
connection pool. `anyway-dns` cannot yet look up one host name (its browser
gives a service's addresses), so `.local` works only for what a browse has
found, with its address carried in the `Url`; any other is refused with a
reason of its own ("its name can't be looked up yet"). The look-up is asked
for in `anyway-dns`.
