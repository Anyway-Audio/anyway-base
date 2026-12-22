# anyway-trust

Who a device trusts, and how it comes to: one key for each device, pairing
by six digits (and, over a distance, a pasted line), the store of approved
peers, removal, and changing a key without pairing again. No I/O: no
sockets, no files, no clock and no random numbers of its own. `no_std` with
`alloc`. Used by Anyway Control for AES70 (`anyway-control-net`, feature
`secure`); shared by the other Anyway products.

It needs a channel that is already encrypted and in which both ends proved
their keys (TLS or DTLS with certificates that are not otherwise checked),
and that channel's exporter. It tells whose keys they are.

```rust
use anyway_trust::*;

fn pair(rng: &mut impl rand_core::CryptoRng) -> Option<()> {
    let (device, phone) = (DeviceKey::generate(rng), DeviceKey::generate(rng));
    // Both ends of one channel, as the TLS library gives them.
    let exporter = [7; 32];
    let (d, p) = (device.fingerprint(), phone.fingerprint());
    let at_device = Channel::new(d, p, exporter);
    let at_phone = Channel::new(p, d, exporter);

    // The phone asks; three messages cross.
    let mut approver = Approver::new();
    let (asking, hello) =
        Requester::start(at_phone, Purpose::Control, "Kitchen phone", None, rng).ok()?;
    let (_, challenge) = approver.hello(0, &at_device, hello, rng).ok()?;
    let (shown, reveal) = asking.challenge(0, &challenge);
    approver.reveal(0, &at_device, &reveal).ok()?;

    // The phone shows them; someone types them at the device.
    let digits = shown.code(5_000)?.to_string();
    let approval = approver.approve(5_000, &digits.parse().ok()?).ok()?;

    // What a controller may do is the host's to say: here, nothing more.
    let mut book: PeerBook = PeerBook::new(Nothing {});
    book.approve(approval.peer(Nothing {}, 1_766_400_000, By::ThisMachine))
        .ok()?;
    assert!(book.control(&p).is_some());
    Some(())
}
```

**What it promises.** Someone between the two ends gets one draw in a
million for each request, and at most eight requests in the life of a code.
The digits are no secret and may be read out. Every message, line and file
is read strictly and bounded. The protocol, its reasons and the table of
what it stops and does not are in
[`docs/design/pairing.md`](https://github.com/Anyway-Audio/anyway-base/blob/main/docs/design/pairing.md).

**What the host must do.** Give it the system's random numbers and a clock
that never goes back. Let only someone who may approve call
`Approver::approve`. Ask the person at the requesting end whether the other
end said yes before `Pairing::confirm`. Keep the private key where only the
program can read it. Save the store before acting on a change, and treat one
that does not read as approving nobody. Show who did something with `By`'s
`Display`: a peer's name is its own claim.

**What the host's own types must do.** `PeerBook<T, S>` keeps what a
controller may do (`T`) and the host's part of the file (`S`). The store does
not trust them to be strict: it writes what it read again, and compares.

- **Unknown fields**: refuse them (`#[serde(deny_unknown_fields)]`). A type
  that skips them would drop a newer version's condition; here that peer gets
  nothing instead, or the file is damaged.
- **Defaults**: only for a field that is left out when it has that value
  (`default` with `skip_serializing_if`). A default for one that is always
  written never applies: a file without it is refused.
- **`Option`**: leave it out when empty, as above, or always write it; a
  `null` where the type writes nothing is refused. `S` may be an `Option`, but
  a file with no `settings` is damaged all the same.
- `T` is a struct, with no field `for`. What would not read back equal (a bare
  enum, a `#[serde(skip)]` field in use) is refused by `approve` and `to_json`
  with `BookError::HostPart`.

**The algorithms** are RustCrypto's: ECDSA P-256 with RFC 6979 (`p256`),
SHA-256 (`sha2`), HMAC (`hmac`), constant-time comparison (`subtle`).
`p256` says of itself that it has had no independent audit.

Everything is Provisional until 1.0.
