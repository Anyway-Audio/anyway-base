# anyway-trust

Who a device trusts, and how it comes to: one key for each device, pairing
by six digits (and, over a distance, a pasted line), the store of approved
peers, removal, and changing a key without pairing again. No I/O: no
sockets, no files, no clock and no random numbers of its own. `no_std` with
`alloc`. Used by Anyway Control for AES70 (`anyway-control-net`, feature
`secure`); made to be shared by the other Anyway programs.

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
    let at_device = Channel { own: d, peer: p, exporter };
    let at_phone = Channel { own: p, peer: d, exporter };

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

    let mut book = PeerBook::new();
    book.approve(Peer {
        key: approval.request.fingerprint,
        name: approval.request.name,
        r#use: Use::Control { role: Role::Operator },
        added: 1_766_400_000,
        added_by: "this computer".into(),
        was: Vec::new(),
    })
    .ok()?;
    assert_eq!(book.role(&p), Some(Role::Operator));
    Some(())
}
```

**What it promises.** Someone between the two ends gets one draw in a
million for each request, and at most eight requests in the life of a code.
The digits are no secret and may be read out. Every message, line and file
is read strictly and bounded. The protocol, its reasons and the table of
what it stops and does not are in
[`docs/design/secure-control.md`](https://github.com/Anyway-Audio/anyway-control/blob/main/docs/design/secure-control.md).

**What the host must do.** Give it the system's random numbers and a clock
that never goes back. Let only someone who may approve call
`Approver::approve`. Ask the person at the requesting end whether the other
end said yes before `Pairing::confirm`. Keep the private key where only the
program can read it. Save the store before acting on a change, and treat one
that does not read as approving nobody.

**The algorithms** are RustCrypto's: ECDSA P-256 with RFC 6979 (`p256`),
SHA-256 (`sha2`), HMAC (`hmac`), constant-time comparison (`subtle`).
`p256` says of itself that it has had no independent audit.

Everything is Provisional until 1.0.
