# skein-signer

Who may sign what in a skein, as an app.

The kernel keeps key work out of the skein: the key never enters it. On skein next a program's key work is a
SIGNING THREAD: the kernel's `sign` import takes a BRC-100 request frame and launches a thread for the calling
step; the thread's one step asks the instance's wallet (the host's, for the instance's key) mid-step; the
kernel checks the answer where it can (a signature or key
under counterparty `anyone` against the instance's key) and ends the thread with it; the step names the thread in
its wait, and its continuation gets the thread's outcome. The kernel serves `sign` only to an app holding the granted kernel service `signer`.
This app holds it. Every other program calls this app with the kernel's NAMED in-VM call (`callAs`); the kernel
checks the name against the names root approved for the caller and hands the checked name to this program's call
(`sk.Call.as`). This app never learns who called; the kernel never learns what a name means.

## The rule (all of it)

A name is the purpose: level + protocol.

| request | served when |
|---|---|
| level 0 | always (open, no name) |
| level 1 | called as `1/<protocol>` |
| level 2 | called as `2/<protocol>` |
| any (admin) | called as `*` |
| the identity key | always (no name; the kernel answers it in the context: `context().self.identity`) |
| `privileged` | never |

- The request's protocol must be the name's; otherwise a plain refusal. The other party (the counterparty) is not
  part of the name: one `2/certificate field encryption` serves every registrant.
- `<protocol>` is written as the derivation reads it (BRC-43, bsvz `brc43`: trimmed, lower case). A protocol BRC-43
  refuses (under 5 characters, a character outside `[a-z0-9 ]`, a double space, the ` protocol` suffix) is no
  protocol: the request is refused before anything is launched, at every level and under `*`.
- No name: level 0 and the identity key only. Only the kernel-written name (`c.as`) counts; nothing in the
  argument widens it.
- A step (a launched thread, a request's handler, an `on` handler) never reaches the call (the SDK runs a
  program's calls only on a call); a call from a check or a read launches nothing (the kernel refuses `sign`
  there, and its refusal is the answer's error).
- No prompting: served or refused.

## Calling it

`fn sign` (`fn (c: *sk.Call, arg: sk.Value)`), argument dag-cbor `{frame: bytes}` — a BRC-100 request frame for a key operation: 8 getPublicKey, 11
encrypt, 12 decrypt, 13 createHmac, 15 createSignature (the kernel serves no other: 14 and 16 are the program's
own verdicts). Answer `{thread: cid}` (the signing thread, launched for the calling step) or `{error: text}`
(refused by this app, or by the kernel's `sign`).

The frame is decoded strictly and handed to `sign` re-encoded from what was checked (the protocol as the
derivation reads it), so the host derives exactly the key the rule allowed.

Programs use the SDK's `signer` module (skein-sdk `lib/signer.zig`):

- `signer.launch(s, frame)` (`s` the context the call is made from, a `*sk.Step` or a `*sk.Call`) — computes
  the name from the frame and calls `signer.sign` (`signer.REF`), answering the signing thread's `sk.ThreadId`;
  `signer.launchAs(s, name, frame)`, `signer.launchAny(s, frame)` (under `*`). The step ends
  `s.wait(&.{thread}, method)`; the method runs on a `continuation` whose outcome `signer.outcome` reads (the
  BRC-100 result frame, or the failure's message);
- `signer.nameFor`, `signer.level1`, `signer.level2`.

A caller's manifest declares the names (`"calls": {"signer": ["1/amm pool", "2/certificate signature"]}` or
`"*"`); root approves them at install.

## Build

    zig build test   the rule, the names, every call (natively, the kernel's `sign` mocked)
    zig build bin    bin/signer.wasm

## End to end

`test/e2e.ts` runs this app on a real kernel (shruggr/skein branch `call-permissions`): copy it into a skein
checkout's `kernel-zig/equiv/` and run it with `SIGNER_APP=<this repo>` (`SKEIN_EQUIV_STORE=rocksdb|wasm` for the
other stores). An installed instance and an image instance, a probe app approved for `1/amm pool` and
`2/skein instance/self`: the approved names sign, an unapproved name is refused by the kernel, a request that is
not its name's is refused by this app, the probe's own raw signer use is refused, both stores replay exactly.

On the `next` branch (skein next) this script is NOT ported: it drives the old host (a probe app on a box row,
messages sent with `RawBox`, `skein install`), which skein next removed. It is kept as it was at v0.1.1.
