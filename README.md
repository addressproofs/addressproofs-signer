# @addressproofs/signer

Prove a crypto address to [AddressProofs](https://addressproofs.com) from a
server, an HSM or a custody platform, without the signing page.

An exchange that verifies self-hosted addresses with AddressProofs sends you a
verification link. When the address's key is held by a system rather than a
wallet app, this library completes that verification:

1. **prepare**: AddressProofs builds the statement and says exactly what to sign;
2. **sign**: your signing function (or a raw key, for tests) signs it;
3. **submit**: the signature goes back, and AddressProofs checks it.

Keys never leave your system: the library only sees signatures. It talks only to
the AddressProofs host in the link, and its dependencies are the audited
[noble](https://paulmillr.com/noble/) and [scure](https://github.com/paulmillr/scure-base)
libraries.

Chains: **Bitcoin** (BIP-137, or BIP-322 with your own signer), **Ethereum and
EVM networks** (EIP-191), **Solana** (Ed25519) and **Tron** (TIP-191).
Protocol docs: <https://addressproofs.com/docs/server-signing>.

## Library

Node 20 or later.

```ts
import { prove } from "@addressproofs/signer";

const result = await prove({
  link,                      // the verification's url, as the exchange shared it
  chain: "ethereum",         // bitcoin, ethereum (or evm), solana, tron
  address: "0x5aAe…",
  sign: async (req) => {
    // req.message is the exact text to sign, req.scheme says how,
    // req.encoding is how to return the signature.
    // Show req.statement to whoever approves the signature.
    return myHsm.signEip191(req.message);
  },
});
// { status: "verified", verificationId: "ver_…" }
```

With a key you hold in software (tests, scripts):

```ts
import { privateKeySigner, prove } from "@addressproofs/signer";

await prove({ link, chain: "solana", address, sign: privateKeySigner(process.env.SOLANA_KEY) });
```

`privateKeySigner` takes hex, base58 or a JSON byte array (as `solana-keygen`
writes it), and refuses to sign for an address the key doesn't control. It does
BIP-137 for Bitcoin (P2PKH, P2SH-P2WPKH and native SegWit); Taproot needs BIP-322
from your own signer.

`prepare()`, `signRequest()` and `submit()` are exported for flows with an
approval step between preparing and signing: submit before `expires_at`, or
prepare again.

## Command line

```sh
npx @addressproofs/signer --help

# A key in an environment variable or a file (never on the command line):
addressproofs-sign --link "<url>" --chain ethereum --address 0x5aAe… --key-env ETH_KEY
addressproofs-sign --link "<url>" --chain solana --address 7xKX… --key-file ./id.json

# Your own signing tool: it gets the message on stdin (UTF-8, no newline) and
# ADDRESSPROOFS_CHAIN, _ADDRESS, _FORMAT, _SCHEME and _ENCODING, and prints the
# signature on stdout.
addressproofs-sign --link "<url>" --chain bitcoin --address bc1q… --signer-cmd "my-hsm sign --key ops-1"

# Only show what would be signed:
addressproofs-sign --link "<url>" --chain tron --address T… --dry-run
```

The exit code is 0 for verified (or needs review), 1 for failed or an error.

## Good to know

- The link's secret (`k`) lets whoever holds it submit a proof for that one
  verification. Treat it like the link.
- A malformed request changes nothing. A proof that is checked and doesn't
  verify fails the verification; the exchange then creates a new one.
- This proves control of a key. Whether an address held this way counts as
  self-hosted under a policy is for the exchange's compliance team.

## Develop

```sh
npm install && npm run build && npm test
```

## Licence

Apache-2.0.
