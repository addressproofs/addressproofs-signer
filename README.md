# @addressproofs/signer

Prove a crypto address to [AddressProofs](https://addressproofs.com) from a
server, an HSM or a custody platform, without the signing page.

An exchange that verifies self-hosted addresses with AddressProofs sends you a
verification link. When the address's key is held by a system rather than a
wallet app, this library completes that verification:

1. **prepare**: AddressProofs builds the statement and the exact payload to sign;
2. **sign**: your signing function (or a key in software) signs the payload;
3. **complete**: the plain signature goes back; AddressProofs wraps it into the
   chain's proof format and checks it.

There is no chain logic in this library: AddressProofs prepares everything,
your side only signs bytes, and keys never leave your system. It talks only to
the AddressProofs host in the link. Dependencies: the audited
[noble](https://paulmillr.com/noble/) and [scure](https://github.com/paulmillr)
libraries.

**Chains:** the Bitcoin family (Bitcoin, Litecoin, Dogecoin, Dash, Bitcoin
Cash, Zcash transparent, Monacoin; Taproot too), every EVM network, Solana,
Tron, XRP, Stellar, Lightning, Cosmos chains, Cardano, Polkadot, Kusama,
Bittensor, Sui, IOTA, Aptos, NEAR, Tezos, Algorand, Hedera, MultiversX, Stacks,
Kaspa, Casper, Zilliqa, VeChain, TON and Monero. The chain ids, the key type
each uses and what else to send: <https://addressproofs.com/docs/server-signing>.

## Library

Node 20 or later.

```ts
import { prove } from "@addressproofs/signer";

const result = await prove({
  link,                       // the verification's url, as the exchange shared it
  chain: "cosmos-hub",        // bitcoin, ethereum (or any EVM chain id), solana, polkadot, ton…
  address: "cosmos1…",
  publicKey: "02a1…",         // where the address is a hash of the key (see the docs)
  sign: async (req) => {
    // req.keyType: secp256k1, ed25519, sr25519, bip340, bip340-taproot, …
    // req.payload: the exact bytes (a 32-byte digest for secp256k1: sign it as is).
    // Return the plain signature, hex or bytes (secp256k1: r‖s or r‖s‖v).
    // Show req.statement to whoever approves the signature.
    return myHsm.signDigest("ops-1", req.payload);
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
writes it) and signs every key type: secp256k1, Ed25519 (32-byte seed or 64-byte
secret), sr25519 (seed or 64-byte secret), BIP-340 (Taproot tweaked for you),
Zilliqa Schnorr and Monero (the spend secret key). Cardano and other BIP32-Ed25519
extended keys need your own signer.

**Use the address's own key.** The library has no chain logic, so it can't
check that a key controls an address; AddressProofs does, and a signature by
another key fails the verification, as a wrong wallet would on the signing
page. Check with a dry run first.

`prepare()`, `signRequest()` and `complete()` are exported for flows with an
approval step between preparing and signing: complete before `expires_at`, or
prepare again.

### Multisig and Safe

Several keys sign the same payload; pass them as `signers`, in any order:

```ts
// Bitcoin-family multisig (P2WSH, P2SH-P2WSH, P2SH): give the script.
await prove({ link, chain: "bitcoin", address: "bc1q…", script: "5221…53ae", signers: [coSignerA, coSignerB] });

// Safe (v1.3 and later), on the network the verification was created for.
await prove({ link, chain: "ethereum", address: safeAddress, format: "safe", signers: [ownerA, ownerB] });
```

Any other contract wallet: `format: "erc1271"`, and `sign` returns the
signature the wallet accepts in `isValidSignature(payload, signature)`.

### Test payments

For an address that can't sign, when the exchange has test payments on:

```ts
import { completePayment, preparePayment } from "@addressproofs/signer";

const p = await preparePayment({ link, chain: "bitcoin", address });
// Send exactly p.payment.amount to p.payment.to (with p.payment.memo, if any), from `address`.
await completePayment(link, p, txid); // { status: "awaiting_payment" }: AddressProofs watches the chain
```

## Command line

```sh
npx @addressproofs/signer --help

# A key in an environment variable or a file (never on the command line):
addressproofs-sign --link "<url>" --chain ethereum --address 0x5aAe… --key-env ETH_KEY
addressproofs-sign --link "<url>" --chain solana --address 7xKX… --key-file ./id.json
addressproofs-sign --link "<url>" --chain cosmos-hub --address cosmos1… --public-key 02a1… --key-env ATOM_KEY

# Your own signing tool: it gets the payload as hex on stdin and
# ADDRESSPROOFS_KEY_TYPE (and _CHAIN, _ADDRESS, _FORMAT, _PAYLOAD_IS_DIGEST),
# and prints the plain signature as hex.
addressproofs-sign --link "<url>" --chain bitcoin --address bc1q… --signer-cmd "my-hsm sign --key ops-1"

# Multisig co-signers or Safe owners: repeat the key.
addressproofs-sign --link "<url>" --chain bitcoin --address bc1q… --script 5221…53ae --key-env KEY_A --key-env KEY_B

# A test payment: first the details, then, after paying, the transaction id.
addressproofs-sign --link "<url>" --chain bitcoin --address bc1q… --test-payment
addressproofs-sign --link "<url>" --chain bitcoin --address bc1q… --test-payment --txid <id>

# Only show the statement and what would be signed:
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

## What the signer trusts

This library has no chain logic by design. It does not rebuild the payload
itself: the service at the link's host builds the statement and decides which
bytes your key signs. If that service is wrong or hostile, you would sign what
it says. So:

- Links are accepted only on `verify.addressproofs.com`, on localhost, or on
  hosts you list yourself. Anything else is refused before a request is made.
  If your exchange has its own signing domain, allow it:
  - Library: `allowedHosts: ["sign.exchange.example"]` on `prove`, `prepare`,
    `complete`, `preparePayment` and `completePayment`; `parseLink(link, allowedHosts)`.
  - CLI: `--allow-host sign.exchange.example` (repeatable), or
    `ADDRESSPROOFS_ALLOWED_HOSTS=sign.exchange.example,other.example`.
  Hostnames are matched exactly, ignoring case.
- Redirects are refused, and every request goes only to the link's host.
- Before your signing function runs, the answer is checked: the verification id
  is the link's, the chain and address are the ones you asked for, the key type
  is known, the payload is hex (exactly 32 bytes when it is a digest), there is
  a statement, and the completion url is on the link's host. Otherwise an
  `AddressProofsError` is thrown and nothing is signed.

These checks do not prove the payload matches the statement. For an HSM or
custody platform, show `req.statement` to an approver, or restrict the key to
signing messages where the platform allows it, so that it cannot sign a
transaction digest. Do not let an unattended key sign whatever arrives.

Upgrading from 0.3: links on any host other than the above now need
`allowedHosts` or `--allow-host`.

## Develop

```sh
npm install && npm run build && npm test
```

## Licence

Apache-2.0.
