#!/usr/bin/env node
// addressproofs-sign: prove an address from a terminal or a script.
//
//   addressproofs-sign --link "<url>" --chain ethereum --address 0x… --key-env ETH_KEY
//   addressproofs-sign --link "<url>" --chain cosmos-hub --address cosmos1… --public-key 02… --signer-cmd "my-hsm sign"
//   addressproofs-sign --link "<url>" --chain solana --address … --dry-run
//
// The key never goes on the command line (it would land in shell history):
// use --key-file, --key-env, or --signer-cmd for keys you don't hold in software.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import {
	AddressProofsError,
	complete,
	completePayment,
	prepare,
	preparePayment,
	privateKeySigner,
	type SignRequest,
	type Signer,
	signRequest,
	VERSION,
} from "./index.js";

const HELP = `addressproofs-sign ${VERSION}: prove a crypto address to AddressProofs.

  --link <url>            The verification's url, as the exchange shared it
  --chain <chain>         A chain id: bitcoin, ethereum (or any EVM chain id), solana,
                          tron, xrp, cosmos-hub, cardano, polkadot, ton, monero…
  --address <address>     The address to prove
  --public-key <hex>      Where the address is a hash of the key (XRP, Cosmos, Cardano,
                          Sui, Aptos, Tezos, Hedera, Zilliqa, named NEAR accounts)
  --state-init <base64>   TON: the wallet's StateInit (or --state-init-file <path>)
  --format <format>       Bitcoin: bip137 or bip322-simple; Polkadot family: ed25519;
                          EVM contract wallets: safe or erc1271
  --script <hex>          Bitcoin-family multisig: the witness (or P2SH redeem) script
  --allow-host <host>     Also accept links on this hostname (your exchange's own signing
                          domain); repeatable. Default: verify.addressproofs.com and
                          localhost only. Also ADDRESSPROOFS_ALLOWED_HOSTS (comma-separated)

  How to sign (one of):
  --key-file <path>       A file holding the private key (hex, base58 or a JSON byte array);
                          repeat it for multisig co-signers or Safe owners
  --key-env <NAME>        An environment variable holding the private key (repeatable)
  --signer-cmd <cmd>      A command that signs: it gets the payload as hex on stdin and
                          ADDRESSPROOFS_KEY_TYPE (and _CHAIN, _ADDRESS, _FORMAT,
                          _PAYLOAD_IS_DIGEST), and prints the plain signature as hex
  --dry-run               Only show the statement and what would be signed

  Test payment instead of a signature:
  --test-payment          Show the deposit address and exact amount to send
  --test-payment --txid <id>   After paying: report the transaction

A signature by another key than the address's fails the verification: check
with --dry-run first. Docs: https://addressproofs.com/docs/server-signing`;

function commandSigner(command: string): Signer {
	return (req: SignRequest) =>
		new Promise((resolve, reject) => {
			const child = spawn(command, {
				shell: true,
				stdio: ["pipe", "pipe", "inherit"],
				env: {
					...process.env,
					ADDRESSPROOFS_KEY_TYPE: req.keyType,
					ADDRESSPROOFS_CHAIN: req.chain,
					ADDRESSPROOFS_ADDRESS: req.address,
					ADDRESSPROOFS_FORMAT: req.format,
					ADDRESSPROOFS_PAYLOAD_IS_DIGEST: String(req.payloadIsDigest),
				},
			});
			let out = "";
			child.stdout.on("data", (d) => {
				out += d;
			});
			child.on("error", reject);
			child.on("close", (code) =>
				code === 0 && out.trim()
					? resolve(out.trim())
					: reject(new Error(`The signer command exited with ${code} and printed no signature.`)),
			);
			child.stdin.end(req.payloadHex);
		});
}

async function main(): Promise<number> {
	const { values } = parseArgs({
		options: {
			link: { type: "string" },
			chain: { type: "string" },
			address: { type: "string" },
			"public-key": { type: "string" },
			"state-init": { type: "string" },
			"state-init-file": { type: "string" },
			format: { type: "string" },
			script: { type: "string" },
			"allow-host": { type: "string", multiple: true },
			"key-file": { type: "string", multiple: true },
			"key-env": { type: "string", multiple: true },
			"test-payment": { type: "boolean" },
			txid: { type: "string" },
			"signer-cmd": { type: "string" },
			"dry-run": { type: "boolean" },
			help: { type: "boolean", short: "h" },
			version: { type: "boolean" },
		},
	});
	if (values.version) {
		console.log(VERSION);
		return 0;
	}
	if (values.help || !values.link || !values.chain || !values.address) {
		console.log(HELP);
		return values.help ? 0 : 2;
	}
	const allowedHosts = [
		...(process.env.ADDRESSPROOFS_ALLOWED_HOSTS ?? "").split(","),
		...(values["allow-host"] ?? []),
	]
		.map((h) => h.trim())
		.filter(Boolean);
	if (values["test-payment"]) {
		const options = { link: values.link, chain: values.chain, address: values.address, allowedHosts };
		const prepared = await preparePayment(options);
		if (!values.txid) {
			const p = prepared.payment;
			console.log(
				`Send exactly ${p.amount} on ${values.chain}${p.chain_id ? ` (chain id ${p.chain_id})` : ""} from ${values.address}\nto ${p.to}${p.memo ? `\nwith the memo ${p.memo}` : ""}\nin one transaction. Then run this again with --txid <transaction id>.`,
			);
			return 0;
		}
		const result = await completePayment(values.link, prepared, values.txid, { allowedHosts });
		console.log(JSON.stringify(result));
		return result.status === "failed" ? 1 : 0;
	}
	const ways = [values["key-file"]?.length, values["key-env"]?.length, values["signer-cmd"]].filter(Boolean);
	if (!values["dry-run"] && ways.length !== 1) {
		console.error("Give one way to sign: --key-file, --key-env or --signer-cmd (or --dry-run).");
		return 2;
	}
	const stateInit = values["state-init-file"]
		? readFileSync(values["state-init-file"], "utf8").trim()
		: values["state-init"];
	const prepared = await prepare({
		link: values.link,
		chain: values.chain,
		address: values.address,
		allowedHosts,
		...(values["public-key"] ? { publicKey: values["public-key"] } : {}),
		...(stateInit ? { stateInit } : {}),
		...(values.format ? { format: values.format } : {}),
		...(values.script ? { script: values.script } : {}),
	});
	const req = signRequest(prepared);
	console.error(`Statement:\n  ${prepared.statement}\n`);
	console.error(`Sign (${req.keyType}, ${req.payloadIsDigest ? "a 32-byte digest" : "these bytes"}):\n  ${req.payloadHex}\n`);
	if (values["dry-run"]) {
		console.error(`Format ${prepared.signature_format}. Expires ${prepared.expires_at}.`);
		return 0;
	}
	let signers: Signer[];
	if (values["signer-cmd"]) signers = [commandSigner(values["signer-cmd"])];
	else {
		const keys = values["key-file"]
			? values["key-file"].map((f) => readFileSync(f, "utf8"))
			: (values["key-env"] ?? []).map((name) => {
					const key = process.env[name];
					if (!key) throw new Error(`The environment variable ${name} is empty.`);
					return key;
				});
		signers = keys.map((k) => privateKeySigner(k));
	}
	if (prepared.signers) console.error(`Signers: ${prepared.signers.note}\n`);
	const sigs = await Promise.all(signers.map((s) => s(req)));
	// Several signers, or a format that takes a list (multisig, Safe): send a list.
	const many = sigs.length > 1 || Array.isArray(prepared.complete.body.signatures);
	const result = await complete(values.link, prepared, many ? sigs : sigs[0], { allowedHosts });
	console.log(JSON.stringify(result));
	return result.status === "failed" ? 1 : 0;
}

main().then(
	(code) => process.exit(code),
	(e: unknown) => {
		console.error(e instanceof AddressProofsError || e instanceof Error ? e.message : String(e));
		process.exit(1);
	},
);
