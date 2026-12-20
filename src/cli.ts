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
	prepare,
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
  --format <format>       Bitcoin: bip137 or bip322-simple; Polkadot family: ed25519

  How to sign (one of):
  --key-file <path>       A file holding the private key (hex, base58 or a JSON byte array)
  --key-env <NAME>        An environment variable holding the private key
  --signer-cmd <cmd>      A command that signs: it gets the payload as hex on stdin and
                          ADDRESSPROOFS_KEY_TYPE (and _CHAIN, _ADDRESS, _FORMAT,
                          _PAYLOAD_IS_DIGEST), and prints the plain signature as hex
  --dry-run               Only show the statement and what would be signed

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
			"key-file": { type: "string" },
			"key-env": { type: "string" },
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
	const ways = [values["key-file"], values["key-env"], values["signer-cmd"]].filter(Boolean);
	if (!values["dry-run"] && ways.length !== 1) {
		console.error("Give exactly one of --key-file, --key-env or --signer-cmd (or --dry-run).");
		return 2;
	}
	const stateInit = values["state-init-file"]
		? readFileSync(values["state-init-file"], "utf8").trim()
		: values["state-init"];
	const prepared = await prepare({
		link: values.link,
		chain: values.chain,
		address: values.address,
		...(values["public-key"] ? { publicKey: values["public-key"] } : {}),
		...(stateInit ? { stateInit } : {}),
		...(values.format ? { format: values.format } : {}),
	});
	const req = signRequest(prepared);
	console.error(`Statement:\n  ${prepared.statement}\n`);
	console.error(`Sign (${req.keyType}, ${req.payloadIsDigest ? "a 32-byte digest" : "these bytes"}):\n  ${req.payloadHex}\n`);
	if (values["dry-run"]) {
		console.error(`Format ${prepared.signature_format}. Expires ${prepared.expires_at}.`);
		return 0;
	}
	let signer: Signer;
	if (values["signer-cmd"]) signer = commandSigner(values["signer-cmd"]);
	else {
		const key = values["key-file"]
			? readFileSync(values["key-file"], "utf8")
			: process.env[values["key-env"] as string];
		if (!key) {
			console.error(`The environment variable ${values["key-env"]} is empty.`);
			return 2;
		}
		signer = privateKeySigner(key);
	}
	const result = await complete(values.link, prepared, await signer(req));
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
