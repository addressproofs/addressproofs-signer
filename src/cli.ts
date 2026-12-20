#!/usr/bin/env node
// addressproofs-sign: prove an address from a terminal or a script.
//
//   addressproofs-sign --link "<url>" --chain ethereum --address 0x… --key-env ETH_KEY
//   addressproofs-sign --link "<url>" --chain bitcoin --address bc1q… --signer-cmd "my-hsm sign"
//   addressproofs-sign --link "<url>" --chain solana --address … --dry-run
//
// The key never goes on the command line (it would land in shell history):
// use --key-file, --key-env, or --signer-cmd for keys you don't hold in software.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import {
	AddressProofsError,
	type Chain,
	prepare,
	privateKeySigner,
	type SignRequest,
	type Signer,
	signRequest,
	submit,
} from "./index.js";

const HELP = `addressproofs-sign: prove a crypto address to AddressProofs.

  --link <url>          The verification's url, as the exchange shared it
  --chain <chain>       bitcoin, ethereum (or evm), solana or tron
  --address <address>   The address to prove
  --format <format>     Bitcoin only: bip137 (default) or bip322-simple

  How to sign (one of):
  --key-file <path>     A file holding the private key (hex, base58 or a JSON byte array)
  --key-env <NAME>      An environment variable holding the private key
  --signer-cmd <cmd>    A command that signs: it gets the message on stdin (UTF-8,
                        no newline) and ADDRESSPROOFS_* variables, and prints the
                        signature on stdout
  --dry-run             Only show what would be signed

Docs: https://addressproofs.com/docs/server-signing`;

/** Run the user's signing command with the message on stdin. */
function commandSigner(command: string): Signer {
	return (req: SignRequest) =>
		new Promise((resolve, reject) => {
			const child = spawn(command, {
				shell: true,
				stdio: ["pipe", "pipe", "inherit"],
				env: {
					...process.env,
					ADDRESSPROOFS_CHAIN: req.chain,
					ADDRESSPROOFS_ADDRESS: req.address,
					ADDRESSPROOFS_FORMAT: req.format,
					ADDRESSPROOFS_SCHEME: req.scheme,
					ADDRESSPROOFS_ENCODING: req.encoding,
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
			child.stdin.end(req.message);
		});
}

async function main(): Promise<number> {
	const { values } = parseArgs({
		options: {
			link: { type: "string" },
			chain: { type: "string" },
			address: { type: "string" },
			format: { type: "string" },
			"key-file": { type: "string" },
			"key-env": { type: "string" },
			"signer-cmd": { type: "string" },
			"dry-run": { type: "boolean" },
			help: { type: "boolean", short: "h" },
		},
	});
	if (values.help || !values.link || !values.chain || !values.address) {
		console.log(HELP);
		return values.help ? 0 : 2;
	}
	const ways = [values["key-file"], values["key-env"], values["signer-cmd"]].filter(Boolean);
	if (!values["dry-run"] && ways.length !== 1) {
		console.error("Give exactly one of --key-file, --key-env or --signer-cmd (or --dry-run).");
		return 2;
	}
	const options = {
		link: values.link,
		chain: values.chain as Chain,
		address: values.address,
		...(values.format ? { format: values.format as "bip137" | "bip322-simple" } : {}),
	};
	const prepared = await prepare(options);
	const req = signRequest(prepared);
	console.error(`Statement:\n  ${prepared.statement}\n`);
	console.error(`Sign (${req.scheme}):\n  ${req.message}\n`);
	if (values["dry-run"]) {
		console.error(`Signature encoding: ${req.encoding}. Expires ${prepared.expires_at}.`);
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
	const signature = await signer(req);
	const result = await submit(options.link, prepared, signature);
	console.log(JSON.stringify(result));
	return result.status === "verified" ? 0 : result.status === "failed" ? 1 : 0;
}

main().then(
	(code) => process.exit(code),
	(e: unknown) => {
		console.error(e instanceof AddressProofsError || e instanceof Error ? e.message : String(e));
		process.exit(1);
	},
);
