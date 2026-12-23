import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { verifyXdrRoundTrip } from "./xdr-roundtrip-core.mjs";

const stellar = (args, input) => execFileSync("stellar", ["xdr", ...args, "--quiet", "--type", "ScSpecEntry"], {
  encoding: "utf8", input, stdio: ["pipe", "pipe", "pipe"],
});
const codec = {
  decode: (line) => JSON.parse(stellar(["decode", "--input", "single-base64", "--output", "json"], line)),
  encode: (entry) => stellar(["encode", "--output", "single-base64"], JSON.stringify(entry)).trim(),
};

stellar(["encode", "--output", "single-base64"], JSON.stringify({ udt_union_v0: { doc: "", lib: "", name: "Probe", cases: [] } }));
const contracts = await verifyXdrRoundTrip(resolve(process.argv[2] ?? "artifacts/specs"), codec);
process.stdout.write(`XDR round trip verified for ${contracts.join(", ")}\n`);
