import assert from "node:assert/strict";
import { Client } from "../dist/index.js";

const client = new Client({
  allowHttp: true,
  contractId: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
  networkPassphrase: "Standalone Network ; February 2017",
  rpcUrl: "http://127.0.0.1:8000",
});
assert.deepEqual(Object.keys(client.fromJSON).sort(), ["accept_admin","cancel_admin_transfer","commit_attestor_metadata","get_attestor","get_attestor_metadata","get_evidence","get_pending_admin","initialize","is_active","is_paused","maintain_attestor","maintain_evidence","maintain_supersession_chain","propose_admin","publish_evidence","register_attestor","revoke_evidence","schema_version","set_attestor_enabled","set_paused","supersede_evidence","upgrade"]);
