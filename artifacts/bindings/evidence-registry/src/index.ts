import { Buffer } from "buffer";
import { Address } from "@stellar/stellar-sdk";
import {
  AssembledTransaction,
  Client as ContractClient,
  ClientOptions as ContractClientOptions,
  MethodOptions,
  Result,
  Spec as ContractSpec,
} from "@stellar/stellar-sdk/contract";
import type {
  u32,
  i32,
  u64,
  i64,
  u128,
  i128,
  u256,
  i256,
  Option,
  Timepoint,
  Duration,
} from "@stellar/stellar-sdk/contract";
export * from "@stellar/stellar-sdk";
export * as contract from "@stellar/stellar-sdk/contract";
export * as rpc from "@stellar/stellar-sdk/rpc";

if (typeof window !== "undefined") {
  //@ts-ignore Buffer exists
  window.Buffer = window.Buffer || Buffer;
}















export type NetworkKind = {tag: "Testnet", values: void} | {tag: "Futurenet", values: void} | {tag: "Pubnet", values: void} | {tag: "Standalone", values: void};

export const ContractError = {
  1: {message:"AlreadyInitialized"},
  2: {message:"NotInitialized"},
  3: {message:"Unauthorized"},
  4: {message:"Paused"},
  5: {message:"InvalidHash"},
  6: {message:"InvalidCounts"},
  7: {message:"InvalidScore"},
  8: {message:"AttestorNotRegistered"},
  9: {message:"AttestorDisabled"},
  10: {message:"EvidenceAlreadyExists"},
  11: {message:"EvidenceNotFound"},
  12: {message:"EvidenceNotActive"},
  13: {message:"InvalidSupersession"},
  14: {message:"AdminProposalMissing"},
  15: {message:"UpgradeNotAllowed"},
  16: {message:"AdminProposalExpired"},
  17: {message:"InvalidMetadataVersion"},
  18: {message:"StaleMetadataVersion"}
}


export interface EvidenceInput {
  artifact_root: Buffer;
  failed: u32;
  network: NetworkKind;
  passed: u32;
  protocol_bitmap: u64;
  publisher: string;
  report_hash: Buffer;
  score_bps: u32;
  skipped: u32;
  specs_hash: Buffer;
  suite_hash: Buffer;
  target_hash: Buffer;
  warnings: u32;
}

export type InstanceKeyV1 = {tag: "Admin", values: void} | {tag: "PendingAdmin", values: void} | {tag: "PendingAdminDeadline", values: void} | {tag: "Paused", values: void} | {tag: "SchemaVersion", values: void} | {tag: "CurrentWasmHash", values: void};


export interface AttestorRecord {
  attestor: string;
  enabled: boolean;
  metadata_hash: Buffer;
  registered_ledger: u32;
  updated_ledger: u32;
}


export interface EvidenceRecord {
  artifact_root: Buffer;
  created_ledger: u32;
  failed: u32;
  id: Buffer;
  network: NetworkKind;
  passed: u32;
  protocol_bitmap: u64;
  publisher: string;
  report_hash: Buffer;
  score_bps: u32;
  skipped: u32;
  specs_hash: Buffer;
  status: EvidenceStatus;
  suite_hash: Buffer;
  supersedes: Option<Buffer>;
  target_hash: Buffer;
  warnings: u32;
}

export type EvidenceStatus = {tag: "Active", values: void} | {tag: "Superseded", values: void} | {tag: "Revoked", values: void};


export interface PolicyConfigV2 {
  /**
 * Optional SHA-256 digest over the canonical XDR of the complete authorized Context.
 */
expected_context_digest: Option<Buffer>;
  max_uses: u32;
  required_contract: Option<string>;
  required_function: Option<string>;
  version: u32;
}

export type PersistentKeyV1 = {tag: "Attestor", values: readonly [string]} | {tag: "Evidence", values: readonly [Buffer]} | {tag: "ActiveReport", values: readonly [string, Buffer, NetworkKind]} | {tag: "SupersededBy", values: readonly [Buffer]} | {tag: "AttestorMetadata", values: readonly [string]};


/**
 * Versioned commitment to an attestor's reviewed off-chain metadata.
 */
export interface AttestorMetadataRecord {
  commitment: Buffer;
  committed_ledger: u32;
  version: u32;
}

export interface Client {
  /**
   * Construct and simulate a upgrade transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  upgrade: ({new_wasm_hash}: {new_wasm_hash: Buffer}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a is_active transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  is_active: ({id}: {id: Buffer}, options?: MethodOptions) => Promise<AssembledTransaction<boolean>>

  /**
   * Construct and simulate a is_paused transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  is_paused: (options?: MethodOptions) => Promise<AssembledTransaction<Result<boolean>>>

  /**
   * Construct and simulate a initialize transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  initialize: ({admin, schema_version}: {admin: string, schema_version: u32}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a set_paused transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  set_paused: ({paused}: {paused: boolean}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a accept_admin transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  accept_admin: (options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a get_attestor transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  get_attestor: ({attestor}: {attestor: string}, options?: MethodOptions) => Promise<AssembledTransaction<Option<AttestorRecord>>>

  /**
   * Construct and simulate a get_evidence transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  get_evidence: ({id}: {id: Buffer}, options?: MethodOptions) => Promise<AssembledTransaction<Option<EvidenceRecord>>>

  /**
   * Construct and simulate a propose_admin transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  propose_admin: ({new_admin}: {new_admin: string}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a schema_version transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  schema_version: (options?: MethodOptions) => Promise<AssembledTransaction<Result<u32>>>

  /**
   * Construct and simulate a revoke_evidence transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  revoke_evidence: ({id, reason_hash, revoker}: {id: Buffer, reason_hash: Buffer, revoker: string}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a publish_evidence transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  publish_evidence: ({input}: {input: EvidenceInput}, options?: MethodOptions) => Promise<AssembledTransaction<Result<Buffer>>>

  /**
   * Construct and simulate a get_pending_admin transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  get_pending_admin: (options?: MethodOptions) => Promise<AssembledTransaction<Option<string>>>

  /**
   * Construct and simulate a maintain_attestor transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  maintain_attestor: ({attestor}: {attestor: string}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a maintain_evidence transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  maintain_evidence: ({id}: {id: Buffer}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a register_attestor transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  register_attestor: ({attestor, metadata_hash}: {attestor: string, metadata_hash: Buffer}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a supersede_evidence transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  supersede_evidence: ({old_id, replacement, authorizer}: {old_id: Buffer, replacement: EvidenceInput, authorizer: string}, options?: MethodOptions) => Promise<AssembledTransaction<Result<Buffer>>>

  /**
   * Construct and simulate a set_attestor_enabled transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  set_attestor_enabled: ({attestor, enabled}: {attestor: string, enabled: boolean}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a cancel_admin_transfer transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  cancel_admin_transfer: (options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a get_attestor_metadata transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   * Returns the last versioned commitment. It is superseded if it differs from
   * the attestor record's `metadata_hash`, which `register_attestor` can change.
   */
  get_attestor_metadata: ({attestor}: {attestor: string}, options?: MethodOptions) => Promise<AssembledTransaction<Option<AttestorMetadataRecord>>>

  /**
   * Construct and simulate a commit_attestor_metadata transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   * Commits the next version of an attestor's reviewed off-chain metadata.
   * 
   * Versions start at 1 and advance by exactly one. Resubmitting the current
   * version and commitment is a no-op. The attestor record's `metadata_hash`
   * is kept equal to the commitment; its enabled flag is not changed.
   */
  commit_attestor_metadata: ({attestor, version, commitment}: {attestor: string, version: u32, commitment: Buffer}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a maintain_supersession_chain transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  maintain_supersession_chain: ({first_id}: {first_id: Buffer}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

}
export class Client extends ContractClient {
  static async deploy<T = Client>(
    /** Options for initializing a Client as well as for calling a method, with extras specific to deploying. */
    options: MethodOptions &
      Omit<ContractClientOptions, "contractId"> & {
        /** The hash of the Wasm blob, which must already be installed on-chain. */
        wasmHash: Buffer | string;
        /** Salt used to generate the contract's ID. Passed through to {@link Operation.createCustomContract}. Default: random. */
        salt?: Buffer | Uint8Array;
        /** The format used to decode `wasmHash`, if it's provided as a string. */
        format?: "hex" | "base64";
      }
  ): Promise<AssembledTransaction<T>> {
    return ContractClient.deploy(null, options)
  }
  constructor(public readonly options: ContractClientOptions) {
    super(
      new ContractSpec([ "AAAABQAAAAAAAAAAAAAACFVwZ3JhZGVkAAAAAQAAAAh1cGdyYWRlZAAAAAIAAAAAAAAADW9sZF93YXNtX2hhc2gAAAAAAAPuAAAAIAAAAAAAAAAAAAAADW5ld193YXNtX2hhc2gAAAAAAAPuAAAAIAAAAAEAAAAC",
        "AAAABQAAAAAAAAAAAAAAC0F0dGVzdG9yU2V0AAAAAAEAAAAMYXR0ZXN0b3Jfc2V0AAAAAwAAAAAAAAAIYXR0ZXN0b3IAAAATAAAAAQAAAAAAAAAHZW5hYmxlZAAAAAABAAAAAAAAAAAAAAANbWV0YWRhdGFfaGFzaAAAAAAAA+4AAAAgAAAAAAAAAAI=",
        "AAAABQAAAAAAAAAAAAAAC0luaXRpYWxpemVkAAAAAAEAAAALaW5pdGlhbGl6ZWQAAAAAAgAAAAAAAAAFYWRtaW4AAAAAAAATAAAAAQAAAAAAAAAOc2NoZW1hX3ZlcnNpb24AAAAAAAQAAAAAAAAAAg==",
        "AAAABQAAAAAAAAAAAAAADEFkbWluQ2hhbmdlZAAAAAEAAAANYWRtaW5fY2hhbmdlZAAAAAAAAAIAAAAAAAAACW9sZF9hZG1pbgAAAAAAABMAAAABAAAAAAAAAAluZXdfYWRtaW4AAAAAAAATAAAAAQAAAAI=",
        "AAAABQAAAAAAAAAAAAAADFBhdXNlQ2hhbmdlZAAAAAEAAAANcGF1c2VfY2hhbmdlZAAAAAAAAAIAAAAAAAAABWFkbWluAAAAAAAAEwAAAAEAAAAAAAAABnBhdXNlZAAAAAAAAQAAAAAAAAAC",
        "AAAABQAAAAAAAAAAAAAADUFkbWluUHJvcG9zZWQAAAAAAAABAAAADmFkbWluX3Byb3Bvc2VkAAAAAAACAAAAAAAAAA1jdXJyZW50X2FkbWluAAAAAAAAEwAAAAEAAAAAAAAADXBlbmRpbmdfYWRtaW4AAAAAAAATAAAAAQAAAAI=",
        "AAAABQAAAAAAAAAAAAAAD0V2aWRlbmNlUmV2b2tlZAAAAAABAAAAEGV2aWRlbmNlX3Jldm9rZWQAAAADAAAAAAAAAAJpZAAAAAAD7gAAACAAAAABAAAAAAAAAAdyZXZva2VyAAAAABMAAAABAAAAAAAAAAtyZWFzb25faGFzaAAAAAPuAAAAIAAAAAAAAAAC",
        "AAAAAAAAAAAAAAAHdXBncmFkZQAAAAABAAAAAAAAAA1uZXdfd2FzbV9oYXNoAAAAAAAD7gAAACAAAAABAAAD6QAAAAIAAAfQAAAADUNvbnRyYWN0RXJyb3IAAAA=",
        "AAAABQAAAAAAAAAAAAAAEUV2aWRlbmNlUHVibGlzaGVkAAAAAAAAAQAAABJldmlkZW5jZV9wdWJsaXNoZWQAAAAAAAUAAAAAAAAAAmlkAAAAAAPuAAAAIAAAAAEAAAAAAAAACXB1Ymxpc2hlcgAAAAAAABMAAAABAAAAAAAAAAtyZXBvcnRfaGFzaAAAAAPuAAAAIAAAAAAAAAAAAAAAC3RhcmdldF9oYXNoAAAAA+4AAAAgAAAAAAAAAAAAAAAKc3VpdGVfaGFzaAAAAAAD7gAAACAAAAAAAAAAAg==",
        "AAAAAAAAAAAAAAAJaXNfYWN0aXZlAAAAAAAAAQAAAAAAAAACaWQAAAAAA+4AAAAgAAAAAQAAAAE=",
        "AAAAAAAAAAAAAAAJaXNfcGF1c2VkAAAAAAAAAAAAAAEAAAPpAAAAAQAAB9AAAAANQ29udHJhY3RFcnJvcgAAAA==",
        "AAAABQAAAAAAAAAAAAAAEkV2aWRlbmNlU3VwZXJzZWRlZAAAAAAAAQAAABNldmlkZW5jZV9zdXBlcnNlZGVkAAAAAAMAAAAAAAAABm9sZF9pZAAAAAAD7gAAACAAAAABAAAAAAAAAAZuZXdfaWQAAAAAA+4AAAAgAAAAAQAAAAAAAAAKYXV0aG9yaXplcgAAAAAAEwAAAAAAAAAC",
        "AAAAAAAAAAAAAAAKaW5pdGlhbGl6ZQAAAAAAAgAAAAAAAAAFYWRtaW4AAAAAAAATAAAAAAAAAA5zY2hlbWFfdmVyc2lvbgAAAAAABAAAAAEAAAPpAAAAAgAAB9AAAAANQ29udHJhY3RFcnJvcgAAAA==",
        "AAAAAAAAAAAAAAAKc2V0X3BhdXNlZAAAAAAAAQAAAAAAAAAGcGF1c2VkAAAAAAABAAAAAQAAA+kAAAACAAAH0AAAAA1Db250cmFjdEVycm9yAAAA",
        "AAAAAAAAAAAAAAAMYWNjZXB0X2FkbWluAAAAAAAAAAEAAAPpAAAAAgAAB9AAAAANQ29udHJhY3RFcnJvcgAAAA==",
        "AAAAAAAAAAAAAAAMZ2V0X2F0dGVzdG9yAAAAAQAAAAAAAAAIYXR0ZXN0b3IAAAATAAAAAQAAA+gAAAfQAAAADkF0dGVzdG9yUmVjb3JkAAA=",
        "AAAAAAAAAAAAAAAMZ2V0X2V2aWRlbmNlAAAAAQAAAAAAAAACaWQAAAAAA+4AAAAgAAAAAQAAA+gAAAfQAAAADkV2aWRlbmNlUmVjb3JkAAA=",
        "AAAAAAAAAAAAAAANcHJvcG9zZV9hZG1pbgAAAAAAAAEAAAAAAAAACW5ld19hZG1pbgAAAAAAABMAAAABAAAD6QAAAAIAAAfQAAAADUNvbnRyYWN0RXJyb3IAAAA=",
        "AAAABQAAAAAAAAAAAAAAFkFkbWluUHJvcG9zYWxDYW5jZWxsZWQAAAAAAAEAAAAYYWRtaW5fcHJvcG9zYWxfY2FuY2VsbGVkAAAAAgAAAAAAAAANY3VycmVudF9hZG1pbgAAAAAAABMAAAABAAAAAAAAAA9jYW5jZWxsZWRfYWRtaW4AAAAAEwAAAAEAAAAC",
        "AAAAAAAAAAAAAAAOc2NoZW1hX3ZlcnNpb24AAAAAAAAAAAABAAAD6QAAAAQAAAfQAAAADUNvbnRyYWN0RXJyb3IAAAA=",
        "AAAAAAAAAAAAAAAPcmV2b2tlX2V2aWRlbmNlAAAAAAMAAAAAAAAAAmlkAAAAAAPuAAAAIAAAAAAAAAALcmVhc29uX2hhc2gAAAAD7gAAACAAAAAAAAAAB3Jldm9rZXIAAAAAEwAAAAEAAAPpAAAAAgAAB9AAAAANQ29udHJhY3RFcnJvcgAAAA==",
        "AAAAAAAAAAAAAAAQcHVibGlzaF9ldmlkZW5jZQAAAAEAAAAAAAAABWlucHV0AAAAAAAH0AAAAA1FdmlkZW5jZUlucHV0AAAAAAAAAQAAA+kAAAPuAAAAIAAAB9AAAAANQ29udHJhY3RFcnJvcgAAAA==",
        "AAAABQAAAAAAAAAAAAAAGUF0dGVzdG9yTWV0YWRhdGFDb21taXR0ZWQAAAAAAAABAAAAG2F0dGVzdG9yX21ldGFkYXRhX2NvbW1pdHRlZAAAAAADAAAAAAAAAAhhdHRlc3RvcgAAABMAAAABAAAAAAAAAAd2ZXJzaW9uAAAAAAQAAAAAAAAAAAAAAApjb21taXRtZW50AAAAAAPuAAAAIAAAAAAAAAAC",
        "AAAAAAAAAAAAAAARZ2V0X3BlbmRpbmdfYWRtaW4AAAAAAAAAAAAAAQAAA+gAAAAT",
        "AAAAAAAAAAAAAAARbWFpbnRhaW5fYXR0ZXN0b3IAAAAAAAABAAAAAAAAAAhhdHRlc3RvcgAAABMAAAABAAAD6QAAAAIAAAfQAAAADUNvbnRyYWN0RXJyb3IAAAA=",
        "AAAAAAAAAAAAAAARbWFpbnRhaW5fZXZpZGVuY2UAAAAAAAABAAAAAAAAAAJpZAAAAAAD7gAAACAAAAABAAAD6QAAAAIAAAfQAAAADUNvbnRyYWN0RXJyb3IAAAA=",
        "AAAAAAAAAAAAAAARcmVnaXN0ZXJfYXR0ZXN0b3IAAAAAAAACAAAAAAAAAAhhdHRlc3RvcgAAABMAAAAAAAAADW1ldGFkYXRhX2hhc2gAAAAAAAPuAAAAIAAAAAEAAAPpAAAAAgAAB9AAAAANQ29udHJhY3RFcnJvcgAAAA==",
        "AAAAAAAAAAAAAAASc3VwZXJzZWRlX2V2aWRlbmNlAAAAAAADAAAAAAAAAAZvbGRfaWQAAAAAA+4AAAAgAAAAAAAAAAtyZXBsYWNlbWVudAAAAAfQAAAADUV2aWRlbmNlSW5wdXQAAAAAAAAAAAAACmF1dGhvcml6ZXIAAAAAABMAAAABAAAD6QAAA+4AAAAgAAAH0AAAAA1Db250cmFjdEVycm9yAAAA",
        "AAAAAAAAAAAAAAAUc2V0X2F0dGVzdG9yX2VuYWJsZWQAAAACAAAAAAAAAAhhdHRlc3RvcgAAABMAAAAAAAAAB2VuYWJsZWQAAAAAAQAAAAEAAAPpAAAAAgAAB9AAAAANQ29udHJhY3RFcnJvcgAAAA==",
        "AAAAAAAAAAAAAAAVY2FuY2VsX2FkbWluX3RyYW5zZmVyAAAAAAAAAAAAAAEAAAPpAAAAAgAAB9AAAAANQ29udHJhY3RFcnJvcgAAAA==",
        "AAAAAAAAAJdSZXR1cm5zIHRoZSBsYXN0IHZlcnNpb25lZCBjb21taXRtZW50LiBJdCBpcyBzdXBlcnNlZGVkIGlmIGl0IGRpZmZlcnMgZnJvbQp0aGUgYXR0ZXN0b3IgcmVjb3JkJ3MgYG1ldGFkYXRhX2hhc2hgLCB3aGljaCBgcmVnaXN0ZXJfYXR0ZXN0b3JgIGNhbiBjaGFuZ2UuAAAAABVnZXRfYXR0ZXN0b3JfbWV0YWRhdGEAAAAAAAABAAAAAAAAAAhhdHRlc3RvcgAAABMAAAABAAAD6AAAB9AAAAAWQXR0ZXN0b3JNZXRhZGF0YVJlY29yZAAA",
        "AAAAAAAAARtDb21taXRzIHRoZSBuZXh0IHZlcnNpb24gb2YgYW4gYXR0ZXN0b3IncyByZXZpZXdlZCBvZmYtY2hhaW4gbWV0YWRhdGEuCgpWZXJzaW9ucyBzdGFydCBhdCAxIGFuZCBhZHZhbmNlIGJ5IGV4YWN0bHkgb25lLiBSZXN1Ym1pdHRpbmcgdGhlIGN1cnJlbnQKdmVyc2lvbiBhbmQgY29tbWl0bWVudCBpcyBhIG5vLW9wLiBUaGUgYXR0ZXN0b3IgcmVjb3JkJ3MgYG1ldGFkYXRhX2hhc2hgCmlzIGtlcHQgZXF1YWwgdG8gdGhlIGNvbW1pdG1lbnQ7IGl0cyBlbmFibGVkIGZsYWcgaXMgbm90IGNoYW5nZWQuAAAAABhjb21taXRfYXR0ZXN0b3JfbWV0YWRhdGEAAAADAAAAAAAAAAhhdHRlc3RvcgAAABMAAAAAAAAAB3ZlcnNpb24AAAAABAAAAAAAAAAKY29tbWl0bWVudAAAAAAD7gAAACAAAAABAAAD6QAAAAIAAAfQAAAADUNvbnRyYWN0RXJyb3IAAAA=",
        "AAAAAAAAAAAAAAAbbWFpbnRhaW5fc3VwZXJzZXNzaW9uX2NoYWluAAAAAAEAAAAAAAAACGZpcnN0X2lkAAAD7gAAACAAAAABAAAD6QAAAAIAAAfQAAAADUNvbnRyYWN0RXJyb3IAAAA=",
        "AAAAAgAAAAAAAAAAAAAAC05ldHdvcmtLaW5kAAAAAAQAAAAAAAAAAAAAAAdUZXN0bmV0AAAAAAAAAAAAAAAACUZ1dHVyZW5ldAAAAAAAAAAAAAAAAAAABlB1Ym5ldAAAAAAAAAAAAAAAAAAKU3RhbmRhbG9uZQAA",
        "AAAABAAAAAAAAAAAAAAADUNvbnRyYWN0RXJyb3IAAAAAAAASAAAAAAAAABJBbHJlYWR5SW5pdGlhbGl6ZWQAAAAAAAEAAAAAAAAADk5vdEluaXRpYWxpemVkAAAAAAACAAAAAAAAAAxVbmF1dGhvcml6ZWQAAAADAAAAAAAAAAZQYXVzZWQAAAAAAAQAAAAAAAAAC0ludmFsaWRIYXNoAAAAAAUAAAAAAAAADUludmFsaWRDb3VudHMAAAAAAAAGAAAAAAAAAAxJbnZhbGlkU2NvcmUAAAAHAAAAAAAAABVBdHRlc3Rvck5vdFJlZ2lzdGVyZWQAAAAAAAAIAAAAAAAAABBBdHRlc3RvckRpc2FibGVkAAAACQAAAAAAAAAVRXZpZGVuY2VBbHJlYWR5RXhpc3RzAAAAAAAACgAAAAAAAAAQRXZpZGVuY2VOb3RGb3VuZAAAAAsAAAAAAAAAEUV2aWRlbmNlTm90QWN0aXZlAAAAAAAADAAAAAAAAAATSW52YWxpZFN1cGVyc2Vzc2lvbgAAAAANAAAAAAAAABRBZG1pblByb3Bvc2FsTWlzc2luZwAAAA4AAAAAAAAAEVVwZ3JhZGVOb3RBbGxvd2VkAAAAAAAADwAAAAAAAAAUQWRtaW5Qcm9wb3NhbEV4cGlyZWQAAAAQAAAAAAAAABZJbnZhbGlkTWV0YWRhdGFWZXJzaW9uAAAAAAARAAAAAAAAABRTdGFsZU1ldGFkYXRhVmVyc2lvbgAAABI=",
        "AAAAAQAAAAAAAAAAAAAADUV2aWRlbmNlSW5wdXQAAAAAAAANAAAAAAAAAA1hcnRpZmFjdF9yb290AAAAAAAD7gAAACAAAAAAAAAABmZhaWxlZAAAAAAABAAAAAAAAAAHbmV0d29yawAAAAfQAAAAC05ldHdvcmtLaW5kAAAAAAAAAAAGcGFzc2VkAAAAAAAEAAAAAAAAAA9wcm90b2NvbF9iaXRtYXAAAAAABgAAAAAAAAAJcHVibGlzaGVyAAAAAAAAEwAAAAAAAAALcmVwb3J0X2hhc2gAAAAD7gAAACAAAAAAAAAACXNjb3JlX2JwcwAAAAAAAAQAAAAAAAAAB3NraXBwZWQAAAAABAAAAAAAAAAKc3BlY3NfaGFzaAAAAAAD7gAAACAAAAAAAAAACnN1aXRlX2hhc2gAAAAAA+4AAAAgAAAAAAAAAAt0YXJnZXRfaGFzaAAAAAPuAAAAIAAAAAAAAAAId2FybmluZ3MAAAAE",
        "AAAAAgAAAAAAAAAAAAAADUluc3RhbmNlS2V5VjEAAAAAAAAGAAAAAAAAAAAAAAAFQWRtaW4AAAAAAAAAAAAAAAAAAAxQZW5kaW5nQWRtaW4AAAAAAAAAAAAAABRQZW5kaW5nQWRtaW5EZWFkbGluZQAAAAAAAAAAAAAABlBhdXNlZAAAAAAAAAAAAAAAAAANU2NoZW1hVmVyc2lvbgAAAAAAAAAAAAAAAAAAD0N1cnJlbnRXYXNtSGFzaAA=",
        "AAAAAQAAAAAAAAAAAAAADkF0dGVzdG9yUmVjb3JkAAAAAAAFAAAAAAAAAAhhdHRlc3RvcgAAABMAAAAAAAAAB2VuYWJsZWQAAAAAAQAAAAAAAAANbWV0YWRhdGFfaGFzaAAAAAAAA+4AAAAgAAAAAAAAABFyZWdpc3RlcmVkX2xlZGdlcgAAAAAAAAQAAAAAAAAADnVwZGF0ZWRfbGVkZ2VyAAAAAAAE",
        "AAAAAQAAAAAAAAAAAAAADkV2aWRlbmNlUmVjb3JkAAAAAAARAAAAAAAAAA1hcnRpZmFjdF9yb290AAAAAAAD7gAAACAAAAAAAAAADmNyZWF0ZWRfbGVkZ2VyAAAAAAAEAAAAAAAAAAZmYWlsZWQAAAAAAAQAAAAAAAAAAmlkAAAAAAPuAAAAIAAAAAAAAAAHbmV0d29yawAAAAfQAAAAC05ldHdvcmtLaW5kAAAAAAAAAAAGcGFzc2VkAAAAAAAEAAAAAAAAAA9wcm90b2NvbF9iaXRtYXAAAAAABgAAAAAAAAAJcHVibGlzaGVyAAAAAAAAEwAAAAAAAAALcmVwb3J0X2hhc2gAAAAD7gAAACAAAAAAAAAACXNjb3JlX2JwcwAAAAAAAAQAAAAAAAAAB3NraXBwZWQAAAAABAAAAAAAAAAKc3BlY3NfaGFzaAAAAAAD7gAAACAAAAAAAAAABnN0YXR1cwAAAAAH0AAAAA5FdmlkZW5jZVN0YXR1cwAAAAAAAAAAAApzdWl0ZV9oYXNoAAAAAAPuAAAAIAAAAAAAAAAKc3VwZXJzZWRlcwAAAAAD6AAAA+4AAAAgAAAAAAAAAAt0YXJnZXRfaGFzaAAAAAPuAAAAIAAAAAAAAAAId2FybmluZ3MAAAAE",
        "AAAAAgAAAAAAAAAAAAAADkV2aWRlbmNlU3RhdHVzAAAAAAADAAAAAAAAAAAAAAAGQWN0aXZlAAAAAAAAAAAAAAAAAApTdXBlcnNlZGVkAAAAAAAAAAAAAAAAAAdSZXZva2VkAA==",
        "AAAAAQAAAAAAAAAAAAAADlBvbGljeUNvbmZpZ1YyAAAAAAAFAAAAUk9wdGlvbmFsIFNIQS0yNTYgZGlnZXN0IG92ZXIgdGhlIGNhbm9uaWNhbCBYRFIgb2YgdGhlIGNvbXBsZXRlIGF1dGhvcml6ZWQgQ29udGV4dC4AAAAAABdleHBlY3RlZF9jb250ZXh0X2RpZ2VzdAAAAAPoAAAD7gAAACAAAAAAAAAACG1heF91c2VzAAAABAAAAAAAAAARcmVxdWlyZWRfY29udHJhY3QAAAAAAAPoAAAAEwAAAAAAAAARcmVxdWlyZWRfZnVuY3Rpb24AAAAAAAPoAAAAEQAAAAAAAAAHdmVyc2lvbgAAAAAE",
        "AAAAAgAAAAAAAAAAAAAAD1BlcnNpc3RlbnRLZXlWMQAAAAAFAAAAAQAAAAAAAAAIQXR0ZXN0b3IAAAABAAAAEwAAAAEAAAAAAAAACEV2aWRlbmNlAAAAAQAAA+4AAAAgAAAAAQAAAAAAAAAMQWN0aXZlUmVwb3J0AAAAAwAAABMAAAPuAAAAIAAAB9AAAAALTmV0d29ya0tpbmQAAAAAAQAAAAAAAAAMU3VwZXJzZWRlZEJ5AAAAAQAAA+4AAAAgAAAAAQAAAAAAAAAQQXR0ZXN0b3JNZXRhZGF0YQAAAAEAAAAT",
        "AAAAAQAAAEJWZXJzaW9uZWQgY29tbWl0bWVudCB0byBhbiBhdHRlc3RvcidzIHJldmlld2VkIG9mZi1jaGFpbiBtZXRhZGF0YS4AAAAAAAAAAAAWQXR0ZXN0b3JNZXRhZGF0YVJlY29yZAAAAAAAAwAAAAAAAAAKY29tbWl0bWVudAAAAAAD7gAAACAAAAAAAAAAEGNvbW1pdHRlZF9sZWRnZXIAAAAEAAAAAAAAAAd2ZXJzaW9uAAAAAAQ=" ]),
      options
    )
  }
  public readonly fromJSON = {
    upgrade: this.txFromJSON<Result<void>>,
        is_active: this.txFromJSON<boolean>,
        is_paused: this.txFromJSON<Result<boolean>>,
        initialize: this.txFromJSON<Result<void>>,
        set_paused: this.txFromJSON<Result<void>>,
        accept_admin: this.txFromJSON<Result<void>>,
        get_attestor: this.txFromJSON<Option<AttestorRecord>>,
        get_evidence: this.txFromJSON<Option<EvidenceRecord>>,
        propose_admin: this.txFromJSON<Result<void>>,
        schema_version: this.txFromJSON<Result<u32>>,
        revoke_evidence: this.txFromJSON<Result<void>>,
        publish_evidence: this.txFromJSON<Result<Buffer>>,
        get_pending_admin: this.txFromJSON<Option<string>>,
        maintain_attestor: this.txFromJSON<Result<void>>,
        maintain_evidence: this.txFromJSON<Result<void>>,
        register_attestor: this.txFromJSON<Result<void>>,
        supersede_evidence: this.txFromJSON<Result<Buffer>>,
        set_attestor_enabled: this.txFromJSON<Result<void>>,
        cancel_admin_transfer: this.txFromJSON<Result<void>>,
        get_attestor_metadata: this.txFromJSON<Option<AttestorMetadataRecord>>,
        commit_attestor_metadata: this.txFromJSON<Result<void>>,
        maintain_supersession_chain: this.txFromJSON<Result<void>>
  }
}