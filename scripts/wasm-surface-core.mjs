// Deterministic WASM import/export surface validation.
//
// The WASM binary is parsed directly (type, import and export sections only),
// so the check needs no Stellar CLI and gives the same answer on every host.

const KIND_NAMES = ["function", "table", "memory", "global", "tag"];

// Export names the Rust/WASM toolchain may add to a contract. Anything else
// must be a contract function listed in the reviewed export allowlist and in
// the generated contract spec, so a new entrypoint can never be filed here.
export const TOOLCHAIN_EXPORT_NAMES = Object.freeze([
  "__data_end",
  "__heap_base",
  "_",
  "memory",
]);

const CONTRACT_KINDS = new Set(["production", "fixture"]);
const SORTED_ERROR = "must be sorted and free of duplicates";

class Reader {
  constructor(bytes) {
    this.bytes = bytes;
    this.offset = 0;
  }

  byte() {
    if (this.offset >= this.bytes.length) {
      throw new Error("unexpected end of WASM binary");
    }
    return this.bytes[this.offset++];
  }

  u32() {
    let result = 0;
    for (let shift = 0; shift < 35; shift += 7) {
      const byte = this.byte();
      result += (byte & 0x7f) * 2 ** shift;
      if ((byte & 0x80) === 0) {
        if (result > 0xffff_ffff) {
          break;
        }
        return result;
      }
    }
    throw new Error("malformed LEB128 integer in WASM binary");
  }

  name() {
    const length = this.u32();
    if (this.offset + length > this.bytes.length) {
      throw new Error("unexpected end of WASM binary");
    }
    const slice = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;
    return new TextDecoder("utf-8", { fatal: true }).decode(slice);
  }

  limits() {
    const flags = this.byte();
    this.u32();
    if (flags & 0x01) {
      this.u32();
    }
  }
}

function skipImportDescriptor(reader, kind) {
  switch (kind) {
    case 0:
      reader.u32();
      break;
    case 1:
      reader.byte();
      reader.limits();
      break;
    case 2:
      reader.limits();
      break;
    case 3:
      reader.byte();
      reader.byte();
      break;
    case 4:
      reader.byte();
      reader.u32();
      break;
    default:
      throw new Error(`unknown import kind ${kind}`);
  }
}

/** Returns sorted `{imports, exports}` for a WASM binary. */
export function parseWasmSurface(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (
    bytes.length < 8 ||
    bytes[0] !== 0x00 ||
    bytes[1] !== 0x61 ||
    bytes[2] !== 0x73 ||
    bytes[3] !== 0x6d
  ) {
    throw new Error("not a WASM binary");
  }
  if (bytes[4] !== 1 || bytes[5] !== 0 || bytes[6] !== 0 || bytes[7] !== 0) {
    throw new Error("unsupported WASM binary version");
  }

  const imports = [];
  const exports = [];
  const reader = new Reader(bytes);
  reader.offset = 8;
  while (reader.offset < bytes.length) {
    const id = reader.byte();
    const size = reader.u32();
    const end = reader.offset + size;
    if (end > bytes.length) {
      throw new Error("WASM section extends past the end of the binary");
    }
    if (id === 2 || id === 7) {
      const section = new Reader(bytes.subarray(0, end));
      section.offset = reader.offset;
      const count = section.u32();
      for (let index = 0; index < count; index += 1) {
        if (id === 2) {
          const module = section.name();
          const name = section.name();
          const kind = section.byte();
          skipImportDescriptor(section, kind);
          imports.push({ module, name, kind: KIND_NAMES[kind] });
        } else {
          const name = section.name();
          const kind = section.byte();
          section.u32();
          exports.push({ name, kind: KIND_NAMES[kind] ?? `kind-${kind}` });
        }
      }
      if (section.offset !== end) {
        throw new Error("malformed WASM section length");
      }
    }
    reader.offset = end;
  }

  const byName = (left, right) =>
    left.module === right.module || left.module === undefined
      ? compare(left.name, right.name)
      : compare(left.module, right.module);
  return {
    imports: imports.sort(byName),
    exports: exports.sort(byName),
  };
}

function compare(left, right) {
  if (left < right) {
    return -1;
  }
  return left > right ? 1 : 0;
}

/** Function names declared by a generated contract specification. */
export function specFunctionNames(spec) {
  if (!Array.isArray(spec)) {
    throw new Error("contract specification must be an array of entries");
  }
  return spec
    .filter((entry) => entry && typeof entry === "object" && entry.function_v0)
    .map((entry) => entry.function_v0.name)
    .sort(compare);
}

function requireSortedUnique(values, label, errors) {
  for (let index = 1; index < values.length; index += 1) {
    if (compare(values[index - 1], values[index]) >= 0) {
      errors.push(`${label} ${SORTED_ERROR}`);
      return;
    }
  }
}

/** Validates the reviewed allowlist document; returns the document. */
export function validateAllowlist(allowlist) {
  const errors = [];
  if (!allowlist || typeof allowlist !== "object" || Array.isArray(allowlist)) {
    throw new Error("WASM surface allowlist must be an object");
  }
  if (allowlist.schemaVersion !== 1) {
    errors.push("schemaVersion must be 1");
  }
  const contracts = allowlist.contracts;
  if (!contracts || typeof contracts !== "object" || Array.isArray(contracts)) {
    errors.push("contracts must be an object");
  } else if (Object.keys(contracts).length === 0) {
    errors.push("contracts must not be empty");
  } else {
    for (const [name, entry] of Object.entries(contracts)) {
      const label = `contracts.${name}`;
      if (!entry || typeof entry !== "object") {
        errors.push(`${label} must be an object`);
        continue;
      }
      if (!CONTRACT_KINDS.has(entry.kind)) {
        errors.push(`${label}.kind must be one of ${[...CONTRACT_KINDS].join(", ")}`);
      }
      for (const field of ["exports", "internalExports", "imports"]) {
        if (!Array.isArray(entry[field])) {
          errors.push(`${label}.${field} must be an array`);
        }
      }
      if (!Array.isArray(entry.exports) || !Array.isArray(entry.internalExports) || !Array.isArray(entry.imports)) {
        continue;
      }
      if (!entry.exports.every((value) => typeof value === "string" && value !== "")) {
        errors.push(`${label}.exports must contain non-empty strings`);
      } else {
        requireSortedUnique(entry.exports, `${label}.exports`, errors);
      }
      for (const internal of entry.internalExports) {
        if (!TOOLCHAIN_EXPORT_NAMES.includes(internal?.name)) {
          errors.push(
            `${label}.internalExports may only name toolchain exports (${TOOLCHAIN_EXPORT_NAMES.join(", ")}): ${JSON.stringify(internal?.name)}`,
          );
        } else if (entry.exports.includes(internal.name)) {
          errors.push(`${label}: ${internal.name} is listed as both a contract and an internal export`);
        }
        if (!KIND_NAMES.includes(internal?.kind)) {
          errors.push(`${label}.internalExports ${internal?.name} has an invalid kind`);
        }
      }
      requireSortedUnique(
        entry.internalExports.map((item) => String(item?.name)),
        `${label}.internalExports`,
        errors,
      );
      for (const item of entry.imports) {
        if (typeof item?.module !== "string" || typeof item?.name !== "string") {
          errors.push(`${label}.imports entries need string module and name`);
        } else if (item.kind !== "function") {
          errors.push(`${label}.imports ${item.module}.${item.name} must be a function import`);
        }
      }
      requireSortedUnique(
        entry.imports.map((item) => `${item?.module}\u0000${item?.name}`),
        `${label}.imports`,
        errors,
      );
    }
  }
  if (errors.length > 0) {
    throw new Error(`invalid WASM surface allowlist: ${errors.join("; ")}`);
  }
  return allowlist;
}

/**
 * Compares one built contract with its reviewed allowlist and generated spec.
 * Returns `{errors, warnings}`; a release must fail when `errors` is non-empty.
 */
export function checkWasmSurface({ contract, surface, specFunctions, reviewed }) {
  const errors = [];
  const warnings = [];
  const where = `${reviewed.kind} contract ${contract}`;

  const reviewedImports = new Set(reviewed.imports.map((item) => `${item.module}.${item.name}`));
  const seenImports = new Set();
  for (const item of surface.imports) {
    const key = `${item.module}.${item.name}`;
    seenImports.add(key);
    if (item.kind !== "function") {
      errors.push(`${where}: unreviewed ${item.kind} import ${key}`);
    } else if (!reviewedImports.has(key)) {
      errors.push(
        `${where}: unreviewed WASM import ${key}; review the host capability and add it to the allowlist`,
      );
    }
  }
  for (const key of reviewedImports) {
    if (!seenImports.has(key)) {
      warnings.push(`${where}: reviewed import ${key} is no longer present; remove it from the allowlist`);
    }
  }

  const internal = new Map(reviewed.internalExports.map((item) => [item.name, item.kind]));
  const reviewedFunctions = new Set(reviewed.exports);
  const spec = new Set(specFunctions);
  const exportedFunctions = new Set();
  for (const item of surface.exports) {
    if (internal.has(item.name)) {
      if (internal.get(item.name) !== item.kind) {
        errors.push(
          `${where}: internal export ${item.name} is a ${item.kind}, reviewed as ${internal.get(item.name)}`,
        );
      }
      continue;
    }
    if (TOOLCHAIN_EXPORT_NAMES.includes(item.name)) {
      errors.push(`${where}: toolchain export ${item.name} (${item.kind}) is not in internalExports`);
      continue;
    }
    if (item.kind !== "function") {
      errors.push(`${where}: unreviewed ${item.kind} export ${item.name}`);
      continue;
    }
    exportedFunctions.add(item.name);
    if (!reviewedFunctions.has(item.name)) {
      errors.push(`${where}: unreviewed WASM export ${item.name}; add it to the allowlist after ABI review`);
    }
    if (!spec.has(item.name)) {
      errors.push(`${where}: WASM export ${item.name} is missing from the contract spec`);
    }
  }
  for (const name of reviewedFunctions) {
    if (!exportedFunctions.has(name)) {
      errors.push(`${where}: reviewed export ${name} is missing from the WASM`);
    }
    if (!spec.has(name)) {
      errors.push(`${where}: reviewed export ${name} is missing from the contract spec`);
    }
  }
  for (const name of spec) {
    if (!exportedFunctions.has(name)) {
      errors.push(`${where}: spec function ${name} is not exported by the WASM`);
    }
  }
  for (const [name, kind] of internal) {
    if (!surface.exports.some((item) => item.name === name)) {
      warnings.push(`${where}: reviewed internal export ${name} (${kind}) is not present`);
    }
  }
  return { errors, warnings };
}

/** Formats an allowlist entry from a built surface, for human review. */
export function describeSurface({ kind, surface, specFunctions }) {
  const spec = new Set(specFunctions);
  return {
    kind,
    exports: surface.exports
      .filter((item) => item.kind === "function" && spec.has(item.name))
      .map((item) => item.name),
    internalExports: surface.exports
      .filter((item) => !(item.kind === "function" && spec.has(item.name)))
      .map(({ name, kind: exportKind }) => ({ name, kind: exportKind })),
    imports: surface.imports.map(({ module, name, kind: importKind }) => ({
      module,
      name,
      kind: importKind,
    })),
  };
}

/**
 * Checks every contract in the generated spec manifest against the reviewed
 * allowlist. Inputs are plain data so the logic is testable without a disk:
 * `wasmBytes` maps wasm file names to bytes and `specs` maps spec JSON file
 * names to parsed documents.
 */
export function verifyWasmSurfaces({
  specManifest,
  fixtureManifest,
  allowlist,
  wasmBytes,
  specs,
}) {
  validateAllowlist(allowlist);
  const errors = [];
  const warnings = [];
  const manifestContracts = specManifest?.contracts ?? {};
  const fixtureNames = new Set((fixtureManifest?.fixtures ?? []).map((fixture) => fixture.name));
  const knownWasm = new Set(Object.values(manifestContracts).map((entry) => entry.wasm));

  for (const name of Object.keys(manifestContracts)) {
    if (!(name in allowlist.contracts)) {
      errors.push(`contract ${name} has no reviewed WASM surface allowlist entry`);
    }
  }
  for (const name of Object.keys(allowlist.contracts)) {
    if (!(name in manifestContracts)) {
      errors.push(`allowlist entry ${name} does not match any contract in the spec manifest`);
    }
  }
  for (const file of wasmBytes.keys()) {
    if (!knownWasm.has(file)) {
      errors.push(`unexpected WASM artifact ${file} is not a contract in the spec manifest`);
    }
  }

  for (const [name, entry] of Object.entries(manifestContracts)) {
    const reviewed = allowlist.contracts[name];
    if (!reviewed) {
      continue;
    }
    const expectedKind = fixtureNames.has(name) ? "fixture" : "production";
    if (reviewed.kind !== expectedKind) {
      errors.push(`contract ${name} is reviewed as ${reviewed.kind} but the manifests classify it as ${expectedKind}`);
    }
    const bytes = wasmBytes.get(entry.wasm);
    if (!bytes) {
      errors.push(`contract ${name}: WASM artifact ${entry.wasm} was not found`);
      continue;
    }
    const spec = specs.get(entry.json);
    if (!spec) {
      errors.push(`contract ${name}: contract spec ${entry.json} was not found`);
      continue;
    }
    let surface;
    try {
      surface = parseWasmSurface(bytes);
    } catch (error) {
      errors.push(`contract ${name}: cannot parse ${entry.wasm}: ${error.message}`);
      continue;
    }
    const result = checkWasmSurface({
      contract: name,
      surface,
      specFunctions: specFunctionNames(spec),
      reviewed,
    });
    errors.push(...result.errors);
    warnings.push(...result.warnings);
  }
  return { errors, warnings };
}
