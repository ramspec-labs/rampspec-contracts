import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const read = async (path) =>
  (await readFile(new URL(`../${path}`, import.meta.url), "utf8")).replaceAll("\r\n", "\n");

const fixture = JSON.parse(await read("fixtures/web-auth-error-discriminants.json"));

// Frozen copy of the first published release. It is deliberately repeated here so
// that renumbering needs an edit to a test as well as to the fixture.
const PUBLISHED = [
  "MissingArgument",
  "MalformedArgument",
  "NotInitialized",
  "AlreadyInitialized",
  "InvalidTimeWindow",
  "NotYetValid",
  "Expired",
  "Replay",
  "Rejected",
  "UnknownNonce",
];

const pairs = fixture.errors.map(({ code, name }) => [code, name]);

test("published web auth error numbers are never reinterpreted", () => {
  assert.equal(fixture.schemaVersion, 1);
  assert.deepEqual(
    pairs.slice(0, PUBLISHED.length),
    PUBLISHED.map((name, index) => [index + 1, name]),
  );
  assert.deepEqual(
    pairs.map(([code]) => code),
    pairs.map((_, index) => index + 1),
    "new errors are appended with the next number",
  );
  assert.equal(new Set(pairs.map(([, name]) => name)).size, pairs.length);
});

test("the committed contract spec declares exactly the snapshot", async () => {
  const spec = JSON.parse(await read("artifacts/specs/web_auth_fixture.json"));
  const declared = spec
    .map((entry) => entry.udt_error_enum_v0)
    .find((entry) => entry?.name === fixture.enum);
  assert.deepEqual(
    declared.cases.map(({ value, name }) => [value, name]),
    pairs,
  );
});

test("both TypeScript binding tables match the snapshot", async () => {
  const source = await read("artifacts/bindings/web-auth-fixture/src/index.ts");
  const table = (start, row) => {
    const body = source.split(start)[1]?.split("\n}")[0];
    assert.ok(body, `missing ${start}`);
    return [...body.matchAll(row)].map((match) => [Number(match[1]), match[2]]);
  };
  assert.deepEqual(
    table("export const WebAuthError = {", /(\d+): \{message:"(\w+)"\}/g),
    pairs,
  );
  assert.deepEqual(table("const WEB_AUTH_ERROR_NAMES", /(\d+): "(\w+)"/g), pairs);
});
