import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../src/dashboard/dashboard.js", import.meta.url), "utf8");
const evidence = '{"a":9007199254740992,"b":9007199254740993,"c":"9007199254740993","d":-9223372036854775808}';

function dashboard() {
  const context = vm.createContext({
    document: { addEventListener() {} }, URLSearchParams,
    fetch: async () => new Response(evidence),
  });
  vm.runInContext(source, context);
  return context;
}

test("policy and summary display retain exact numeric identities and JSON types", async () => {
  const ui = dashboard();
  const data = await ui.api("/fixture");
  assert.equal(JSON.stringify(data), evidence);
  assert.equal(ui.filterText(data),
    'a = 9007199254740992 · b = 9007199254740993 · c = "9007199254740993" · d = -9223372036854775808');
});

test("unsupported browsers never display a rounded identity as evidence", async () => {
  const ui = dashboard();
  vm.runInContext("JSON.rawJSON = undefined", ui);
  await assert.rejects(ui.api("/fixture"), /cannot display a registry integer exactly/);
});
