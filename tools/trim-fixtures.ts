// Trim raw lookup.disclose.io answers down to the fields the module reads.
// Usage: bun tools/trim-fixtures.ts tests/fixtures
import { readdirSync, readFileSync, writeFileSync, unlinkSync } from "fs";
const dir = process.argv[2];
if (!dir) throw new Error("usage: bun tools/trim-fixtures.ts <dir>");
const CONTACT_KEYS = ["type", "value", "purpose", "confidence", "source", "label", "verified", "entity", "relation", "deliveryAgent", "routeClass", "authoritative"];
let n = 0;
for (const f of readdirSync(dir).filter((f) => f.startsWith("raw-") && f.endsWith(".json"))) {
  const j = JSON.parse(readFileSync(`${dir}/${f}`, "utf8"));
  const out = {
    input: j.input,
    assetType: j.assetType,
    status: j.status,
    attribution: j.attribution,
    contacts: (j.contacts ?? []).map((c: Record<string, unknown>) => Object.fromEntries(CONTACT_KEYS.filter((k) => k in c).map((k) => [k, c[k]]))),
    routeSummary: j.routeSummary,
    details: { ownerContactFound: j.details?.ownerContactFound, kind: j.details?.kind },
  };
  writeFileSync(`${dir}/${f.slice(4)}`, JSON.stringify(out, null, 2) + "\n");
  unlinkSync(`${dir}/${f}`);
  n++;
}
if (n === 0) throw new Error("no raw-*.json files found");
console.log(`trimmed ${n} fixtures`);
