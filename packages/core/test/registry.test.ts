import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { renderRegistryGo, renderRegistryTs, type Registry } from "../scripts/registry-module.ts";
import * as core from "../src/index.ts";

const json = readFileSync(new URL("../../../mdsig/registry.json", import.meta.url), "utf8");

test("registry: src/registry.ts and mdsig/registry_gen.go are generated from mdsig/registry.json (npm run build:registry)", () => {
  assert.equal(readFileSync(new URL("../src/registry.ts", import.meta.url), "utf8"), renderRegistryTs(json));
  assert.equal(readFileSync(new URL("../../../mdsig/registry_gen.go", import.meta.url), "utf8"), renderRegistryGo(json));
});

test("registry: the package exports exactly the limits marked export", () => {
  const exported = core as unknown as Record<string, unknown>;
  for (const l of (JSON.parse(json) as Registry).limits) assert.equal(l.ts in exported, l.export, l.ts);
});
