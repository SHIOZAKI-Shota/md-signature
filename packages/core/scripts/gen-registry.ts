import { readFileSync, writeFileSync } from "node:fs";
import { renderRegistryGo, renderRegistryTs } from "./registry-module.ts";

const json = readFileSync(new URL("../../../mdsig/registry.json", import.meta.url), "utf8");
writeFileSync(new URL("../src/registry.ts", import.meta.url), renderRegistryTs(json));
writeFileSync(new URL("../../../mdsig/registry_gen.go", import.meta.url), renderRegistryGo(json));
console.log("registry: src/registry.ts, mdsig/registry_gen.go");
