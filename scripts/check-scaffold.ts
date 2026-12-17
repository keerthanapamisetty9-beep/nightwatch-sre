import { readFileSync } from "node:fs";

const files = ["tools.ts", "omega.capabilities.json"];
// These markers appear only on GENERATED STUBS, so implementing every tool clears the guard.
const markers = ["replaceBeforeProduction: true", "omega-init-scaffold", "scaffoldStatus"];
const findings = files.flatMap((file) => {
  let content = "";
  try {
    content = readFileSync(file, "utf8");
  } catch {
    return [];
  }
  return markers
    .filter((marker) => content.includes(marker))
    .map((marker) => ({ file, marker }));
});

if (findings.length > 0 && process.env.OMEGA_ALLOW_SCAFFOLD_TOOLS !== "1") {
  console.error("Scaffold capability stubs are still present. Replace generated tool implementations (tools.ts) and remove their omega.capabilities.json declarations before production release.");
  for (const finding of findings) {
    console.error(`- ${finding.file}: ${finding.marker}`);
  }
  console.error("Set OMEGA_ALLOW_SCAFFOLD_TOOLS=1 only for local experiments.");
  process.exitCode = 1;
} else {
  console.log("No blocking scaffold tool markers found.");
}
