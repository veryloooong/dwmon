import { execSync } from "node:child_process"
import { readFileSync, writeFileSync } from "node:fs"
import { resolve } from "node:path"

const frontendDir = resolve(import.meta.dirname, "..")
const backendDir = resolve(frontendDir, "..", "backend")
const openapiPath = resolve(frontendDir, "src/api/openapi.generated.json")
const schemaDtsPath = resolve(frontendDir, "src/api/schema.generated.d.ts")
const enumsTsPath = resolve(frontendDir, "src/api/enums.generated.ts")

execSync(`uv run --no-sync dwmon export-openapi --out "${openapiPath}"`, {
  cwd: backendDir,
  stdio: "inherit",
})

execSync(`npx openapi-typescript "${openapiPath}" -o "${schemaDtsPath}"`, {
  cwd: frontendDir,
  stdio: "inherit",
})

const spec = JSON.parse(readFileSync(openapiPath, "utf-8"))
const schemas = spec?.components?.schemas ?? {}

const ENUM_EXPORTS = [
  ["VerificationStatus", "VERIFICATION_STATUSES"],
  ["Severity", "SEVERITIES"],
  ["Role", "ROLES"],
  ["SourceKind", "SOURCE_KINDS"],
]

const lines = [
  "// Auto-generated from FastAPI OpenAPI schema by `npm run gen:api`. Do not edit manually.",
  "",
]

for (const [schemaName, constName] of ENUM_EXPORTS) {
  const enumValues = schemas?.[schemaName]?.enum
  if (!Array.isArray(enumValues)) {
    throw new Error(`Expected enum schema ${schemaName} in components.schemas`)
  }
  lines.push(`export const ${constName} = ${JSON.stringify(enumValues)} as const`)
  lines.push("")
}

writeFileSync(enumsTsPath, lines.join("\n"), "utf-8")
console.log(`Generated ${enumsTsPath}`)
