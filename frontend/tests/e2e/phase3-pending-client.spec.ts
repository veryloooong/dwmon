import { expect, test } from "@playwright/test"
import { fileURLToPath } from "node:url"
import ts from "typescript"

test("the exported API client enforces generated routes and payloads at compile time", () => {
  const root = fileURLToPath(new URL("../../", import.meta.url))
  const contract = fileURLToPath(new URL("../type-contracts/phase3-client.ts", import.meta.url))
  const program = ts.createProgram([contract], {
    noEmit: true,
    strict: true,
    skipLibCheck: true,
    types: [],
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
  })
  const diagnostics = ts.formatDiagnostics(ts.getPreEmitDiagnostics(program), {
    getCanonicalFileName: (file) => file,
    getCurrentDirectory: () => root,
    getNewLine: () => "\n",
  })
  expect(diagnostics).toBe("")
})
