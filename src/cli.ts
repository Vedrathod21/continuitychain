import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { ContinuityChainEngine } from "./continuitychain/engine.js";
import { AiTrainingPolicy, LicenseType } from "./continuitychain/models.js";

function usage(): void {
  console.log(
    `ContinuityChain CLI (Cloud Dynasty)
Usage:
  npm run cli -- <command> [options]

Commands:
  register <file>       Hash, sign, and register an asset
    --creator <id>      Required creator ID
    --model <name>      AI model name
    --license <lic>     License (e.g. CC-BY-4.0, all-rights-reserved)
    --ai-policy <pol>   prohibited | licensed-only | permitted | unspecified
    --parents <ids>     Comma-separated parent asset IDs
    --prompt <text>     Generation prompt
    --redact-prompt     Redact prompt with salted HMAC-SHA256 commitment
  verify <assetId>      Verify asset hash, Ed25519 signature, and key status
    --file <path>       Optional external file to hash-check
  audit                 Verify every asset and transparency chain in the registry
  lineage <assetId>     Print multi-hop provenance lineage graph JSON
  export-c2pa <assetId> Export C2PA v2.1-interop claim JSON
    --out <path>        Optional output file path
  embed-png <assetId>   Embed signed manifest iTXt chunk into stored PNG
    --out <path>        Optional output PNG path
  rotate-key            Rotate the active registry signing key
    --reason <text>     Reason for rotation

Global options:
  --registry <dir>      Registry directory (default: demo/demo_registry)
  --help                Show this help`
  );
}

function main(): void {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      registry: { type: "string", default: process.env.REGISTRY_DIR || "demo/demo_registry" },
      creator: { type: "string" },
      model: { type: "string" },
      license: { type: "string" },
      "ai-policy": { type: "string" },
      parents: { type: "string" },
      prompt: { type: "string" },
      "redact-prompt": { type: "boolean", default: false },
      file: { type: "string" },
      out: { type: "string" },
      reason: { type: "string" },
      help: { type: "boolean", default: false },
    },
  });

  if (values.help || positionals.length === 0) {
    usage();
    process.exit(0);
  }

  const command = positionals[0];
  const registryDir = path.resolve(String(values.registry));
  const engine = new ContinuityChainEngine(registryDir);

  switch (command) {
    case "register": {
      const targetFile = positionals[1];
      if (!targetFile) throw new Error("register requires <file>");
      if (!values.creator) throw new Error("register requires --creator <id>");
      const absFile = path.resolve(targetFile);
      const buf = fs.readFileSync(absFile);

      const licenseValues = Object.values(LicenseType) as string[];
      const licenseType =
        values.license && licenseValues.includes(values.license)
          ? (values.license as LicenseType)
          : LicenseType.ALL_RIGHTS_RESERVED;

      const policyValues = Object.values(AiTrainingPolicy) as string[];
      const aiTrainingPolicy =
        values["ai-policy"] && policyValues.includes(values["ai-policy"])
          ? (values["ai-policy"] as AiTrainingPolicy)
          : undefined;

      const result = engine.registerAssetDetailed({
        fileName: path.basename(absFile),
        fileBuffer: buf,
        creatorId: values.creator,
        model: values.model || null,
        licenseType,
        aiTrainingPolicy,
        parentAssets: values.parents
          ? values.parents.split(",").map((s) => s.trim()).filter(Boolean)
          : [],
        prompt: values.prompt || null,
        redactPrompt: Boolean(values["redact-prompt"]),
        copyAsset: true,
      });
      console.log(JSON.stringify(result, null, 2));
      break;
    }

    case "verify": {
      const assetId = positionals[1];
      if (!assetId) throw new Error("verify requires <assetId>");
      const fileBuffer = values.file ? fs.readFileSync(path.resolve(values.file)) : undefined;
      const result = engine.verifyAsset(assetId, { fileBuffer });
      console.log(JSON.stringify(result, null, 2));
      if (result.overall_status === "FAILED" || result.overall_status === "INVALID") {
        process.exit(1);
      }
      break;
    }

    case "audit": {
      const report = engine.generateComplianceReport("ContinuityChain CLI");
      console.log(JSON.stringify(report, null, 2));
      const audit = report.audit as {
        summary: { failed: number; invalid: number };
        transparency_audit: { valid: boolean };
      };
      if (!audit.transparency_audit.valid || audit.summary.failed > 0 || audit.summary.invalid > 0) {
        process.exit(1);
      }
      break;
    }

    case "lineage": {
      const assetId = positionals[1];
      if (!assetId) throw new Error("lineage requires <assetId>");
      console.log(JSON.stringify(engine.getLineageGraph(assetId), null, 2));
      break;
    }

    case "export-c2pa": {
      const assetId = positionals[1];
      if (!assetId) throw new Error("export-c2pa requires <assetId>");
      const claim = engine.exportAssetC2paClaim(assetId);
      const text = JSON.stringify(claim, null, 2);
      if (values.out) {
        fs.writeFileSync(path.resolve(values.out), text, "utf-8");
        console.log(`Exported C2PA claim to ${values.out}`);
      } else {
        console.log(text);
      }
      break;
    }

    case "embed-png": {
      const assetId = positionals[1];
      if (!assetId) throw new Error("embed-png requires <assetId>");
      const exported = engine.exportAssetPngWithEmbeddedManifest(assetId);
      const outPath = path.resolve(values.out || exported.fileName);
      fs.writeFileSync(outPath, exported.buffer);
      console.log(`Wrote provenance PNG (${exported.buffer.length} bytes) to ${outPath}`);
      break;
    }

    case "rotate-key": {
      const res = engine.rotateKey(values.reason || "CLI key rotation");
      console.log(JSON.stringify(res, null, 2));
      break;
    }

    default:
      usage();
      throw new Error(`Unknown command: ${command}`);
  }
}

try {
  main();
} catch (err) {
  console.error("Error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
}
