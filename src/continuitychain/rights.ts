import {
  AiTrainingPolicy,
  ContinuityChainManifest,
  LicenseType,
  RightsStatus,
} from "./models.js";

export interface RightsConflict {
  severity: "error" | "warning";
  code:
    | "SHARE_ALIKE_MISMATCH"
    | "NON_COMMERCIAL_BREACH"
    | "ALL_RIGHTS_RESERVED_RELAXED"
    | "AI_TRAINING_POLICY_RELAXED"
    | "TERRITORY_CONFLICT"
    | "PARENT_RIGHTS_EXPIRED"
    | "CHILD_RIGHTS_EXPIRED"
    | "PARENT_DISPUTED"
    | "PARENT_MISSING";
  parent_asset_id: string;
  message: string;
}

export interface RightsCompatibilityReport {
  asset_id: string;
  compatible: boolean;
  checked_parents: number;
  conflicts: RightsConflict[];
  recommended_license: LicenseType;
  recommended_ai_training_policy: AiTrainingPolicy | null;
  disclaimer: string;
}

function normalizeTerritories(list?: string[]): string[] {
  if (!Array.isArray(list)) return [];
  return list.map((t) => t.trim().toUpperCase()).filter(Boolean);
}

export function analyzeLineageRightsCompatibility(
  manifest: ContinuityChainManifest,
  parentManifests: Array<{ asset_id: string; manifest: ContinuityChainManifest | null }>,
  nowMs = Date.now()
): RightsCompatibilityReport {
  const conflicts: RightsConflict[] = [];
  const childLicense = manifest.rights.license;
  const childPolicy = manifest.rights.ai_training_policy;
  const childStatus = manifest.rights.status;
  const childTerritories = normalizeTerritories(manifest.rights.territory);

  if (manifest.rights.expires_at) {
    const expMs = Date.parse(manifest.rights.expires_at);
    if (Number.isFinite(expMs) && expMs < nowMs) {
      conflicts.push({
        severity: "warning",
        code: "CHILD_RIGHTS_EXPIRED",
        parent_asset_id: manifest.asset.asset_id,
        message: `Asset ${manifest.asset.asset_id} rights grant expired on ${manifest.rights.expires_at}.`,
      });
    }
  }

  let recommendedLicense = childLicense;
  let recommendedPolicy: AiTrainingPolicy | null = childPolicy ?? null;

  for (const { asset_id: pid, manifest: parent } of parentManifests) {
    if (!parent) {
      conflicts.push({
        severity: "warning",
        code: "PARENT_MISSING",
        parent_asset_id: pid,
        message: `Parent asset ${pid} is not in this registry; upstream license compatibility could not be checked.`,
      });
      continue;
    }

    if (parent.rights.status === RightsStatus.DISPUTED) {
      conflicts.push({
        severity: "error",
        code: "PARENT_DISPUTED",
        parent_asset_id: pid,
        message: `Parent asset ${pid} has DISPUTED rights status; derivative clearance is blocked until resolved.`,
      });
    }

    if (parent.rights.expires_at) {
      const pExp = Date.parse(parent.rights.expires_at);
      if (Number.isFinite(pExp) && pExp < nowMs) {
        conflicts.push({
          severity: "error",
          code: "PARENT_RIGHTS_EXPIRED",
          parent_asset_id: pid,
          message: `Parent asset ${pid} rights grant expired on ${parent.rights.expires_at}; downstream clearance requires renewal.`,
        });
      }
    }

    const parentTerritories = normalizeTerritories(parent.rights.territory);
    if (parentTerritories.length > 0 && !parentTerritories.includes("WORLDWIDE")) {
      const effectiveChild = childTerritories.length > 0 ? childTerritories : ["WORLDWIDE"];
      const uncovered = effectiveChild.filter((t) => t === "WORLDWIDE" || !parentTerritories.includes(t));
      if (uncovered.length > 0) {
        conflicts.push({
          severity: "error",
          code: "TERRITORY_CONFLICT",
          parent_asset_id: pid,
          message: `Parent ${pid} restricts territory to [${parentTerritories.join(", ")}], conflicting with derivative territory [${effectiveChild.join(", ")}].`,
        });
      }
    }

    const pLicense = parent.rights.license;

    if (pLicense === LicenseType.CC_BY_SA && childLicense !== LicenseType.CC_BY_SA) {
      conflicts.push({
        severity: "error",
        code: "SHARE_ALIKE_MISMATCH",
        parent_asset_id: pid,
        message: `Parent ${pid} uses ShareAlike (${pLicense}); derivative declares ${childLicense} instead of ${LicenseType.CC_BY_SA}.`,
      });
      recommendedLicense = LicenseType.CC_BY_SA;
    }

    if (
      pLicense === LicenseType.CC_BY_NC &&
      (childLicense === LicenseType.CC_BY ||
        childLicense === LicenseType.CC0 ||
        childLicense === LicenseType.CC_BY_SA)
    ) {
      conflicts.push({
        severity: "error",
        code: "NON_COMMERCIAL_BREACH",
        parent_asset_id: pid,
        message: `Parent ${pid} is Non-Commercial (${pLicense}); derivative cannot strip the NC restriction with ${childLicense}.`,
      });
      if (recommendedLicense === childLicense) {
        recommendedLicense = LicenseType.CC_BY_NC;
      }
    }

    if (
      pLicense === LicenseType.ALL_RIGHTS_RESERVED &&
      (childLicense === LicenseType.CC0 ||
        childLicense === LicenseType.CC_BY ||
        childLicense === LicenseType.CC_BY_SA ||
        childLicense === LicenseType.CC_BY_NC) &&
      childStatus !== RightsStatus.LICENSED &&
      childStatus !== RightsStatus.VERIFIED
    ) {
      conflicts.push({
        severity: "warning",
        code: "ALL_RIGHTS_RESERVED_RELAXED",
        parent_asset_id: pid,
        message: `Parent ${pid} is ${pLicense} while derivative declares open license ${childLicense} without an executed license status.`,
      });
    }

    if (
      parent.rights.ai_training_policy === AiTrainingPolicy.PROHIBITED &&
      (childPolicy === AiTrainingPolicy.PERMITTED || childPolicy === AiTrainingPolicy.LICENSED_ONLY)
    ) {
      conflicts.push({
        severity: "error",
        code: "AI_TRAINING_POLICY_RELAXED",
        parent_asset_id: pid,
        message: `Parent ${pid} prohibits AI training (${AiTrainingPolicy.PROHIBITED}), conflicting with derivative policy ${childPolicy}.`,
      });
      recommendedPolicy = AiTrainingPolicy.PROHIBITED;
    }
  }

  return {
    asset_id: manifest.asset.asset_id,
    compatible: !conflicts.some((c) => c.severity === "error"),
    checked_parents: parentManifests.length,
    conflicts,
    recommended_license: recommendedLicense,
    recommended_ai_training_policy: recommendedPolicy,
    disclaimer:
      "Automated compatibility checks highlight policy conflicts between declared parent and derivative terms; consult qualified legal counsel for binding licensing clearance.",
  };
}
