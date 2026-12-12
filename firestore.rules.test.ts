import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

test("firestore.rules enforces default-deny, email verification, strict keys, and immutable transparency logs", () => {
  const rulesPath = path.resolve("firestore.rules");
  assert.equal(fs.existsSync(rulesPath), true, "firestore.rules must exist");
  const rules = fs.readFileSync(rulesPath, "utf-8");

  assert.match(rules, /rules_version = '2';/);
  assert.match(rules, /match \/\{document=\*\*\} \{\s*allow read, write: if false;\s*\}/);
  assert.match(rules, /request\.auth\.token\.email_verified == true/);
  assert.match(rules, /isValidId\(/);
  assert.match(rules, /isValidUserProfile\(/);
  assert.match(rules, /isValidManifestDoc\(/);
  assert.match(rules, /isValidTransparencyEntry\(/);
  assert.match(rules, /resource\.data\.ownerId == request\.auth\.uid/);
  assert.match(rules, /affectedKeys\(\)\.hasOnly\(/);
  assert.match(rules, /allow update, delete: if false;/);
});
