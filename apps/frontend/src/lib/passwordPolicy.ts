/**
 * Client-side mirror of the backend password policy in
 * api/app/app/core/password_policy.py. Both pages that accept a new
 * password (registration and password-reset) must use these helpers
 * instead of inlining their own length/regex checks, and the rule set
 * must stay in sync with the backend validator.
 */

export const PASSWORD_MIN_LENGTH = 8;

// Mirrors Python's string.punctuation used by the backend validator.
const SPECIAL_CHARACTERS = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

export type PasswordRequirementKey =
  | "length"
  | "lowercase"
  | "uppercase"
  | "special";

export interface PasswordRequirement {
  key: PasswordRequirementKey;
  label: string;
  met: boolean;
}

export function getPasswordRequirements(password: string): PasswordRequirement[] {
  return [
    {
      key: "length",
      label: `At least ${PASSWORD_MIN_LENGTH} characters`,
      met: password.length >= PASSWORD_MIN_LENGTH,
    },
    {
      key: "lowercase",
      label: "One lowercase letter",
      // \p{Ll}/\p{Lu} mirror Python's unicode-aware islower()/isupper().
      met: /\p{Ll}/u.test(password),
    },
    {
      key: "uppercase",
      label: "One uppercase letter",
      met: /\p{Lu}/u.test(password),
    },
    {
      key: "special",
      label: "One special character (e.g. !@#$%^&*)",
      met: Array.from(password).some((ch) => SPECIAL_CHARACTERS.includes(ch)),
    },
  ];
}

export function isPasswordValid(password: string): boolean {
  return getPasswordRequirements(password).every((requirement) => requirement.met);
}

export function passwordPolicyError(password: string): string | null {
  const missing = getPasswordRequirements(password)
    .filter((requirement) => !requirement.met)
    .map((requirement) => requirement.label);
  if (missing.length === 0) return null;
  return `Password must have: ${missing.join(", ")}.`;
}
