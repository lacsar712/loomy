/**
 * Site-wide password strength policy.
 *
 * This is the single source of truth on the frontend for password rules
 * and mirrors `api/app/app/core/password_policy.py` exactly. Do not add
 * separate length checks or regexes in components; call these helpers so
 * the two sides cannot drift.
 */

export const MIN_PASSWORD_LENGTH = 8;

/**
 * Special characters accepted by the backend. This must stay in sync with
 * `SPECIAL_CHARACTERS` in the Python module (Python's `string.punctuation`).
 */
export const SPECIAL_CHARACTERS = new Set(
  "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~".split(""),
);

export type PasswordRequirementKey =
  | "length"
  | "uppercase"
  | "lowercase"
  | "special";

export interface PasswordRequirement {
  key: PasswordRequirementKey;
  label: string;
  met: boolean;
}

/**
 * Evaluate each password requirement for the given value. Used by the
 * registration and reset pages to show live hints.
 */
export function getPasswordRequirements(
  password: string,
): PasswordRequirement[] {
  return [
    {
      key: "length",
      label: `At least ${MIN_PASSWORD_LENGTH} characters`,
      met: password.length >= MIN_PASSWORD_LENGTH,
    },
    {
      key: "uppercase",
      label: "One uppercase letter",
      met: /\p{Lu}/u.test(password),
    },
    {
      key: "lowercase",
      label: "One lowercase letter",
      met: /\p{Ll}/u.test(password),
    },
    {
      key: "special",
      label: "One special character (e.g. !@#$%)",
      met: [...password].some((ch) => SPECIAL_CHARACTERS.has(ch)),
    },
  ];
}

/**
 * Validate a password against the policy. Returns whether it is valid
 * and the list of unmet requirement labels (suitable for showing as an
 * error message).
 */
export function validatePassword(password: string): {
  valid: boolean;
  errors: string[];
} {
  const requirements = getPasswordRequirements(password);
  const errors = requirements.filter((r) => !r.met).map((r) => r.label);
  return { valid: errors.length === 0, errors };
}
