// Frontend mirror of the backend password policy
// (api/app/app/core/password_policy.py). Keep these rules in sync: a
// password must be at least MIN_PASSWORD_LENGTH characters and contain an
// uppercase letter, a lowercase letter, and a special character. This is
// used only for instant, client-side hinting -- the backend remains the
// authoritative check.

export const MIN_PASSWORD_LENGTH = 8;

// Mirrors Python's string.punctuation.
export const SPECIAL_CHARACTERS = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

export const PASSWORD_REQUIREMENTS_MESSAGE =
  "Password must be at least 8 characters and include an uppercase letter, a lowercase letter, and a special character.";

export function isPasswordValid(password: string): boolean {
  if (password.length < MIN_PASSWORD_LENGTH) return false;
  if (!/[A-Z]/.test(password)) return false;
  if (!/[a-z]/.test(password)) return false;
  const hasSpecial = [...password].some((c) => SPECIAL_CHARACTERS.includes(c));
  if (!hasSpecial) return false;
  return true;
}
