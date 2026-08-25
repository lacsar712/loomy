/**
 * Client-side mirror of the backend password policy
 * (api/app/app/core/password_policy.py). The rule semantics must stay
 * identical: >= 8 chars, an uppercase letter, a lowercase letter, and a
 * special character (anything that is not an ASCII letter or digit).
 */

export const MIN_PASSWORD_LENGTH = 8;

export const PASSWORD_POLICY_MESSAGE = `Password must be at least ${MIN_PASSWORD_LENGTH} characters and include an uppercase letter, a lowercase letter, and a special character (e.g. !@#$%^&*).`;

const UPPERCASE_RE = /[A-Z]/;
const LOWERCASE_RE = /[a-z]/;
const SPECIAL_RE = /[^A-Za-z0-9]/;

export function isPasswordValid(password: string): boolean {
  return (
    password.length >= MIN_PASSWORD_LENGTH &&
    UPPERCASE_RE.test(password) &&
    LOWERCASE_RE.test(password) &&
    SPECIAL_RE.test(password)
  );
}
