import { describe, expect, it } from "vitest";
import {
  PASSWORD_MIN_LENGTH,
  getPasswordRequirements,
  isPasswordValid,
  passwordPolicyError,
} from "@/lib/passwordPolicy";

// Mirrors tests/test_password_policy.py on the backend: the client-side
// rule set must agree with the server's so hints never contradict the
// 400 the API would return.

describe("passwordPolicy", () => {
  it("accepts passwords the backend accepts", () => {
    for (const password of ["Abcdefg!", "Str0ng!Password", "Password123#", "xY!abcdef"]) {
      expect(isPasswordValid(password)).toBe(true);
      expect(passwordPolicyError(password)).toBeNull();
    }
  });

  it("rejects passwords the backend rejects", () => {
    const weak = [
      "",
      "Ab!123", // too short
      "abcdefg!", // no uppercase
      "ABCDEFG!", // no lowercase
      "Abcdefg1", // no special character
      "password1!", // no uppercase
      "        ", // spaces are not letters or special characters
    ];
    for (const password of weak) {
      expect(isPasswordValid(password)).toBe(false);
      expect(passwordPolicyError(password)).not.toBeNull();
    }
  });

  it("reports every unmet requirement, not just the first", () => {
    const requirements = getPasswordRequirements("abc");
    const met = requirements.filter((r) => r.met).map((r) => r.key);
    expect(met).toEqual(["lowercase"]);
    const message = passwordPolicyError("abc") ?? "";
    expect(message).toContain(`${PASSWORD_MIN_LENGTH} characters`);
    expect(message).toContain("uppercase");
    expect(message).toContain("special character");
    expect(message).not.toContain("lowercase");
  });
});
