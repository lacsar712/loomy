import { describe, expect, it } from "vitest";

import {
  isPasswordValid,
  MIN_PASSWORD_LENGTH,
} from "./passwordPolicy";

describe("passwordPolicy", () => {
  it("accepts a compliant password", () => {
    expect(isPasswordValid("Str0ng!Pass")).toBe(true);
  });

  it("rejects passwords shorter than the minimum", () => {
    const short = "Aa!bcde";
    expect(short.length).toBe(MIN_PASSWORD_LENGTH - 1);
    expect(isPasswordValid(short)).toBe(false);
    expect(isPasswordValid("Aa!bcdef")).toBe(true);
  });

  it("rejects a missing uppercase letter", () => {
    expect(isPasswordValid("password!23")).toBe(false);
  });

  it("rejects a missing lowercase letter", () => {
    expect(isPasswordValid("PASSWORD!23")).toBe(false);
  });

  it("rejects a missing special character (digits don't count)", () => {
    expect(isPasswordValid("Password123")).toBe(false);
  });

  it("accepts each of the common special characters", () => {
    for (const special of "!@#$%^&*") {
      expect(isPasswordValid(`Passw0rd${special}`)).toBe(true);
    }
  });
});
