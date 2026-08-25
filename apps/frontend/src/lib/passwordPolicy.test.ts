import { describe, expect, it } from "vitest";
import {
  MIN_PASSWORD_LENGTH,
  SPECIAL_CHARACTERS,
  getPasswordRequirements,
  validatePassword,
} from "@/lib/passwordPolicy";

describe("passwordPolicy", () => {
  it("accepts a password that meets all requirements", () => {
    const result = validatePassword("Strongpass!");
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("accepts every special character accepted by the backend", () => {
    for (const ch of SPECIAL_CHARACTERS) {
      expect(validatePassword(`Abcdefg${ch}`).valid).toBe(true);
    }
  });

  it("rejects passwords shorter than the minimum length", () => {
    const result = validatePassword("a".repeat(MIN_PASSWORD_LENGTH - 1));
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toMatch(/at least 8 characters/i);
  });

  it("rejects a password without an uppercase letter", () => {
    const result = validatePassword("abcdefg!");
    expect(result.valid).toBe(false);
    expect(result.errors.join(" ")).toMatch(/uppercase/i);
  });

  it("rejects a password without a lowercase letter", () => {
    const result = validatePassword("ABCDEFG!");
    expect(result.valid).toBe(false);
    expect(result.errors.join(" ")).toMatch(/lowercase/i);
  });

  it("rejects a password without a special character", () => {
    const result = validatePassword("Abcdefgh");
    expect(result.valid).toBe(false);
    expect(result.errors.join(" ")).toMatch(/special/i);
  });

  it("reports each requirement as unmet for an empty password", () => {
    const reqs = getPasswordRequirements("");
    expect(reqs.every((r) => !r.met)).toBe(true);
  });

  it("marks requirements met individually as the password grows", () => {
    let reqs = getPasswordRequirements("a");
    expect(reqs.find((r) => r.key === "lowercase")?.met).toBe(true);
    expect(reqs.find((r) => r.key === "uppercase")?.met).toBe(false);

    reqs = getPasswordRequirements("Aa");
    expect(reqs.find((r) => r.key === "uppercase")?.met).toBe(true);
    expect(reqs.find((r) => r.key === "special")?.met).toBe(false);

    reqs = getPasswordRequirements("Aa!");
    expect(reqs.find((r) => r.key === "special")?.met).toBe(true);
    expect(reqs.find((r) => r.key === "length")?.met).toBe(false);

    reqs = getPasswordRequirements("Aa!bcdef");
    expect(reqs.find((r) => r.key === "length")?.met).toBe(true);
    expect(validatePassword("Aa!bcdef").valid).toBe(true);
  });
});
