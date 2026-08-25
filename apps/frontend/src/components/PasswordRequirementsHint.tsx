import { getPasswordRequirements } from "@/lib/passwordPolicy";

interface PasswordRequirementsHintProps {
  password: string;
}

/**
 * Live, accessible hint showing which password requirements are met.
 * Reads rules solely from the shared password-policy module so it can
 * never drift from the backend or between pages.
 */
export function PasswordRequirementsHint({
  password,
}: PasswordRequirementsHintProps) {
  const requirements = getPasswordRequirements(password);

  return (
    <ul className="space-y-1 text-sm" aria-label="Password requirements">
      {requirements.map((req) => (
        <li
          key={req.key}
          style={{
            color: req.met
              ? "var(--success)"
              : "var(--text-muted)",
          }}
        >
          {req.met ? "✓" : "•"} {req.label}
        </li>
      ))}
    </ul>
  );
}
