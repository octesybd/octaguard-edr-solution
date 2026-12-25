import { describe, expect, it } from "vitest";
import {
  buildOtpAuthUri,
  computeTotpCode,
  formatCefEntry,
  formatRfc5424Syslog,
  generateRecoveryCodes,
  generateTotpSecret,
  hashPassword,
  issueSessionTokenWithMeta,
  maskUrl,
  parseSessionToken,
  sanitizeDomain,
  sanitizeLogField,
  validateOutboundUrl,
  validateStrictPassword,
  verifyAuditChain,
  verifyPassword,
  verifyTotpCode,
} from "../../server/security";
import { isStrictIpv4 } from "../../server/probing";
import {
  canAccessMenu,
  checkPasswordStrength,
  getRolePermissions,
  hasPermission,
} from "../../src/lib/rbac";
import { OctaGuardStore } from "../../server/store";

describe("Security Primitives & Session Tokens", () => {
  it("hashes and verifies passwords with per-user salt", () => {
    const hashed = hashPassword("OctaGuard@2026");
    expect(hashed).toContain(":");
    expect(verifyPassword("OctaGuard@2026", hashed)).toBe(true);
    expect(verifyPassword("WrongPass", hashed)).toBe(false);
  });

  it("issues and parses session tokens with unique jti", () => {
    const issued = issueSessionTokenWithMeta({
      id: "usr-1",
      email: "admin@octesy.com",
      name: "Admin",
      role: "super_admin",
      orgId: null,
      orgName: "All Organizations",
      twoFactorEnabled: false,
      authProvider: "credentials",
    });
    expect(issued.jti.length).toBeGreaterThan(8);
    const parsed = parseSessionToken(issued.token);
    expect(parsed?.jti).toBe(issued.jti);
    expect(parsed?.user.email).toBe("admin@octesy.com");
    expect(parseSessionToken(`${issued.token}tamper`)).toBeNull();
  });

  it("sanitizes domains cleanly and rejects invalid inputs", () => {
    expect(sanitizeDomain("https://Evil.Example.com/login?x=1")).toBe(
      "evil.example.com",
    );
    expect(sanitizeDomain("sub.domain-1.io")).toBe("sub.domain-1.io");
    expect(sanitizeDomain("not a domain")).toBeNull();
    expect(sanitizeDomain("localhost")).toBeNull();
  });
});

describe("RFC 6238 TOTP & Recovery Codes", () => {
  it("generates valid Base32 secret, otpauth URI, and verifies current code", () => {
    const secret = generateTotpSecret();
    expect(secret).toMatch(/^[A-Z2-7]+$/);

    const uri = buildOtpAuthUri("admin@octesy.com", secret, "OctaGuard");
    expect(uri).toContain("otpauth://totp/");
    expect(uri).toContain(`secret=${secret}`);

    const nowMs = Date.now();
    const code = computeTotpCode(secret, nowMs);
    expect(code).toMatch(/^\d{6}$/);
    expect(verifyTotpCode(secret, code, 1, nowMs)).toBe(true);
    expect(verifyTotpCode(secret, "000000", 1, nowMs + 360_000)).toBe(false);
  });

  it("generates unique recovery codes", () => {
    const codes = generateRecoveryCodes(8);
    expect(codes).toHaveLength(8);
    expect(new Set(codes).size).toBe(8);
  });
});

describe("Outbound URL Validation, IPv4 Check & SIEM Sanitization", () => {
  it("blocks private, loopback, metadata, and non-HTTP URLs", () => {
    expect(validateOutboundUrl("http://127.0.0.1:8080/hook").valid).toBe(false);
    expect(validateOutboundUrl("http://localhost/admin").valid).toBe(false);
    expect(
      validateOutboundUrl("http://169.254.169.254/latest/meta-data").valid,
    ).toBe(false);
    expect(validateOutboundUrl("https://10.0.0.5/hook").valid).toBe(false);
    expect(validateOutboundUrl("ftp://hooks.slack.com/x").valid).toBe(false);
    expect(
      validateOutboundUrl("https://hooks.slack.com/services/T0/B0/SECRET")
        .valid,
    ).toBe(true);
  });

  it("masks sensitive URL paths safely", () => {
    const masked = maskUrl(
      "https://hooks.slack.com/services/T123/B456/TOPSECRET",
    );
    expect(masked).toContain("hooks.slack.com");
    expect(masked).not.toContain("TOPSECRET");
  });

  it("enforces strict IPv4 format with no shell metacharacters", () => {
    expect(isStrictIpv4("10.42.10.12")).toBe(true);
    expect(isStrictIpv4("192.168.1.254")).toBe(true);
    expect(isStrictIpv4("999.1.1.1")).toBe(false);
    expect(isStrictIpv4("127.0.0.1; rm -rf /")).toBe(false);
    expect(isStrictIpv4("host.example.com")).toBe(false);
  });

  it("strips CRLF from SIEM CEF and RFC 5424 Syslog exports", () => {
    expect(sanitizeLogField("bad\r\nvalue")).not.toMatch(/[\r\n]/);
    const sample = {
      id: "aud-1",
      seq: 1,
      orgId: "org-1",
      actorEmail: "admin@octesy.com",
      actorRole: "super_admin" as const,
      action: "USB_APPROVED\r\nINJECT",
      target: "WKSTN-01",
      detail: "Approved\nKingston",
      ip: "10.42.10.10",
      timestamp: "2026-12-22T10:00:00.000Z",
      signaturePrefix: "abc123",
      prevHash: "0".repeat(64),
      rowHash: "a".repeat(64),
    };
    const cef = formatCefEntry(sample);
    const syslog = formatRfc5424Syslog(sample);
    expect(cef).toContain("CEF:0|Octesy|OctaGuard|2.0.0|");
    expect(cef).not.toMatch(/[\r\n]/);
    expect(syslog).toMatch(/^<\d+>1 /);
    expect(syslog).not.toMatch(/[\r\n]/);
  });
});

describe("RBAC 5-Role Permission Matrix & Hash Chain", () => {
  it("enforces granular least-privilege permissions across all 5 roles", () => {
    expect(hasPermission("super_admin", "manage_users")).toBe(true);
    expect(hasPermission("tenant_admin", "manage_users")).toBe(true);
    expect(hasPermission("tenant_admin", "export_reports")).toBe(true);

    expect(hasPermission("soc_analyst", "approve_usb")).toBe(true);
    expect(hasPermission("soc_analyst", "isolate_hosts")).toBe(true);
    expect(hasPermission("soc_analyst", "manage_users")).toBe(false);
    expect(hasPermission("soc_analyst", "manage_policies")).toBe(false);

    expect(hasPermission("auditor", "export_reports")).toBe(true);
    expect(hasPermission("auditor", "approve_usb")).toBe(false);
    expect(hasPermission("auditor", "isolate_hosts")).toBe(false);
    expect(hasPermission("auditor", "manage_endpoints")).toBe(false);

    expect(getRolePermissions("home_user")).not.toContain("manage_users");
    expect(hasPermission("home_user", "manage_endpoints")).toBe(false);
  });

  it("detects tampering in the SHA-256 audit hash chain", () => {
    const testStore = new OctaGuardStore();
    const entries = testStore.getAuditLogsReadOnly(null);
    const initial = verifyAuditChain(entries);
    expect(initial.valid).toBe(true);
    expect(initial.totalEntries).toBeGreaterThan(0);

    // Mutate a cloned entry and confirm tamper detection triggers
    const tampered = entries.map((e, idx) =>
      idx === 0 ? { ...e, detail: `${e.detail} [tampered]` } : e,
    );
    const broken = verifyAuditChain(tampered);
    expect(broken.valid).toBe(false);
    expect(broken.brokenAtSeq).toBe(entries[0]?.seq ?? 1);
  });

  it("provisions users with username, password, role, and custom menu permissions", () => {
    const testStore = new OctaGuardStore();
    const created = testStore.createUser({
      name: "Ayesha Rahman",
      username: "ayesha.soc",
      email: "ayesha@dhakafintech.com",
      password: "StrongPassword@99",
      role: "soc_analyst",
      orgId: "org-dhaka-fintech",
      orgName: "Dhaka FinTech Ltd.",
      allowedMenus: ["overview", "usb", "remote"],
    });
    expect(created.error).toBeUndefined();
    expect(created.user?.username).toBe("ayesha.soc");
    expect(created.user?.allowedMenus).toEqual(["overview", "usb", "remote"]);

    // Duplicate username rejected
    const dup = testStore.createUser({
      name: "Dup User",
      username: "ayesha.soc",
      email: "other@dhakafintech.com",
      password: "StrongPassword@99",
      role: "auditor",
      orgId: "org-dhaka-fintech",
      orgName: "Dhaka FinTech Ltd.",
    });
    expect(dup.error).toBeTruthy();

    // Login works by username AND by email
    const byUsername = testStore.authenticateUser(
      "ayesha.soc",
      "StrongPassword@99",
    );
    const byEmail = testStore.authenticateUser(
      "ayesha@dhakafintech.com",
      "StrongPassword@99",
    );
    expect(byUsername?.id).toBe(created.user?.id);
    expect(byEmail?.id).toBe(created.user?.id);
    expect(testStore.authenticateUser("ayesha.soc", "WrongPass")).toBeNull();

    // Menu permissions enforced accurately
    expect(canAccessMenu("soc_analyst", byUsername?.allowedMenus, "usb")).toBe(
      true,
    );
    expect(
      canAccessMenu("soc_analyst", byUsername?.allowedMenus, "audit"),
    ).toBe(false);
    expect(canAccessMenu("super_admin", [], "audit")).toBe(true);

    // Updating access & resetting password takes effect immediately
    const updated = testStore.updateUserAccess(created.user!.id, {
      allowedMenus: ["overview", "audit"],
      password: "NewPassword@2027",
    });
    expect(updated?.allowedMenus).toEqual(["overview", "audit"]);
    expect(
      testStore.authenticateUser("ayesha.soc", "StrongPassword@99"),
    ).toBeNull();
    expect(
      testStore.authenticateUser("ayesha.soc", "NewPassword@2027"),
    ).not.toBeNull();
  });

  it("enforces strict password policy across length and all character classes", () => {
    expect(validateStrictPassword("Short@1A").valid).toBe(false);
    expect(validateStrictPassword("alllowercase@1234").valid).toBe(false);
    expect(validateStrictPassword("ALLUPPERCASE@1234").valid).toBe(false);
    expect(validateStrictPassword("NoDigitsHere@!").valid).toBe(false);
    expect(validateStrictPassword("NoSpecialChar123").valid).toBe(false);

    const strong = "Octa!Guard#2026";
    expect(validateStrictPassword(strong).valid).toBe(true);
    const check = checkPasswordStrength(strong);
    expect(check.valid).toBe(true);
    expect(check.score).toBe(5);
  });

  it("supports custom editable user IDs, active/inactive toggle, session revocation, and activity logs", () => {
    const testStore = new OctaGuardStore();

    // Invalid ID format rejected
    const badId = testStore.createUser({
      id: "bad id!",
      name: "Invalid User",
      username: "invalid.id",
      email: "invalid@dhakafintech.com",
      password: "StrongPassword@99",
      role: "auditor",
      orgId: "org-dhaka-fintech",
      orgName: "Dhaka FinTech Ltd.",
    });
    expect(badId.error).toBeTruthy();

    // Valid custom ID accepted
    const created = testStore.createUser({
      id: "OP-DHAKA-042",
      name: "Tariq Islam",
      username: "tariq.ops",
      email: "tariq@dhakafintech.com",
      password: "StrongPassword@99",
      role: "soc_analyst",
      orgId: "org-dhaka-fintech",
      orgName: "Dhaka FinTech Ltd.",
      active: true,
    });
    expect(created.error).toBeUndefined();
    expect(created.user?.id).toBe("OP-DHAKA-042");
    expect(created.user?.active).toBe(true);

    // Duplicate custom ID rejected
    const dupId = testStore.createUser({
      id: "OP-DHAKA-042",
      name: "Another User",
      username: "another.ops",
      email: "another@dhakafintech.com",
      password: "StrongPassword@99",
      role: "auditor",
      orgId: "org-dhaka-fintech",
      orgName: "Dhaka FinTech Ltd.",
    });
    expect(dupId.error).toBeTruthy();

    // Track session and revoke on deactivation
    const nowIso = new Date().toISOString();
    const expIso = new Date(Date.now() + 3_600_000).toISOString();
    testStore.registerSession({
      jti: "jti-tariq-1",
      userId: "OP-DHAKA-042",
      email: "tariq@dhakafintech.com",
      name: "Tariq Islam",
      role: "soc_analyst",
      userAgent: "Vitest",
      ip: "10.42.10.22",
      createdAt: nowIso,
      lastActiveAt: nowIso,
      expiresAt: expIso,
      revoked: false,
    });
    expect(testStore.isSessionActive("jti-tariq-1")).toBe(true);

    const toggled = testStore.setUserActive("OP-DHAKA-042", false);
    expect(toggled?.active).toBe(false);
    expect(toggled?.status).toBe("inactive");

    const revoked = testStore.revokeAllSessionsForUser("OP-DHAKA-042");
    expect(revoked).toContain("jti-tariq-1");
    expect(testStore.isSessionActive("jti-tariq-1")).toBe(false);

    // Inactive account cannot sign in
    const loginAttempt = testStore.authenticateUserDetailed(
      "tariq.ops",
      "StrongPassword@99",
    );
    expect(loginAttempt.user).toBeUndefined();
    expect(loginAttempt.inactive).toBe(true);

    // Re-activate & rename ID
    testStore.setUserActive("OP-DHAKA-042", true);
    const renamed = testStore.updateUserAccessDetailed("OP-DHAKA-042", {
      newId: "OP-DHAKA-099",
    });
    expect(renamed.error).toBeUndefined();
    expect(renamed.user?.id).toBe("OP-DHAKA-099");
    expect(
      testStore.authenticateUserDetailed("tariq.ops", "StrongPassword@99").user
        ?.id,
    ).toBe("OP-DHAKA-099");

    // Activity monitor filters by actor, category, and query
    testStore.appendAuditLog({
      orgId: "org-dhaka-fintech",
      actorEmail: "tariq@dhakafintech.com",
      actorRole: "soc_analyst",
      action: "REPORT_DOWNLOADED",
      target: "monthly-exec.pdf",
      detail: "Downloaded Executive Security Report (PDF)",
      ip: "10.42.10.22",
      signaturePrefix: "sig_rep01",
    });
    testStore.appendAuditLog({
      orgId: "org-dhaka-fintech",
      actorEmail: "tariq@dhakafintech.com",
      actorRole: "soc_analyst",
      action: "LOGIN_SUCCESS",
      target: "portal",
      detail: "Operator signed in",
      ip: "10.42.10.22",
      signaturePrefix: "sig_lgn01",
    });

    const reportLogs = testStore.listActivityLogs(["org-dhaka-fintech"], {
      actor: "tariq@dhakafintech.com",
      category: "report",
    });
    expect(reportLogs.length).toBe(1);
    expect(reportLogs[0]?.action).toBe("REPORT_DOWNLOADED");

    const queryLogs = testStore.listActivityLogs(["org-dhaka-fintech"], {
      q: "monthly-exec.pdf",
    });
    expect(queryLogs.length).toBe(1);
  });
});
