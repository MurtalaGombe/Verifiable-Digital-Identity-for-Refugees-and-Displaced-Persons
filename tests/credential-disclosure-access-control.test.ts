import { describe, expect, it } from "vitest";
import { Cl } from "@stacks/transactions";

const accounts = simnet.getAccounts();
const deployer = accounts.get("deployer")!;
const authority1 = accounts.get("wallet_1")!;
const identityOwner = accounts.get("wallet_2")!;
const requester1 = accounts.get("wallet_3")!;
const requester2 = accounts.get("wallet_4")!;

const contractName = "credential-disclosure-access-control";
const credentialContractName = "verified-credential-attestation";
const authorityRegistryName = "attestation-authority-registry";
const bnsRegistryName = "bns-digital-identity-registry";

// Helper function to register an authority
function registerAuthority(authority: string, orgName: string) {
  return simnet.callPublicFn(
    authorityRegistryName,
    "register-authority",
    [
      Cl.principal(authority),
      Cl.stringAscii(orgName),
      Cl.stringAscii(`contact@${orgName.toLowerCase()}.org`)
    ],
    deployer
  );
}

// Helper function to register a BNS identity
function registerIdentity(bnsName: string, owner: string) {
  return simnet.callPublicFn(
    bnsRegistryName,
    "register-identity",
    [Cl.stringAscii(bnsName), Cl.principal(owner)],
    deployer
  );
}

// Helper function to issue a credential
function issueCredential(
  bnsName: string,
  credType: string,
  credData: string,
  validUntil: number,
  issuer: string
) {
  const signature = new Uint8Array(65).fill(0);
  return simnet.callPublicFn(
    credentialContractName,
    "issue-credential",
    [
      Cl.stringAscii(bnsName),
      Cl.stringAscii(credType),
      Cl.stringAscii(credData),
      Cl.uint(validUntil),
      Cl.buffer(signature)
    ],
    issuer
  );
}

// Helper function to request disclosure
function requestDisclosure(
  bnsName: string,
  credentialId: number,
  permissions: string,
  requester: string
) {
  return simnet.callPublicFn(
    contractName,
    "request-disclosure",
    [
      Cl.stringAscii(bnsName),
      Cl.uint(credentialId),
      Cl.stringAscii(permissions)
    ],
    requester
  );
}

describe("Credential Disclosure - Contract Initialization", () => {
  it("ensures simnet is well initialized", () => {
    expect(simnet.blockHeight).toBeDefined();
  });

  it("initializes with zero total disclosures", () => {
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-total-disclosures",
      [],
      deployer
    );
    expect(result).toBeUint(0);
  });

  it("initializes with zero approved disclosures", () => {
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-approved-disclosures",
      [],
      deployer
    );
    expect(result).toBeUint(0);
  });

  it("initializes with zero denied disclosures", () => {
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-denied-disclosures",
      [],
      deployer
    );
    expect(result).toBeUint(0);
  });
});

describe("Credential Disclosure - Disclosure Requests", () => {
  it("allows requester to request disclosure of a valid credential", () => {
    // Setup: Register authority, identity, and issue credential
    registerAuthority(authority1, "Test Org");
    registerIdentity("refugee-001", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-001",
      "identity",
      "hash-of-document",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    // Request disclosure
    const { result } = requestDisclosure(
      "refugee-001",
      credentialId,
      "view",
      requester1
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("increments total disclosures after request", () => {
    registerAuthority(authority1, "Disclosure Org");
    registerIdentity("refugee-002", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-002",
      "vaccination",
      "hash-of-vaccination",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-002", credentialId, "verify", requester1);

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-total-disclosures",
      [],
      deployer
    );

    expect(result).toBeUint(1);
  });

  it("stores disclosure request with pending status", () => {
    registerAuthority(authority1, "Pending Org");
    registerIdentity("refugee-003", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-003",
      "residence",
      "hash-of-residence",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-003", credentialId, "full", requester1);

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-disclosure",
      [
        Cl.stringAscii("refugee-003"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      deployer
    );

    const disclosure = result.expectSome();
    expect(disclosure).toHaveTupleProperty("permissions", Cl.stringAscii("full"));
    expect(disclosure).toHaveTupleProperty("approved", Cl.uint(0)); // APPROVAL_PENDING
  });

  it("fails with invalid BNS name", () => {
    registerAuthority(authority1, "Invalid BNS Org");
    registerIdentity("refugee-004", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-004",
      "medical",
      "hash-of-medical",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    const { result } = requestDisclosure("", credentialId, "view", requester1);

    expect(result).toBeErr(Cl.uint(200)); // ERR_INVALID_BNS_NAME
  });

  it("fails with invalid permissions", () => {
    registerAuthority(authority1, "Invalid Perm Org");
    registerIdentity("refugee-005", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-005",
      "education",
      "hash-of-education",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    const { result } = simnet.callPublicFn(
      contractName,
      "request-disclosure",
      [
        Cl.stringAscii("refugee-005"),
        Cl.uint(credentialId),
        Cl.stringAscii("invalid-permission")
      ],
      requester1
    );

    expect(result).toBeErr(Cl.uint(201)); // ERR_INVALID_PERMISSIONS
  });

  it("fails when requesting disclosure of invalid credential", () => {
    const { result } = requestDisclosure(
      "refugee-006",
      999,
      "view",
      requester1
    );

    expect(result).toBeErr(Cl.uint(303)); // ERR_CREDENTIAL_NOT_VALID
  });

  it("fails when disclosure request already exists", () => {
    registerAuthority(authority1, "Duplicate Org");
    registerIdentity("refugee-007", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-007",
      "identity",
      "hash-of-document",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-007", credentialId, "view", requester1);

    const { result } = requestDisclosure(
      "refugee-007",
      credentialId,
      "view",
      requester1
    );

    expect(result).toBeErr(Cl.uint(301)); // ERR_DISCLOSURE_ALREADY_EXISTS
  });
});

describe("Credential Disclosure - Approval", () => {
  it("allows identity owner to approve disclosure", () => {
    registerAuthority(authority1, "Approval Org");
    registerIdentity("refugee-008", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-008",
      "vaccination",
      "hash-of-vaccination",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-008", credentialId, "view", requester1);

    const { result } = simnet.callPublicFn(
      contractName,
      "approve-disclosure",
      [
        Cl.stringAscii("refugee-008"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("updates disclosure status to approved", () => {
    registerAuthority(authority1, "Status Approval Org");
    registerIdentity("refugee-009", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-009",
      "residence",
      "hash-of-residence",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-009", credentialId, "verify", requester1);

    simnet.callPublicFn(
      contractName,
      "approve-disclosure",
      [
        Cl.stringAscii("refugee-009"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-disclosure",
      [
        Cl.stringAscii("refugee-009"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      deployer
    );

    const disclosure = result.expectSome();
    expect(disclosure).toHaveTupleProperty("approved", Cl.uint(1)); // APPROVAL_APPROVED
  });

  it("increments approved disclosures counter", () => {
    registerAuthority(authority1, "Counter Approval Org");
    registerIdentity("refugee-010", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-010",
      "medical",
      "hash-of-medical",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-010", credentialId, "full", requester1);

    simnet.callPublicFn(
      contractName,
      "approve-disclosure",
      [
        Cl.stringAscii("refugee-010"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-approved-disclosures",
      [],
      deployer
    );

    expect(result).toBeUint(1);
  });

  it("reflects approved status in is-disclosure-approved", () => {
    registerAuthority(authority1, "Check Approval Org");
    registerIdentity("refugee-011", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-011",
      "education",
      "hash-of-education",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-011", credentialId, "view", requester1);

    simnet.callPublicFn(
      contractName,
      "approve-disclosure",
      [
        Cl.stringAscii("refugee-011"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "is-disclosure-approved",
      [
        Cl.stringAscii("refugee-011"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      deployer
    );

    expect(result).toBeBool(true);
  });

  it("fails when non-owner tries to approve", () => {
    registerAuthority(authority1, "Non-Owner Approval Org");
    registerIdentity("refugee-012", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-012",
      "identity",
      "hash-of-document",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-012", credentialId, "view", requester1);

    const { result } = simnet.callPublicFn(
      contractName,
      "approve-disclosure",
      [
        Cl.stringAscii("refugee-012"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      requester2
    );

    expect(result).toBeErr(Cl.uint(101)); // ERR_NOT_IDENTITY_OWNER
  });

  it("fails when approving non-existent disclosure", () => {
    registerIdentity("refugee-013", identityOwner);

    const { result } = simnet.callPublicFn(
      contractName,
      "approve-disclosure",
      [
        Cl.stringAscii("refugee-013"),
        Cl.uint(999),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    expect(result).toBeErr(Cl.uint(300)); // ERR_DISCLOSURE_NOT_FOUND
  });

  it("fails when approving already approved disclosure", () => {
    registerAuthority(authority1, "Double Approval Org");
    registerIdentity("refugee-014", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-014",
      "vaccination",
      "hash-of-vaccination",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-014", credentialId, "view", requester1);

    simnet.callPublicFn(
      contractName,
      "approve-disclosure",
      [
        Cl.stringAscii("refugee-014"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    const { result } = simnet.callPublicFn(
      contractName,
      "approve-disclosure",
      [
        Cl.stringAscii("refugee-014"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    expect(result).toBeErr(Cl.uint(304)); // ERR_ALREADY_APPROVED
  });
});

describe("Credential Disclosure - Denial", () => {
  it("allows identity owner to deny disclosure", () => {
    registerAuthority(authority1, "Denial Org");
    registerIdentity("refugee-015", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-015",
      "residence",
      "hash-of-residence",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-015", credentialId, "view", requester1);

    const { result } = simnet.callPublicFn(
      contractName,
      "deny-disclosure",
      [
        Cl.stringAscii("refugee-015"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("updates disclosure status to denied", () => {
    registerAuthority(authority1, "Status Denial Org");
    registerIdentity("refugee-016", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-016",
      "medical",
      "hash-of-medical",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-016", credentialId, "verify", requester1);

    simnet.callPublicFn(
      contractName,
      "deny-disclosure",
      [
        Cl.stringAscii("refugee-016"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-disclosure",
      [
        Cl.stringAscii("refugee-016"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      deployer
    );

    const disclosure = result.expectSome();
    expect(disclosure).toHaveTupleProperty("approved", Cl.uint(2)); // APPROVAL_DENIED
  });

  it("increments denied disclosures counter", () => {
    registerAuthority(authority1, "Counter Denial Org");
    registerIdentity("refugee-017", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-017",
      "education",
      "hash-of-education",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-017", credentialId, "full", requester1);

    simnet.callPublicFn(
      contractName,
      "deny-disclosure",
      [
        Cl.stringAscii("refugee-017"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-denied-disclosures",
      [],
      deployer
    );

    expect(result).toBeUint(1);
  });

  it("fails when non-owner tries to deny", () => {
    registerAuthority(authority1, "Non-Owner Denial Org");
    registerIdentity("refugee-018", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-018",
      "identity",
      "hash-of-document",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-018", credentialId, "view", requester1);

    const { result } = simnet.callPublicFn(
      contractName,
      "deny-disclosure",
      [
        Cl.stringAscii("refugee-018"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      requester2
    );

    expect(result).toBeErr(Cl.uint(101)); // ERR_NOT_IDENTITY_OWNER
  });

  it("fails when denying already denied disclosure", () => {
    registerAuthority(authority1, "Double Denial Org");
    registerIdentity("refugee-019", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-019",
      "vaccination",
      "hash-of-vaccination",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-019", credentialId, "view", requester1);

    simnet.callPublicFn(
      contractName,
      "deny-disclosure",
      [
        Cl.stringAscii("refugee-019"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    const { result } = simnet.callPublicFn(
      contractName,
      "deny-disclosure",
      [
        Cl.stringAscii("refugee-019"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    expect(result).toBeErr(Cl.uint(305)); // ERR_ALREADY_DENIED
  });
});

describe("Credential Disclosure - Revocation", () => {
  it("allows identity owner to revoke disclosure", () => {
    registerAuthority(authority1, "Revocation Org");
    registerIdentity("refugee-020", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-020",
      "residence",
      "hash-of-residence",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-020", credentialId, "view", requester1);

    simnet.callPublicFn(
      contractName,
      "approve-disclosure",
      [
        Cl.stringAscii("refugee-020"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    const { result } = simnet.callPublicFn(
      contractName,
      "revoke-disclosure",
      [
        Cl.stringAscii("refugee-020"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("removes disclosure record after revocation", () => {
    registerAuthority(authority1, "Remove Revocation Org");
    registerIdentity("refugee-021", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-021",
      "medical",
      "hash-of-medical",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-021", credentialId, "verify", requester1);

    simnet.callPublicFn(
      contractName,
      "approve-disclosure",
      [
        Cl.stringAscii("refugee-021"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    simnet.callPublicFn(
      contractName,
      "revoke-disclosure",
      [
        Cl.stringAscii("refugee-021"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-disclosure",
      [
        Cl.stringAscii("refugee-021"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      deployer
    );

    expect(result).toBeNone();
  });

  it("decrements total disclosures counter after revocation", () => {
    registerAuthority(authority1, "Counter Revocation Org");
    registerIdentity("refugee-022", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-022",
      "education",
      "hash-of-education",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-022", credentialId, "full", requester1);

    let { result } = simnet.callReadOnlyFn(
      contractName,
      "get-total-disclosures",
      [],
      deployer
    );
    const beforeCount = result;

    simnet.callPublicFn(
      contractName,
      "revoke-disclosure",
      [
        Cl.stringAscii("refugee-022"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      identityOwner
    );

    ({ result } = simnet.callReadOnlyFn(
      contractName,
      "get-total-disclosures",
      [],
      deployer
    ));

    expect(result).toBeUint(Number(beforeCount.value) - 1);
  });

  it("fails when non-owner tries to revoke", () => {
    registerAuthority(authority1, "Non-Owner Revocation Org");
    registerIdentity("refugee-023", identityOwner);

    const { result: issueResult } = issueCredential(
      "refugee-023",
      "identity",
      "hash-of-document",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = Number(issueResult.expectOk().value);

    requestDisclosure("refugee-023", credentialId, "view", requester1);

    const { result } = simnet.callPublicFn(
      contractName,
      "revoke-disclosure",
      [
        Cl.stringAscii("refugee-023"),
        Cl.uint(credentialId),
        Cl.principal(requester1)
      ],
      requester2
    );

    expect(result).toBeErr(Cl.uint(101)); // ERR_NOT_IDENTITY_OWNER
  });
});