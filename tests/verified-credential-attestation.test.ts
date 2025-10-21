import { describe, expect, it } from "vitest";
import { Cl } from "@stacks/transactions";

const accounts = simnet.getAccounts();
const deployer = accounts.get("deployer")!;
const authority1 = accounts.get("wallet_1")!;
const authority2 = accounts.get("wallet_2")!;
const user1 = accounts.get("wallet_3")!;
const user2 = accounts.get("wallet_4")!;

const contractName = "verified-credential-attestation";
const authorityRegistryName = "attestation-authority-registry";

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

// Helper function to issue a credential
function issueCredential(
  bnsName: string,
  credType: string,
  credData: string,
  validUntil: number,
  issuer: string
) {
  const signature = new Uint8Array(65).fill(0); // Dummy signature
  return simnet.callPublicFn(
    contractName,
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

describe("Verified Credential Attestation - Contract Initialization", () => {
  it("ensures simnet is well initialized", () => {
    expect(simnet.blockHeight).toBeDefined();
  });

  it("initializes with zero total credentials", () => {
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-total-credentials",
      [],
      deployer
    );
    expect(result).toBeUint(0);
  });

  it("initializes with zero valid credentials", () => {
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-valid-credentials",
      [],
      deployer
    );
    expect(result).toBeUint(0);
  });

  it("initializes with credential ID nonce at 0", () => {
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-credential-id-nonce",
      [],
      deployer
    );
    expect(result).toBeUint(0);
  });
});

describe("Verified Credential Attestation - Credential Issuance", () => {
  it("allows active authority to issue a credential", () => {
    // Register authority
    registerAuthority(authority1, "UNHCR");

    // Issue credential
    const { result } = issueCredential(
      "refugee-001",
      "identity",
      "hash-of-identity-document",
      simnet.blockHeight + 1000,
      authority1
    );

    expect(result).toBeOk(Cl.uint(1));
  });

  it("increments total credentials after issuance", () => {
    registerAuthority(authority1, "Red Cross");

    issueCredential(
      "refugee-002",
      "vaccination",
      "hash-of-vaccination-record",
      simnet.blockHeight + 1000,
      authority1
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-total-credentials",
      [],
      deployer
    );

    expect(result).toBeUint(1);
  });

  it("increments valid credentials after issuance", () => {
    registerAuthority(authority1, "WHO");

    issueCredential(
      "refugee-003",
      "residence",
      "hash-of-residence-proof",
      simnet.blockHeight + 1000,
      authority1
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-valid-credentials",
      [],
      deployer
    );

    expect(result).toBeUint(1);
  });

  it("stores credential data correctly", () => {
    registerAuthority(authority1, "MSF");

    const bnsName = "refugee-004";
    const credType = "medical";
    const credData = "hash-of-medical-record";
    const validUntil = simnet.blockHeight + 1000;

    const { result: issueResult } = issueCredential(
      bnsName,
      credType,
      credData,
      validUntil,
      authority1
    );

    const credentialId = issueResult.expectOk();

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-credential",
      [credentialId],
      deployer
    );

    const credential = result.expectSome();
    expect(credential).toHaveTupleProperty("bns-name", Cl.stringAscii(bnsName));
    expect(credential).toHaveTupleProperty("issuer", Cl.principal(authority1));
    expect(credential).toHaveTupleProperty("credential-type", Cl.stringAscii(credType));
    expect(credential).toHaveTupleProperty("credential-data", Cl.stringAscii(credData));
    expect(credential).toHaveTupleProperty("status", Cl.stringAscii("valid"));
  });

  it("adds credential to user's credential list", () => {
    registerAuthority(authority1, "IRC");

    const bnsName = "refugee-005";

    issueCredential(
      bnsName,
      "education",
      "hash-of-education-certificate",
      simnet.blockHeight + 1000,
      authority1
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-user-credentials",
      [Cl.stringAscii(bnsName)],
      deployer
    );

    expect(result).toBeSome();
  });

  it("fails when non-authority tries to issue credential", () => {
    const { result } = issueCredential(
      "refugee-006",
      "identity",
      "hash-of-document",
      simnet.blockHeight + 1000,
      user1
    );

    expect(result).toBeErr(Cl.uint(101)); // ERR_NOT_AUTHORITY
  });

  it("fails with empty BNS name", () => {
    registerAuthority(authority1, "Test Org");

    const signature = new Uint8Array(65).fill(0);
    const { result } = simnet.callPublicFn(
      contractName,
      "issue-credential",
      [
        Cl.stringAscii(""),
        Cl.stringAscii("identity"),
        Cl.stringAscii("hash-of-document"),
        Cl.uint(simnet.blockHeight + 1000),
        Cl.buffer(signature)
      ],
      authority1
    );

    expect(result).toBeErr(Cl.uint(200)); // ERR_INVALID_BNS_NAME
  });

  it("fails with empty credential type", () => {
    registerAuthority(authority1, "Test Org 2");

    const signature = new Uint8Array(65).fill(0);
    const { result } = simnet.callPublicFn(
      contractName,
      "issue-credential",
      [
        Cl.stringAscii("refugee-007"),
        Cl.stringAscii(""),
        Cl.stringAscii("hash-of-document"),
        Cl.uint(simnet.blockHeight + 1000),
        Cl.buffer(signature)
      ],
      authority1
    );

    expect(result).toBeErr(Cl.uint(201)); // ERR_INVALID_CREDENTIAL_TYPE
  });

  it("fails with empty credential data", () => {
    registerAuthority(authority1, "Test Org 3");

    const signature = new Uint8Array(65).fill(0);
    const { result } = simnet.callPublicFn(
      contractName,
      "issue-credential",
      [
        Cl.stringAscii("refugee-008"),
        Cl.stringAscii("identity"),
        Cl.stringAscii(""),
        Cl.uint(simnet.blockHeight + 1000),
        Cl.buffer(signature)
      ],
      authority1
    );

    expect(result).toBeErr(Cl.uint(202)); // ERR_INVALID_CREDENTIAL_DATA
  });

  it("fails with expiration in the past", () => {
    registerAuthority(authority1, "Test Org 4");

    const { result } = issueCredential(
      "refugee-009",
      "identity",
      "hash-of-document",
      simnet.blockHeight - 1, // Past expiration
      authority1
    );

    expect(result).toBeErr(Cl.uint(204)); // ERR_INVALID_EXPIRATION
  });
});

describe("Verified Credential Attestation - Credential Queries", () => {
  it("returns none for non-existent credential", () => {
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-credential",
      [Cl.uint(999)],
      deployer
    );

    expect(result).toBeNone();
  });

  it("correctly identifies existing credentials", () => {
    registerAuthority(authority1, "Query Test Org");

    const { result: issueResult } = issueCredential(
      "refugee-010",
      "identity",
      "hash-of-document",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "is-credential-exists",
      [credentialId],
      deployer
    );

    expect(result).toBeBool(true);
  });

  it("correctly identifies valid credentials", () => {
    registerAuthority(authority1, "Valid Test Org");

    const { result: issueResult } = issueCredential(
      "refugee-011",
      "vaccination",
      "hash-of-vaccination",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "is-credential-valid",
      [credentialId],
      deployer
    );

    expect(result).toBeBool(true);
  });
});

describe("Verified Credential Attestation - Credential Revocation", () => {
  it("allows issuer to revoke their credential", () => {
    registerAuthority(authority1, "Revoke Test Org");

    const { result: issueResult } = issueCredential(
      "refugee-012",
      "identity",
      "hash-of-document",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    const { result } = simnet.callPublicFn(
      contractName,
      "revoke-credential",
      [credentialId],
      authority1
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("updates credential status to revoked", () => {
    registerAuthority(authority1, "Status Revoke Org");

    const { result: issueResult } = issueCredential(
      "refugee-013",
      "residence",
      "hash-of-residence",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    simnet.callPublicFn(
      contractName,
      "revoke-credential",
      [credentialId],
      authority1
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-credential",
      [credentialId],
      deployer
    );

    const credential = result.expectSome();
    expect(credential).toHaveTupleProperty("status", Cl.stringAscii("revoked"));
  });

  it("reflects revoked status in is-credential-valid", () => {
    registerAuthority(authority1, "Valid Check Org");

    const { result: issueResult } = issueCredential(
      "refugee-014",
      "medical",
      "hash-of-medical",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    simnet.callPublicFn(
      contractName,
      "revoke-credential",
      [credentialId],
      authority1
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "is-credential-valid",
      [credentialId],
      deployer
    );

    expect(result).toBeBool(false);
  });

  it("decrements valid credentials counter when revoking", () => {
    registerAuthority(authority1, "Counter Revoke Org");

    const { result: issueResult } = issueCredential(
      "refugee-015",
      "education",
      "hash-of-education",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    let { result } = simnet.callReadOnlyFn(
      contractName,
      "get-valid-credentials",
      [],
      deployer
    );
    const beforeCount = result;

    simnet.callPublicFn(
      contractName,
      "revoke-credential",
      [credentialId],
      authority1
    );

    ({ result } = simnet.callReadOnlyFn(
      contractName,
      "get-valid-credentials",
      [],
      deployer
    ));

    expect(result).toBeUint(Number(beforeCount.value) - 1);
  });

  it("allows contract owner to revoke any credential", () => {
    registerAuthority(authority1, "Owner Revoke Org");

    const { result: issueResult } = issueCredential(
      "refugee-016",
      "identity",
      "hash-of-document",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    const { result } = simnet.callPublicFn(
      contractName,
      "revoke-credential",
      [credentialId],
      deployer
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("fails when non-issuer tries to revoke", () => {
    registerAuthority(authority1, "Non-Issuer Revoke Org");

    const { result: issueResult } = issueCredential(
      "refugee-017",
      "vaccination",
      "hash-of-vaccination",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    const { result } = simnet.callPublicFn(
      contractName,
      "revoke-credential",
      [credentialId],
      user1
    );

    expect(result).toBeErr(Cl.uint(303)); // ERR_NOT_CREDENTIAL_ISSUER
  });

  it("fails when revoking already revoked credential", () => {
    registerAuthority(authority1, "Double Revoke Org");

    const { result: issueResult } = issueCredential(
      "refugee-018",
      "residence",
      "hash-of-residence",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    simnet.callPublicFn(
      contractName,
      "revoke-credential",
      [credentialId],
      authority1
    );

    const { result } = simnet.callPublicFn(
      contractName,
      "revoke-credential",
      [credentialId],
      authority1
    );

    expect(result).toBeErr(Cl.uint(302)); // ERR_CREDENTIAL_REVOKED
  });

  it("fails when revoking non-existent credential", () => {
    const { result } = simnet.callPublicFn(
      contractName,
      "revoke-credential",
      [Cl.uint(999)],
      deployer
    );

    expect(result).toBeErr(Cl.uint(300)); // ERR_CREDENTIAL_NOT_FOUND
  });
});

describe("Verified Credential Attestation - Expiration Management", () => {
  it("allows issuer to update credential expiration", () => {
    registerAuthority(authority1, "Expiration Update Org");

    const { result: issueResult } = issueCredential(
      "refugee-019",
      "medical",
      "hash-of-medical",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();
    const newExpiration = simnet.blockHeight + 2000;

    const { result } = simnet.callPublicFn(
      contractName,
      "update-credential-expiration",
      [credentialId, Cl.uint(newExpiration)],
      authority1
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("correctly updates expiration in storage", () => {
    registerAuthority(authority1, "Expiration Storage Org");

    const { result: issueResult } = issueCredential(
      "refugee-020",
      "education",
      "hash-of-education",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();
    const newExpiration = simnet.blockHeight + 2000;

    simnet.callPublicFn(
      contractName,
      "update-credential-expiration",
      [credentialId, Cl.uint(newExpiration)],
      authority1
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-credential",
      [credentialId],
      deployer
    );

    const credential = result.expectSome();
    expect(credential).toHaveTupleProperty("valid-until", Cl.uint(newExpiration));
  });

  it("fails when non-issuer tries to update expiration", () => {
    registerAuthority(authority1, "Non-Issuer Expiration Org");

    const { result: issueResult } = issueCredential(
      "refugee-021",
      "identity",
      "hash-of-document",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    const { result } = simnet.callPublicFn(
      contractName,
      "update-credential-expiration",
      [credentialId, Cl.uint(simnet.blockHeight + 2000)],
      user1
    );

    expect(result).toBeErr(Cl.uint(303)); // ERR_NOT_CREDENTIAL_ISSUER
  });

  it("fails when updating expiration of revoked credential", () => {
    registerAuthority(authority1, "Revoked Expiration Org");

    const { result: issueResult } = issueCredential(
      "refugee-022",
      "vaccination",
      "hash-of-vaccination",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    simnet.callPublicFn(
      contractName,
      "revoke-credential",
      [credentialId],
      authority1
    );

    const { result } = simnet.callPublicFn(
      contractName,
      "update-credential-expiration",
      [credentialId, Cl.uint(simnet.blockHeight + 2000)],
      authority1
    );

    expect(result).toBeErr(Cl.uint(302)); // ERR_CREDENTIAL_REVOKED
  });

  it("fails with expiration in the past", () => {
    registerAuthority(authority1, "Past Expiration Org");

    const { result: issueResult } = issueCredential(
      "refugee-023",
      "residence",
      "hash-of-residence",
      simnet.blockHeight + 1000,
      authority1
    );

    const credentialId = issueResult.expectOk();

    const { result } = simnet.callPublicFn(
      contractName,
      "update-credential-expiration",
      [credentialId, Cl.uint(simnet.blockHeight - 1)],
      authority1
    );

    expect(result).toBeErr(Cl.uint(204)); // ERR_INVALID_EXPIRATION
  });
});