import { describe, expect, it } from "vitest";
import { Cl } from "@stacks/transactions";

const accounts = simnet.getAccounts();
const deployer = accounts.get("deployer")!;
const wallet1 = accounts.get("wallet_1")!;
const wallet2 = accounts.get("wallet_2")!;
const wallet3 = accounts.get("wallet_3")!;

const contractName = "attestation-authority-registry";

describe("Attestation Authority Registry - Contract Initialization", () => {
  it("ensures simnet is well initialized", () => {
    expect(simnet.blockHeight).toBeDefined();
  });

  it("initializes with zero total authorities", () => {
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-total-authorities",
      [],
      deployer
    );
    expect(result).toBeUint(0);
  });

  it("initializes with zero active authorities", () => {
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-active-authorities",
      [],
      deployer
    );
    expect(result).toBeUint(0);
  });
});

describe("Attestation Authority Registry - Authority Registration", () => {
  it("allows contract owner to register a new authority", () => {
    const organization = Cl.stringAscii("UNHCR");
    const contact = Cl.stringAscii("contact@unhcr.org");

    const { result } = simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("increments total authorities after registration", () => {
    const organization = Cl.stringAscii("Red Cross");
    const contact = Cl.stringAscii("contact@redcross.org");

    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-total-authorities",
      [],
      deployer
    );

    expect(result).toBeUint(1);
  });

  it("increments active authorities after registration", () => {
    const organization = Cl.stringAscii("WHO");
    const contact = Cl.stringAscii("contact@who.int");

    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-active-authorities",
      [],
      deployer
    );

    expect(result).toBeUint(1);
  });

  it("stores authority data correctly", () => {
    const organization = Cl.stringAscii("Doctors Without Borders");
    const contact = Cl.stringAscii("contact@msf.org");

    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-authority",
      [Cl.principal(wallet1)],
      deployer
    );

    expect(result).toBeSome(
      Cl.tuple({
        organization: organization,
        contact: contact,
        "verified-at": Cl.uint(simnet.blockHeight - 1),
        status: Cl.stringAscii("active")
      })
    );
  });

  it("fails when non-owner tries to register authority", () => {
    const organization = Cl.stringAscii("Test Org");
    const contact = Cl.stringAscii("test@org.com");

    const { result } = simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet2), organization, contact],
      wallet1
    );

    expect(result).toBeErr(Cl.uint(100)); // ERR_UNAUTHORIZED
  });

  it("fails when organization name is empty", () => {
    const emptyOrg = Cl.stringAscii("");
    const contact = Cl.stringAscii("contact@org.com");

    const { result } = simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), emptyOrg, contact],
      deployer
    );

    expect(result).toBeErr(Cl.uint(200)); // ERR_INVALID_ORGANIZATION_NAME
  });

  it("fails when contact is empty", () => {
    const organization = Cl.stringAscii("Test Org");
    const emptyContact = Cl.stringAscii("");

    const { result } = simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, emptyContact],
      deployer
    );

    expect(result).toBeErr(Cl.uint(201)); // ERR_INVALID_CONTACT
  });

  it("fails when authority already exists", () => {
    const organization = Cl.stringAscii("Existing Org");
    const contact = Cl.stringAscii("contact@existing.org");

    // First registration succeeds
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    // Second registration with same principal fails
    const { result } = simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), Cl.stringAscii("Different Org"), Cl.stringAscii("different@org.com")],
      deployer
    );

    expect(result).toBeErr(Cl.uint(300)); // ERR_AUTHORITY_ALREADY_EXISTS
  });
});

describe("Attestation Authority Registry - Authority Queries", () => {
  it("returns none for non-existent authority", () => {
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-authority",
      [Cl.principal(wallet1)],
      deployer
    );

    expect(result).toBeNone();
  });

  it("correctly identifies registered authorities", () => {
    const organization = Cl.stringAscii("Test Authority");
    const contact = Cl.stringAscii("test@authority.org");

    // Before registration
    let { result } = simnet.callReadOnlyFn(
      contractName,
      "is-authority-registered",
      [Cl.principal(wallet1)],
      deployer
    );
    expect(result).toBeBool(false);

    // Register authority
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    // After registration
    ({ result } = simnet.callReadOnlyFn(
      contractName,
      "is-authority-registered",
      [Cl.principal(wallet1)],
      deployer
    ));
    expect(result).toBeBool(true);
  });

  it("correctly identifies active authorities", () => {
    const organization = Cl.stringAscii("Active Authority");
    const contact = Cl.stringAscii("active@authority.org");

    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "is-authority-active",
      [Cl.principal(wallet1)],
      deployer
    );

    expect(result).toBeBool(true);
  });
});

describe("Attestation Authority Registry - Status Management", () => {
  it("allows contract owner to update authority status", () => {
    const organization = Cl.stringAscii("Status Test Org");
    const contact = Cl.stringAscii("status@test.org");

    // Register authority
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    // Update status to revoked
    const { result } = simnet.callPublicFn(
      contractName,
      "update-authority-status",
      [Cl.principal(wallet1), Cl.stringAscii("revoked")],
      deployer
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("correctly updates status in storage", () => {
    const organization = Cl.stringAscii("Revoke Test Org");
    const contact = Cl.stringAscii("revoke@test.org");

    // Register and revoke
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    simnet.callPublicFn(
      contractName,
      "update-authority-status",
      [Cl.principal(wallet1), Cl.stringAscii("revoked")],
      deployer
    );

    // Check status
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-authority",
      [Cl.principal(wallet1)],
      deployer
    );

    const authority = result.expectSome();
    expect(authority).toHaveTupleProperty("status", Cl.stringAscii("revoked"));
  });

  it("reflects revoked status in is-authority-active", () => {
    const organization = Cl.stringAscii("Active Check Org");
    const contact = Cl.stringAscii("active@check.org");

    // Register and revoke
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    simnet.callPublicFn(
      contractName,
      "update-authority-status",
      [Cl.principal(wallet1), Cl.stringAscii("revoked")],
      deployer
    );

    // Check active status
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "is-authority-active",
      [Cl.principal(wallet1)],
      deployer
    );

    expect(result).toBeBool(false);
  });

  it("decrements active authorities when revoking", () => {
    const organization = Cl.stringAscii("Counter Test Org");
    const contact = Cl.stringAscii("counter@test.org");

    // Register authority
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    // Get initial active count
    let { result } = simnet.callReadOnlyFn(
      contractName,
      "get-active-authorities",
      [],
      deployer
    );
    const initialCount = result;

    // Revoke authority
    simnet.callPublicFn(
      contractName,
      "update-authority-status",
      [Cl.principal(wallet1), Cl.stringAscii("revoked")],
      deployer
    );

    // Check active count decreased
    ({ result } = simnet.callReadOnlyFn(
      contractName,
      "get-active-authorities",
      [],
      deployer
    ));

    expect(result).toBeUint(Number(initialCount.value) - 1);
  });

  it("increments active authorities when reactivating", () => {
    const organization = Cl.stringAscii("Reactivate Test Org");
    const contact = Cl.stringAscii("reactivate@test.org");

    // Register, revoke, then reactivate
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    simnet.callPublicFn(
      contractName,
      "update-authority-status",
      [Cl.principal(wallet1), Cl.stringAscii("revoked")],
      deployer
    );

    // Get count after revocation
    let { result } = simnet.callReadOnlyFn(
      contractName,
      "get-active-authorities",
      [],
      deployer
    );
    const revokedCount = result;

    // Reactivate
    simnet.callPublicFn(
      contractName,
      "update-authority-status",
      [Cl.principal(wallet1), Cl.stringAscii("active")],
      deployer
    );

    // Check active count increased
    ({ result } = simnet.callReadOnlyFn(
      contractName,
      "get-active-authorities",
      [],
      deployer
    ));

    expect(result).toBeUint(Number(revokedCount.value) + 1);
  });

  it("fails when non-owner tries to update status", () => {
    const organization = Cl.stringAscii("Unauthorized Test Org");
    const contact = Cl.stringAscii("unauthorized@test.org");

    // Register authority
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    // wallet2 tries to update status (not contract owner)
    const { result } = simnet.callPublicFn(
      contractName,
      "update-authority-status",
      [Cl.principal(wallet1), Cl.stringAscii("revoked")],
      wallet2
    );

    expect(result).toBeErr(Cl.uint(100)); // ERR_UNAUTHORIZED
  });

  it("fails with invalid status value", () => {
    const organization = Cl.stringAscii("Invalid Status Org");
    const contact = Cl.stringAscii("invalid@status.org");

    // Register authority
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    // Try to set invalid status
    const { result } = simnet.callPublicFn(
      contractName,
      "update-authority-status",
      [Cl.principal(wallet1), Cl.stringAscii("invalid-status")],
      deployer
    );

    expect(result).toBeErr(Cl.uint(202)); // ERR_INVALID_STATUS
  });

  it("fails when updating non-existent authority", () => {
    const { result } = simnet.callPublicFn(
      contractName,
      "update-authority-status",
      [Cl.principal(wallet1), Cl.stringAscii("revoked")],
      deployer
    );

    expect(result).toBeErr(Cl.uint(301)); // ERR_AUTHORITY_NOT_FOUND
  });
});

describe("Attestation Authority Registry - Contact Management", () => {
  it("allows contract owner to update authority contact", () => {
    const organization = Cl.stringAscii("Contact Update Org");
    const contact = Cl.stringAscii("old@contact.org");
    const newContact = Cl.stringAscii("new@contact.org");

    // Register authority
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    // Update contact
    const { result } = simnet.callPublicFn(
      contractName,
      "update-authority-contact",
      [Cl.principal(wallet1), newContact],
      deployer
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("correctly updates contact in storage", () => {
    const organization = Cl.stringAscii("Contact Storage Org");
    const contact = Cl.stringAscii("old@storage.org");
    const newContact = Cl.stringAscii("new@storage.org");

    // Register and update contact
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    simnet.callPublicFn(
      contractName,
      "update-authority-contact",
      [Cl.principal(wallet1), newContact],
      deployer
    );

    // Check contact
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-authority",
      [Cl.principal(wallet1)],
      deployer
    );

    const authority = result.expectSome();
    expect(authority).toHaveTupleProperty("contact", newContact);
  });

  it("fails when non-owner tries to update contact", () => {
    const organization = Cl.stringAscii("Unauthorized Contact Org");
    const contact = Cl.stringAscii("old@unauthorized.org");
    const newContact = Cl.stringAscii("new@unauthorized.org");

    // Register authority
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    // wallet2 tries to update contact (not contract owner)
    const { result } = simnet.callPublicFn(
      contractName,
      "update-authority-contact",
      [Cl.principal(wallet1), newContact],
      wallet2
    );

    expect(result).toBeErr(Cl.uint(100)); // ERR_UNAUTHORIZED
  });

  it("fails with empty contact", () => {
    const organization = Cl.stringAscii("Empty Contact Org");
    const contact = Cl.stringAscii("valid@contact.org");
    const emptyContact = Cl.stringAscii("");

    // Register authority
    simnet.callPublicFn(
      contractName,
      "register-authority",
      [Cl.principal(wallet1), organization, contact],
      deployer
    );

    // Try to set empty contact
    const { result } = simnet.callPublicFn(
      contractName,
      "update-authority-contact",
      [Cl.principal(wallet1), emptyContact],
      deployer
    );

    expect(result).toBeErr(Cl.uint(201)); // ERR_INVALID_CONTACT
  });

  it("fails when updating non-existent authority", () => {
    const newContact = Cl.stringAscii("new@contact.org");

    const { result } = simnet.callPublicFn(
      contractName,
      "update-authority-contact",
      [Cl.principal(wallet1), newContact],
      deployer
    );

    expect(result).toBeErr(Cl.uint(301)); // ERR_AUTHORITY_NOT_FOUND
  });
});