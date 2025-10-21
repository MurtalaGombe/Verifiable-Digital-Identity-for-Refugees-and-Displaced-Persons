import { describe, expect, it } from "vitest";
import { Cl } from "@stacks/transactions";

const accounts = simnet.getAccounts();
const deployer = accounts.get("deployer")!;
const wallet1 = accounts.get("wallet_1")!;
const wallet2 = accounts.get("wallet_2")!;
const wallet3 = accounts.get("wallet_3")!;

const contractName = "bns-digital-identity-registry";

describe("BNS Digital Identity Registry - Contract Initialization", () => {
  it("ensures simnet is well initialized", () => {
    expect(simnet.blockHeight).toBeDefined();
  });

  it("initializes with zero total identities", () => {
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-total-identities",
      [],
      deployer
    );
    expect(result).toBeUint(0);
  });
});

describe("BNS Digital Identity Registry - Identity Registration", () => {
  it("allows a user to register a new identity", () => {
    const bnsName = Cl.stringAscii("refugee-001");

    const { result } = simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("increments total identities after registration", () => {
    const bnsName = Cl.stringAscii("refugee-002");

    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-total-identities",
      [],
      deployer
    );

    expect(result).toBeUint(1);
  });

  it("stores identity data correctly", () => {
    const bnsName = Cl.stringAscii("refugee-003");

    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-identity",
      [bnsName],
      deployer
    );

    expect(result).toBeSome(
      Cl.tuple({
        owner: Cl.principal(wallet1),
        "created-at": Cl.uint(simnet.blockHeight - 1),
        status: Cl.stringAscii("active")
      })
    );
  });

  it("creates reverse mapping from principal to BNS name", () => {
    const bnsName = Cl.stringAscii("refugee-004");

    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-bns-by-principal",
      [Cl.principal(wallet1)],
      deployer
    );

    expect(result).toBeSome(
      Cl.tuple({
        "bns-name": bnsName
      })
    );
  });

  it("fails when BNS name is empty", () => {
    const emptyName = Cl.stringAscii("");

    const { result } = simnet.callPublicFn(
      contractName,
      "register-identity",
      [emptyName],
      wallet1
    );

    expect(result).toBeErr(Cl.uint(200)); // ERR_INVALID_BNS_NAME
  });

  it("fails when BNS name already exists", () => {
    const bnsName = Cl.stringAscii("refugee-005");

    // First registration succeeds
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    // Second registration with same name fails
    const { result } = simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet2
    );

    expect(result).toBeErr(Cl.uint(300)); // ERR_IDENTITY_ALREADY_EXISTS
  });

  it("fails when principal already has an identity", () => {
    const bnsName1 = Cl.stringAscii("refugee-006");
    const bnsName2 = Cl.stringAscii("refugee-007");

    // First registration succeeds
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName1],
      wallet1
    );

    // Second registration by same principal fails
    const { result } = simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName2],
      wallet1
    );

    expect(result).toBeErr(Cl.uint(300)); // ERR_IDENTITY_ALREADY_EXISTS
  });
});

describe("BNS Digital Identity Registry - Identity Queries", () => {
  it("returns none for non-existent identity", () => {
    const bnsName = Cl.stringAscii("non-existent");

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-identity",
      [bnsName],
      deployer
    );

    expect(result).toBeNone();
  });

  it("correctly identifies registered identities", () => {
    const bnsName = Cl.stringAscii("refugee-008");

    // Before registration
    let { result } = simnet.callReadOnlyFn(
      contractName,
      "is-identity-registered",
      [bnsName],
      deployer
    );
    expect(result).toBeBool(false);

    // Register identity
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    // After registration
    ({ result } = simnet.callReadOnlyFn(
      contractName,
      "is-identity-registered",
      [bnsName],
      deployer
    ));
    expect(result).toBeBool(true);
  });

  it("correctly identifies active identities", () => {
    const bnsName = Cl.stringAscii("refugee-009");

    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    const { result } = simnet.callReadOnlyFn(
      contractName,
      "is-identity-active",
      [bnsName],
      deployer
    );

    expect(result).toBeBool(true);
  });
});

describe("BNS Digital Identity Registry - Identity Transfer", () => {
  it("allows owner to transfer identity to new principal", () => {
    const bnsName = Cl.stringAscii("refugee-010");

    // Register identity
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    // Transfer to wallet2
    const { result } = simnet.callPublicFn(
      contractName,
      "transfer-identity",
      [bnsName, Cl.principal(wallet2)],
      wallet1
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("updates owner after transfer", () => {
    const bnsName = Cl.stringAscii("refugee-011");

    // Register and transfer
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    simnet.callPublicFn(
      contractName,
      "transfer-identity",
      [bnsName, Cl.principal(wallet2)],
      wallet1
    );

    // Check new owner
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-identity",
      [bnsName],
      deployer
    );

    const identity = result.expectSome();
    expect(identity).toHaveTupleProperty("owner", Cl.principal(wallet2));
  });

  it("updates reverse mapping after transfer", () => {
    const bnsName = Cl.stringAscii("refugee-012");

    // Register and transfer
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    simnet.callPublicFn(
      contractName,
      "transfer-identity",
      [bnsName, Cl.principal(wallet2)],
      wallet1
    );

    // Old owner should have no BNS
    let { result } = simnet.callReadOnlyFn(
      contractName,
      "get-bns-by-principal",
      [Cl.principal(wallet1)],
      deployer
    );
    expect(result).toBeNone();

    // New owner should have the BNS
    ({ result } = simnet.callReadOnlyFn(
      contractName,
      "get-bns-by-principal",
      [Cl.principal(wallet2)],
      deployer
    ));
    expect(result).toBeSome(Cl.tuple({ "bns-name": bnsName }));
  });

  it("fails when non-owner tries to transfer", () => {
    const bnsName = Cl.stringAscii("refugee-013");

    // Register identity
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    // wallet2 tries to transfer wallet1's identity
    const { result } = simnet.callPublicFn(
      contractName,
      "transfer-identity",
      [bnsName, Cl.principal(wallet3)],
      wallet2
    );

    expect(result).toBeErr(Cl.uint(101)); // ERR_NOT_IDENTITY_OWNER
  });

  it("fails when transferring to principal that already has identity", () => {
    const bnsName1 = Cl.stringAscii("refugee-014");
    const bnsName2 = Cl.stringAscii("refugee-015");

    // Register two identities
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName1],
      wallet1
    );

    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName2],
      wallet2
    );

    // Try to transfer to wallet2 who already has an identity
    const { result } = simnet.callPublicFn(
      contractName,
      "transfer-identity",
      [bnsName1, Cl.principal(wallet2)],
      wallet1
    );

    expect(result).toBeErr(Cl.uint(300)); // ERR_IDENTITY_ALREADY_EXISTS
  });

  it("fails when transferring non-existent identity", () => {
    const bnsName = Cl.stringAscii("non-existent");

    const { result } = simnet.callPublicFn(
      contractName,
      "transfer-identity",
      [bnsName, Cl.principal(wallet2)],
      wallet1
    );

    expect(result).toBeErr(Cl.uint(301)); // ERR_IDENTITY_NOT_FOUND
  });
});

describe("BNS Digital Identity Registry - Status Management", () => {
  it("allows contract owner to update identity status", () => {
    const bnsName = Cl.stringAscii("refugee-016");

    // Register identity
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    // Deployer updates status to suspended
    const { result } = simnet.callPublicFn(
      contractName,
      "update-identity-status",
      [bnsName, Cl.stringAscii("suspended")],
      deployer
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("correctly updates status in storage", () => {
    const bnsName = Cl.stringAscii("refugee-017");

    // Register and suspend
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    simnet.callPublicFn(
      contractName,
      "update-identity-status",
      [bnsName, Cl.stringAscii("suspended")],
      deployer
    );

    // Check status
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "get-identity",
      [bnsName],
      deployer
    );

    const identity = result.expectSome();
    expect(identity).toHaveTupleProperty("status", Cl.stringAscii("suspended"));
  });

  it("reflects suspended status in is-identity-active", () => {
    const bnsName = Cl.stringAscii("refugee-018");

    // Register and suspend
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    simnet.callPublicFn(
      contractName,
      "update-identity-status",
      [bnsName, Cl.stringAscii("suspended")],
      deployer
    );

    // Check active status
    const { result } = simnet.callReadOnlyFn(
      contractName,
      "is-identity-active",
      [bnsName],
      deployer
    );

    expect(result).toBeBool(false);
  });

  it("prevents transfer of suspended identity", () => {
    const bnsName = Cl.stringAscii("refugee-019");

    // Register, suspend, then try to transfer
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    simnet.callPublicFn(
      contractName,
      "update-identity-status",
      [bnsName, Cl.stringAscii("suspended")],
      deployer
    );

    const { result } = simnet.callPublicFn(
      contractName,
      "transfer-identity",
      [bnsName, Cl.principal(wallet2)],
      wallet1
    );

    expect(result).toBeErr(Cl.uint(302)); // ERR_IDENTITY_SUSPENDED
  });

  it("fails when non-owner tries to update status", () => {
    const bnsName = Cl.stringAscii("refugee-020");

    // Register identity
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    // wallet1 tries to update status (not contract owner)
    const { result } = simnet.callPublicFn(
      contractName,
      "update-identity-status",
      [bnsName, Cl.stringAscii("suspended")],
      wallet1
    );

    expect(result).toBeErr(Cl.uint(100)); // ERR_UNAUTHORIZED
  });

  it("fails with invalid status value", () => {
    const bnsName = Cl.stringAscii("refugee-021");

    // Register identity
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    // Try to set invalid status
    const { result } = simnet.callPublicFn(
      contractName,
      "update-identity-status",
      [bnsName, Cl.stringAscii("invalid-status")],
      deployer
    );

    expect(result).toBeErr(Cl.uint(201)); // ERR_INVALID_STATUS
  });

  it("allows reactivating a suspended identity", () => {
    const bnsName = Cl.stringAscii("refugee-022");

    // Register, suspend, then reactivate
    simnet.callPublicFn(
      contractName,
      "register-identity",
      [bnsName],
      wallet1
    );

    simnet.callPublicFn(
      contractName,
      "update-identity-status",
      [bnsName, Cl.stringAscii("suspended")],
      deployer
    );

    const { result } = simnet.callPublicFn(
      contractName,
      "update-identity-status",
      [bnsName, Cl.stringAscii("active")],
      deployer
    );

    expect(result).toBeOk(Cl.bool(true));

    // Verify it's active again
    const { result: activeResult } = simnet.callReadOnlyFn(
      contractName,
      "is-identity-active",
      [bnsName],
      deployer
    );

    expect(activeResult).toBeBool(true);
  });
});
