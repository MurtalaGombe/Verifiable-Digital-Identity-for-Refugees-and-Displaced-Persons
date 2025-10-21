;; Title: Credential Disclosure and Access Control Contract
;; Version: 1.0.0
;; Description: Privacy contract for managing selective sharing and disclosure of credentials.
;;              Allows users to control which credentials are visible to which parties,
;;              supporting KYC and service access scenarios while preserving user privacy.
;; Author: Verifiable Digital Identity Project

;; ===== CONSTANTS =====

;; Contract owner - set at deployment
(define-constant CONTRACT_OWNER tx-sender)

;; Error codes - Authorization errors (100-199)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_IDENTITY_OWNER (err u101))

;; Error codes - Validation errors (200-299)
(define-constant ERR_INVALID_BNS_NAME (err u200))
(define-constant ERR_INVALID_PERMISSIONS (err u201))
(define-constant ERR_INVALID_REQUESTER (err u202))

;; Error codes - Business logic errors (300-399)
(define-constant ERR_DISCLOSURE_NOT_FOUND (err u300))
(define-constant ERR_DISCLOSURE_ALREADY_EXISTS (err u301))
(define-constant ERR_CREDENTIAL_NOT_FOUND (err u302))
(define-constant ERR_CREDENTIAL_NOT_VALID (err u303))
(define-constant ERR_ALREADY_APPROVED (err u304))
(define-constant ERR_ALREADY_DENIED (err u305))

;; Permission constants
(define-constant PERMISSION_VIEW "view")
(define-constant PERMISSION_VERIFY "verify")
(define-constant PERMISSION_FULL "full")

;; Approval status constants
(define-constant APPROVAL_PENDING u0)
(define-constant APPROVAL_APPROVED u1)
(define-constant APPROVAL_DENIED u2)

;; Maximum field lengths
(define-constant MAX_BNS_NAME_LENGTH u64)
(define-constant MAX_PERMISSIONS_LENGTH u32)

;; ===== DATA STRUCTURES =====

;; Maps disclosure requests to their approval status
;; Composite key: BNS name + credential ID + requester
(define-map disclosures
  { bns-name: (string-ascii 64), credential-id: uint, requester: principal }
  {
    permissions: (string-ascii 32),
    approved: uint,
    disclosed-at: uint
  }
)

;; Maps BNS names to their owners for quick ownership verification
;; This is a cache to avoid repeated contract calls
(define-map identity-owners
  { bns-name: (string-ascii 64) }
  { owner: principal }
)

;; ===== DATA VARIABLES =====

;; Total number of disclosure requests
(define-data-var total-disclosures uint u0)

;; Total number of approved disclosures
(define-data-var approved-disclosures uint u0)

;; Total number of denied disclosures
(define-data-var denied-disclosures uint u0)

;; ===== PRIVATE FUNCTIONS =====

;; Validates that a BNS name is not empty and within length constraints
;; @param bns-name: The BNS name to validate
;; @returns: bool - true if valid, false otherwise
(define-private (is-valid-bns-name (bns-name (string-ascii 64)))
  (let ((name-length (len bns-name)))
    (and
      (> name-length u0)
      (<= name-length MAX_BNS_NAME_LENGTH)
    )
  )
)

;; Validates that permissions string is one of the allowed values
;; @param permissions: The permissions string to validate
;; @returns: bool - true if valid, false otherwise
(define-private (is-valid-permissions (permissions (string-ascii 32)))
  (or
    (is-eq permissions PERMISSION_VIEW)
    (is-eq permissions PERMISSION_VERIFY)
    (is-eq permissions PERMISSION_FULL)
  )
)

;; Checks if a credential exists and is valid by calling the credential contract
;; @param credential-id: The credential ID to check
;; @returns: bool - true if credential exists and is valid, false otherwise
(define-private (is-credential-valid (credential-id uint))
  (contract-call? .verified-credential-attestation is-credential-valid credential-id)
)

;; Checks if the caller is the owner of a BNS identity
;; @param bns-name: The BNS name to check ownership for
;; @param caller: The principal to check
;; @returns: bool - true if caller owns the identity, false otherwise
(define-private (is-identity-owner (bns-name (string-ascii 64)) (caller principal))
  ;; Call the BNS registry to check ownership
  (match (contract-call? .bns-digital-identity-registry get-identity bns-name)
    identity (is-eq (get owner identity) caller)
    false
  )
)

;; ===== READ-ONLY FUNCTIONS =====

;; Retrieves the disclosure record for a specific request
;; @param bns-name: The BNS name
;; @param credential-id: The credential ID
;; @param requester: The requester principal
;; @returns: (optional { permissions, approved, disclosed-at })
(define-read-only (get-disclosure (bns-name (string-ascii 64)) (credential-id uint) (requester principal))
  (map-get? disclosures { bns-name: bns-name, credential-id: credential-id, requester: requester })
)

;; Checks if a disclosure request exists
;; @param bns-name: The BNS name
;; @param credential-id: The credential ID
;; @param requester: The requester principal
;; @returns: bool - true if exists, false otherwise
(define-read-only (is-disclosure-exists (bns-name (string-ascii 64)) (credential-id uint) (requester principal))
  (is-some (map-get? disclosures { bns-name: bns-name, credential-id: credential-id, requester: requester }))
)

;; Checks if a disclosure has been approved
;; @param bns-name: The BNS name
;; @param credential-id: The credential ID
;; @param requester: The requester principal
;; @returns: bool - true if approved, false otherwise
(define-read-only (is-disclosure-approved (bns-name (string-ascii 64)) (credential-id uint) (requester principal))
  (match (map-get? disclosures { bns-name: bns-name, credential-id: credential-id, requester: requester })
    disclosure (is-eq (get approved disclosure) APPROVAL_APPROVED)
    false
  )
)

;; Returns the total number of disclosure requests
;; @returns: uint - total count of disclosures
(define-read-only (get-total-disclosures)
  (var-get total-disclosures)
)

;; Returns the number of approved disclosures
;; @returns: uint - count of approved disclosures
(define-read-only (get-approved-disclosures)
  (var-get approved-disclosures)
)

;; Returns the number of denied disclosures
;; @returns: uint - count of denied disclosures
(define-read-only (get-denied-disclosures)
  (var-get denied-disclosures)
)

;; ===== PUBLIC FUNCTIONS =====

;; Requests disclosure of a credential
;; Any principal can request disclosure, but approval is required from the identity owner
;; @param bns-name: The BNS name of the identity
;; @param credential-id: The credential ID to request disclosure for
;; @param permissions: The level of permissions requested ("view", "verify", "full")
;; @returns: (response bool uint) - success or error code
(define-public (request-disclosure
    (bns-name (string-ascii 64))
    (credential-id uint)
    (permissions (string-ascii 32)))
  (let
    (
      (requester contract-caller)
    )
    ;; Validate BNS name
    (asserts! (is-valid-bns-name bns-name) ERR_INVALID_BNS_NAME)

    ;; Validate permissions
    (asserts! (is-valid-permissions permissions) ERR_INVALID_PERMISSIONS)

    ;; Check that credential exists and is valid
    (asserts! (is-credential-valid credential-id) ERR_CREDENTIAL_NOT_VALID)

    ;; Check that disclosure request doesn't already exist
    (asserts! (not (is-disclosure-exists bns-name credential-id requester)) ERR_DISCLOSURE_ALREADY_EXISTS)

    ;; Create the disclosure request with pending status
    (map-set disclosures
      { bns-name: bns-name, credential-id: credential-id, requester: requester }
      {
        permissions: permissions,
        approved: APPROVAL_PENDING,
        disclosed-at: stacks-block-height
      }
    )

    ;; Increment total disclosures counter
    (var-set total-disclosures (+ (var-get total-disclosures) u1))

    ;; Emit event for disclosure request
    (print {
      event: "disclosure-requested",
      bns-name: bns-name,
      credential-id: credential-id,
      requester: requester,
      permissions: permissions,
      requested-at: stacks-block-height
    })

    (ok true)
  )
)

;; Approves a disclosure request
;; Only the identity owner can approve disclosure of their credentials
;; @param bns-name: The BNS name of the identity
;; @param credential-id: The credential ID
;; @param requester: The principal requesting disclosure
;; @returns: (response bool uint) - success or error code
(define-public (approve-disclosure
    (bns-name (string-ascii 64))
    (credential-id uint)
    (requester principal))
  (let
    (
      (disclosure (unwrap! (map-get? disclosures
        { bns-name: bns-name, credential-id: credential-id, requester: requester })
        ERR_DISCLOSURE_NOT_FOUND))
      (current-approval (get approved disclosure))
    )
    ;; Verify caller is the identity owner
    (asserts! (is-identity-owner bns-name contract-caller) ERR_NOT_IDENTITY_OWNER)

    ;; Check that disclosure is not already approved
    (asserts! (not (is-eq current-approval APPROVAL_APPROVED)) ERR_ALREADY_APPROVED)

    ;; Update disclosure to approved status
    (map-set disclosures
      { bns-name: bns-name, credential-id: credential-id, requester: requester }
      (merge disclosure { approved: APPROVAL_APPROVED, disclosed-at: stacks-block-height })
    )

    ;; Update counters
    (if (is-eq current-approval APPROVAL_DENIED)
      (var-set denied-disclosures (- (var-get denied-disclosures) u1))
      true
    )
    (var-set approved-disclosures (+ (var-get approved-disclosures) u1))

    ;; Emit event for disclosure approval
    (print {
      event: "disclosure-approved",
      bns-name: bns-name,
      credential-id: credential-id,
      requester: requester,
      approved-at: stacks-block-height
    })

    (ok true)
  )
)

;; Denies a disclosure request
;; Only the identity owner can deny disclosure of their credentials
;; @param bns-name: The BNS name of the identity
;; @param credential-id: The credential ID
;; @param requester: The principal requesting disclosure
;; @returns: (response bool uint) - success or error code
(define-public (deny-disclosure
    (bns-name (string-ascii 64))
    (credential-id uint)
    (requester principal))
  (let
    (
      (disclosure (unwrap! (map-get? disclosures
        { bns-name: bns-name, credential-id: credential-id, requester: requester })
        ERR_DISCLOSURE_NOT_FOUND))
      (current-approval (get approved disclosure))
    )
    ;; Verify caller is the identity owner
    (asserts! (is-identity-owner bns-name contract-caller) ERR_NOT_IDENTITY_OWNER)

    ;; Check that disclosure is not already denied
    (asserts! (not (is-eq current-approval APPROVAL_DENIED)) ERR_ALREADY_DENIED)

    ;; Update disclosure to denied status
    (map-set disclosures
      { bns-name: bns-name, credential-id: credential-id, requester: requester }
      (merge disclosure { approved: APPROVAL_DENIED, disclosed-at: stacks-block-height })
    )

    ;; Update counters
    (if (is-eq current-approval APPROVAL_APPROVED)
      (var-set approved-disclosures (- (var-get approved-disclosures) u1))
      true
    )
    (var-set denied-disclosures (+ (var-get denied-disclosures) u1))

    ;; Emit event for disclosure denial
    (print {
      event: "disclosure-denied",
      bns-name: bns-name,
      credential-id: credential-id,
      requester: requester,
      denied-at: stacks-block-height
    })

    (ok true)
  )
)

;; Revokes a previously approved disclosure
;; Only the identity owner can revoke disclosure
;; @param bns-name: The BNS name of the identity
;; @param credential-id: The credential ID
;; @param requester: The principal whose access is being revoked
;; @returns: (response bool uint) - success or error code
(define-public (revoke-disclosure
    (bns-name (string-ascii 64))
    (credential-id uint)
    (requester principal))
  (let
    (
      (disclosure (unwrap! (map-get? disclosures
        { bns-name: bns-name, credential-id: credential-id, requester: requester })
        ERR_DISCLOSURE_NOT_FOUND))
    )
    ;; Verify caller is the identity owner
    (asserts! (is-identity-owner bns-name contract-caller) ERR_NOT_IDENTITY_OWNER)

    ;; Delete the disclosure record
    (map-delete disclosures { bns-name: bns-name, credential-id: credential-id, requester: requester })

    ;; Update counters based on previous status
    (if (is-eq (get approved disclosure) APPROVAL_APPROVED)
      (var-set approved-disclosures (- (var-get approved-disclosures) u1))
      (if (is-eq (get approved disclosure) APPROVAL_DENIED)
        (var-set denied-disclosures (- (var-get denied-disclosures) u1))
        true
      )
    )
    (var-set total-disclosures (- (var-get total-disclosures) u1))

    ;; Emit event for disclosure revocation
    (print {
      event: "disclosure-revoked",
      bns-name: bns-name,
      credential-id: credential-id,
      requester: requester,
      revoked-at: stacks-block-height
    })

    (ok true)
  )
)

