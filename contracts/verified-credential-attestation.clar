;; Title: Verified Credential Attestation Contract
;; Version: 1.0.0
;; Description: Core contract for issuing and managing signed credentials linked to user identities.
;;              Allows trusted organizations (verified through the Attestation Authority Registry)
;;              to issue credentials such as identity attestation, proof of vaccination, residence
;;              status, etc. Supports credential revocation and expiration management.
;; Author: Verifiable Digital Identity Project

;; ===== CONSTANTS =====

;; Contract owner - set at deployment
(define-constant CONTRACT_OWNER tx-sender)

;; Error codes - Authorization errors (100-199)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_AUTHORITY (err u101))
(define-constant ERR_AUTHORITY_NOT_ACTIVE (err u102))

;; Error codes - Validation errors (200-299)
(define-constant ERR_INVALID_BNS_NAME (err u200))
(define-constant ERR_INVALID_CREDENTIAL_TYPE (err u201))
(define-constant ERR_INVALID_CREDENTIAL_DATA (err u202))
(define-constant ERR_INVALID_STATUS (err u203))
(define-constant ERR_INVALID_EXPIRATION (err u204))

;; Error codes - Business logic errors (300-399)
(define-constant ERR_CREDENTIAL_NOT_FOUND (err u300))
(define-constant ERR_CREDENTIAL_EXPIRED (err u301))
(define-constant ERR_CREDENTIAL_REVOKED (err u302))
(define-constant ERR_NOT_CREDENTIAL_ISSUER (err u303))

;; Status constants
(define-constant STATUS_VALID "valid")
(define-constant STATUS_REVOKED "revoked")

;; Maximum field lengths
(define-constant MAX_BNS_NAME_LENGTH u64)
(define-constant MAX_CREDENTIAL_TYPE_LENGTH u32)
(define-constant MAX_CREDENTIAL_DATA_LENGTH u128)

;; ===== DATA STRUCTURES =====

;; Maps credential IDs to credential records
;; Each credential contains BNS name, issuer, type, data, timestamps, signature, and status
(define-map credentials
  { credential-id: uint }
  {
    bns-name: (string-ascii 64),
    issuer: principal,
    credential-type: (string-ascii 32),
    credential-data: (string-ascii 128),
    issued-at: uint,
    valid-until: uint,
    signature: (buff 65),
    status: (string-ascii 16)
  }
)

;; Maps BNS names to lists of their credential IDs
;; Allows efficient lookup of all credentials for a user
(define-map user-credentials
  { bns-name: (string-ascii 64) }
  { credential-ids: (list 100 uint) }
)

;; ===== DATA VARIABLES =====

;; Counter for generating unique credential IDs
(define-data-var credential-id-nonce uint u0)

;; Total number of issued credentials
(define-data-var total-credentials uint u0)

;; Total number of valid (non-revoked) credentials
(define-data-var valid-credentials uint u0)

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

;; Validates that a credential type is not empty and within length constraints
;; @param credential-type: The credential type to validate
;; @returns: bool - true if valid, false otherwise
(define-private (is-valid-credential-type (credential-type (string-ascii 32)))
  (let ((type-length (len credential-type)))
    (and
      (> type-length u0)
      (<= type-length MAX_CREDENTIAL_TYPE_LENGTH)
    )
  )
)

;; Validates that credential data is not empty and within length constraints
;; @param credential-data: The credential data to validate
;; @returns: bool - true if valid, false otherwise
(define-private (is-valid-credential-data (credential-data (string-ascii 128)))
  (let ((data-length (len credential-data)))
    (and
      (> data-length u0)
      (<= data-length MAX_CREDENTIAL_DATA_LENGTH)
    )
  )
)

;; Validates that a status string is one of the allowed values
;; @param status: The status string to validate
;; @returns: bool - true if valid status, false otherwise
(define-private (is-valid-status (status (string-ascii 16)))
  (or
    (is-eq status STATUS_VALID)
    (is-eq status STATUS_REVOKED)
  )
)

;; Checks if a credential has expired based on current block height
;; @param valid-until: The expiration block height
;; @returns: bool - true if expired, false otherwise
(define-private (is-credential-expired (valid-until uint))
  (> stacks-block-height valid-until)
)

;; Checks if the caller is an active authority by calling the authority registry
;; @returns: bool - true if caller is an active authority, false otherwise
(define-private (is-active-authority (authority principal))
  ;; Call the attestation-authority-registry contract to check if authority is active
  (contract-call? .attestation-authority-registry is-authority-active authority)
)

;; ===== READ-ONLY FUNCTIONS =====

;; Retrieves the complete credential record for a given credential ID
;; @param credential-id: The credential ID to look up
;; @returns: (optional { bns-name, issuer, credential-type, credential-data, issued-at, valid-until, signature, status })
(define-read-only (get-credential (credential-id uint))
  (map-get? credentials { credential-id: credential-id })
)

;; Retrieves all credential IDs associated with a BNS name
;; @param bns-name: The BNS name to look up
;; @returns: (optional { credential-ids: (list 100 uint) })
(define-read-only (get-user-credentials (bns-name (string-ascii 64)))
  (map-get? user-credentials { bns-name: bns-name })
)

;; Checks if a credential exists
;; @param credential-id: The credential ID to check
;; @returns: bool - true if exists, false otherwise
(define-read-only (is-credential-exists (credential-id uint))
  (is-some (map-get? credentials { credential-id: credential-id }))
)

;; Checks if a credential is currently valid (not revoked and not expired)
;; @param credential-id: The credential ID to check
;; @returns: bool - true if valid, false otherwise
(define-read-only (is-credential-valid (credential-id uint))
  (match (map-get? credentials { credential-id: credential-id })
    cred (and
      (is-eq (get status cred) STATUS_VALID)
      (not (is-credential-expired (get valid-until cred)))
    )
    false
  )
)

;; Returns the total number of issued credentials
;; @returns: uint - total count of credentials
(define-read-only (get-total-credentials)
  (var-get total-credentials)
)

;; Returns the number of currently valid credentials
;; @returns: uint - count of valid credentials
(define-read-only (get-valid-credentials)
  (var-get valid-credentials)
)

;; Returns the current credential ID nonce
;; @returns: uint - next credential ID to be issued
(define-read-only (get-credential-id-nonce)
  (var-get credential-id-nonce)
)

;; ===== PUBLIC FUNCTIONS =====

;; Issues a new credential for a user
;; Only active authorities (verified through attestation-authority-registry) can issue credentials
;; @param bns-name: The BNS name of the user receiving the credential
;; @param credential-type: The type of credential (e.g., "identity", "vaccination", "residence")
;; @param credential-data: The credential data (e.g., hash of document, summary)
;; @param valid-until: Block height when the credential expires
;; @param signature: Cryptographic signature (65 bytes)
;; @returns: (response uint uint) - success with credential ID or error code
(define-public (issue-credential
    (bns-name (string-ascii 64))
    (credential-type (string-ascii 32))
    (credential-data (string-ascii 128))
    (valid-until uint)
    (signature (buff 65)))
  (let
    (
      (issuer contract-caller)
      (new-credential-id (+ (var-get credential-id-nonce) u1))
      (current-credentials (default-to (list)
        (get credential-ids (map-get? user-credentials { bns-name: bns-name }))))
    )
    ;; Verify caller is an active authority
    (asserts! (is-active-authority issuer) ERR_NOT_AUTHORITY)

    ;; Validate BNS name
    (asserts! (is-valid-bns-name bns-name) ERR_INVALID_BNS_NAME)

    ;; Validate credential type
    (asserts! (is-valid-credential-type credential-type) ERR_INVALID_CREDENTIAL_TYPE)

    ;; Validate credential data
    (asserts! (is-valid-credential-data credential-data) ERR_INVALID_CREDENTIAL_DATA)

    ;; Validate expiration is in the future
    (asserts! (> valid-until stacks-block-height) ERR_INVALID_EXPIRATION)

    ;; Create the credential record
    (map-set credentials
      { credential-id: new-credential-id }
      {
        bns-name: bns-name,
        issuer: issuer,
        credential-type: credential-type,
        credential-data: credential-data,
        issued-at: stacks-block-height,
        valid-until: valid-until,
        signature: signature,
        status: STATUS_VALID
      }
    )

    ;; Add credential ID to user's credential list
    (map-set user-credentials
      { bns-name: bns-name }
      { credential-ids: (unwrap-panic (as-max-len? (append current-credentials new-credential-id) u100)) }
    )

    ;; Update counters
    (var-set credential-id-nonce new-credential-id)
    (var-set total-credentials (+ (var-get total-credentials) u1))
    (var-set valid-credentials (+ (var-get valid-credentials) u1))

    ;; Emit event for credential issuance
    (print {
      event: "credential-issued",
      credential-id: new-credential-id,
      bns-name: bns-name,
      issuer: issuer,
      credential-type: credential-type,
      issued-at: stacks-block-height,
      valid-until: valid-until
    })

    (ok new-credential-id)
  )
)

;; Revokes a credential
;; Only the original issuer or contract owner can revoke a credential
;; @param credential-id: The ID of the credential to revoke
;; @returns: (response bool uint) - success or error code
(define-public (revoke-credential (credential-id uint))
  (let
    (
      (cred (unwrap! (map-get? credentials { credential-id: credential-id }) ERR_CREDENTIAL_NOT_FOUND))
      (issuer (get issuer cred))
      (current-status (get status cred))
    )
    ;; Verify caller is the issuer or contract owner
    (asserts! (or
      (is-eq contract-caller issuer)
      (is-eq contract-caller CONTRACT_OWNER)
    ) ERR_NOT_CREDENTIAL_ISSUER)

    ;; Check that credential is not already revoked
    (asserts! (is-eq current-status STATUS_VALID) ERR_CREDENTIAL_REVOKED)

    ;; Update credential status
    (map-set credentials
      { credential-id: credential-id }
      (merge cred { status: STATUS_REVOKED })
    )

    ;; Decrement valid credentials counter
    (var-set valid-credentials (- (var-get valid-credentials) u1))

    ;; Emit event for credential revocation
    (print {
      event: "credential-revoked",
      credential-id: credential-id,
      revoked-by: contract-caller,
      revoked-at: stacks-block-height
    })

    (ok true)
  )
)

;; Updates the expiration date of a credential
;; Only the original issuer can update expiration
;; @param credential-id: The ID of the credential to update
;; @param new-valid-until: New expiration block height
;; @returns: (response bool uint) - success or error code
(define-public (update-credential-expiration (credential-id uint) (new-valid-until uint))
  (let
    (
      (cred (unwrap! (map-get? credentials { credential-id: credential-id }) ERR_CREDENTIAL_NOT_FOUND))
      (issuer (get issuer cred))
    )
    ;; Verify caller is the issuer
    (asserts! (is-eq contract-caller issuer) ERR_NOT_CREDENTIAL_ISSUER)

    ;; Verify credential is not revoked
    (asserts! (is-eq (get status cred) STATUS_VALID) ERR_CREDENTIAL_REVOKED)

    ;; Validate new expiration is in the future
    (asserts! (> new-valid-until stacks-block-height) ERR_INVALID_EXPIRATION)

    ;; Update credential expiration
    (map-set credentials
      { credential-id: credential-id }
      (merge cred { valid-until: new-valid-until })
    )

    ;; Emit event for expiration update
    (print {
      event: "credential-expiration-updated",
      credential-id: credential-id,
      new-valid-until: new-valid-until,
      updated-by: contract-caller,
      updated-at: stacks-block-height
    })

    (ok true)
  )
)

