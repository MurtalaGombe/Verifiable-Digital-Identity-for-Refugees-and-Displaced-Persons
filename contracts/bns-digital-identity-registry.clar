;; Title: BNS Digital Identity Registry
;; Version: 1.0.0
;; Description: Foundation contract for issuing and managing unique Blockchain Naming System (BNS)
;;              identities for refugees and displaced persons. Each BNS name serves as a durable,
;;              user-controlled digital identifier independent of central authorities.
;; Author: Verifiable Digital Identity Project

;; ===== CONSTANTS =====

;; Contract owner - set at deployment
(define-constant CONTRACT_OWNER tx-sender)

;; Error codes - Authorization errors (100-199)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_IDENTITY_OWNER (err u101))

;; Error codes - Validation errors (200-299)
(define-constant ERR_INVALID_BNS_NAME (err u200))
(define-constant ERR_INVALID_STATUS (err u201))
(define-constant ERR_EMPTY_BNS_NAME (err u202))

;; Error codes - Business logic errors (300-399)
(define-constant ERR_IDENTITY_ALREADY_EXISTS (err u300))
(define-constant ERR_IDENTITY_NOT_FOUND (err u301))
(define-constant ERR_IDENTITY_SUSPENDED (err u302))

;; Status constants
(define-constant STATUS_ACTIVE "active")
(define-constant STATUS_SUSPENDED "suspended")

;; Maximum BNS name length
(define-constant MAX_BNS_NAME_LENGTH u64)

;; ===== DATA STRUCTURES =====

;; Maps BNS names to identity records
;; Each identity contains owner principal, creation timestamp, and status
(define-map digital-identities
  { bns-name: (string-ascii 64) }
  {
    owner: principal,
    created-at: uint,
    status: (string-ascii 16)
  }
)

;; Maps principals to their BNS names for reverse lookup
;; Allows checking if a principal already has an identity
(define-map principal-to-bns
  { owner: principal }
  { bns-name: (string-ascii 64) }
)

;; ===== DATA VARIABLES =====

;; Total number of registered identities
(define-data-var total-identities uint u0)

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

;; Validates that a status string is one of the allowed values
;; @param status: The status string to validate
;; @returns: bool - true if valid status, false otherwise
(define-private (is-valid-status (status (string-ascii 16)))
  (or
    (is-eq status STATUS_ACTIVE)
    (is-eq status STATUS_SUSPENDED)
  )
)

;; Checks if the caller is the contract owner
;; @returns: bool - true if caller is owner, false otherwise
(define-private (is-contract-owner)
  (is-eq contract-caller CONTRACT_OWNER)
)

;; Checks if the caller is the owner of a specific identity
;; @param bns-name: The BNS name to check ownership for
;; @returns: bool - true if caller owns the identity, false otherwise
(define-private (is-identity-owner (bns-name (string-ascii 64)))
  (match (map-get? digital-identities { bns-name: bns-name })
    identity (is-eq contract-caller (get owner identity))
    false
  )
)

;; ===== READ-ONLY FUNCTIONS =====

;; Retrieves the complete identity record for a given BNS name
;; @param bns-name: The BNS name to look up
;; @returns: (optional { owner: principal, created-at: uint, status: (string-ascii 16) })
(define-read-only (get-identity (bns-name (string-ascii 64)))
  (map-get? digital-identities { bns-name: bns-name })
)

;; Retrieves the BNS name associated with a principal
;; @param owner: The principal to look up
;; @returns: (optional { bns-name: (string-ascii 64) })
(define-read-only (get-bns-by-principal (owner principal))
  (map-get? principal-to-bns { owner: owner })
)

;; Checks if a BNS name is already registered
;; @param bns-name: The BNS name to check
;; @returns: bool - true if registered, false otherwise
(define-read-only (is-identity-registered (bns-name (string-ascii 64)))
  (is-some (map-get? digital-identities { bns-name: bns-name }))
)

;; Checks if an identity is currently active (not suspended)
;; @param bns-name: The BNS name to check
;; @returns: bool - true if active, false if suspended or not found
(define-read-only (is-identity-active (bns-name (string-ascii 64)))
  (match (map-get? digital-identities { bns-name: bns-name })
    identity (is-eq (get status identity) STATUS_ACTIVE)
    false
  )
)

;; Returns the total number of registered identities
;; @returns: uint - total count of identities
(define-read-only (get-total-identities)
  (var-get total-identities)
)

;; ===== PUBLIC FUNCTIONS =====

;; Registers a new digital identity with a unique BNS name
;; The caller becomes the owner of the identity
;; @param bns-name: The unique BNS name for the identity (1-64 ASCII characters)
;; @returns: (response bool uint) - success or error code
(define-public (register-identity (bns-name (string-ascii 64)))
  (let
    (
      (caller contract-caller)
    )
    ;; Validate BNS name format
    (asserts! (is-valid-bns-name bns-name) ERR_INVALID_BNS_NAME)

    ;; Check that BNS name is not already registered
    (asserts! (not (is-identity-registered bns-name)) ERR_IDENTITY_ALREADY_EXISTS)

    ;; Check that caller doesn't already have an identity
    (asserts! (is-none (map-get? principal-to-bns { owner: caller })) ERR_IDENTITY_ALREADY_EXISTS)

    ;; Create the identity record
    (map-set digital-identities
      { bns-name: bns-name }
      {
        owner: caller,
        created-at: stacks-block-height,
        status: STATUS_ACTIVE
      }
    )

    ;; Create reverse mapping
    (map-set principal-to-bns
      { owner: caller }
      { bns-name: bns-name }
    )

    ;; Increment total identities counter
    (var-set total-identities (+ (var-get total-identities) u1))

    ;; Emit event for identity registration
    (print {
      event: "identity-registered",
      bns-name: bns-name,
      owner: caller,
      created-at: stacks-block-height
    })

    (ok true)
  )
)

;; Transfers ownership of an identity to a new principal
;; Only the current owner can transfer their identity
;; @param bns-name: The BNS name of the identity to transfer
;; @param new-owner: The principal to transfer ownership to
;; @returns: (response bool uint) - success or error code
(define-public (transfer-identity (bns-name (string-ascii 64)) (new-owner principal))
  (let
    (
      (identity (unwrap! (map-get? digital-identities { bns-name: bns-name }) ERR_IDENTITY_NOT_FOUND))
      (current-owner (get owner identity))
    )
    ;; Verify caller is the current owner
    (asserts! (is-eq contract-caller current-owner) ERR_NOT_IDENTITY_OWNER)

    ;; Verify identity is active
    (asserts! (is-eq (get status identity) STATUS_ACTIVE) ERR_IDENTITY_SUSPENDED)

    ;; Verify new owner doesn't already have an identity
    (asserts! (is-none (map-get? principal-to-bns { owner: new-owner })) ERR_IDENTITY_ALREADY_EXISTS)

    ;; Update identity owner
    (map-set digital-identities
      { bns-name: bns-name }
      (merge identity { owner: new-owner })
    )

    ;; Remove old principal mapping
    (map-delete principal-to-bns { owner: current-owner })

    ;; Create new principal mapping
    (map-set principal-to-bns
      { owner: new-owner }
      { bns-name: bns-name }
    )

    ;; Emit event for ownership transfer
    (print {
      event: "identity-transferred",
      bns-name: bns-name,
      previous-owner: current-owner,
      new-owner: new-owner,
      transferred-at: stacks-block-height
    })

    (ok true)
  )
)

;; Updates the status of an identity (active or suspended)
;; Only the contract owner can update status (admin function)
;; @param bns-name: The BNS name of the identity to update
;; @param new-status: The new status ("active" or "suspended")
;; @returns: (response bool uint) - success or error code
(define-public (update-identity-status (bns-name (string-ascii 64)) (new-status (string-ascii 16)))
  (let
    (
      (identity (unwrap! (map-get? digital-identities { bns-name: bns-name }) ERR_IDENTITY_NOT_FOUND))
    )
    ;; Only contract owner can update status
    (asserts! (is-contract-owner) ERR_UNAUTHORIZED)

    ;; Validate new status
    (asserts! (is-valid-status new-status) ERR_INVALID_STATUS)

    ;; Update identity status
    (map-set digital-identities
      { bns-name: bns-name }
      (merge identity { status: new-status })
    )

    ;; Emit event for status update
    (print {
      event: "identity-status-updated",
      bns-name: bns-name,
      previous-status: (get status identity),
      new-status: new-status,
      updated-at: stacks-block-height,
      updated-by: contract-caller
    })

    (ok true)
  )
)
