;; Title: Attestation Authority Registry
;; Version: 1.0.0
;; Description: Governance contract for registering and verifying trusted credential issuers.
;;              Maintains a registry of approved organizations (NGOs, clinics, government bodies)
;;              that are authorized to issue credentials. Enforces that only approved authorities
;;              can issue or revoke credentials in the system.
;; Author: Verifiable Digital Identity Project

;; ===== CONSTANTS =====

;; Contract owner - set at deployment (system administrator)
(define-constant CONTRACT_OWNER tx-sender)

;; Error codes - Authorization errors (100-199)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_AUTHORITY (err u101))

;; Error codes - Validation errors (200-299)
(define-constant ERR_INVALID_ORGANIZATION_NAME (err u200))
(define-constant ERR_INVALID_CONTACT (err u201))
(define-constant ERR_INVALID_STATUS (err u202))

;; Error codes - Business logic errors (300-399)
(define-constant ERR_AUTHORITY_ALREADY_EXISTS (err u300))
(define-constant ERR_AUTHORITY_NOT_FOUND (err u301))
(define-constant ERR_AUTHORITY_REVOKED (err u302))

;; Status constants
(define-constant STATUS_ACTIVE "active")
(define-constant STATUS_REVOKED "revoked")

;; Maximum field lengths
(define-constant MAX_ORGANIZATION_NAME_LENGTH u64)
(define-constant MAX_CONTACT_LENGTH u64)

;; ===== DATA STRUCTURES =====

;; Maps principal addresses to authority records
;; Each authority contains organization name, contact info, verification timestamp, and status
(define-map authorities
  { authority: principal }
  {
    organization: (string-ascii 64),
    contact: (string-ascii 64),
    verified-at: uint,
    status: (string-ascii 16)
  }
)

;; ===== DATA VARIABLES =====

;; Total number of registered authorities
(define-data-var total-authorities uint u0)

;; Total number of active authorities
(define-data-var active-authorities uint u0)

;; ===== PRIVATE FUNCTIONS =====

;; Validates that an organization name is not empty and within length constraints
;; @param organization: The organization name to validate
;; @returns: bool - true if valid, false otherwise
(define-private (is-valid-organization-name (organization (string-ascii 64)))
  (let ((name-length (len organization)))
    (and
      (> name-length u0)
      (<= name-length MAX_ORGANIZATION_NAME_LENGTH)
    )
  )
)

;; Validates that contact information is not empty and within length constraints
;; @param contact: The contact information to validate
;; @returns: bool - true if valid, false otherwise
(define-private (is-valid-contact (contact (string-ascii 64)))
  (let ((contact-length (len contact)))
    (and
      (> contact-length u0)
      (<= contact-length MAX_CONTACT_LENGTH)
    )
  )
)

;; Validates that a status string is one of the allowed values
;; @param status: The status string to validate
;; @returns: bool - true if valid status, false otherwise
(define-private (is-valid-status (status (string-ascii 16)))
  (or
    (is-eq status STATUS_ACTIVE)
    (is-eq status STATUS_REVOKED)
  )
)

;; Checks if the caller is the contract owner
;; @returns: bool - true if caller is owner, false otherwise
(define-private (is-contract-owner)
  (is-eq contract-caller CONTRACT_OWNER)
)

;; ===== READ-ONLY FUNCTIONS =====

;; Retrieves the complete authority record for a given principal
;; @param authority: The principal address of the authority to look up
;; @returns: (optional { organization: (string-ascii 64), contact: (string-ascii 64), verified-at: uint, status: (string-ascii 16) })
(define-read-only (get-authority (authority principal))
  (map-get? authorities { authority: authority })
)

;; Checks if a principal is registered as an authority
;; @param authority: The principal to check
;; @returns: bool - true if registered, false otherwise
(define-read-only (is-authority-registered (authority principal))
  (is-some (map-get? authorities { authority: authority }))
)

;; Checks if an authority is currently active (not revoked)
;; @param authority: The principal to check
;; @returns: bool - true if active, false if revoked or not found
(define-read-only (is-authority-active (authority principal))
  (match (map-get? authorities { authority: authority })
    auth (is-eq (get status auth) STATUS_ACTIVE)
    false
  )
)

;; Returns the total number of registered authorities (including revoked)
;; @returns: uint - total count of authorities
(define-read-only (get-total-authorities)
  (var-get total-authorities)
)

;; Returns the number of currently active authorities
;; @returns: uint - count of active authorities
(define-read-only (get-active-authorities)
  (var-get active-authorities)
)

;; ===== PUBLIC FUNCTIONS =====

;; Registers a new attestation authority
;; Only the contract owner (system administrator) can register authorities
;; @param authority: The principal address of the authority to register
;; @param organization: The name of the organization (1-64 ASCII characters)
;; @param contact: Contact information for the organization (1-64 ASCII characters)
;; @returns: (response bool uint) - success or error code
(define-public (register-authority (authority principal) (organization (string-ascii 64)) (contact (string-ascii 64)))
  (begin
    ;; Only contract owner can register authorities
    (asserts! (is-contract-owner) ERR_UNAUTHORIZED)

    ;; Validate organization name
    (asserts! (is-valid-organization-name organization) ERR_INVALID_ORGANIZATION_NAME)

    ;; Validate contact information
    (asserts! (is-valid-contact contact) ERR_INVALID_CONTACT)

    ;; Check that authority is not already registered
    (asserts! (not (is-authority-registered authority)) ERR_AUTHORITY_ALREADY_EXISTS)

    ;; Create the authority record
    (map-set authorities
      { authority: authority }
      {
        organization: organization,
        contact: contact,
        verified-at: stacks-block-height,
        status: STATUS_ACTIVE
      }
    )

    ;; Increment counters
    (var-set total-authorities (+ (var-get total-authorities) u1))
    (var-set active-authorities (+ (var-get active-authorities) u1))

    ;; Emit event for authority registration
    (print {
      event: "authority-registered",
      authority: authority,
      organization: organization,
      contact: contact,
      verified-at: stacks-block-height
    })

    (ok true)
  )
)

;; Updates the status of an authority (active or revoked)
;; Only the contract owner can update authority status
;; @param authority: The principal address of the authority to update
;; @param new-status: The new status ("active" or "revoked")
;; @returns: (response bool uint) - success or error code
(define-public (update-authority-status (authority principal) (new-status (string-ascii 16)))
  (let
    (
      (auth (unwrap! (map-get? authorities { authority: authority }) ERR_AUTHORITY_NOT_FOUND))
      (old-status (get status auth))
    )
    ;; Only contract owner can update status
    (asserts! (is-contract-owner) ERR_UNAUTHORIZED)

    ;; Validate new status
    (asserts! (is-valid-status new-status) ERR_INVALID_STATUS)

    ;; Update authority status
    (map-set authorities
      { authority: authority }
      (merge auth { status: new-status })
    )

    ;; Update active authorities counter
    (if (and (is-eq old-status STATUS_ACTIVE) (is-eq new-status STATUS_REVOKED))
      ;; Transitioning from active to revoked - decrement active count
      (var-set active-authorities (- (var-get active-authorities) u1))
      ;; Check if transitioning from revoked to active
      (if (and (is-eq old-status STATUS_REVOKED) (is-eq new-status STATUS_ACTIVE))
        ;; Transitioning from revoked to active - increment active count
        (var-set active-authorities (+ (var-get active-authorities) u1))
        ;; No status change or same status - no counter update
        true
      )
    )

    ;; Emit event for status update
    (print {
      event: "authority-status-updated",
      authority: authority,
      previous-status: old-status,
      new-status: new-status,
      updated-at: stacks-block-height,
      updated-by: contract-caller
    })

    (ok true)
  )
)

;; Updates the contact information for an authority
;; Only the contract owner can update authority information
;; @param authority: The principal address of the authority to update
;; @param new-contact: The new contact information
;; @returns: (response bool uint) - success or error code
(define-public (update-authority-contact (authority principal) (new-contact (string-ascii 64)))
  (let
    (
      (auth (unwrap! (map-get? authorities { authority: authority }) ERR_AUTHORITY_NOT_FOUND))
    )
    ;; Only contract owner can update contact
    (asserts! (is-contract-owner) ERR_UNAUTHORIZED)

    ;; Validate new contact
    (asserts! (is-valid-contact new-contact) ERR_INVALID_CONTACT)

    ;; Update authority contact
    (map-set authorities
      { authority: authority }
      (merge auth { contact: new-contact })
    )

    ;; Emit event for contact update
    (print {
      event: "authority-contact-updated",
      authority: authority,
      new-contact: new-contact,
      updated-at: stacks-block-height,
      updated-by: contract-caller
    })

    (ok true)
  )
)
