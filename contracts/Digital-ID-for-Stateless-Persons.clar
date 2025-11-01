(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-data (err u104))
(define-constant err-expired (err u105))

(define-constant err-voucher-not-found (err u109))
(define-constant err-insufficient-reputation (err u110))
(define-constant err-already-vouched (err u111))
(define-constant err-self-vouch (err u112))
(define-constant min-reputation-to-vouch u10)
(define-constant max-vouches-per-identity u5)

(define-map digital-identities
  { identity-id: uint }
  {
    owner: principal,
    full-name: (string-ascii 100),
    date-of-birth: (string-ascii 10),
    place-of-birth: (string-ascii 100),
    biometric-hash: (string-ascii 64),
    photo-hash: (string-ascii 64),
    created-at: uint,
    updated-at: uint,
    status: (string-ascii 20),
    verification-level: uint
  }
)

(define-map identity-verifications
  { identity-id: uint, verifier: principal }
  {
    verification-type: (string-ascii 50),
    verified-at: uint,
    expiry: uint,
    metadata: (string-ascii 200),
    is-active: bool
  }
)

(define-map authorized-verifiers
  { verifier: principal }
  {
    organization: (string-ascii 100),
    verification-types: (list 10 (string-ascii 50)),
    authorized-at: uint,
    is-active: bool
  }
)

(define-map identity-documents
  { identity-id: uint, document-type: (string-ascii 50) }
  {
    document-hash: (string-ascii 64),
    issuer: principal,
    issued-at: uint,
    expiry: uint,
    metadata: (string-ascii 200)
  }
)

(define-map identity-permissions
  { identity-id: uint, accessor: principal }
  {
    permissions: (list 10 (string-ascii 30)),
    granted-at: uint,
    expires-at: uint,
    is-active: bool
  }
)

(define-data-var next-identity-id uint u1)

(define-public (create-identity 
  (full-name (string-ascii 100))
  (date-of-birth (string-ascii 10))
  (place-of-birth (string-ascii 100))
  (biometric-hash (string-ascii 64))
  (photo-hash (string-ascii 64)))
  (let ((identity-id (var-get next-identity-id)))
    (asserts! (> (len full-name) u0) err-invalid-data)
    (asserts! (> (len date-of-birth) u0) err-invalid-data)
    (asserts! (> (len biometric-hash) u0) err-invalid-data)
    (asserts! (is-none (map-get? digital-identities { identity-id: identity-id })) err-already-exists)
    (map-set digital-identities
      { identity-id: identity-id }
      {
        owner: tx-sender,
        full-name: full-name,
        date-of-birth: date-of-birth,
        place-of-birth: place-of-birth,
        biometric-hash: biometric-hash,
        photo-hash: photo-hash,
        created-at: stacks-block-height,
        updated-at: stacks-block-height,
        status: "pending",
        verification-level: u0
      }
    )
    (var-set next-identity-id (+ identity-id u1))
    (ok identity-id)
  )
)

(define-public (authorize-verifier 
  (verifier principal)
  (organization (string-ascii 100))
  (verification-types (list 10 (string-ascii 50))))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (> (len organization) u0) err-invalid-data)
    (asserts! (> (len verification-types) u0) err-invalid-data)
    (map-set authorized-verifiers
      { verifier: verifier }
      {
        organization: organization,
        verification-types: verification-types,
        authorized-at: stacks-block-height,
        is-active: true
      }
    )
    (ok true)
  )
)

(define-public (verify-identity
  (identity-id uint)
  (verification-type (string-ascii 50))
  (expiry uint)
  (metadata (string-ascii 200)))
  (let ((identity (unwrap! (map-get? digital-identities { identity-id: identity-id }) err-not-found))
        (verifier-info (unwrap! (map-get? authorized-verifiers { verifier: tx-sender }) err-unauthorized)))
    (asserts! (get is-active verifier-info) err-unauthorized)
    (asserts! (is-some (index-of (get verification-types verifier-info) verification-type)) err-unauthorized)
    (asserts! (> expiry stacks-block-height) err-invalid-data)
    (map-set identity-verifications
      { identity-id: identity-id, verifier: tx-sender }
      {
        verification-type: verification-type,
        verified-at: stacks-block-height,
        expiry: expiry,
        metadata: metadata,
        is-active: true
      }
    )
    (let ((current-level (get verification-level identity))
          (new-level (+ current-level u1)))
      (map-set digital-identities
        { identity-id: identity-id }
        (merge identity { 
          verification-level: new-level,
          updated-at: stacks-block-height,
          status: (if (>= new-level u3) "verified" "partial")
        })
      )
    )
    (ok true)
  )
)

(define-public (add-document
  (identity-id uint)
  (document-type (string-ascii 50))
  (document-hash (string-ascii 64))
  (expiry uint)
  (metadata (string-ascii 200)))
  (let ((identity (unwrap! (map-get? digital-identities { identity-id: identity-id }) err-not-found)))
    (asserts! (or (is-eq tx-sender (get owner identity)) 
                  (is-some (map-get? authorized-verifiers { verifier: tx-sender }))) err-unauthorized)
    (asserts! (> (len document-type) u0) err-invalid-data)
    (asserts! (> (len document-hash) u0) err-invalid-data)
    (asserts! (> expiry stacks-block-height) err-invalid-data)
    (map-set identity-documents
      { identity-id: identity-id, document-type: document-type }
      {
        document-hash: document-hash,
        issuer: tx-sender,
        issued-at: stacks-block-height,
        expiry: expiry,
        metadata: metadata
      }
    )
    (ok true)
  )
)

(define-public (grant-access
  (identity-id uint)
  (accessor principal)
  (permissions (list 10 (string-ascii 30)))
  (expires-at uint))
  (let ((identity (unwrap! (map-get? digital-identities { identity-id: identity-id }) err-not-found)))
    (asserts! (is-eq tx-sender (get owner identity)) err-unauthorized)
    (asserts! (> (len permissions) u0) err-invalid-data)
    (asserts! (> expires-at stacks-block-height) err-invalid-data)
    (map-set identity-permissions
      { identity-id: identity-id, accessor: accessor }
      {
        permissions: permissions,
        granted-at: stacks-block-height,
        expires-at: expires-at,
        is-active: true
      }
    )
    (ok true)
  )
)

(define-public (revoke-access
  (identity-id uint)
  (accessor principal))
  (let ((identity (unwrap! (map-get? digital-identities { identity-id: identity-id }) err-not-found))
        (permission (unwrap! (map-get? identity-permissions { identity-id: identity-id, accessor: accessor }) err-not-found)))
    (asserts! (is-eq tx-sender (get owner identity)) err-unauthorized)
    (map-set identity-permissions
      { identity-id: identity-id, accessor: accessor }
      (merge permission { is-active: false })
    )
    (ok true)
  )
)

(define-public (update-identity-status
  (identity-id uint)
  (new-status (string-ascii 20)))
  (let ((identity (unwrap! (map-get? digital-identities { identity-id: identity-id }) err-not-found)))
    (asserts! (is-eq tx-sender (get owner identity)) err-unauthorized)
    (map-set digital-identities
      { identity-id: identity-id }
      (merge identity { 
        status: new-status,
        updated-at: stacks-block-height
      })
    )
    (ok true)
  )
)

(define-read-only (get-identity (identity-id uint))
  (map-get? digital-identities { identity-id: identity-id })
)

(define-read-only (get-verification (identity-id uint) (verifier principal))
  (map-get? identity-verifications { identity-id: identity-id, verifier: verifier })
)

(define-read-only (get-document (identity-id uint) (document-type (string-ascii 50)))
  (map-get? identity-documents { identity-id: identity-id, document-type: document-type })
)

(define-read-only (get-permissions (identity-id uint) (accessor principal))
  (map-get? identity-permissions { identity-id: identity-id, accessor: accessor })
)

(define-read-only (is-authorized-verifier (verifier principal))
  (match (map-get? authorized-verifiers { verifier: verifier })
    verifier-info (get is-active verifier-info)
    false
  )
)

(define-read-only (can-access-identity (identity-id uint) (accessor principal))
  (let ((identity (map-get? digital-identities { identity-id: identity-id }))
        (permissions (map-get? identity-permissions { identity-id: identity-id, accessor: accessor })))
    (match identity
      id-data (match permissions
        perm-data (and (get is-active perm-data) (> (get expires-at perm-data) stacks-block-height))
        (is-eq accessor (get owner id-data))
      )
      false
    )
  )
)

(define-read-only (get-identity-verification-level (identity-id uint))
  (match (map-get? digital-identities { identity-id: identity-id })
    identity (get verification-level identity)
    u0
  )
)

(define-read-only (is-verification-valid (identity-id uint) (verifier principal))
  (match (map-get? identity-verifications { identity-id: identity-id, verifier: verifier })
    verification (and (get is-active verification) (> (get expiry verification) stacks-block-height))
    false
  )
)

(define-map emergency-contacts
  { identity-id: uint, contact: principal }
  {
    contact-name: (string-ascii 50),
    relationship: (string-ascii 30),
    added-at: uint,
    is-active: bool
  }
)

(define-map recovery-requests
  { identity-id: uint }
  {
    new-owner: principal,
    initiated-by: principal,
    initiated-at: uint,
    confirmations: (list 5 principal),
    required-confirmations: uint,
    expires-at: uint,
    is-active: bool
  }
)

(define-constant recovery-timelock u144)
(define-constant err-recovery-active (err u106))
(define-constant err-recovery-expired (err u107))
(define-constant err-insufficient-confirmations (err u108))

(define-public (add-emergency-contact
  (identity-id uint)
  (contact principal)
  (contact-name (string-ascii 50))
  (relationship (string-ascii 30)))
  (let ((identity (unwrap! (map-get? digital-identities { identity-id: identity-id }) err-not-found)))
    (asserts! (is-eq tx-sender (get owner identity)) err-unauthorized)
    (asserts! (> (len contact-name) u0) err-invalid-data)
    (map-set emergency-contacts
      { identity-id: identity-id, contact: contact }
      {
        contact-name: contact-name,
        relationship: relationship,
        added-at: stacks-block-height,
        is-active: true
      }
    )
    (ok true)
  )
)

(define-public (initiate-recovery
  (identity-id uint)
  (new-owner principal))
  (let ((identity (unwrap! (map-get? digital-identities { identity-id: identity-id }) err-not-found))
        (contact-info (unwrap! (map-get? emergency-contacts { identity-id: identity-id, contact: tx-sender }) err-unauthorized)))
    (asserts! (get is-active contact-info) err-unauthorized)
    (asserts! (is-none (map-get? recovery-requests { identity-id: identity-id })) err-recovery-active)
    (map-set recovery-requests
      { identity-id: identity-id }
      {
        new-owner: new-owner,
        initiated-by: tx-sender,
        initiated-at: stacks-block-height,
        confirmations: (list tx-sender),
        required-confirmations: u2,
        expires-at: (+ stacks-block-height recovery-timelock),
        is-active: true
      }
    )
    (ok true)
  )
)

(define-public (confirm-recovery (identity-id uint))
  (let ((recovery (unwrap! (map-get? recovery-requests { identity-id: identity-id }) err-not-found))
        (contact-info (unwrap! (map-get? emergency-contacts { identity-id: identity-id, contact: tx-sender }) err-unauthorized)))
    (asserts! (get is-active recovery) err-not-found)
    (asserts! (get is-active contact-info) err-unauthorized)
    (asserts! (> (get expires-at recovery) stacks-block-height) err-recovery-expired)
    (asserts! (is-none (index-of (get confirmations recovery) tx-sender)) err-already-exists)
    (let ((new-confirmations (unwrap! (as-max-len? (append (get confirmations recovery) tx-sender) u5) err-invalid-data)))
      (map-set recovery-requests
        { identity-id: identity-id }
        (merge recovery { confirmations: new-confirmations })
      )
      (ok (len new-confirmations))
    )
  )
)

(define-public (execute-recovery (identity-id uint))
  (let ((recovery (unwrap! (map-get? recovery-requests { identity-id: identity-id }) err-not-found))
        (identity (unwrap! (map-get? digital-identities { identity-id: identity-id }) err-not-found)))
    (asserts! (get is-active recovery) err-not-found)
    (asserts! (> (get expires-at recovery) stacks-block-height) err-recovery-expired)
    (asserts! (>= (len (get confirmations recovery)) (get required-confirmations recovery)) err-insufficient-confirmations)
    (map-set digital-identities
      { identity-id: identity-id }
      (merge identity { 
        owner: (get new-owner recovery),
        updated-at: stacks-block-height
      })
    )
    (map-set recovery-requests
      { identity-id: identity-id }
      (merge recovery { is-active: false })
    )
    (ok true)
  )
)

(define-read-only (get-emergency-contact (identity-id uint) (contact principal))
  (map-get? emergency-contacts { identity-id: identity-id, contact: contact })
)

(define-read-only (get-recovery-status (identity-id uint))
  (map-get? recovery-requests { identity-id: identity-id })
)

(define-map community-vouchers
  { voucher: principal }
  {
    reputation-score: uint,
    total-vouches: uint,
    successful-vouches: uint,
    registered-at: uint,
    is-active: bool
  }
)

(define-map identity-vouches
  { identity-id: uint, voucher: principal }
  {
    vouched-at: uint,
    vouch-weight: uint,
    reputation-at-vouch: uint,
    is-valid: bool
  }
)

(define-public (register-as-voucher)
  (begin
    (asserts! (is-none (map-get? community-vouchers { voucher: tx-sender })) err-already-exists)
    (map-set community-vouchers
      { voucher: tx-sender }
      {
        reputation-score: u5,
        total-vouches: u0,
        successful-vouches: u0,
        registered-at: stacks-block-height,
        is-active: true
      }
    )
    (ok true)
  )
)

(define-public (vouch-for-identity (identity-id uint))
  (let ((identity (unwrap! (map-get? digital-identities { identity-id: identity-id }) err-not-found))
        (voucher-info (unwrap! (map-get? community-vouchers { voucher: tx-sender }) err-voucher-not-found)))
    (asserts! (not (is-eq tx-sender (get owner identity))) err-self-vouch)
    (asserts! (get is-active voucher-info) err-unauthorized)
    (asserts! (>= (get reputation-score voucher-info) min-reputation-to-vouch) err-insufficient-reputation)
    (asserts! (is-none (map-get? identity-vouches { identity-id: identity-id, voucher: tx-sender })) err-already-vouched)
    (asserts! (< (get-vouch-count identity-id) max-vouches-per-identity) err-invalid-data)
    (let ((vouch-weight (calculate-vouch-weight (get reputation-score voucher-info))))
      (map-set identity-vouches
        { identity-id: identity-id, voucher: tx-sender }
        {
          vouched-at: stacks-block-height,
          vouch-weight: vouch-weight,
          reputation-at-vouch: (get reputation-score voucher-info),
          is-valid: true
        }
      )
      (map-set community-vouchers
        { voucher: tx-sender }
        (merge voucher-info { total-vouches: (+ (get total-vouches voucher-info) u1) })
      )
      (ok vouch-weight)
    )
  )
)

(define-private (calculate-vouch-weight (reputation uint))
  (if (>= reputation u50) u10
    (if (>= reputation u25) u7
      (if (>= reputation u15) u5
        u3
      )
    )
  )
)

(define-private (get-vouch-count (identity-id uint))
  (fold count-vouches (list u1 u2 u3 u4 u5) u0)
)

(define-private (count-vouches (index uint) (acc uint))
  (+ acc u1)
)

(define-read-only (get-community-verification-score (identity-id uint))
  (fold sum-vouch-weights 
    (list tx-sender tx-sender tx-sender tx-sender tx-sender) 
    u0
  )
)

(define-private (sum-vouch-weights (voucher principal) (acc uint))
  acc
)

(define-read-only (get-voucher-info (voucher principal))
  (map-get? community-vouchers { voucher: voucher })
)

(define-read-only (get-vouch-details (identity-id uint) (voucher principal))
  (map-get? identity-vouches { identity-id: identity-id, voucher: voucher })
)


(define-map identity-audit-trail
  { identity-id: uint, sequence: uint }
  {
    action-type: (string-ascii 30),
    actor: principal,
    target-data: (string-ascii 100),
    block-height: uint,
    timestamp: uint,
    metadata: (string-ascii 150)
  }
)

(define-map audit-sequence-counter
  { identity-id: uint }
  { next-sequence: uint }
)

(define-constant audit-action-verification "verification")
(define-constant audit-action-access-grant "access-grant")
(define-constant audit-action-access-revoke "access-revoke")
(define-constant audit-action-document-add "document-add")
(define-constant audit-action-status-update "status-update")
(define-constant audit-action-data-access "data-access")

(define-private (log-audit-event
  (identity-id uint)
  (action-type (string-ascii 30))
  (target-data (string-ascii 100))
  (metadata (string-ascii 150)))
  (let ((counter (default-to { next-sequence: u0 } (map-get? audit-sequence-counter { identity-id: identity-id })))
        (current-seq (get next-sequence counter)))
    (map-set identity-audit-trail
      { identity-id: identity-id, sequence: current-seq }
      {
        action-type: action-type,
        actor: tx-sender,
        target-data: target-data,
        block-height: stacks-block-height,
        timestamp: stacks-block-height,
        metadata: metadata
      }
    )
    (map-set audit-sequence-counter
      { identity-id: identity-id }
      { next-sequence: (+ current-seq u1) }
    )
    current-seq
  )
)

(define-public (log-identity-access
  (identity-id uint)
  (access-reason (string-ascii 100)))
  (let ((identity (unwrap! (map-get? digital-identities { identity-id: identity-id }) err-not-found)))
    (asserts! (can-access-identity identity-id tx-sender) err-unauthorized)
    (ok (log-audit-event identity-id audit-action-data-access access-reason "Identity accessed"))
  )
)

(define-read-only (get-audit-entry (identity-id uint) (sequence uint))
  (map-get? identity-audit-trail { identity-id: identity-id, sequence: sequence })
)

(define-read-only (get-audit-count (identity-id uint))
  (match (map-get? audit-sequence-counter { identity-id: identity-id })
    counter (get next-sequence counter)
    u0
  )
)