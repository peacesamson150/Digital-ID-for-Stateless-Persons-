(define-constant err-owner-only (err u200))
(define-constant err-not-found (err u201))
(define-constant err-unauthorized (err u202))
(define-constant err-already-exists (err u203))
(define-constant err-invalid-data (err u204))
(define-constant err-badge-expired (err u205))
(define-constant err-issuer-inactive (err u206))

(define-constant err-not-transferable (err u207))
(define-constant err-delegation-expired (err u208))
(define-constant err-not-delegated (err u209))
(define-constant err-transfer-to-self (err u210))

(define-constant contract-owner tx-sender)

(define-map badge-issuers
  { issuer: principal }
  {
    organization-name: (string-ascii 100),
    authorized-at: uint,
    is-active: bool,
    total-badges-issued: uint
  }
)

(define-map badge-definitions
  { badge-id: uint }
  {
    issuer: principal,
    badge-name: (string-ascii 100),
    badge-description: (string-ascii 200),
    criteria-hash: (string-ascii 64),
    created-at: uint,
    is-active: bool
  }
)

(define-map identity-badges
  { identity-id: uint, badge-id: uint }
  {
    issued-at: uint,
    issued-by: principal,
    expires-at: uint,
    metadata: (string-ascii 200),
    is-revoked: bool
  }
)

(define-data-var next-badge-id uint u1)

(define-public (authorize-badge-issuer
  (issuer principal)
  (organization-name (string-ascii 100)))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (> (len organization-name) u0) err-invalid-data)
    (asserts! (is-none (map-get? badge-issuers { issuer: issuer })) err-already-exists)
    (map-set badge-issuers
      { issuer: issuer }
      {
        organization-name: organization-name,
        authorized-at: stacks-block-height,
        is-active: true,
        total-badges-issued: u0
      }
    )
    (ok true)
  )
)

(define-public (create-badge-type
  (badge-name (string-ascii 100))
  (badge-description (string-ascii 200))
  (criteria-hash (string-ascii 64)))
  (let ((badge-id (var-get next-badge-id))
        (issuer-info (unwrap! (map-get? badge-issuers { issuer: tx-sender }) err-unauthorized)))
    (asserts! (get is-active issuer-info) err-issuer-inactive)
    (asserts! (> (len badge-name) u0) err-invalid-data)
    (asserts! (> (len criteria-hash) u0) err-invalid-data)
    (map-set badge-definitions
      { badge-id: badge-id }
      {
        issuer: tx-sender,
        badge-name: badge-name,
        badge-description: badge-description,
        criteria-hash: criteria-hash,
        created-at: stacks-block-height,
        is-active: true
      }
    )
    (var-set next-badge-id (+ badge-id u1))
    (ok badge-id)
  )
)

(define-public (issue-badge
  (identity-id uint)
  (badge-id uint)
  (expires-at uint)
  (metadata (string-ascii 200)))
  (let ((badge-def (unwrap! (map-get? badge-definitions { badge-id: badge-id }) err-not-found))
        (issuer-info (unwrap! (map-get? badge-issuers { issuer: tx-sender }) err-unauthorized)))
    (asserts! (get is-active issuer-info) err-issuer-inactive)
    (asserts! (get is-active badge-def) err-not-found)
    (asserts! (is-eq tx-sender (get issuer badge-def)) err-unauthorized)
    (asserts! (> expires-at stacks-block-height) err-invalid-data)
    (asserts! (is-none (map-get? identity-badges { identity-id: identity-id, badge-id: badge-id })) err-already-exists)
    (map-set identity-badges
      { identity-id: identity-id, badge-id: badge-id }
      {
        issued-at: stacks-block-height,
        issued-by: tx-sender,
        expires-at: expires-at,
        metadata: metadata,
        is-revoked: false
      }
    )
    (map-set badge-issuers
      { issuer: tx-sender }
      (merge issuer-info { total-badges-issued: (+ (get total-badges-issued issuer-info) u1) })
    )
    (ok true)
  )
)

(define-public (revoke-badge
  (identity-id uint)
  (badge-id uint))
  (let ((badge (unwrap! (map-get? identity-badges { identity-id: identity-id, badge-id: badge-id }) err-not-found)))
    (asserts! (is-eq tx-sender (get issued-by badge)) err-unauthorized)
    (asserts! (not (get is-revoked badge)) err-not-found)
    (map-set identity-badges
      { identity-id: identity-id, badge-id: badge-id }
      (merge badge { is-revoked: true })
    )
    (ok true)
  )
)

(define-read-only (get-badge-definition (badge-id uint))
  (map-get? badge-definitions { badge-id: badge-id })
)

(define-read-only (get-identity-badge (identity-id uint) (badge-id uint))
  (map-get? identity-badges { identity-id: identity-id, badge-id: badge-id })
)

(define-read-only (is-badge-valid (identity-id uint) (badge-id uint))
  (match (map-get? identity-badges { identity-id: identity-id, badge-id: badge-id })
    badge (and (not (get is-revoked badge)) (> (get expires-at badge) stacks-block-height))
    false
  )
)

(define-read-only (get-badge-issuer-info (issuer principal))
  (map-get? badge-issuers { issuer: issuer })
)

(define-map badge-transfers
  { from-identity: uint, to-identity: uint, badge-id: uint }
  {
    transferred-at: uint,
    transferred-by: principal,
    original-issuer: principal,
    transfer-reason: (string-ascii 100)
  }
)

(define-map issuer-delegations
  { issuer: principal, delegate: principal }
  {
    delegated-at: uint,
    expires-at: uint,
    allowed-badge-types: (list 5 uint),
    is-active: bool
  }
)

(define-public (transfer-badge
  (from-identity-id uint)
  (to-identity-id uint)
  (badge-id uint)
  (transfer-reason (string-ascii 100)))
  (let ((badge (unwrap! (map-get? identity-badges { identity-id: from-identity-id, badge-id: badge-id }) err-not-found))
        (badge-def (unwrap! (map-get? badge-definitions { badge-id: badge-id }) err-not-found)))
    (asserts! (not (is-eq from-identity-id to-identity-id)) err-transfer-to-self)
    (asserts! (not (get is-revoked badge)) err-not-found)
    (asserts! (> (get expires-at badge) stacks-block-height) err-badge-expired)
    (asserts! (is-none (map-get? identity-badges { identity-id: to-identity-id, badge-id: badge-id })) err-already-exists)
    (map-set identity-badges
      { identity-id: to-identity-id, badge-id: badge-id }
      {
        issued-at: stacks-block-height,
        issued-by: (get issued-by badge),
        expires-at: (get expires-at badge),
        metadata: (get metadata badge),
        is-revoked: false
      }
    )
    (map-set identity-badges
      { identity-id: from-identity-id, badge-id: badge-id }
      (merge badge { is-revoked: true })
    )
    (map-set badge-transfers
      { from-identity: from-identity-id, to-identity: to-identity-id, badge-id: badge-id }
      {
        transferred-at: stacks-block-height,
        transferred-by: tx-sender,
        original-issuer: (get issued-by badge),
        transfer-reason: transfer-reason
      }
    )
    (ok true)
  )
)

(define-public (delegate-issuing-authority
  (delegate principal)
  (allowed-badge-types (list 5 uint))
  (duration uint))
  (let ((issuer-info (unwrap! (map-get? badge-issuers { issuer: tx-sender }) err-unauthorized)))
    (asserts! (get is-active issuer-info) err-issuer-inactive)
    (asserts! (> (len allowed-badge-types) u0) err-invalid-data)
    (asserts! (> duration u0) err-invalid-data)
    (map-set issuer-delegations
      { issuer: tx-sender, delegate: delegate }
      {
        delegated-at: stacks-block-height,
        expires-at: (+ stacks-block-height duration),
        allowed-badge-types: allowed-badge-types,
        is-active: true
      }
    )
    (ok true)
  )
)

(define-read-only (get-transfer-history (from-identity uint) (to-identity uint) (badge-id uint))
  (map-get? badge-transfers { from-identity: from-identity, to-identity: to-identity, badge-id: badge-id })
)

(define-read-only (get-delegation-status (issuer principal) (delegate principal))
  (map-get? issuer-delegations { issuer: issuer, delegate: delegate })
)

(define-read-only (is-delegation-valid (issuer principal) (delegate principal))
  (match (map-get? issuer-delegations { issuer: issuer, delegate: delegate })
    delegation (and (get is-active delegation) (> (get expires-at delegation) stacks-block-height))
    false
  )
)