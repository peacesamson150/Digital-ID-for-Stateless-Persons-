(define-constant err-owner-only (err u200))
(define-constant err-not-found (err u201))
(define-constant err-unauthorized (err u202))
(define-constant err-already-exists (err u203))
(define-constant err-invalid-data (err u204))
(define-constant err-badge-expired (err u205))
(define-constant err-issuer-inactive (err u206))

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
