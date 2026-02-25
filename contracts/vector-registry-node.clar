;; vector-registry-node

(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_IDENTIFIER (err u403))
(define-constant ERR_INVALID_PARAMETERS (err u404))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u405))
(define-constant ERR_INVALID_ZONE (err u406))
(define-constant ERR_OPERATION_FORBIDDEN (err u407))
(define-constant ERR_ACCESS_DENIED (err u408))
(define-constant ERR_INVALID_CREDENTIAL (err u409))
(define-constant ERR_INVALID_PRINCIPAL (err u410))
(define-constant ERR_TRACKING_ACTIVE (err u411))
(define-constant ERR_TRACKING_INACTIVE (err u412))

(define-constant SYSTEM_ADMINISTRATOR tx-sender)

(define-data-var record-counter uint u0)

(define-map stellar-records
  { record-id: uint }
  {
    identifier-name: (string-ascii 64),
    owner-principal: principal,
    weight-measure: uint,
    block-created: uint,
    zone-identifier: (string-ascii 32),
    description-field: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

(define-map access-permissions
  { record-id: uint, accessor-principal: principal }
  { 
    permission-enabled: bool,
    authorized-by: principal,
    authorized-at: uint
  }
)

(define-map tracking-records
  { tracker-principal: principal, record-id: uint }
  {
    tracking-initiated: uint,
    tracking-modified: uint
  }
)


(define-public (transfer-ownership-rights (record-num uint) (new-owner principal))
  (let
    (
      (record-info (unwrap! (map-get? stellar-records { record-id: record-num }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check record-num) ERR_RECORD_NOT_FOUND)
    (asserts! (is-record-owner record-num tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_INVALID_CREDENTIAL)
    (asserts! (valid-principal-check new-owner) ERR_INVALID_PRINCIPAL)

    (map-set stellar-records
      { record-id: record-num }
      (merge record-info { owner-principal: new-owner })
    )

    (map-set access-permissions
      { record-id: record-num, accessor-principal: new-owner }
      {
        permission-enabled: true,
        authorized-by: tx-sender,
        authorized-at: block-height
      }
    )
    (ok true)
  )
)

(define-public (modify-record-data (record-num uint) (updated-name (string-ascii 64)) (updated-weight uint) 
                                    (updated-zone (string-ascii 32)) (updated-description (string-ascii 128)) 
                                    (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (record-info (unwrap! (map-get? stellar-records { record-id: record-num }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check record-num) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal record-info) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-name) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len updated-name) u65) ERR_INVALID_IDENTIFIER)
    (asserts! (> updated-weight u0) ERR_INVALID_PARAMETERS)
    (asserts! (< updated-weight u1000000000) ERR_INVALID_PARAMETERS)
    (asserts! (> (len updated-zone) u0) ERR_INVALID_ZONE)
    (asserts! (< (len updated-zone) u33) ERR_INVALID_ZONE)
    (asserts! (> (len updated-description) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len updated-description) u129) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-tag-collection updated-tags) ERR_INVALID_IDENTIFIER)

    (map-set stellar-records
      { record-id: record-num }
      (merge record-info { 
        identifier-name: updated-name, 
        weight-measure: updated-weight, 
        zone-identifier: updated-zone, 
        description-field: updated-description, 
        tag-collection: updated-tags 
      })
    )
    (ok true)
  )
)

(define-public (validate-record-consistency (record-num uint))
  (let
    (
      (record-info (unwrap! (map-get? stellar-records { record-id: record-num }) ERR_RECORD_NOT_FOUND))
      (owner-permission (map-get? access-permissions { record-id: record-num, accessor-principal: (get owner-principal record-info) }))
    )
    (asserts! (record-exists-check record-num) ERR_RECORD_NOT_FOUND)
    (asserts! (is-record-owner record-num tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (is-some owner-permission) ERR_ACCESS_DENIED)
    (asserts! (and (> (len (get identifier-name record-info)) u0) (< (len (get identifier-name record-info)) u65)) ERR_INVALID_IDENTIFIER)
    (asserts! (and (> (get weight-measure record-info) u0) (< (get weight-measure record-info) u1000000000)) ERR_INVALID_PARAMETERS)
    (asserts! (and (> (len (get zone-identifier record-info)) u0) (< (len (get zone-identifier record-info)) u33)) ERR_INVALID_ZONE)
    (asserts! (and (> (len (get description-field record-info)) u0) (< (len (get description-field record-info)) u129)) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-tag-collection (get tag-collection record-info)) ERR_INVALID_IDENTIFIER)

    (ok true)
  )
)

(define-public (perform-security-validation (record-num uint) (validation-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (record-info (unwrap! (map-get? stellar-records { record-id: record-num }) ERR_RECORD_NOT_FOUND))
      (permission-info (unwrap! (map-get? access-permissions { record-id: record-num, accessor-principal: tx-sender }) ERR_ACCESS_DENIED))
      (hash-result (+ record-num block-height (get weight-measure record-info)))
    )
    (asserts! (record-exists-check record-num) ERR_RECORD_NOT_FOUND)
    (asserts! (has-access-permission record-num tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len operation-label) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len operation-label) u33) ERR_INVALID_IDENTIFIER)
    (asserts! (> validation-code u0) ERR_INVALID_CREDENTIAL)

    (asserts! (is-eq (mod hash-result u1000) (mod validation-code u1000)) ERR_INVALID_CREDENTIAL)

    (map-set access-permissions
      { record-id: record-num, accessor-principal: tx-sender }
      (merge permission-info { authorized-at: block-height })
    )

    (ok hash-result)
  )
)

(define-public (log-activity-record (record-num uint) (activity-label (string-ascii 32)) (activity-info (string-ascii 96)))
  (let
    (
      (record-info (unwrap! (map-get? stellar-records { record-id: record-num }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-check record-num) ERR_RECORD_NOT_FOUND)
    (asserts! (has-access-permission record-num tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len activity-label) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len activity-label) u33) ERR_INVALID_IDENTIFIER)
    (asserts! (> (len activity-info) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len activity-info) u97) ERR_INVALID_IDENTIFIER)

    (map-set access-permissions
      { record-id: record-num, accessor-principal: tx-sender }
      { 
        permission-enabled: true,
        authorized-by: tx-sender,
        authorized-at: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (admin-override-ownership (record-num uint) (new-owner principal) (reason-text (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? stellar-records { record-id: record-num }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_ADMINISTRATOR) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (record-exists-check record-num) ERR_RECORD_NOT_FOUND)
    (asserts! (valid-principal-check new-owner) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len reason-text) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len reason-text) u65) ERR_INVALID_IDENTIFIER)
    (asserts! (not (is-eq new-owner (get owner-principal record-info))) ERR_INVALID_CREDENTIAL)

    (map-set stellar-records
      { record-id: record-num }
      (merge record-info { owner-principal: new-owner })
    )

    (map-set access-permissions
      { record-id: record-num, accessor-principal: new-owner }
      {
        permission-enabled: true,
        authorized-by: SYSTEM_ADMINISTRATOR,
        authorized-at: block-height
      }
    )
    (ok true)
  )
)

(define-read-only (check-access-status (record-num uint) (caller principal))
  (ok (has-access-permission record-num caller))
)

(define-private (validate-tag-format (single-tag (string-ascii 32)))
  (and 
    (> (len single-tag) u0)
    (< (len single-tag) u33)
  )
)

(define-private (validate-tag-collection (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-tag-format tag-list)) (len tag-list))
  )
)

(define-private (record-exists-check (record-num uint))
  (is-some (map-get? stellar-records { record-id: record-num }))
)

(define-private (is-record-owner (record-num uint) (caller principal))
  (match (map-get? stellar-records { record-id: record-num })
    record-info (is-eq (get owner-principal record-info) caller)
    false
  )
)

(define-private (has-access-permission (record-num uint) (caller principal))
  (match (map-get? access-permissions { record-id: record-num, accessor-principal: caller })
    permission-info (get permission-enabled permission-info)
    false
  )
)

(define-private (valid-principal-check (caller principal))
  (not (is-eq caller 'ST000000000000000000002AMW42H))
)

(define-private (is-tracking-enabled (record-num uint) (tracker principal))
  (is-some (map-get? tracking-records { tracker-principal: tracker, record-id: record-num }))
)

(define-private (extract-weight-value (record-num uint))
  (default-to u0 
    (get weight-measure 
      (map-get? stellar-records { record-id: record-num })
    )
  )
)

(define-public (register-new-record (name-label (string-ascii 64)) (weight-val uint) (zone-code (string-ascii 32)) 
                                       (description-data (string-ascii 128)) (tag-array (list 10 (string-ascii 32))))
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
    )
    (asserts! (> (len name-label) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len name-label) u65) ERR_INVALID_IDENTIFIER)
    (asserts! (> weight-val u0) ERR_INVALID_PARAMETERS)
    (asserts! (< weight-val u1000000000) ERR_INVALID_PARAMETERS)
    (asserts! (> (len zone-code) u0) ERR_INVALID_ZONE)
    (asserts! (< (len zone-code) u33) ERR_INVALID_ZONE)
    (asserts! (> (len description-data) u0) ERR_INVALID_IDENTIFIER)
    (asserts! (< (len description-data) u129) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-tag-collection tag-array) ERR_INVALID_IDENTIFIER)

    (map-insert stellar-records
      { record-id: new-record-id }
      {
        identifier-name: name-label,
        owner-principal: tx-sender,
        weight-measure: weight-val,
        block-created: block-height,
        zone-identifier: zone-code,
        description-field: description-data,
        tag-collection: tag-array
      }
    )

    (map-insert access-permissions
      { record-id: new-record-id, accessor-principal: tx-sender }
      { 
        permission-enabled: true,
        authorized-by: tx-sender,
        authorized-at: block-height
      }
    )
    (var-set record-counter new-record-id)
    (ok new-record-id)
  )
)

(define-public (revoke-access-permission (record-num uint) (target-principal principal))
  (let
    (
      (record-info (unwrap! (map-get? stellar-records { record-id: record-num }) ERR_RECORD_NOT_FOUND))
      (permission-info (unwrap! (map-get? access-permissions { record-id: record-num, accessor-principal: target-principal }) ERR_UNAUTHORIZED_ACCESS))
    )
    (asserts! (record-exists-check record-num) ERR_RECORD_NOT_FOUND)
    (asserts! (is-record-owner record-num tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_INVALID_CREDENTIAL)

    (map-delete access-permissions { record-id: record-num, accessor-principal: target-principal })
    (if (is-tracking-enabled record-num target-principal)
      (map-delete tracking-records { tracker-principal: target-principal, record-id: record-num })
      true
    )
    (ok true)
  )
)


