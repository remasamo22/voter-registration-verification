;; Voter Registration Verification System
;; A secure, immutable blockchain-based voter registration and eligibility verification platform

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-authorized (err u101))
(define-constant err-voter-exists (err u102))
(define-constant err-voter-not-found (err u103))
(define-constant err-invalid-status (err u104))
(define-constant err-invalid-age (err u105))
(define-constant err-invalid-district (err u106))
(define-constant err-already-approved (err u107))
(define-constant err-not-pending (err u108))
(define-constant err-registrar-exists (err u109))
(define-constant err-registrar-not-found (err u110))
(define-constant err-invalid-role (err u111))
(define-constant err-self-modification (err u112))

;; Registration status constants
(define-constant status-pending u0)
(define-constant status-active u1)
(define-constant status-suspended u2)
(define-constant status-revoked u3)
(define-constant status-expired u4)

;; Role constants
(define-constant role-admin u100)
(define-constant role-registrar u50)
(define-constant role-auditor u10)

;; Minimum voting age
(define-constant minimum-voting-age u18)

;; Data Variables
(define-data-var total-voters uint u0)
(define-data-var total-active-voters uint u0)
(define-data-var registration-fee uint u0)
(define-data-var contract-paused bool false)

;; Data Maps

;; Main voter registry
(define-map voter-records
  { voter-id: (buff 32) }
  {
    name-hash: (buff 32),
    address-hash: (buff 32),
    birth-year: uint,
    registration-date: uint,
    district: uint,
    status: uint,
    verification-hash: (buff 64),
    last-updated: uint,
    registered-by: principal
  }
)

;; District statistics
(define-map district-stats
  { district-id: uint }
  {
    total-voters: uint,
    active-voters: uint,
    pending-voters: uint,
    last-updated: uint
  }
)

;; Administrative roles
(define-map authorized-personnel
  { user: principal }
  {
    role: uint,
    district: uint,
    assigned-date: uint,
    assigned-by: principal,
    active: bool
  }
)

;; Audit trail for status changes
(define-map status-change-log
  { voter-id: (buff 32), sequence: uint }
  {
    previous-status: uint,
    new-status: uint,
    changed-by: principal,
    reason: (string-ascii 200),
    timestamp: uint
  }
)

;; Track status change sequence numbers
(define-map voter-change-counter
  { voter-id: (buff 32) }
  { count: uint }
)

;; Voter ID to principal mapping for verification
(define-map voter-principal-map
  { voter-id: (buff 32) }
  { owner: principal }
)

;; Read-only functions

(define-read-only (get-voter-record (voter-id (buff 32)))
  (map-get? voter-records { voter-id: voter-id })
)

(define-read-only (get-district-stats (district-id uint))
  (map-get? district-stats { district-id: district-id })
)

(define-read-only (get-user-role (user principal))
  (map-get? authorized-personnel { user: user })
)

(define-read-only (get-status-change (voter-id (buff 32)) (sequence uint))
  (map-get? status-change-log { voter-id: voter-id, sequence: sequence })
)

(define-read-only (get-total-voters)
  (ok (var-get total-voters))
)

(define-read-only (get-total-active-voters)
  (ok (var-get total-active-voters))
)

(define-read-only (is-contract-paused)
  (ok (var-get contract-paused))
)

(define-read-only (verify-voter-eligibility (voter-id (buff 32)))
  (let
    (
      (voter-data (unwrap! (get-voter-record voter-id) (err err-voter-not-found)))
    )
    (ok {
      eligible: (is-eq (get status voter-data) status-active),
      status: (get status voter-data),
      district: (get district voter-data),
      registration-date: (get registration-date voter-data)
    })
  )
)

(define-read-only (calculate-age (birth-year uint) (current-year uint))
  (ok (- current-year birth-year))
)

(define-read-only (get-voter-change-count (voter-id (buff 32)))
  (default-to 
    { count: u0 }
    (map-get? voter-change-counter { voter-id: voter-id })
  )
)

;; Authorization helpers

(define-private (is-contract-owner (user principal))
  (is-eq user contract-owner)
)

(define-private (has-role (user principal) (required-role uint))
  (let
    (
      (user-info (map-get? authorized-personnel { user: user }))
    )
    (match user-info
      info (and 
             (>= (get role info) required-role)
             (get active info)
           )
      false
    )
  )
)

(define-private (is-authorized (user principal) (required-role uint))
  (or 
    (is-contract-owner user)
    (has-role user required-role)
  )
)

(define-private (can-manage-district (user principal) (district-id uint))
  (let
    (
      (user-info (map-get? authorized-personnel { user: user }))
    )
    (match user-info
      info (or
             (is-contract-owner user)
             (and
               (is-eq (get district info) district-id)
               (get active info)
               (>= (get role info) role-registrar)
             )
           )
      (is-contract-owner user)
    )
  )
)

;; Internal helper functions

(define-private (increment-change-counter (voter-id (buff 32)))
  (let
    (
      (current-count (get count (get-voter-change-count voter-id)))
      (new-count (+ current-count u1))
    )
    (map-set voter-change-counter
      { voter-id: voter-id }
      { count: new-count }
    )
    new-count
  )
)

(define-private (log-status-change 
  (voter-id (buff 32)) 
  (old-status uint) 
  (new-status uint) 
  (reason (string-ascii 200))
)
  (let
    (
      (sequence (increment-change-counter voter-id))
    )
    (map-set status-change-log
      { voter-id: voter-id, sequence: sequence }
      {
        previous-status: old-status,
        new-status: new-status,
        changed-by: tx-sender,
        reason: reason,
        timestamp: stacks-block-height
      }
    )
    (ok sequence)
  )
)

(define-private (update-district-stats 
  (district-id uint) 
  (status uint) 
  (increment bool)
)
  (let
    (
      (current-stats (default-to
        { total-voters: u0, active-voters: u0, pending-voters: u0, last-updated: u0 }
        (get-district-stats district-id)
      ))
      (delta (if increment 1 -1))
    )
    (if (is-eq status status-active)
      (map-set district-stats
        { district-id: district-id }
        (merge current-stats {
          active-voters: (if increment 
                           (+ (get active-voters current-stats) u1)
                           (- (get active-voters current-stats) u1)),
          last-updated: stacks-block-height
        })
      )
      (if (is-eq status status-pending)
        (map-set district-stats
          { district-id: district-id }
          (merge current-stats {
            pending-voters: (if increment
                             (+ (get pending-voters current-stats) u1)
                             (- (get pending-voters current-stats) u1)),
            last-updated: stacks-block-height
          })
        )
        (map-set district-stats
          { district-id: district-id }
          (merge current-stats {
            last-updated: stacks-block-height
          })
        )
      )
    )
    (ok true)
  )
)

;; Public functions

;; Administrative functions

(define-public (add-authorized-personnel 
  (user principal) 
  (role uint) 
  (district uint)
)
  (begin
    (asserts! (is-authorized tx-sender role-admin) err-not-authorized)
    (asserts! (is-none (map-get? authorized-personnel { user: user })) err-registrar-exists)
    (asserts! (or (is-eq role role-admin) 
                  (is-eq role role-registrar) 
                  (is-eq role role-auditor)) err-invalid-role)
    (ok (map-set authorized-personnel
      { user: user }
      {
        role: role,
        district: district,
        assigned-date: stacks-block-height,
        assigned-by: tx-sender,
        active: true
      }
    ))
  )
)

(define-public (revoke-authorization (user principal))
  (begin
    (asserts! (is-authorized tx-sender role-admin) err-not-authorized)
    (asserts! (not (is-eq user tx-sender)) err-self-modification)
    (let
      (
        (user-info (unwrap! (map-get? authorized-personnel { user: user }) err-registrar-not-found))
      )
      (ok (map-set authorized-personnel
        { user: user }
        (merge user-info { active: false })
      ))
    )
  )
)

(define-public (set-contract-pause (paused bool))
  (begin
    (asserts! (is-contract-owner tx-sender) err-owner-only)
    (ok (var-set contract-paused paused))
  )
)

(define-public (set-registration-fee (fee uint))
  (begin
    (asserts! (is-contract-owner tx-sender) err-owner-only)
    (ok (var-set registration-fee fee))
  )
)

;; Voter registration functions

(define-public (register-voter
  (voter-id (buff 32))
  (name-hash (buff 32))
  (address-hash (buff 32))
  (birth-year uint)
  (district uint)
  (current-year uint)
)
  (begin
    (asserts! (not (var-get contract-paused)) err-not-authorized)
    (asserts! (is-authorized tx-sender role-registrar) err-not-authorized)
    (asserts! (can-manage-district tx-sender district) err-not-authorized)
    (asserts! (is-none (get-voter-record voter-id)) err-voter-exists)
    (asserts! (> district u0) err-invalid-district)
    (asserts! (>= (- current-year birth-year) minimum-voting-age) err-invalid-age)
    
    (let
      (
        (verification-hash (concat name-hash address-hash))
      )
      (map-set voter-records
        { voter-id: voter-id }
        {
          name-hash: name-hash,
          address-hash: address-hash,
          birth-year: birth-year,
          registration-date: stacks-block-height,
          district: district,
          status: status-pending,
          verification-hash: verification-hash,
          last-updated: stacks-block-height,
          registered-by: tx-sender
        }
      )
      
      (map-set voter-principal-map
        { voter-id: voter-id }
        { owner: tx-sender }
      )
      
      (var-set total-voters (+ (var-get total-voters) u1))
      (unwrap! (update-district-stats district status-pending true) err-invalid-district)
      (unwrap! (log-status-change voter-id u999 status-pending "Initial registration") err-invalid-status)
      
      (ok voter-id)
    )
  )
)

(define-public (approve-registration (voter-id (buff 32)) (notes (string-ascii 200)))
  (begin
    (asserts! (is-authorized tx-sender role-registrar) err-not-authorized)
    (let
      (
        (voter-data (unwrap! (get-voter-record voter-id) err-voter-not-found))
      )
      (asserts! (is-eq (get status voter-data) status-pending) err-not-pending)
      (asserts! (can-manage-district tx-sender (get district voter-data)) err-not-authorized)
      
      (map-set voter-records
        { voter-id: voter-id }
        (merge voter-data {
          status: status-active,
          last-updated: stacks-block-height
        })
      )
      
      (var-set total-active-voters (+ (var-get total-active-voters) u1))
      (unwrap! (update-district-stats (get district voter-data) status-pending false) err-invalid-district)
      (unwrap! (update-district-stats (get district voter-data) status-active true) err-invalid-district)
      (unwrap! (log-status-change voter-id status-pending status-active notes) err-invalid-status)
      
      (ok true)
    )
  )
)

(define-public (update-voter-status 
  (voter-id (buff 32)) 
  (new-status uint) 
  (reason (string-ascii 200))
)
  (begin
    (asserts! (is-authorized tx-sender role-registrar) err-not-authorized)
    (asserts! (or (is-eq new-status status-active)
                  (is-eq new-status status-suspended)
                  (is-eq new-status status-revoked)
                  (is-eq new-status status-expired)) err-invalid-status)
    
    (let
      (
        (voter-data (unwrap! (get-voter-record voter-id) err-voter-not-found))
        (old-status (get status voter-data))
      )
      (asserts! (can-manage-district tx-sender (get district voter-data)) err-not-authorized)
      (asserts! (not (is-eq old-status new-status)) err-invalid-status)
      
      (map-set voter-records
        { voter-id: voter-id }
        (merge voter-data {
          status: new-status,
          last-updated: stacks-block-height
        })
      )
      
      (if (is-eq old-status status-active)
        (var-set total-active-voters (- (var-get total-active-voters) u1))
        true
      )
      
      (if (is-eq new-status status-active)
        (var-set total-active-voters (+ (var-get total-active-voters) u1))
        true
      )
      
      (unwrap! (log-status-change voter-id old-status new-status reason) err-invalid-status)
      
      (ok true)
    )
  )
)

(define-public (suspend-voter (voter-id (buff 32)) (reason (string-ascii 200)))
  (update-voter-status voter-id status-suspended reason)
)

(define-public (revoke-registration (voter-id (buff 32)) (reason (string-ascii 200)))
  (update-voter-status voter-id status-revoked reason)
)

(define-public (reactivate-voter (voter-id (buff 32)) (reason (string-ascii 200)))
  (update-voter-status voter-id status-active reason)
)

;; Batch operations

(define-public (batch-approve-registrations (voter-ids (list 10 (buff 32))))
  (begin
    (asserts! (is-authorized tx-sender role-registrar) err-not-authorized)
    (ok (map approve-single-voter voter-ids))
  )
)

(define-private (approve-single-voter (voter-id (buff 32)))
  (match (approve-registration voter-id "Batch approval")
    success true
    error false
  )
)

;; Initialize contract with owner as admin
(map-set authorized-personnel
  { user: contract-owner }
  {
    role: role-admin,
    district: u0,
    assigned-date: stacks-block-height,
    assigned-by: contract-owner,
    active: true
  }
)

;; title: voter-registry
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

