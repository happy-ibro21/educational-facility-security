(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-UNAUTHORIZED (err u401))
(define-constant ERR-NOT-FOUND (err u404))
(define-constant ERR-INVALID-STATUS (err u400))

(define-data-var access-counter uint u0)
(define-data-var visitor-counter uint u0)

(define-map access-cards
  { card-id: uint }
  { holder-principal: principal, access-level: uint, active: bool, issued-date: uint }
)

(define-map authorized-personnel
  { personnel-id: uint }
  { principal-addr: principal, role: (string-ascii 32), clearance-level: uint, active: bool }
)

(define-map visitor-log
  { visit-id: uint }
  { visitor-name: (string-ascii 64), purpose: (string-ascii 128), entry-time: uint, exit-time: uint, assigned-escort: principal }
)

(define-map facility-zones
  { zone-name: (string-ascii 32) }
  { threat-level: uint, current-occupancy: uint, max-occupancy: uint, emergency-status: bool }
)

(define-public (issue-access-card (holder principal) (access-level uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (let ((card-id (var-get access-counter)))
      (map-set access-cards
        { card-id: card-id }
        { holder-principal: holder, access-level: access-level, active: true, issued-date: u0 }
      )
      (var-set access-counter (+ card-id u1))
      (ok card-id)
    )
  )
)

(define-public (enroll-personnel (principal-addr principal) (role (string-ascii 32)) (clearance-level uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (let ((personnel-id (var-get access-counter)))
      (map-set authorized-personnel
        { personnel-id: personnel-id }
        { principal-addr: principal-addr, role: role, clearance-level: clearance-level, active: true }
      )
      (var-set access-counter (+ personnel-id u1))
      (ok personnel-id)
    )
  )
)

(define-public (log-visitor-entry (visitor-name (string-ascii 64)) (purpose (string-ascii 128)) (escort principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (let ((visit-id (var-get visitor-counter)))
      (map-set visitor-log
        { visit-id: visit-id }
        { visitor-name: visitor-name, purpose: purpose, entry-time: u0, exit-time: u0, assigned-escort: escort }
      )
      (var-set visitor-counter (+ visit-id u1))
      (ok visit-id)
    )
  )
)

(define-public (log-visitor-exit (visit-id uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (let ((visit (unwrap! (map-get? visitor-log { visit-id: visit-id }) ERR-NOT-FOUND)))
      (begin
        (map-set visitor-log
          { visit-id: visit-id }
          { visitor-name: (get visitor-name visit), purpose: (get purpose visit), entry-time: (get entry-time visit), exit-time: u0, assigned-escort: (get assigned-escort visit) }
        )
        (ok true)
      )
    )
  )
)

(define-public (update-zone-threat-level (zone-name (string-ascii 32)) (threat-level uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (let ((zone (unwrap! (map-get? facility-zones { zone-name: zone-name }) ERR-NOT-FOUND)))
      (begin
        (map-set facility-zones
          { zone-name: zone-name }
          { threat-level: threat-level, current-occupancy: (get current-occupancy zone), max-occupancy: (get max-occupancy zone), emergency-status: (get emergency-status zone) }
        )
        (ok true)
      )
    )
  )
)

(define-public (activate-emergency (zone-name (string-ascii 32)))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (let ((zone (unwrap! (map-get? facility-zones { zone-name: zone-name }) ERR-NOT-FOUND)))
      (begin
        (map-set facility-zones
          { zone-name: zone-name }
          { threat-level: (get threat-level zone), current-occupancy: (get current-occupancy zone), max-occupancy: (get max-occupancy zone), emergency-status: true }
        )
        (ok true)
      )
    )
  )
)

(define-read-only (verify-access (card-id uint) (required-level uint))
  (let ((card (map-get? access-cards { card-id: card-id })))
    (match card
      c (if (and (get active c) (>= (get access-level c) required-level)) (ok true) (err u403))
      (err u404)
    )
  )
)

(define-read-only (get-access-card (card-id uint))
  (map-get? access-cards { card-id: card-id })
)

(define-read-only (get-personnel (personnel-id uint))
  (map-get? authorized-personnel { personnel-id: personnel-id })
)

(define-read-only (get-visitor-log (visit-id uint))
  (map-get? visitor-log { visit-id: visit-id })
)

(define-read-only (get-zone-status (zone-name (string-ascii 32)))
  (map-get? facility-zones { zone-name: zone-name })
)

