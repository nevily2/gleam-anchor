;; GleamAnchor Supply Chain Verification Contract

;; ===========================
;; Constants
;; ===========================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED       (err u100))
(define-constant ERR-SHIPMENT-NOT-FOUND   (err u101))
(define-constant ERR-ANCHOR-NOT-FOUND     (err u102))
(define-constant ERR-ALREADY-EXISTS       (err u103))
(define-constant ERR-INVALID-STATUS       (err u104))
(define-constant ERR-INVALID-SCORE        (err u105))
(define-constant ERR-FUTURES-NOT-FOUND    (err u106))
(define-constant ERR-FUTURES-EXPIRED      (err u107))
(define-constant ERR-INSUFFICIENT-STAKE   (err u108))

;; Anchor tier identifiers
(define-constant TIER-EDGE     u1)
(define-constant TIER-REGIONAL u2)
(define-constant TIER-GLOBAL   u3)

;; Shipment status codes
(define-constant STATUS-CREATED    u0)
(define-constant STATUS-IN-TRANSIT u1)
(define-constant STATUS-ANCHORED   u2)
(define-constant STATUS-COMPLIANT  u3)
(define-constant STATUS-VIOLATION  u4)
(define-constant STATUS-DELIVERED  u5)

;; Compliance score bounds (0-100)
(define-constant MAX-SCORE u100)
(define-constant MIN-SCORE u0)

;; Minimum stake required to register as an anchor operator (in micro-STX)
(define-constant MIN-ANCHOR-STAKE u1000000)

;; ===========================
;; Data Variables
;; ===========================

(define-data-var shipment-nonce uint u0)
(define-data-var anchor-nonce    uint u0)
(define-data-var futures-nonce   uint u0)
(define-data-var total-staked    uint u0)

;; ===========================
;; Data Maps
;; ===========================

;; Core shipment record
(define-map shipments
  { shipment-id: uint }
  {
    owner:            principal,
    digital-dna:      (string-ascii 64),   ;; hex fingerprint hash
    origin:           (string-ascii 64),
    destination:      (string-ascii 64),
    status:           uint,
    compliance-score: uint,                ;; 0-100
    custody-chain:    (list 10 principal), ;; ordered list of custodians
    created-at:       uint,
    updated-at:       uint
  }
)

;; Maps (owner, dna) -> shipment-id for duplicate detection
(define-map dna-index
  { owner: principal, digital-dna: (string-ascii 64) }
  { shipment-id: uint }
)

;; Smart Anchor checkpoint record
(define-map anchors
  { anchor-id: uint }
  {
    operator:    principal,
    tier:        uint,      ;; TIER-EDGE | TIER-REGIONAL | TIER-GLOBAL
    location:    (string-ascii 64),
    staked:      uint,      ;; micro-STX staked by operator
    active:      bool,
    registered-at: uint
  }
)

;; Anchor operator index
(define-map anchor-operators
  { operator: principal }
  { anchor-id: uint }
)

;; Shipment checkpoint events logged by anchor operators
(define-map checkpoint-events
  { shipment-id: uint, anchor-id: uint }
  {
    recorded-by:    principal,
    sensor-hash:    (string-ascii 64),   ;; hash of IoT sensor payload
    geo-signature:  (string-ascii 64),   ;; geolocation proof
    score-delta:    int,                 ;; compliance score adjustment (-100 to 100)
    block-height:   uint,
    notes:          (string-ascii 128)
  }
)

;; Compliance Futures Contracts
(define-map compliance-futures
  { futures-id: uint }
  {
    buyer:          principal,
    shipment-id:    uint,
    risk-threshold: uint,    ;; compliance score below this triggers payout
    premium:        uint,    ;; micro-STX paid by buyer
    payout:         uint,    ;; micro-STX owed if violation occurs
    expiry-block:   uint,
    settled:        bool,
    triggered:      bool
  }
)

;; ===========================
;; Private Helpers
;; ===========================

;; Clamp a uint value between lo and hi
(define-private (clamp-uint (val uint) (lo uint) (hi uint))
  (if (< val lo)
    lo
    (if (> val hi)
      hi
      val)
  )
)

;; Apply a signed delta to a uint compliance score and clamp result
(define-private (apply-score-delta (current uint) (delta int))
  (let
    (
      (raw (+ (to-int current) delta))
      (clamped (if (< raw 0) 0 (if (> raw 100) 100 raw)))
    )
    (to-uint clamped)
  )
)

;; Increment and return the next shipment id
(define-private (next-shipment-id)
  (let ((id (+ (var-get shipment-nonce) u1)))
    (var-set shipment-nonce id)
    id
  )
)

;; Increment and return the next anchor id
(define-private (next-anchor-id)
  (let ((id (+ (var-get anchor-nonce) u1)))
    (var-set anchor-nonce id)
    id
  )
)

;; Increment and return the next futures id
(define-private (next-futures-id)
  (let ((id (+ (var-get futures-nonce) u1)))
    (var-set futures-nonce id)
    id
  )
)

;; ===========================
;; Read-Only Functions
;; ===========================

;; Retrieve a shipment record
(define-read-only (get-shipment (shipment-id uint))
  (map-get? shipments { shipment-id: shipment-id })
)

;; Retrieve an anchor record
(define-read-only (get-anchor (anchor-id uint))
  (map-get? anchors { anchor-id: anchor-id })
)

;; Retrieve a checkpoint event
(define-read-only (get-checkpoint (shipment-id uint) (anchor-id uint))
  (map-get? checkpoint-events { shipment-id: shipment-id, anchor-id: anchor-id })
)

;; Retrieve a compliance futures contract
(define-read-only (get-futures (futures-id uint))
  (map-get? compliance-futures { futures-id: futures-id })
)

;; Get the compliance score of a shipment
(define-read-only (get-compliance-score (shipment-id uint))
  (match (map-get? shipments { shipment-id: shipment-id })
    shipment (ok (get compliance-score shipment))
    ERR-SHIPMENT-NOT-FOUND
  )
)

;; Check whether a shipment is currently compliant (score >= threshold)
(define-read-only (is-compliant (shipment-id uint) (threshold uint))
  (match (map-get? shipments { shipment-id: shipment-id })
    shipment (ok (>= (get compliance-score shipment) threshold))
    ERR-SHIPMENT-NOT-FOUND
  )
)

;; Get current total staked across all anchor operators
(define-read-only (get-total-staked)
  (var-get total-staked)
)

;; ===========================
;; Public Functions
;; ===========================

;; --- Shipment Registration ---

;; Register a new shipment with an initial Digital DNA fingerprint.
;; The caller becomes the first custodian in the custody chain.
(define-public (register-shipment
    (digital-dna  (string-ascii 64))
    (origin       (string-ascii 64))
    (destination  (string-ascii 64))
  )
  (let
    (
      (id     (next-shipment-id))
      (caller tx-sender)
      (now    block-height)
    )
    ;; Prevent duplicate DNA per owner
    (asserts!
      (is-none (map-get? dna-index { owner: caller, digital-dna: digital-dna }))
      ERR-ALREADY-EXISTS
    )
    (map-set shipments
      { shipment-id: id }
      {
        owner:            caller,
        digital-dna:      digital-dna,
        origin:           origin,
        destination:      destination,
        status:           STATUS-CREATED,
        compliance-score: MAX-SCORE,   ;; starts fully compliant
        custody-chain:    (list caller),
        created-at:       now,
        updated-at:       now
      }
    )
    (map-set dna-index
      { owner: caller, digital-dna: digital-dna }
      { shipment-id: id }
    )
    (ok id)
  )
)

;; Transfer custody of a shipment to a new custodian.
;; Only the current owner may call this.
(define-public (transfer-custody
    (shipment-id uint)
    (new-custodian principal)
  )
  (let
    (
      (shipment (unwrap! (map-get? shipments { shipment-id: shipment-id }) ERR-SHIPMENT-NOT-FOUND))
      (caller   tx-sender)
      (chain    (get custody-chain shipment))
    )
    (asserts! (is-eq caller (get owner shipment)) ERR-NOT-AUTHORIZED)
    (asserts!
      (not (is-eq (get status shipment) STATUS-DELIVERED))
      ERR-INVALID-STATUS
    )
    (map-set shipments
      { shipment-id: shipment-id }
      (merge shipment {
        owner:         new-custodian,
        custody-chain: (unwrap-panic (as-max-len? (append chain new-custodian) u10)),
        status:        STATUS-IN-TRANSIT,
        updated-at:    block-height
      })
    )
    (ok true)
  )
)

;; Mark a shipment as delivered. Only the current owner may call this.
(define-public (mark-delivered (shipment-id uint))
  (let
    (
      (shipment (unwrap! (map-get? shipments { shipment-id: shipment-id }) ERR-SHIPMENT-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender (get owner shipment)) ERR-NOT-AUTHORIZED)
    (asserts!
      (not (is-eq (get status shipment) STATUS-DELIVERED))
      ERR-INVALID-STATUS
    )
    (map-set shipments
      { shipment-id: shipment-id }
      (merge shipment {
        status:     STATUS-DELIVERED,
        updated-at: block-height
      })
    )
    (ok true)
  )
)

;; --- Anchor Operator Registration ---

;; Register as an anchor operator by staking STX.
;; The staked amount must meet MIN-ANCHOR-STAKE.
(define-public (register-anchor
    (tier     uint)
    (location (string-ascii 64))
    (stake    uint)
  )
  (let
    (
      (caller tx-sender)
      (id     (next-anchor-id))
    )
    (asserts! (is-none (map-get? anchor-operators { operator: caller })) ERR-ALREADY-EXISTS)
    (asserts! (>= stake MIN-ANCHOR-STAKE) ERR-INSUFFICIENT-STAKE)
    (asserts!
      (or (is-eq tier TIER-EDGE) (or (is-eq tier TIER-REGIONAL) (is-eq tier TIER-GLOBAL)))
      ERR-INVALID-STATUS
    )
    ;; Transfer stake to contract
    (try! (stx-transfer? stake caller (as-contract tx-sender)))
    (var-set total-staked (+ (var-get total-staked) stake))
    (map-set anchors
      { anchor-id: id }
      {
        operator:      caller,
        tier:          tier,
        location:      location,
        staked:        stake,
        active:        true,
        registered-at: block-height
      }
    )
    (map-set anchor-operators { operator: caller } { anchor-id: id })
    (ok id)
  )
)

;; Deactivate an anchor and return stake to operator.
(define-public (deactivate-anchor)
  (let
    (
      (caller    tx-sender)
      (entry     (unwrap! (map-get? anchor-operators { operator: caller }) ERR-ANCHOR-NOT-FOUND))
      (anchor-id (get anchor-id entry))
      (anchor    (unwrap! (map-get? anchors { anchor-id: anchor-id }) ERR-ANCHOR-NOT-FOUND))
      (stake     (get staked anchor))
    )
    (asserts! (get active anchor) ERR-INVALID-STATUS)
    ;; Return stake
    (try! (as-contract (stx-transfer? stake tx-sender caller)))
    (var-set total-staked (- (var-get total-staked) stake))
    (map-set anchors
      { anchor-id: anchor-id }
      (merge anchor { active: false, staked: u0 })
    )
    (ok true)
  )
)

;; --- Smart Anchor Checkpoints ---

;; Record a checkpoint event for a shipment.
;; Only registered, active anchor operators may call this.
;; score-delta adjusts the shipment compliance score (positive or negative).
(define-public (record-checkpoint
    (shipment-id    uint)
    (sensor-hash    (string-ascii 64))
    (geo-signature  (string-ascii 64))
    (score-delta    int)
    (notes          (string-ascii 128))
  )
  (let
    (
      (caller    tx-sender)
      (entry     (unwrap! (map-get? anchor-operators { operator: caller }) ERR-NOT-AUTHORIZED))
      (anchor-id (get anchor-id entry))
      (anchor    (unwrap! (map-get? anchors { anchor-id: anchor-id }) ERR-ANCHOR-NOT-FOUND))
      (shipment  (unwrap! (map-get? shipments { shipment-id: shipment-id }) ERR-SHIPMENT-NOT-FOUND))
    )
    (asserts! (get active anchor) ERR-NOT-AUTHORIZED)
    (asserts! (and (>= score-delta -100) (<= score-delta 100)) ERR-INVALID-SCORE)
    (let
      (
        (new-score  (apply-score-delta (get compliance-score shipment) score-delta))
        (new-status (if (< new-score u50) STATUS-VIOLATION STATUS-ANCHORED))
      )
      (map-set checkpoint-events
        { shipment-id: shipment-id, anchor-id: anchor-id }
        {
          recorded-by:   caller,
          sensor-hash:   sensor-hash,
          geo-signature: geo-signature,
          score-delta:   score-delta,
          block-height:  block-height,
          notes:         notes
        }
      )
      (map-set shipments
        { shipment-id: shipment-id }
        (merge shipment {
          compliance-score: new-score,
          status:           new-status,
          updated-at:       block-height
        })
      )
      (ok new-score)
    )
  )
)

;; --- Compliance Futures Contracts ---

;; Purchase a Compliance Futures Contract for a shipment.
;; If the shipment compliance score drops below risk-threshold before expiry-block,
;; the buyer is entitled to the payout amount.
;; The buyer pays the premium; the contract holds both premium and payout.
(define-public (buy-compliance-futures
    (shipment-id    uint)
    (risk-threshold uint)
    (payout         uint)
    (expiry-block   uint)
  )
  (let
    (
      (caller  tx-sender)
      (id      (next-futures-id))
      (premium (/ payout u10))   ;; premium is 10% of payout (simple pricing model)
      (total   (+ premium payout))
    )
    (asserts! (is-some (map-get? shipments { shipment-id: shipment-id })) ERR-SHIPMENT-NOT-FOUND)
    (asserts! (> expiry-block block-height) ERR-FUTURES-EXPIRED)
    (asserts! (<= risk-threshold MAX-SCORE) ERR-INVALID-SCORE)
    ;; Buyer transfers premium + payout collateral into contract
    (try! (stx-transfer? total caller (as-contract tx-sender)))
    (map-set compliance-futures
      { futures-id: id }
      {
        buyer:          caller,
        shipment-id:    shipment-id,
        risk-threshold: risk-threshold,
        premium:        premium,
        payout:         payout,
        expiry-block:   expiry-block,
        settled:        false,
        triggered:      false
      }
    )
    (ok id)
  )
)

;; Settle a Compliance Futures Contract.
;; Anyone may call this after the expiry block.
;; If the shipment score is below risk-threshold, the buyer receives the payout.
;; Otherwise the collateral is returned to the contract owner (contract itself holds it).
(define-public (settle-futures (futures-id uint))
  (let
    (
      (futures  (unwrap! (map-get? compliance-futures { futures-id: futures-id }) ERR-FUTURES-NOT-FOUND))
      (shipment (unwrap! (map-get? shipments { shipment-id: (get shipment-id futures) }) ERR-SHIPMENT-NOT-FOUND))
    )
    (asserts! (not (get settled futures)) ERR-INVALID-STATUS)
    (asserts! (>= block-height (get expiry-block futures)) ERR-FUTURES-EXPIRED)
    (let
      (
        (score     (get compliance-score shipment))
        (threshold (get risk-threshold futures))
        (payout    (get payout futures))
        (triggered (< score threshold))
        (buyer     (get buyer futures))
      )
      (if triggered
        ;; Violation occurred - pay out to buyer
        (try! (as-contract (stx-transfer? payout tx-sender buyer)))
        ;; No violation - payout stays in contract (platform revenue)
        true
      )
      (map-set compliance-futures
        { futures-id: futures-id }
        (merge futures { settled: true, triggered: triggered })
      )
      (ok triggered)
    )
  )
)

;; ===========================
;; Admin Functions
;; ===========================

;; Override compliance score manually (contract owner only).
;; Used for dispute resolution or regulatory mandate.
(define-public (admin-set-score (shipment-id uint) (score uint))
  (let
    (
      (shipment (unwrap! (map-get? shipments { shipment-id: shipment-id }) ERR-SHIPMENT-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (<= score MAX-SCORE) ERR-INVALID-SCORE)
    (map-set shipments
      { shipment-id: shipment-id }
      (merge shipment {
        compliance-score: score,
        status:           (if (< score u50) STATUS-VIOLATION STATUS-COMPLIANT),
        updated-at:       block-height
      })
    )
    (ok true)
  )
)
