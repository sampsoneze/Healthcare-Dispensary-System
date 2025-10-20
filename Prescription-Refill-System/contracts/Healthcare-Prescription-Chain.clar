;; Medical Prescription Lifecycle Management System
;; A decentralized healthcare contract that automates prescription issuance,
;; renewal requests, doctor approvals, and pharmacy fulfillment while 
;; maintaining HIPAA-compliant audit trails and role-based access control.

;; ERROR CONSTANTS
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-RESOURCE-NOT-FOUND (err u101))
(define-constant ERR-FORBIDDEN-OPERATION (err u102))
(define-constant ERR-DUPLICATE-ENTRY (err u103))
(define-constant ERR-PRESCRIPTION-EXPIRED (err u104))
(define-constant ERR-INVALID-REFILL-COUNT (err u105))
(define-constant ERR-RENEWAL-NOT-ALLOWED (err u106))
(define-constant ERR-ALREADY-PROCESSED (err u107))
(define-constant ERR-INVALID-STATUS-TRANSITION (err u108))
(define-constant ERR-INSUFFICIENT-REFILLS (err u109))
(define-constant ERR-INVALID-EXPIRY-DATE (err u110))
(define-constant ERR-INVALID-INPUT (err u111))

;; CONFIGURATION CONSTANTS
(define-constant contract-administrator tx-sender)
(define-constant minimum-refill-count u1)
(define-constant minimum-expiry-blocks u144) ;; ~1 day on Stacks

;; STATUS CONSTANTS
(define-constant status-active "active")
(define-constant status-pending "pending")
(define-constant status-approved "approved")
(define-constant status-fulfilled "fulfilled")
(define-constant status-depleted "depleted")
(define-constant status-cancelled "cancelled")
(define-constant status-expired "expired")

;; STATE VARIABLES
(define-data-var next-prescription-identifier uint u0)
(define-data-var next-renewal-request-identifier uint u0)

;; DATA STRUCTURES - CORE ENTITIES
(define-map medical-prescriptions
    { prescription-identifier: uint }
    {
        patient-address: principal,
        prescribing-physician: principal,
        medication-description: (string-ascii 100),
        dosage-instructions: (string-ascii 50),
        prescribed-quantity: uint,
        maximum-refills-authorized: uint,
        current-refills-available: uint,
        prescription-issued-at-block: uint,
        prescription-expires-at-block: uint,
        automatic-renewal-enabled: bool,
        current-prescription-status: (string-ascii 20)
    }
)

(define-map renewal-requests
    { renewal-request-identifier: uint }
    {
        associated-prescription-id: uint,
        requesting-patient: principal,
        fulfilling-pharmacy: (optional principal),
        request-submitted-at-block: uint,
        request-approved-at-block: (optional uint),
        request-fulfilled-at-block: (optional uint),
        current-renewal-status: (string-ascii 20)
    }
)

;; DATA STRUCTURES - AUTHORIZATION & CREDENTIALS
(define-map certified-physicians
    { physician-address: principal }
    { 
        is-currently-authorized: bool, 
        medical-specialty: (string-ascii 50),
        certification-date: uint
    }
)

(define-map licensed-pharmacies
    { pharmacy-address: principal }
    { 
        is-currently-authorized: bool, 
        pharmacy-license-identifier: (string-ascii 50),
        registration-date: uint
    }
)

(define-map patient-prescription-registry
    { patient-address: principal, prescription-identifier: uint }
    { is-currently-active: bool }
)

;; QUERY FUNCTIONS - PRESCRIPTION DATA
(define-read-only (fetch-prescription-details (prescription-identifier uint))
    (map-get? medical-prescriptions { prescription-identifier: prescription-identifier })
)

(define-read-only (fetch-renewal-request-details (renewal-request-identifier uint))
    (map-get? renewal-requests { renewal-request-identifier: renewal-request-identifier })
)

(define-read-only (get-current-prescription-count)
    (ok (var-get next-prescription-identifier))
)

(define-read-only (get-current-renewal-count)
    (ok (var-get next-renewal-request-identifier))
)

;; QUERY FUNCTIONS - AUTHORIZATION STATUS
(define-read-only (verify-physician-authorization (physician-address principal))
    (match (map-get? certified-physicians { physician-address: physician-address })
        physician-record (ok (get is-currently-authorized physician-record))
        (ok false)
    )
)

(define-read-only (verify-pharmacy-authorization (pharmacy-address principal))
    (match (map-get? licensed-pharmacies { pharmacy-address: pharmacy-address })
        pharmacy-record (ok (get is-currently-authorized pharmacy-record))
        (ok false)
    )
)

(define-read-only (get-physician-credentials (physician-address principal))
    (ok (map-get? certified-physicians { physician-address: physician-address }))
)

(define-read-only (get-pharmacy-credentials (pharmacy-address principal))
    (ok (map-get? licensed-pharmacies { pharmacy-address: pharmacy-address }))
)

;; QUERY FUNCTIONS - PRESCRIPTION ELIGIBILITY
(define-read-only (check-prescription-renewable-status (prescription-identifier uint))
    (match (fetch-prescription-details prescription-identifier)
        prescription-record
            (ok (and 
                (> (get current-refills-available prescription-record) u0)
                (> (get prescription-expires-at-block prescription-record) stacks-block-height)
                (is-eq (get current-prescription-status prescription-record) status-active)
            ))
        ERR-RESOURCE-NOT-FOUND
    )
)

(define-read-only (calculate-remaining-validity-blocks (prescription-identifier uint))
    (match (fetch-prescription-details prescription-identifier)
        prescription-record
            (let ((expiry-block (get prescription-expires-at-block prescription-record)))
                (if (> expiry-block stacks-block-height)
                    (ok (- expiry-block stacks-block-height))
                    (ok u0)
                )
            )
        ERR-RESOURCE-NOT-FOUND
    )
)

;; INTERNAL HELPER FUNCTIONS
(define-private (generate-next-prescription-id)
    (let ((current-identifier (var-get next-prescription-identifier)))
        (var-set next-prescription-identifier (+ current-identifier u1))
        current-identifier
    )
)

(define-private (generate-next-renewal-id)
    (let ((current-identifier (var-get next-renewal-request-identifier)))
        (var-set next-renewal-request-identifier (+ current-identifier u1))
        current-identifier
    )
)

(define-private (validate-physician-credentials (physician-address principal))
    (match (map-get? certified-physicians { physician-address: physician-address })
        physician-record (ok (get is-currently-authorized physician-record))
        ERR-UNAUTHORIZED-ACCESS
    )
)

(define-private (validate-pharmacy-credentials (pharmacy-address principal))
    (match (map-get? licensed-pharmacies { pharmacy-address: pharmacy-address })
        pharmacy-record (ok (get is-currently-authorized pharmacy-record))
        ERR-UNAUTHORIZED-ACCESS
    )
)

;; INPUT VALIDATION HELPERS
(define-private (validate-principal-input (principal-input principal))
    (ok (not (is-eq principal-input contract-administrator)))
)

(define-private (validate-string-input (string-input (string-ascii 100)))
    (ok (> (len string-input) u0))
)

(define-private (validate-quantity-input (quantity uint))
    (ok (> quantity u0))
)

;; ADMINISTRATIVE OPERATIONS - PHYSICIAN MANAGEMENT
(define-public (register-certified-physician 
    (physician-address principal) 
    (medical-specialty (string-ascii 50))
)
    (begin
        (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
        ;; Validate inputs
        (asserts! (> (len medical-specialty) u0) ERR-INVALID-INPUT)
        (asserts! (not (is-eq physician-address contract-administrator)) ERR-INVALID-INPUT)
        
        (ok (map-set certified-physicians
            { physician-address: physician-address }
            { 
                is-currently-authorized: true, 
                medical-specialty: medical-specialty,
                certification-date: stacks-block-height
            }
        ))
    )
)

(define-public (revoke-physician-certification (physician-address principal))
    (begin
        (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
        ;; Validate input
        (asserts! (not (is-eq physician-address contract-administrator)) ERR-INVALID-INPUT)
        
        (match (map-get? certified-physicians { physician-address: physician-address })
            existing-record
                (ok (map-set certified-physicians
                    { physician-address: physician-address }
                    (merge existing-record { is-currently-authorized: false })
                ))
            ERR-RESOURCE-NOT-FOUND
        )
    )
)

;; ADMINISTRATIVE OPERATIONS - PHARMACY MANAGEMENT
(define-public (register-licensed-pharmacy 
    (pharmacy-address principal) 
    (pharmacy-license-identifier (string-ascii 50))
)
    (begin
        (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
        ;; Validate inputs
        (asserts! (> (len pharmacy-license-identifier) u0) ERR-INVALID-INPUT)
        (asserts! (not (is-eq pharmacy-address contract-administrator)) ERR-INVALID-INPUT)
        
        (ok (map-set licensed-pharmacies
            { pharmacy-address: pharmacy-address }
            { 
                is-currently-authorized: true, 
                pharmacy-license-identifier: pharmacy-license-identifier,
                registration-date: stacks-block-height
            }
        ))
    )
)

(define-public (revoke-pharmacy-license (pharmacy-address principal))
    (begin
        (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
        ;; Validate input
        (asserts! (not (is-eq pharmacy-address contract-administrator)) ERR-INVALID-INPUT)
        
        (match (map-get? licensed-pharmacies { pharmacy-address: pharmacy-address })
            existing-record
                (ok (map-set licensed-pharmacies
                    { pharmacy-address: pharmacy-address }
                    (merge existing-record { is-currently-authorized: false })
                ))
            ERR-RESOURCE-NOT-FOUND
        )
    )
)

;; CORE OPERATIONS - PRESCRIPTION ISSUANCE
(define-public (create-new-prescription
    (patient-address principal)
    (medication-description (string-ascii 100))
    (dosage-instructions (string-ascii 50))
    (prescribed-quantity uint)
    (maximum-refills-authorized uint)
    (validity-duration-in-blocks uint)
    (enable-automatic-renewal bool)
)
    (let (
        (new-prescription-id (generate-next-prescription-id))
        (issuance-block stacks-block-height)
        (expiration-block (+ stacks-block-height validity-duration-in-blocks))
        (physician-authorized (unwrap! (validate-physician-credentials tx-sender) ERR-UNAUTHORIZED-ACCESS))
    )
        ;; Validate authorization
        (asserts! physician-authorized ERR-UNAUTHORIZED-ACCESS)
        
        ;; Validate all inputs
        (asserts! (not (is-eq patient-address tx-sender)) ERR-INVALID-INPUT)
        (asserts! (> (len medication-description) u0) ERR-INVALID-INPUT)
        (asserts! (> (len dosage-instructions) u0) ERR-INVALID-INPUT)
        (asserts! (> prescribed-quantity u0) ERR-INVALID-INPUT)
        (asserts! (>= maximum-refills-authorized minimum-refill-count) ERR-INVALID-REFILL-COUNT)
        (asserts! (>= validity-duration-in-blocks minimum-expiry-blocks) ERR-INVALID-EXPIRY-DATE)
        
        (map-set medical-prescriptions
            { prescription-identifier: new-prescription-id }
            {
                patient-address: patient-address,
                prescribing-physician: tx-sender,
                medication-description: medication-description,
                dosage-instructions: dosage-instructions,
                prescribed-quantity: prescribed-quantity,
                maximum-refills-authorized: maximum-refills-authorized,
                current-refills-available: maximum-refills-authorized,
                prescription-issued-at-block: issuance-block,
                prescription-expires-at-block: expiration-block,
                automatic-renewal-enabled: enable-automatic-renewal,
                current-prescription-status: status-active
            }
        )
        
        (map-set patient-prescription-registry
            { patient-address: patient-address, prescription-identifier: new-prescription-id }
            { is-currently-active: true }
        )
        
        (ok new-prescription-id)
    )
)

;; CORE OPERATIONS - RENEWAL REQUEST WORKFLOW
(define-public (submit-renewal-request (prescription-identifier uint))
    (let (
        (prescription-data (unwrap! (fetch-prescription-details prescription-identifier) ERR-RESOURCE-NOT-FOUND))
        (new-renewal-id (generate-next-renewal-id))
    )
        (asserts! (is-eq tx-sender (get patient-address prescription-data)) ERR-FORBIDDEN-OPERATION)
        (asserts! (> (get current-refills-available prescription-data) u0) ERR-INSUFFICIENT-REFILLS)
        (asserts! (> (get prescription-expires-at-block prescription-data) stacks-block-height) ERR-PRESCRIPTION-EXPIRED)
        (asserts! (is-eq (get current-prescription-status prescription-data) status-active) ERR-INVALID-STATUS-TRANSITION)
        
        (map-set renewal-requests
            { renewal-request-identifier: new-renewal-id }
            {
                associated-prescription-id: prescription-identifier,
                requesting-patient: tx-sender,
                fulfilling-pharmacy: none,
                request-submitted-at-block: stacks-block-height,
                request-approved-at-block: none,
                request-fulfilled-at-block: none,
                current-renewal-status: status-pending
            }
        )
        
        (ok new-renewal-id)
    )
)

(define-public (approve-pending-renewal (renewal-request-identifier uint))
    (let (
        (renewal-data (unwrap! (fetch-renewal-request-details renewal-request-identifier) ERR-RESOURCE-NOT-FOUND))
        (prescription-identifier (get associated-prescription-id renewal-data))
        (prescription-data (unwrap! (fetch-prescription-details prescription-identifier) ERR-RESOURCE-NOT-FOUND))
        (physician-authorized (unwrap! (validate-physician-credentials tx-sender) ERR-UNAUTHORIZED-ACCESS))
    )
        (asserts! physician-authorized ERR-UNAUTHORIZED-ACCESS)
        (asserts! (is-eq tx-sender (get prescribing-physician prescription-data)) ERR-FORBIDDEN-OPERATION)
        (asserts! (is-eq (get current-renewal-status renewal-data) status-pending) ERR-INVALID-STATUS-TRANSITION)
        
        (map-set renewal-requests
            { renewal-request-identifier: renewal-request-identifier }
            (merge renewal-data {
                request-approved-at-block: (some stacks-block-height),
                current-renewal-status: status-approved
            })
        )
        
        (ok true)
    )
)

(define-public (process-pharmacy-fulfillment (renewal-request-identifier uint))
    (let (
        (renewal-data (unwrap! (fetch-renewal-request-details renewal-request-identifier) ERR-RESOURCE-NOT-FOUND))
        (prescription-identifier (get associated-prescription-id renewal-data))
        (prescription-data (unwrap! (fetch-prescription-details prescription-identifier) ERR-RESOURCE-NOT-FOUND))
        (updated-refill-count (- (get current-refills-available prescription-data) u1))
        (pharmacy-authorized (unwrap! (validate-pharmacy-credentials tx-sender) ERR-UNAUTHORIZED-ACCESS))
    )
        (asserts! pharmacy-authorized ERR-UNAUTHORIZED-ACCESS)
        (asserts! (is-eq (get current-renewal-status renewal-data) status-approved) ERR-INVALID-STATUS-TRANSITION)
        
        (map-set renewal-requests
            { renewal-request-identifier: renewal-request-identifier }
            (merge renewal-data {
                fulfilling-pharmacy: (some tx-sender),
                request-fulfilled-at-block: (some stacks-block-height),
                current-renewal-status: status-fulfilled
            })
        )
        
        (map-set medical-prescriptions
            { prescription-identifier: prescription-identifier }
            (merge prescription-data {
                current-refills-available: updated-refill-count,
                current-prescription-status: (if (is-eq updated-refill-count u0) status-depleted status-active)
            })
        )
        
        (ok true)
    )
)

;; CORE OPERATIONS - AUTOMATED RENEWAL PROCESSING
(define-public (trigger-automatic-renewal (prescription-identifier uint))
    (let (
        (prescription-data (unwrap! (fetch-prescription-details prescription-identifier) ERR-RESOURCE-NOT-FOUND))
        (new-renewal-id (generate-next-renewal-id))
    )
        (asserts! (get automatic-renewal-enabled prescription-data) ERR-RENEWAL-NOT-ALLOWED)
        (asserts! (> (get current-refills-available prescription-data) u0) ERR-INSUFFICIENT-REFILLS)
        (asserts! (> (get prescription-expires-at-block prescription-data) stacks-block-height) ERR-PRESCRIPTION-EXPIRED)
        (asserts! (is-eq (get current-prescription-status prescription-data) status-active) ERR-INVALID-STATUS-TRANSITION)
        
        (map-set renewal-requests
            { renewal-request-identifier: new-renewal-id }
            {
                associated-prescription-id: prescription-identifier,
                requesting-patient: (get patient-address prescription-data),
                fulfilling-pharmacy: none,
                request-submitted-at-block: stacks-block-height,
                request-approved-at-block: (some stacks-block-height),
                request-fulfilled-at-block: none,
                current-renewal-status: status-approved
            }
        )
        
        (ok new-renewal-id)
    )
)

;; CORE OPERATIONS - PRESCRIPTION LIFECYCLE MANAGEMENT
(define-public (terminate-prescription (prescription-identifier uint))
    (let (
        (prescription-data (unwrap! (fetch-prescription-details prescription-identifier) ERR-RESOURCE-NOT-FOUND))
    )
        (asserts! 
            (or 
                (is-eq tx-sender (get patient-address prescription-data))
                (is-eq tx-sender (get prescribing-physician prescription-data))
            ) 
            ERR-FORBIDDEN-OPERATION
        )
        
        (map-set medical-prescriptions
            { prescription-identifier: prescription-identifier }
            (merge prescription-data { current-prescription-status: status-cancelled })
        )
        
        (map-set patient-prescription-registry
            { patient-address: (get patient-address prescription-data), prescription-identifier: prescription-identifier }
            { is-currently-active: false }
        )
        
        (ok true)
    )
)

(define-public (update-automatic-renewal-setting 
    (prescription-identifier uint) 
    (enable-auto-renewal bool)
)
    (let (
        (prescription-data (unwrap! (fetch-prescription-details prescription-identifier) ERR-RESOURCE-NOT-FOUND))
    )
        (asserts! 
            (or 
                (is-eq tx-sender (get patient-address prescription-data))
                (is-eq tx-sender (get prescribing-physician prescription-data))
            ) 
            ERR-FORBIDDEN-OPERATION
        )
        
        (map-set medical-prescriptions
            { prescription-identifier: prescription-identifier }
            (merge prescription-data { automatic-renewal-enabled: enable-auto-renewal })
        )
        
        (ok true)
    )
)

;; CONTRACT INITIALIZATION
(begin
    (map-set certified-physicians
        { physician-address: contract-administrator }
        { 
            is-currently-authorized: true, 
            medical-specialty: "System Administrator",
            certification-date: stacks-block-height
        }
    )
)