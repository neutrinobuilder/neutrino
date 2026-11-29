package chat

// ContactCardPrefix marks the plaintext of a transfer as a contact card
// instead of a real file, byte for byte as on desktop (tui.go:
// contactCardPrefix = "\x00CC\x00"). It reuses the whole
// file_offer/file_chunk pipeline (encrypted to each recipient's device)
// instead of a dedicated frame.
const ContactCardPrefix = "\x00CC\x00"

// ContactCard is the contact card shared with /grp-contact-send, the
// exported counterpart of contactCard in tui.go: here screens/ (built on
// send, contactcard.go) and chat/ (detected on receive, filerecv.go) are
// different packages. MLKEMPub/MLDSAPub let a contact added from a card use
// hybrid PQC knocks, as one added from a QR code or URI.
type ContactCard struct {
	Username    string `json:"username"`
	LocalName   string `json:"local_name"`
	IdentityPub string `json:"identity_pub"` // base64
	MLKEMPub    []byte `json:"mlkem_pub,omitempty"`
	MLDSAPub    []byte `json:"mldsa_pub,omitempty"`
	// Card is the identity's encoded card (keymodel.Card), without which
	// it cannot be reached.
	Card        string `json:"card,omitempty"`
	OffbandHint string `json:"offband_hint"`
}
