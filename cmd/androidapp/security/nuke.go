package security

import (
	"neutrino/androidapp/appstate"
	"neutrino/internal/keystore"
)

// NukeToDecoy is the data side of every nuke trigger on a real
// identity: it overwrites the identity's contacts and their decoy
// counterparts, overwrites every slot of the file but the decoy's
// (ObliterateAllButDuressAndWrite, which also refuses any later save
// through the old session) and returns the decoy session to continue
// on. The file is never deleted.
func NukeToDecoy(st *appstate.State) (*keystore.UnlockedSlot, error) {
	u := st.Session
	if duressIdx, duressKi, duressPlain, emptied, err := u.OverwriteAllContacts(); err == nil && emptied > 0 {
		_ = u.SaveWithDuress(st.KsPath, duressIdx, duressKi, duressPlain)
	}
	_ = u.ObliterateAllButDuressAndWrite(st.KsPath)
	return u.PromoteDuress()
}
