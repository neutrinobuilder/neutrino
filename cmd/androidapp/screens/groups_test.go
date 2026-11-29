package screens

import (
	"testing"

	"neutrino/internal/client"
	"neutrino/internal/keystore"
	"neutrino/internal/shared"
)

// TestRecallAbsentMembers: a saved member no longer among the contacts
// is not invited and is reported until skipped; this identity and the
// contacts are invited.
func TestRecallAbsentMembers(t *testing.T) {
	st := newTestState(t, "alice")
	st.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: testPub("bob")})
	g := keystore.SavedGroup{LocalName: "g", GroupID: "gid", Members: []keystore.SavedGroupMember{
		{Username: "alice", IdentityPub: st.KS.IdentityPubKey()},
		{Username: "bob", IdentityPub: testPub("bob")},
		{Username: "carol", IdentityPub: testPub("carol")},
	}}

	invite, absent := recallAbsentMembers(st, g, nil)
	if len(invite) != 2 || len(absent) != 1 || absent[0].Username != "carol" {
		t.Fatalf("invite=%v absent=%v, want alice+bob and carol", invite, absent)
	}
	skip := map[shared.HexKey]bool{client.MemberKeyOf(testPub("carol")): true}
	invite, absent = recallAbsentMembers(st, g, skip)
	if len(invite) != 2 || len(absent) != 0 {
		t.Fatalf("with carol skipped: invite=%v absent=%v", invite, absent)
	}
}

// TestPruneSavedGroup: the members dropped at a recall leave the saved
// group, in the keystore and in the group returned for the page.
func TestPruneSavedGroup(t *testing.T) {
	st := newTestState(t, "alice")
	st.KS.AddContact(keystore.Contact{Username: "bob", IdentityPub: testPub("bob")})
	g := keystore.SavedGroup{LocalName: "g", GroupID: "gid", Members: []keystore.SavedGroupMember{
		{Username: "alice", IdentityPub: st.KS.IdentityPubKey()},
		{Username: "bob", IdentityPub: testPub("bob")},
		{Username: "carol", IdentityPub: testPub("carol")},
	}}
	st.KS.AddSavedGroup(g)

	pruned, err := pruneSavedGroup(st, g, map[shared.HexKey]bool{client.MemberKeyOf(testPub("carol")): true})
	if err != nil {
		t.Fatalf("pruneSavedGroup: %v", err)
	}
	if len(pruned.Members) != 2 || pruned.Members[1].Username != "bob" {
		t.Fatalf("returned members %v, want alice and bob", pruned.Members)
	}
	saved := st.KS.SavedGroupsSnapshot()
	if len(saved) != 1 || len(saved[0].Members) != 2 {
		t.Fatalf("saved groups %v, want one group with two members", saved)
	}
	if invite, absent := recallAbsentMembers(st, pruned, nil); len(absent) != 0 || len(invite) != 2 {
		t.Errorf("after pruning: invite=%v absent=%v, want alice and bob, nobody absent", invite, absent)
	}
}
