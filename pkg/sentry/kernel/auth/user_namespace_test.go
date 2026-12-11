// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package auth

import (
	"math"
	"reflect"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

func ctxWith(c *Credentials) context.Context {
	return ContextWithCredentials(context.Background(), c)
}

// newChild returns a child namespace of c's namespace created by c.
func newChild(t *testing.T, c *Credentials) *UserNamespace {
	t.Helper()
	ns, err := c.NewChildUserNamespace()
	if err != nil {
		t.Fatalf("NewChildUserNamespace: %v", err)
	}
	return ns
}

// unprivileged returns credentials for kuid/kgid with no capabilities in ns.
func unprivileged(kuid KUID, kgid KGID, ns *UserNamespace) *Credentials {
	return NewUserCredentials(kuid, kgid, nil, &TaskCapabilities{}, ns)
}

// mapSelf has c, the unprivileged creator of ns in ns's parent, map its own
// effective UID and GID to 0 in ns.
func mapSelf(t *testing.T, ns *UserNamespace, c *Credentials) {
	t.Helper()
	if err := ns.SetUIDMap(ctxWith(c), []IDMapEntry{{0, uint32(c.EffectiveKUID), 1}}); err != nil {
		t.Fatalf("SetUIDMap: %v", err)
	}
	if err := ns.SetSetgroupsAllowed(ctxWith(c), false); err != nil {
		t.Fatalf("SetSetgroupsAllowed: %v", err)
	}
	if err := ns.SetGIDMap(ctxWith(c), []IDMapEntry{{0, uint32(c.EffectiveKGID), 1}}); err != nil {
		t.Fatalf("SetGIDMap: %v", err)
	}
}

func TestIDMapTranslation(t *testing.T) {
	root := NewRootUserNamespace()
	rc := NewRootCredentials(root)
	child := newChild(t, rc)
	entries := []IDMapEntry{
		{FirstID: 0, FirstParentID: 1000, Length: 10},
		{FirstID: 100, FirstParentID: 5000, Length: 1},
	}
	if err := child.SetUIDMap(ctxWith(rc), entries); err != nil {
		t.Fatalf("SetUIDMap: %v", err)
	}
	if err := child.SetGIDMap(ctxWith(rc), entries); err != nil {
		t.Fatalf("SetGIDMap: %v", err)
	}
	if got := child.UIDMap(); !reflect.DeepEqual(got, entries) {
		t.Errorf("UIDMap() = %+v, want %+v", got, entries)
	}
	if got := child.GIDMap(); !reflect.DeepEqual(got, entries) {
		t.Errorf("GIDMap() = %+v, want %+v", got, entries)
	}
	for _, tc := range []struct {
		id    uint32
		kid   uint32
		valid bool
	}{
		{0, 1000, true},
		{9, 1009, true},
		{10, 1010, false},
		{99, 1099, false},
		{100, 5000, true},
		{101, 5001, false},
		{NoID, NoID, false},
	} {
		wantK, wantID := uint32(NoID), uint32(NoID)
		if tc.valid {
			wantK, wantID = tc.kid, tc.id
		}
		if got := child.MapToKUID(UID(tc.id)); uint32(got) != wantK {
			t.Errorf("MapToKUID(%d) = %d, want %d", tc.id, got, wantK)
		}
		if got := child.MapToKGID(GID(tc.id)); uint32(got) != wantK {
			t.Errorf("MapToKGID(%d) = %d, want %d", tc.id, got, wantK)
		}
		if got := child.MapFromKUID(KUID(tc.kid)); uint32(got) != wantID {
			t.Errorf("MapFromKUID(%d) = %d, want %d", tc.kid, got, wantID)
		}
		if got := child.MapFromKGID(KGID(tc.kid)); uint32(got) != wantID {
			t.Errorf("MapFromKGID(%d) = %d, want %d", tc.kid, got, wantID)
		}
		if got := KUID(tc.kid).In(child); uint32(got) != wantID {
			t.Errorf("KUID(%d).In(child) = %d, want %d", tc.kid, got, wantID)
		}
		if got := KGID(tc.kid).In(child); uint32(got) != wantID {
			t.Errorf("KGID(%d).In(child) = %d, want %d", tc.kid, got, wantID)
		}
	}
	if got := KUID(999).In(child); got.Ok() {
		t.Errorf("KUID(999).In(child) = %d, want unmapped", got)
	}

	// A grandchild translates through both maps. Its creator's IDs must be
	// mapped in child.
	cc := rc.ForkIntoUserNamespace(child)
	cc.EffectiveKUID, cc.EffectiveKGID = 1000, 1000
	grandchild := newChild(t, cc)
	gentries := []IDMapEntry{{FirstID: 50, FirstParentID: 5, Length: 5}}
	if err := grandchild.SetUIDMap(ctxWith(cc), gentries); err != nil {
		t.Fatalf("grandchild SetUIDMap: %v", err)
	}
	if err := grandchild.SetGIDMap(ctxWith(cc), gentries); err != nil {
		t.Fatalf("grandchild SetGIDMap: %v", err)
	}
	if got, want := grandchild.MapToKUID(52), KUID(1007); got != want {
		t.Errorf("grandchild.MapToKUID(52) = %d, want %d", got, want)
	}
	if got, want := grandchild.MapToKGID(54), KGID(1009); got != want {
		t.Errorf("grandchild.MapToKGID(54) = %d, want %d", got, want)
	}
	if got := grandchild.MapToKUID(55); got.Ok() {
		t.Errorf("grandchild.MapToKUID(55) = %d, want unmapped", got)
	}
	if got, want := grandchild.MapFromKUID(1005), UID(50); got != want {
		t.Errorf("grandchild.MapFromKUID(1005) = %d, want %d", got, want)
	}
	if got, want := grandchild.MapFromKGID(1009), GID(54); got != want {
		t.Errorf("grandchild.MapFromKGID(1009) = %d, want %d", got, want)
	}
	if got := grandchild.MapFromKUID(1004); got.Ok() {
		t.Errorf("grandchild.MapFromKUID(1004) = %d, want unmapped", got)
	}
	if grandchild.Root() != root || child.Root() != root || root.Root() != root {
		t.Errorf("Root() does not return the root namespace")
	}
}

func TestRootNamespaceMaps(t *testing.T) {
	root := NewRootUserNamespace()
	want := []IDMapEntry{{FirstID: 0, FirstParentID: 0, Length: math.MaxUint32}}
	if got := root.UIDMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("root UIDMap() = %+v, want %+v", got, want)
	}
	if got := root.GIDMap(); !reflect.DeepEqual(got, want) {
		t.Errorf("root GIDMap() = %+v, want %+v", got, want)
	}
	rc := NewRootCredentials(root)
	if err := root.SetUIDMap(ctxWith(rc), want); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("root SetUIDMap = %v, want EPERM", err)
	}
	if err := root.SetGIDMap(ctxWith(rc), want); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("root SetGIDMap = %v, want EPERM", err)
	}
	if got := root.MapToKUID(12345); got != 12345 {
		t.Errorf("root MapToKUID(12345) = %d", got)
	}
}

// setters lets tests run the same checks against SetUIDMap and SetGIDMap.
var setters = []struct {
	name string
	set  func(ns *UserNamespace, ctx context.Context, e []IDMapEntry) error
	get  func(ns *UserNamespace) []IDMapEntry
}{
	{"uid", (*UserNamespace).SetUIDMap, (*UserNamespace).UIDMap},
	{"gid", (*UserNamespace).SetGIDMap, (*UserNamespace).GIDMap},
}

func TestSetIDMapInvalid(t *testing.T) {
	for _, s := range setters {
		for _, tc := range []struct {
			name    string
			entries []IDMapEntry
			want    *errors.Error
		}{
			{"empty", nil, linuxerr.EINVAL},
			{"zero length", []IDMapEntry{{0, 1000, 0}}, linuxerr.EINVAL},
			{"id overflow", []IDMapEntry{{math.MaxUint32 - 1, 1000, 2}}, linuxerr.EINVAL},
			{"parent id overflow", []IDMapEntry{{0, math.MaxUint32 - 1, 2}}, linuxerr.EINVAL},
			{"overlapping ids", []IDMapEntry{{0, 1000, 10}, {9, 2000, 10}}, linuxerr.EINVAL},
			{"overlapping parent ids", []IDMapEntry{{0, 1000, 10}, {100, 1009, 10}}, linuxerr.EINVAL},
		} {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				root := NewRootUserNamespace()
				rc := NewRootCredentials(root)
				ns := newChild(t, rc)
				if err := s.set(ns, ctxWith(rc), tc.entries); !linuxerr.Equals(tc.want, err) {
					t.Fatalf("set(%+v) = %v, want %v", tc.entries, err, tc.want)
				}
				// A failed write leaves no partial map and may be retried.
				if got := s.get(ns); got != nil {
					t.Errorf("map after failed write = %+v, want nil", got)
				}
				ok := []IDMapEntry{{0, 1000, 10}, {10, 2000, 1}}
				if err := s.set(ns, ctxWith(rc), ok); err != nil {
					t.Fatalf("retry set: %v", err)
				}
				// Maps may only be written once.
				if err := s.set(ns, ctxWith(rc), ok); !linuxerr.Equals(linuxerr.EPERM, err) {
					t.Errorf("second set = %v, want EPERM", err)
				}
			})
		}
	}
}

func TestSetIDMapRequiresParentMapping(t *testing.T) {
	for _, s := range setters {
		t.Run(s.name, func(t *testing.T) {
			root := NewRootUserNamespace()
			rc := NewRootCredentials(root)
			child := newChild(t, rc)
			for _, s2 := range setters {
				if err := s2.set(child, ctxWith(rc), []IDMapEntry{{0, 1000, 10}}); err != nil {
					t.Fatalf("child set: %v", err)
				}
			}
			cc := rc.ForkIntoUserNamespace(child)
			cc.EffectiveKUID, cc.EffectiveKGID = 1000, 1000
			for _, tc := range []struct {
				e    IDMapEntry
				want bool
			}{
				{IDMapEntry{0, 0, 10}, true},
				{IDMapEntry{0, 9, 1}, true},
				{IDMapEntry{0, 5, 6}, false}, // child ID 10 is unmapped.
				{IDMapEntry{0, 10, 1}, false},
			} {
				gc := newChild(t, cc)
				err := s.set(gc, ctxWith(cc), []IDMapEntry{tc.e})
				if tc.want && err != nil {
					t.Errorf("set(%+v) = %v, want success", tc.e, err)
				}
				if !tc.want && !linuxerr.Equals(linuxerr.EPERM, err) {
					t.Errorf("set(%+v) = %v, want EPERM", tc.e, err)
				}
			}
		})
	}
}

func TestSetIDMapWriterNamespace(t *testing.T) {
	// A writer in the grandparent namespace has all capabilities in ns but
	// is neither in ns nor in its parent.
	for _, s := range setters {
		root := NewRootUserNamespace()
		rc := NewRootCredentials(root)
		child := newChild(t, rc)
		for _, s2 := range setters {
			if err := s2.set(child, ctxWith(rc), []IDMapEntry{{0, 0, 10}}); err != nil {
				t.Fatal(err)
			}
		}
		gc := newChild(t, rc.ForkIntoUserNamespace(child))
		if !rc.HasCapabilityIn(linux.CAP_SETUID, gc) {
			t.Fatalf("root has no capability in grandchild")
		}
		if err := s.set(gc, ctxWith(rc), []IDMapEntry{{0, 0, 1}}); !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Errorf("%s: writer in grandparent: set = %v, want EPERM", s.name, err)
		}
	}
}

func TestSetIDMapUnprivileged(t *testing.T) {
	const uid, gid = 1000, 2000
	for _, s := range setters {
		t.Run(s.name, func(t *testing.T) {
			root := NewRootUserNamespace()
			parentID := uint32(uid)
			if s.name == "gid" {
				parentID = gid
			}
			setup := func(t *testing.T) (*UserNamespace, *Credentials, *Credentials) {
				c := unprivileged(uid, gid, root)
				ns := newChild(t, c)
				in := c.ForkIntoUserNamespace(ns)
				if s.name == "gid" {
					if err := ns.SetSetgroupsAllowed(ctxWith(in), false); err != nil {
						t.Fatalf("SetSetgroupsAllowed: %v", err)
					}
				}
				return ns, c, in
			}
			// The creator, inside the new namespace, may map its own ID.
			ns, _, in := setup(t)
			if err := s.set(ns, ctxWith(in), []IDMapEntry{{0, parentID, 1}}); err != nil {
				t.Fatalf("mapping own ID: %v", err)
			}
			if got := s.get(ns); len(got) != 1 {
				t.Errorf("map = %+v", got)
			}
			for _, tc := range []struct {
				name string
				e    []IDMapEntry
			}{
				{"other id", []IDMapEntry{{0, parentID + 1, 1}}},
				{"two ids", []IDMapEntry{{0, parentID, 2}}},
				{"two entries", []IDMapEntry{{0, parentID, 1}, {1, parentID + 1, 1}}},
			} {
				ns, _, in := setup(t)
				if err := s.set(ns, ctxWith(in), tc.e); !linuxerr.Equals(linuxerr.EPERM, err) {
					t.Errorf("%s: set = %v, want EPERM", tc.name, err)
				}
			}
			// The creator, in the parent namespace without capabilities
			// there, has all capabilities in ns and may map its own ID.
			ns, c, _ := setup(t)
			if err := s.set(ns, ctxWith(c), []IDMapEntry{{0, parentID, 1}}); err != nil {
				t.Errorf("creator in parent: %v", err)
			}
			// Another unprivileged user in the parent may not.
			ns, _, _ = setup(t)
			other := unprivileged(uid+1, gid+1, root)
			if err := s.set(ns, ctxWith(other), []IDMapEntry{{0, parentID + 1, 1}}); !linuxerr.Equals(linuxerr.EPERM, err) {
				t.Errorf("non-owner in parent: set = %v, want EPERM", err)
			}
			// A different user with the capability in ns only (e.g. after
			// setns) whose effective ID is not the owner may not.
			ns, _, _ = setup(t)
			intruder := unprivileged(uid+1, gid+1, root).ForkIntoUserNamespace(ns)
			if err := s.set(ns, ctxWith(intruder), []IDMapEntry{{0, parentID + 1, 1}}); !linuxerr.Equals(linuxerr.EPERM, err) {
				t.Errorf("non-owner in ns: set = %v, want EPERM", err)
			}
			// A writer in a sibling namespace has no capabilities in ns.
			ns, c, _ = setup(t)
			sibling := newChild(t, c)
			outsider := c.ForkIntoUserNamespace(sibling)
			if err := s.set(ns, ctxWith(outsider), []IDMapEntry{{0, parentID, 1}}); !linuxerr.Equals(linuxerr.EPERM, err) {
				t.Errorf("writer in sibling namespace: set = %v, want EPERM", err)
			}
		})
	}
}

func TestSetGIDMapUnprivilegedNeedsSetgroupsDeny(t *testing.T) {
	root := NewRootUserNamespace()
	c := unprivileged(1000, 2000, root)
	ns := newChild(t, c)
	in := c.ForkIntoUserNamespace(ns)
	if !ns.SetgroupsAllowed() {
		t.Fatalf("SetgroupsAllowed() = false for new namespace")
	}
	if err := ns.SetGIDMap(ctxWith(in), []IDMapEntry{{0, 2000, 1}}); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("SetGIDMap with setgroups allowed = %v, want EPERM", err)
	}
	if ns.MaySetgroups() {
		t.Errorf("MaySetgroups() = true without a GID map")
	}
	if err := ns.SetSetgroupsAllowed(ctxWith(c), false); err != nil {
		t.Fatalf("SetSetgroupsAllowed: %v", err)
	}
	// Once denied, setgroups cannot be allowed again.
	if err := ns.SetSetgroupsAllowed(ctxWith(c), true); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("re-allowing setgroups = %v, want EPERM", err)
	}
	if err := ns.SetGIDMap(ctxWith(in), []IDMapEntry{{0, 2000, 1}}); err != nil {
		t.Errorf("SetGIDMap after deny = %v", err)
	}
	if ns.MaySetgroups() {
		t.Errorf("MaySetgroups() = true after deny")
	}
	// Denying setgroups after the GID map is written fails.
	if err := ns.SetSetgroupsAllowed(ctxWith(c), false); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("denying setgroups after gid_map = %v, want EPERM", err)
	}

	// A privileged writer need not deny setgroups, and the namespace then
	// may call setgroups.
	rc := NewRootCredentials(root)
	ns2 := newChild(t, rc)
	if err := ns2.SetSetgroupsAllowed(ctxWith(rc), true); err != nil {
		t.Errorf("allowing already-allowed setgroups = %v", err)
	}
	if err := ns2.SetGIDMap(ctxWith(rc), []IDMapEntry{{0, 2000, 1}}); err != nil {
		t.Fatalf("privileged SetGIDMap: %v", err)
	}
	if !ns2.MaySetgroups() {
		t.Errorf("MaySetgroups() = false with gid map and setgroups allowed")
	}
	// A process without CAP_SYS_ADMIN in ns may not change setgroups.
	other := unprivileged(1001, 2001, root)
	if err := ns.SetSetgroupsAllowed(ctxWith(other), false); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("SetSetgroupsAllowed by non-owner = %v, want EPERM", err)
	}
}

func TestSetUIDMapRootNeedsSetfcap(t *testing.T) {
	root := NewRootUserNamespace()
	// Writer in the parent with CAP_SETUID but not CAP_SETFCAP.
	caps := AllCapabilities
	caps.Clear(linux.CAP_SETFCAP)
	c := NewUserCredentials(0, 0, nil, &TaskCapabilities{PermittedCaps: caps, EffectiveCaps: caps}, root)
	ns := newChild(t, c)
	if err := ns.SetUIDMap(ctxWith(c), []IDMapEntry{{0, 0, 1}}); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("mapping parent root without CAP_SETFCAP = %v, want EPERM", err)
	}
	if err := ns.SetUIDMap(ctxWith(c), []IDMapEntry{{0, 1, 1}}); err != nil {
		t.Errorf("mapping parent non-root without CAP_SETFCAP = %v", err)
	}
	// Writer inside ns: governed by whether the creator had CAP_SETFCAP.
	ns = newChild(t, c)
	if err := ns.SetUIDMap(ctxWith(c.ForkIntoUserNamespace(ns)), []IDMapEntry{{0, 0, 1}}); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("self-mapping root, creator lacked CAP_SETFCAP = %v, want EPERM", err)
	}
	rc := NewRootCredentials(root)
	ns = newChild(t, rc)
	if err := ns.SetUIDMap(ctxWith(rc.ForkIntoUserNamespace(ns)), []IDMapEntry{{0, 0, 1}}); err != nil {
		t.Errorf("self-mapping root, creator had CAP_SETFCAP = %v", err)
	}
	ns = newChild(t, rc)
	if err := ns.SetUIDMap(ctxWith(rc), []IDMapEntry{{0, 5, 3}, {10, 0, 1}}); err != nil {
		t.Errorf("parent with CAP_SETFCAP mapping root = %v", err)
	}
}

func TestHasCapabilityIn(t *testing.T) {
	root := NewRootUserNamespace()
	rc := NewRootCredentials(root)
	user := unprivileged(1000, 1000, root)
	ownedByUser := newChild(t, user)
	mapSelf(t, ownedByUser, user)
	ownedByRoot := newChild(t, rc)
	inUserNS := user.ForkIntoUserNamespace(ownedByUser)
	nested := newChild(t, inUserNS)
	partial := NewUserCredentials(0, 0, nil, &TaskCapabilities{EffectiveCaps: CapabilitySetOf(linux.CAP_CHOWN)}, root)
	for _, tc := range []struct {
		name string
		c    *Credentials
		cp   linux.Capability
		ns   *UserNamespace
		want bool
	}{
		{"root in root", rc, linux.CAP_SYS_ADMIN, root, true},
		{"root in descendant", rc, linux.CAP_SYS_ADMIN, nested, true},
		{"user in root", user, linux.CAP_SYS_ADMIN, root, false},
		{"owner in parent", user, linux.CAP_SYS_ADMIN, ownedByUser, true},
		{"owner in grandchild via child", user, linux.CAP_SYS_ADMIN, nested, true},
		{"non-owner in parent", user, linux.CAP_SYS_ADMIN, ownedByRoot, false},
		{"member of child in child", inUserNS, linux.CAP_SYS_ADMIN, ownedByUser, true},
		{"member of child in parent", inUserNS, linux.CAP_SYS_ADMIN, root, false},
		{"member of child in sibling", inUserNS, linux.CAP_SYS_ADMIN, ownedByRoot, false},
		{"partial caps, held", partial, linux.CAP_CHOWN, root, true},
		{"partial caps, not held", partial, linux.CAP_SYS_ADMIN, root, false},
		{"partial caps, held, in child", partial, linux.CAP_CHOWN, ownedByRoot, true},
		{"partial caps, not held, in child owned by self", partial, linux.CAP_SYS_ADMIN, ownedByRoot, true},
		{"anonymous", NewAnonymousCredentials(), linux.CAP_SYS_ADMIN, root, false},
	} {
		if got := tc.c.HasCapabilityIn(tc.cp, tc.ns); got != tc.want {
			t.Errorf("%s: HasCapabilityIn(%v) = %t, want %t", tc.name, tc.cp, got, tc.want)
		}
	}
	if !inUserNS.HasSelfCapability(linux.CAP_SETUID) {
		t.Errorf("HasSelfCapability in own new namespace = false")
	}
	if inUserNS.HasRootCapability(linux.CAP_SETUID) {
		t.Errorf("HasRootCapability for unprivileged user = true")
	}
	if !rc.HasRootCapability(linux.CAP_SETUID) {
		t.Errorf("HasRootCapability for root = false")
	}
	if rc.ForkIntoUserNamespace(ownedByRoot).HasRootCapability(linux.CAP_SETUID) {
		t.Errorf("HasRootCapability for a member of a child namespace = true")
	}
}

func TestHasCapabilityOnFile(t *testing.T) {
	root := NewRootUserNamespace()
	rc := NewRootCredentials(root)
	ns := newChild(t, rc)
	if err := ns.SetUIDMap(ctxWith(rc), []IDMapEntry{{0, 1000, 10}}); err != nil {
		t.Fatal(err)
	}
	if err := ns.SetGIDMap(ctxWith(rc), []IDMapEntry{{0, 2000, 10}}); err != nil {
		t.Fatal(err)
	}
	in := rc.ForkIntoUserNamespace(ns)
	for _, tc := range []struct {
		kuid KUID
		kgid KGID
		want bool
	}{
		{1000, 2000, true},
		{1009, 2009, true},
		{1010, 2000, false},
		{1000, 2010, false},
		{0, 0, false},
	} {
		if got := in.HasCapabilityOnFile(linux.CAP_CHOWN, tc.kuid, tc.kgid); got != tc.want {
			t.Errorf("HasCapabilityOnFile(%d, %d) = %t, want %t", tc.kuid, tc.kgid, got, tc.want)
		}
	}
	if unprivileged(1000, 2000, ns).HasCapabilityOnFile(linux.CAP_CHOWN, 1000, 2000) {
		t.Errorf("HasCapabilityOnFile without capability = true")
	}
	if got := ns.AncestorPrivilegedWrtIDs(1000, 2000); got != ns {
		t.Errorf("AncestorPrivilegedWrtIDs(mapped) = %p, want ns %p", got, ns)
	}
	if got := ns.AncestorPrivilegedWrtIDs(1000, 3000); got != root {
		t.Errorf("AncestorPrivilegedWrtIDs(unmapped gid) = %p, want root %p", got, root)
	}
	if got := ns.AncestorPrivilegedWrtIDs(3000, 2000); got != root {
		t.Errorf("AncestorPrivilegedWrtIDs(unmapped uid) = %p, want root %p", got, root)
	}
}

func TestUseUIDGID(t *testing.T) {
	root := NewRootUserNamespace()
	rc := NewRootCredentials(root)
	ns := newChild(t, rc)
	if err := ns.SetUIDMap(ctxWith(rc), []IDMapEntry{{0, 1000, 10}}); err != nil {
		t.Fatal(err)
	}
	if err := ns.SetGIDMap(ctxWith(rc), []IDMapEntry{{0, 2000, 10}}); err != nil {
		t.Fatal(err)
	}
	priv := rc.ForkIntoUserNamespace(ns)
	c := unprivileged(1001, 2001, ns)
	c.EffectiveKUID, c.SavedKUID = 1002, 1003
	c.EffectiveKGID, c.SavedKGID = 2002, 2003
	for _, tc := range []struct {
		c     *Credentials
		id    uint32
		wantK uint32
		want  *errors.Error
	}{
		{priv, 5, 1005, nil},
		{priv, 10, 0, linuxerr.EINVAL},
		{priv, NoID, 0, linuxerr.EINVAL},
		{c, 1, 1001, nil},
		{c, 2, 1002, nil},
		{c, 3, 1003, nil},
		{c, 4, 0, linuxerr.EPERM},
		{c, 0, 0, linuxerr.EPERM},
		{c, 10, 0, linuxerr.EINVAL},
	} {
		kuid, err := tc.c.UseUID(UID(tc.id))
		if tc.want != nil {
			if !linuxerr.Equals(tc.want, err) || kuid.Ok() {
				t.Errorf("UseUID(%d) = %d, %v; want NoID, %v", tc.id, kuid, err, tc.want)
			}
		} else if err != nil || uint32(kuid) != tc.wantK {
			t.Errorf("UseUID(%d) = %d, %v; want %d", tc.id, kuid, err, tc.wantK)
		}
		kgid, err := tc.c.UseGID(GID(tc.id))
		wantG := tc.wantK + 1000
		if tc.want != nil {
			if !linuxerr.Equals(tc.want, err) || kgid.Ok() {
				t.Errorf("UseGID(%d) = %d, %v; want NoID, %v", tc.id, kgid, err, tc.want)
			}
		} else if err != nil || uint32(kgid) != wantG {
			t.Errorf("UseGID(%d) = %d, %v; want %d", tc.id, kgid, err, wantG)
		}
	}
}

func TestInGroup(t *testing.T) {
	c := NewUserCredentials(1, 10, []KGID{20, 30}, nil, NewRootUserNamespace())
	c.EffectiveKGID = 40
	for _, tc := range []struct {
		kgid KGID
		want bool
	}{
		{10, true}, {20, true}, {30, true}, {40, false}, {1, false}, {0, false},
	} {
		if got := c.InGroup(tc.kgid); got != tc.want {
			t.Errorf("InGroup(%d) = %t, want %t", tc.kgid, got, tc.want)
		}
	}
}

func TestNewChildUserNamespaceLimits(t *testing.T) {
	root := NewRootUserNamespace()
	rc := NewRootCredentials(root)
	// Depth limit.
	c := rc
	depth := 1
	for {
		ns, err := c.NewChildUserNamespace()
		if err != nil {
			if !linuxerr.Equals(linuxerr.EUSERS, err) {
				t.Fatalf("at depth %d: %v, want EUSERS", depth, err)
			}
			break
		}
		if err := ns.SetUIDMap(ctxWith(c), []IDMapEntry{{0, 0, 1}}); err != nil {
			t.Fatal(err)
		}
		if err := ns.SetGIDMap(ctxWith(c), []IDMapEntry{{0, 0, 1}}); err != nil {
			t.Fatal(err)
		}
		c = c.ForkIntoUserNamespace(ns)
		depth++
	}
	if depth != maxUserNamespaceDepth {
		t.Errorf("reached depth %d, want %d", depth, maxUserNamespaceDepth)
	}

	// The creator's IDs must be mapped in its namespace.
	ns := newChild(t, rc)
	if err := ns.SetUIDMap(ctxWith(rc), []IDMapEntry{{0, 1000, 1}}); err != nil {
		t.Fatal(err)
	}
	inNoGID := rc.ForkIntoUserNamespace(ns)
	inNoGID.EffectiveKUID = 1000
	if _, err := inNoGID.NewChildUserNamespace(); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("creating namespace with unmapped GID = %v, want EPERM", err)
	}
	inNoUID := rc.ForkIntoUserNamespace(ns)
	if _, err := inNoUID.NewChildUserNamespace(); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("creating namespace with unmapped UID = %v, want EPERM", err)
	}

	// max_user_namespaces is charged to every ancestor and uncharged on
	// failure.
	root = NewRootUserNamespace()
	rc = NewRootCredentials(root)
	mid := newChild(t, rc)
	if err := mid.SetUIDMap(ctxWith(rc), []IDMapEntry{{0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := mid.SetGIDMap(ctxWith(rc), []IDMapEntry{{0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	mc := rc.ForkIntoUserNamespace(mid)
	root.SetMaxUserNamespaces(3) // mid counts as one.
	if got := root.MaxUserNamespaces(); got != 3 {
		t.Fatalf("MaxUserNamespaces() = %d", got)
	}
	mid.SetMaxUserNamespaces(1)
	newChild(t, mc)
	if _, err := mc.NewChildUserNamespace(); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("exceeding mid's limit = %v, want ENOSPC", err)
	}
	if got := root.numUserNamespaces.Load(); got != 2 {
		t.Errorf("root count after failed charge = %d, want 2", got)
	}
	if got := mid.numUserNamespaces.Load(); got != 1 {
		t.Errorf("mid count after failed charge = %d, want 1", got)
	}
	mid.SetMaxUserNamespaces(10)
	newChild(t, mc)
	if _, err := mc.NewChildUserNamespace(); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("exceeding root's limit = %v, want ENOSPC", err)
	}
	if got := mid.numUserNamespaces.Load(); got != 2 {
		t.Errorf("mid count after failed root charge = %d, want 2", got)
	}
	if got := root.numUserNamespaces.Load(); got != 3 {
		t.Errorf("root count after failed root charge = %d, want 3", got)
	}
}

func TestIDOverflow(t *testing.T) {
	if got := UID(5).OrOverflow(); got != 5 {
		t.Errorf("UID(5).OrOverflow() = %d", got)
	}
	if got := UID(NoID).OrOverflow(); got != OverflowUID {
		t.Errorf("UID(NoID).OrOverflow() = %d", got)
	}
	if got := GID(5).OrOverflow(); got != 5 {
		t.Errorf("GID(5).OrOverflow() = %d", got)
	}
	if got := GID(NoID).OrOverflow(); got != OverflowGID {
		t.Errorf("GID(NoID).OrOverflow() = %d", got)
	}
	if UID(NoID).Ok() || GID(NoID).Ok() || KUID(NoID).Ok() || KGID(NoID).Ok() {
		t.Errorf("NoID is Ok")
	}
	if !UID(0).Ok() || !GID(0).Ok() || !KUID(0).Ok() || !KGID(0).Ok() {
		t.Errorf("0 is not Ok")
	}
}
