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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

// TestComputeCredsForExecPrivGain checks the denial of privilege gain on exec
// for no_new_privs and for stopPrivGain (e.g. a ptraced task), as in Linux's
// cap_bprm_creds_from_file().
func TestComputeCredsForExecPrivGain(t *testing.T) {
	ns := NewRootUserNamespace()
	setuid := CapabilitySetOf(linux.CAP_SETUID)
	suidRoot := FilePrivileges{SetUserID: 0, SetGroupID: NoID, CapRootID: NoID}
	plain := FilePrivileges{SetUserID: NoID, SetGroupID: NoID, CapRootID: NoID}
	for _, tc := range []struct {
		name                     string
		c                        *Credentials
		f                        FilePrivileges
		noNewPrivs, stopPrivGain bool
		wantEUID                 KUID
		wantEGID                 KGID
		wantPermitted            CapabilitySet
		wantSecure               bool
	}{
		{
			name:          "suid root, unrestricted",
			c:             NewUserCredentials(1000, 1000, nil, nil, ns),
			f:             suidRoot,
			wantEUID:      0,
			wantEGID:      1000,
			wantPermitted: AllCapabilities,
			wantSecure:    true,
		},
		{
			name:          "suid root, stopPrivGain, no CAP_SETUID",
			c:             NewUserCredentials(1000, 1000, nil, nil, ns),
			f:             suidRoot,
			stopPrivGain:  true,
			wantEUID:      1000,
			wantEGID:      1000,
			wantPermitted: 0,
			wantSecure:    true,
		},
		{
			name:          "suid root, stopPrivGain, CAP_SETUID",
			c:             NewUserCredentials(1000, 1000, nil, &TaskCapabilities{PermittedCaps: setuid, EffectiveCaps: setuid, BoundingCaps: AllCapabilities}, ns),
			f:             suidRoot,
			stopPrivGain:  true,
			wantEUID:      0,
			wantEGID:      1000,
			wantPermitted: setuid,
			wantSecure:    true,
		},
		{
			name: "euid differs from ruid, no_new_privs",
			c: func() *Credentials {
				c := NewUserCredentials(1000, 1000, nil, &TaskCapabilities{PermittedCaps: setuid, EffectiveCaps: setuid, BoundingCaps: AllCapabilities}, ns)
				c.EffectiveKUID, c.EffectiveKGID = 2000, 3000
				return c
			}(),
			f:             plain,
			noNewPrivs:    true,
			wantEUID:      1000,
			wantEGID:      1000,
			wantPermitted: 0,
			wantSecure:    true,
		},
		{
			name: "euid differs from ruid, stopPrivGain, CAP_SETUID",
			c: func() *Credentials {
				c := NewUserCredentials(1000, 1000, nil, &TaskCapabilities{PermittedCaps: setuid, EffectiveCaps: setuid, BoundingCaps: AllCapabilities}, ns)
				c.EffectiveKUID = 2000
				return c
			}(),
			f:             plain,
			stopPrivGain:  true,
			wantEUID:      2000,
			wantEGID:      1000,
			wantPermitted: 0,
			wantSecure:    true,
		},
		{
			name:          "plain file, unprivileged",
			c:             NewUserCredentials(1000, 1000, nil, nil, ns),
			f:             plain,
			wantEUID:      1000,
			wantEGID:      1000,
			wantPermitted: 0,
			wantSecure:    false,
		},
		{
			name:          "plain file, root",
			c:             NewUserCredentials(0, 0, nil, nil, ns),
			f:             plain,
			wantEUID:      0,
			wantEGID:      0,
			wantPermitted: AllCapabilities,
			wantSecure:    false,
		},
		{
			name:          "plain file, root, no_new_privs",
			c:             NewUserCredentials(0, 0, nil, nil, ns),
			f:             plain,
			noNewPrivs:    true,
			wantEUID:      0,
			wantEGID:      0,
			wantPermitted: AllCapabilities,
			wantSecure:    false,
		},
	} {
		newC, secure, err := ComputeCredsForExec(tc.c, tc.f, "test", tc.noNewPrivs, tc.stopPrivGain, true /* allowSUID */)
		if err != nil {
			t.Errorf("%s: ComputeCredsForExec: %v", tc.name, err)
			continue
		}
		if newC.EffectiveKUID != tc.wantEUID || newC.SavedKUID != tc.wantEUID || newC.FilesystemKUID != tc.wantEUID {
			t.Errorf("%s: effective/saved/fs UID = %d/%d/%d, want %d", tc.name, newC.EffectiveKUID, newC.SavedKUID, newC.FilesystemKUID, tc.wantEUID)
		}
		if newC.EffectiveKGID != tc.wantEGID || newC.SavedKGID != tc.wantEGID || newC.FilesystemKGID != tc.wantEGID {
			t.Errorf("%s: effective/saved/fs GID = %d/%d/%d, want %d", tc.name, newC.EffectiveKGID, newC.SavedKGID, newC.FilesystemKGID, tc.wantEGID)
		}
		if newC.PermittedCaps != tc.wantPermitted {
			t.Errorf("%s: permitted = %#x, want %#x", tc.name, newC.PermittedCaps, tc.wantPermitted)
		}
		if secure != tc.wantSecure {
			t.Errorf("%s: secureExec = %t, want %t", tc.name, secure, tc.wantSecure)
		}
	}
}
