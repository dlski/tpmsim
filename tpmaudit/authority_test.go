package tpmaudit

import (
	"testing"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

func TestSupervisorAuthorityAndRestrictions(t *testing.T) {
	snap := emptySnapshot()
	snap.Startup.Started = true
	snap.Startup.OwnerEnabled = true
	snap.Persistent.ClearDisabled = true
	snap.Persistent.Lockout = inspect.Lockout{MaxTries: 7, RecoveryDisabled: true}
	snap.Startup.Objects = []inspect.Object{
		{Handle: 0x80000000, Lifetime: 1, SequenceAlg: 0x10},
		{Handle: 0x80000001, Lifetime: 2, External: true},
	}
	snap.Startup.Sessions = []inspect.Session{
		{Handle: 0x03000000, Lifetime: 3, Type: inspect.SessionPolicy, RequiresPassword: true, HasNameHash: true, RequiresPhysicalPresence: true, ChecksNVWritten: true},
		{Handle: 0x02000001, Lifetime: 4, Auditing: true, ExclusiveAudit: true},
	}
	h := Handler(&staticSource{snap: snap})
	home := serve(t, h, "GET", "/").Body.String()
	requireContains(t, "home", home, "Owner on", "Clear disabled", "7 attempts", "Lockout authorization", "Disabled")
	supervisor := serve(t, h, "GET", "/supervisor").Body.String()
	requireContains(t, "supervisor", supervisor, "Event sequence", "External public key", "PolicyPassword", "nameHash set", "Physical presence required", "NV must be unwritten", "Exclusive TPM audit")
}
