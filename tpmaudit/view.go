package tpmaudit

import (
	"fmt"
	"html/template"

	"sort"
	"strconv"
	"strings"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

const (
	previewLimit       = 200
	maxPreviewEvents   = 200
	defaultCmdLimit    = 200
	maxCommandLimit    = 500
	maxFilterTextBytes = 128
)

type view struct {
	Title       string
	Nav         string
	Style       template.CSS
	Closed      bool
	NoticeTitle string
	NoticeText  string
	Supervisor  *supervisorView
	Overview    *overviewView
	Keys        *keysView
	Sessions    *sessionsView
	Registers   *registersView
	Commands    *commandsView
	Detail      *detailView
}

type overviewView struct {
	Manufacturer                          string
	Model                                 string
	Firmware                              string
	Revision                              string
	ProfileNVBuffer                       int
	NVRangeError                          bool
	Clock                                 string
	ResetCount                            uint32
	RestartCount                          uint32
	Safe                                  bool
	SafeLabel                             string
	Shutdown                              string
	LockoutIn                             bool
	LockoutStatus                         string
	LockoutFailures                       int
	LockoutCounter                        string
	Authority, Recovery, Threshold, Power string
	LockoutTimer                          string
	Limits                                []kv
	Algorithms                            []algView
	PCRBanks                              string
	CapacityBars                          []capBar
	ObjectsUsed                           int
	SessionsUsed                          int
	EKsUsed                               int
	NVUsed                                int
	PersistentObjectsUsed                 int
	TraceEnabled                          bool
	TraceStatus                           string
	TraceCapacity                         int
	TraceRetained                         int
	TraceOldest                           uint64
	TraceLatest                           uint64
	Cursor                                uint64
	LastLifetime                          uint64
	LastState                             string
	HasLast                               bool
	LastCursor                            uint64
	LastOperation                         string
	LastLink                              string
	LastHasRC                             bool
	LastRCLabel                           string
	LastOK                                bool
}

type kv struct {
	Label string
	Value string
}

type algView struct {
	Name  string
	Code  string
	Flags string
}

type capBar struct {
	Label   string
	Used    int
	Max     int
	Percent int
}

type keysView struct {
	EKs                   []publicItem
	PersistentObjects     []publicItem
	Objects               []publicItem
	Events                []traceEvent
	TraceState            string
	TraceExpired          bool
	TraceMissed           uint64
	TraceOldest           uint64
	TraceLatest           uint64
	EventsLimited         bool
	EKEmpty               bool
	PersistentObjectEmpty bool
	ObjectEmpty           bool
}

type publicItem struct {
	QualifiedName   string
	Kind            string
	Title           string
	Handle          string
	Lifetime        string
	Name            string
	NameAlg         string
	Type            string
	Scheme          string
	Attributes      string
	AuthPolicy      string
	AuthPolicyEmpty bool
	Parent          string
	ParentLifetime  string
	Hierarchy       string
	NVIndex         string
	Link            string
	PolicyLink      string
}

type sessionsView struct {
	Saved            []string
	Sessions         []sessionItem
	Targets          []policyTarget
	Selected         *policyCompare
	SelectionMissing bool
	Events           []traceEvent
	TraceState       string
	TraceExpired     bool
	TraceMissed      uint64
	TraceOldest      uint64
	TraceLatest      uint64
	EventsLimited    bool
	SessionEmpty     bool
	TargetEmpty      bool
}

type sessionItem struct {
	Constraints  []string
	Lifetime     string
	Handle       string
	Type         string
	Hash         string
	Digest       string
	DigestEmpty  bool
	CommandsLink string
}

type policyTarget struct {
	ID              string
	Kind            string
	Label           string
	Name            string
	AuthPolicy      string
	AuthPolicyEmpty bool
	Selected        bool
	Link            string
}

type policyCompare struct {
	Target policyTarget
	Rows   []policyRow
}

type policyRow struct {
	Session     string
	Digest      string
	DigestEmpty bool
	Equal       bool
	Note        string
	Type        string
	Hash        string
}

type registersView struct {
	PCRBanks         []pcrBankView
	PCRUpdateCounter uint32
	PCRCount         int
	PCRLimit         int
	PCRBankNames     string
	NV               []nvItem
	NVCount          int
	NVIndexMax       int
	NVBufferMax      int
	PCREmpty         bool
	NVEmpty          bool
}

type pcrBankView struct {
	Bank string
	Code string
	Rows []pcrRow
}

type pcrRow struct {
	Index  int
	Value  string
	Anchor string
}

type nvItem struct {
	Index           string
	IndexLabel      string
	Size            uint16
	Written         bool
	WrittenLabel    string
	Attributes      string
	NameAlg         string
	Name            string
	AuthPolicy      string
	AuthPolicyEmpty bool
	Anchor          string
	PolicyLink      string
}

type commandsView struct {
	Records       []commandRow
	Filters       filterForm
	FilterNotices []string
	ActiveFilters bool
	TraceDisabled bool
	TraceError    bool
	EmptyTitle    string
	EmptyText     string
	Total         int
	Shown         int
	Cursor        uint64
	Limit         int
	Expired       bool
	Missed        uint64
	Oldest        uint64
	Latest        uint64
	HasMore       bool
	NextLink      string
	ClearLink     string
}

type filterForm struct {
	Op              string
	Handle          string
	Session         string
	SessionLifetime string
	Result          string
}

type filterSpec struct {
	form               filterForm
	active             bool
	op                 string
	handle             uint32
	handleSet          bool
	session            uint32
	sessionSet         bool
	sessionLifetime    uint64
	sessionLifetimeSet bool
	result             string
}

type commandRow struct {
	Cursor    uint64
	Link      string
	Lifecycle bool
	Operation string
	Code      string
	Seq       string
	Handles   []string
	Sessions  []sessionRefView
	RC        string
	RCLabel   string
	HasRC     bool
	OK        bool
	Faults    []string
	Effects   []effectView
	Clock     string
	Truncated bool
}

type sessionRefView struct {
	Handle       string
	Lifetime     string
	LifetimeNote string
	Link         string
}

type detailView struct {
	BackLink string
	Record   detailRecord
}

type detailRecord struct {
	Cursor      uint64
	KindLabel   string
	Operation   string
	Code        string
	HasCode     bool
	Seq         string
	Clock       string
	RequestLen  int
	ResponseLen int
	RC          string
	RCLabel     string
	HasRC       bool
	OK          bool
	Faults      []string
	Handles     []handleDetail
	Sessions    []sessionRefView
	Effects     []effectView
	Truncated   bool
}

type handleDetail struct {
	Handle string
	Note   string
}

type traceEvent struct {
	Cursor      uint64
	CommandLink string
	Operation   string
	Label       string
	Handle      string
	Lifetime    string
	Parent      string
	Name        string
	Digest      string
	Summary     string
}

type effectView struct {
	KindKey  string
	Label    string
	Summary  string
	Handle   string
	Lifetime string
	Parent   string
	Name     string
	Digest   string
	Bank     string
	PCR      string
	NVIndex  string
	NVDetail string
	Link     string
	LinkText string
}

func buildOverview(snap inspect.Snapshot, last *inspect.Record, lastState string) *overviewView {
	lim := snap.Instance.Limits
	pcrBanks := make([]string, 0, len(lim.PCRBanks))
	for _, b := range lim.PCRBanks {
		pcrBanks = append(pcrBanks, algLabel(b))
	}
	bankText := "None"
	if len(pcrBanks) > 0 {
		bankText = strings.Join(pcrBanks, ", ")
	}
	ov := &overviewView{
		Manufacturer:          snap.Persistent.Vendor.Manufacturer,
		Model:                 snap.Persistent.Vendor.Model,
		Firmware:              formatFirmware(snap.Persistent.Vendor.FirmwareVersion),
		Revision:              formatRevision(snap.Persistent.Vendor.SpecRevision),
		ProfileNVBuffer:       snap.Instance.Profile.NVBufferMax,
		NVRangeError:          snap.Instance.Profile.NVReadOffsetRangeError,
		Clock:                 formatClock(snap.Persistent.ClockMS),
		ResetCount:            snap.Persistent.ResetCount,
		RestartCount:          snap.Persistent.RestartCount,
		Safe:                  snap.Persistent.Safe,
		SafeLabel:             yesNo(snap.Persistent.Safe, "Yes", "No"),
		Shutdown:              shutdownLabel(snap.Persistent.Shutdown),
		LockoutIn:             snap.Persistent.Lockout.InLockout,
		LockoutStatus:         yesNo(snap.Persistent.Lockout.InLockout, "In lockout", "Not locked out"),
		LockoutFailures:       snap.Persistent.Lockout.FailureCount,
		Power:                 yesNo(snap.Startup.Started, "Started", "Waiting for startup"),
		Authority:             fmt.Sprintf("Owner %s · endorsement %s · platform %s · platform NV %s · Clear %s", yesNo(snap.Startup.OwnerEnabled, "on", "off"), yesNo(snap.Startup.EndorsementEnabled, "on", "off"), yesNo(snap.Startup.PlatformEnabled, "on", "off"), yesNo(snap.Startup.PlatformNVEnabled, "on", "off"), yesNo(snap.Persistent.ClearDisabled, "disabled", "enabled")),
		Recovery:              yesNo(snap.Persistent.Lockout.RecoveryDisabled, "Disabled", "Available"),
		Threshold:             fmt.Sprintf("%d attempts · interval %s · recovery %s", snap.Persistent.Lockout.MaxTries, formatMS(snap.Persistent.Lockout.IntervalMS), formatMS(snap.Persistent.Lockout.RecoveryMS)),
		LockoutCounter:        formatMS(snap.Persistent.Lockout.LockoutCounterMS),
		LockoutTimer:          formatMS(snap.Persistent.Lockout.LockoutTimerMS),
		PCRBanks:              bankText,
		ObjectsUsed:           len(snap.Startup.Objects),
		SessionsUsed:          len(snap.Startup.Sessions),
		EKsUsed:               len(snap.Persistent.EKs),
		NVUsed:                len(snap.Persistent.NV),
		PersistentObjectsUsed: len(snap.Persistent.Objects),
		TraceEnabled:          snap.Observation.Trace.Enabled,
		TraceStatus:           yesNo(snap.Observation.Trace.Enabled, "Enabled", "Disabled"),
		TraceCapacity:         snap.Observation.Trace.Capacity,
		TraceRetained:         snap.Observation.Trace.Retained,
		TraceOldest:           snap.Observation.Trace.OldestCursor,
		TraceLatest:           snap.Observation.Trace.LatestCursor,
		Cursor:                snap.Observation.Cursor,
		LastLifetime:          snap.Observation.LastLifetime,
		LastState:             lastState,
	}
	ov.Limits = []kv{
		{Label: "NV buffer max", Value: fmt.Sprintf("%d bytes", lim.NVBufferMax)},
		{Label: "NV index max", Value: fmt.Sprintf("%d bytes", lim.NVIndexMax)},
		{Label: "Max objects", Value: strconv.Itoa(lim.MaxObjects)},
		{Label: "Max sessions", Value: strconv.Itoa(lim.MaxSessions)},
		{Label: "Max command size", Value: fmt.Sprintf("%d bytes", lim.MaxCommandSize)},
		{Label: "PCR count", Value: strconv.Itoa(lim.PCRCount)},
		{Label: "PCR banks", Value: bankText},
	}
	if lim.MaxResponseSize > 0 {
		ov.Limits = append(ov.Limits, kv{Label: "Max response size", Value: fmt.Sprintf("%d bytes", lim.MaxResponseSize)})
	}
	if lim.MaxContextSize > 0 {
		ov.Limits = append(ov.Limits, kv{Label: "Max context size", Value: fmt.Sprintf("%d bytes", lim.MaxContextSize)})
	}
	for _, a := range snap.Instance.Algorithms {
		flags := algAttrNames(a.Attributes)
		if len(flags) == 0 {
			flags = []string{"—"}
		}
		ov.Algorithms = append(ov.Algorithms, algView{
			Name:  algLabel(a.Alg),
			Code:  fmt.Sprintf("0x%04X", a.Alg),
			Flags: strings.Join(flags, ", "),
		})
	}
	ov.CapacityBars = []capBar{
		capacityBar("Loaded objects", len(snap.Startup.Objects), lim.MaxObjects),
		capacityBar("Loaded sessions", len(snap.Startup.Sessions), lim.MaxSessions),
	}
	if snap.Observation.Trace.Enabled {
		ov.CapacityBars = append(ov.CapacityBars,
			capacityBar("Trace ring", snap.Observation.Trace.Retained, snap.Observation.Trace.Capacity))
	}
	if last != nil {
		ov.HasLast = true
		ov.LastCursor = last.Cursor
		ov.LastOperation = recordOperation(*last)
		ov.LastLink = fmt.Sprintf("/commands/%d", last.Cursor)
		ov.LastHasRC = last.Kind != inspect.RecordLifecycle
		ov.LastRCLabel = rcLabel(last.RC)
		ov.LastOK = last.RC == 0
	}
	return ov
}

func capacityBar(label string, used, max int) capBar {
	pct := 0
	if max > 0 {
		pct = used * 100 / max
		if pct > 100 {
			pct = 100
		}
		if pct < 0 {
			pct = 0
		}
	}
	return capBar{Label: label, Used: used, Max: max, Percent: pct}
}

func buildKeys(snap inspect.Snapshot, page inspect.Page, state string) *keysView {
	v := &keysView{
		TraceState:   state,
		TraceExpired: page.Expired,
		TraceMissed:  page.Missed,
		TraceOldest:  page.OldestCursor,
		TraceLatest:  page.LatestCursor,
	}
	provisionedNV := map[uint32]bool{}
	for _, n := range snap.Persistent.NV {
		if n.ProvisionedEK {
			provisionedNV[n.Index] = true
		}
	}
	eks := append([]inspect.EK(nil), snap.Persistent.EKs...)
	sort.SliceStable(eks, func(i, j int) bool {
		if eks[i].Alg != eks[j].Alg {
			return eks[i].Alg < eks[j].Alg
		}
		return eks[i].NVIndex < eks[j].NVIndex
	})
	for _, ek := range eks {
		title := ekAlgLabel(ek.Alg)
		item := publicItem{
			Kind:     "Manufactured EK",
			Title:    title,
			Handle:   "—",
			Lifetime: "Persistent",
			Name:     formatHexOr(ek.Name, "—"),
			NVIndex:  formatIndex(ek.NVIndex),
		}
		if provisionedNV[ek.NVIndex] {
			item.Link = "/registers#nv-" + fmt.Sprintf("%08x", ek.NVIndex)
		}
		fillPublicFacts(&item, ek.Public)
		item.PolicyLink = sessionsObjectLink(ekTargetID(ek.Alg))
		v.EKs = append(v.EKs, item)
	}
	v.EKEmpty = len(v.EKs) == 0

	pobjs := append([]inspect.Object(nil), snap.Persistent.Objects...)
	sort.SliceStable(pobjs, func(i, j int) bool {
		if pobjs[i].Handle != pobjs[j].Handle {
			return pobjs[i].Handle < pobjs[j].Handle
		}
		return pobjs[i].Lifetime < pobjs[j].Lifetime
	})
	for _, o := range pobjs {
		lifetime := "Persistent"
		if o.Lifetime != 0 {
			lifetime += " · " + formatLifetime(o.Lifetime)
		}
		item := publicItem{
			Kind:     "Persistent object",
			Title:    "Persistent object",
			Handle:   formatHandle(o.Handle),
			Lifetime: lifetime,
			Name:     formatHexOr(o.Name, "—"), QualifiedName: formatHex(o.QualifiedName),
			Parent:         formatHandleOr(o.Parent, "—"),
			ParentLifetime: formatLifetime(o.ParentLifetime),
			Hierarchy:      hierarchyLabel(o.Hierarchy),
		}
		fillPublicFacts(&item, o.Public)
		item.PolicyLink = sessionsObjectLink(objectTargetID(o.Lifetime, o.Handle))
		v.PersistentObjects = append(v.PersistentObjects, item)
	}
	v.PersistentObjectEmpty = len(v.PersistentObjects) == 0

	objs := append([]inspect.Object(nil), snap.Startup.Objects...)
	sort.SliceStable(objs, func(i, j int) bool {
		if objs[i].Handle != objs[j].Handle {
			return objs[i].Handle < objs[j].Handle
		}
		return objs[i].Lifetime < objs[j].Lifetime
	})
	for _, o := range objs {
		item := publicItem{
			Kind:     "Loaded transient object",
			Title:    "Transient object",
			Handle:   formatHandle(o.Handle),
			Lifetime: formatLifetime(o.Lifetime),
			Name:     formatHexOr(o.Name, "—"), QualifiedName: formatHex(o.QualifiedName),
			Parent:         formatHandleOr(o.Parent, "—"),
			ParentLifetime: formatLifetime(o.ParentLifetime),
			Hierarchy:      hierarchyLabel(o.Hierarchy),
		}
		fillPublicFacts(&item, o.Public)
		if o.SequenceAlg != 0 {
			item.Title = "Streaming sequence"
			item.Type = algLabel(o.SequenceAlg)
			if o.SequenceAlg == 0x10 {
				item.Type = "Event across active PCR banks"
			}
		} else {
			if o.External {
				item.Title = "External public key"
			}
			item.PolicyLink = sessionsObjectLink(objectTargetID(o.Lifetime, o.Handle))
		}
		v.Objects = append(v.Objects, item)
	}
	v.ObjectEmpty = len(v.Objects) == 0

	if state == "ok" {
		for _, rec := range page.Records {
			op := recordOperation(rec)
			for _, e := range rec.Effects {
				include := false
				label := effectLabel(e.Kind)
				switch e.Kind {
				case inspect.EffectCreated:
					include = true
					label = "Object created (wrapped, not loaded)"
				case inspect.EffectAllocated:
					if e.Handle>>24 == 0x80 {
						include = true
						label = "Object loaded / installed"
					}
				case inspect.EffectFlushed:
					if e.Handle>>24 == 0x80 {
						include = true
						label = "Object flushed"
					}
				}
				if !include {
					continue
				}
				if len(v.Events) >= maxPreviewEvents {
					v.EventsLimited = true
					break
				}
				ev := makeEffectView(e)
				relabelEffect(&ev, label)
				v.Events = append(v.Events, traceEvent{
					Cursor:      rec.Cursor,
					CommandLink: fmt.Sprintf("/commands/%d", rec.Cursor),
					Operation:   op,
					Label:       ev.Label,
					Handle:      ev.Handle,
					Lifetime:    ev.Lifetime,
					Parent:      ev.Parent,
					Name:        ev.Name,
					Digest:      ev.Digest,
					Summary:     effectDetail(ev),
				})
			}
			if len(v.Events) >= maxPreviewEvents {
				break
			}
		}
	}
	return v
}

func relabelEffect(ev *effectView, label string) {
	if strings.HasPrefix(ev.Summary, ev.Label) {
		ev.Summary = label + strings.TrimPrefix(ev.Summary, ev.Label)
	}
	ev.Label = label
}

func effectDetail(ev effectView) string {
	s := strings.TrimSpace(strings.TrimPrefix(ev.Summary, ev.Label))
	return strings.TrimSpace(strings.TrimPrefix(s, "·"))
}

func fillPublicFacts(item *publicItem, p inspect.Public) {
	item.NameAlg = algLabel(p.NameAlg)
	item.Type = objectTypeLabel(p.Type)
	item.Scheme = schemeLabel(p.Scheme, p.SchemeHash)
	item.Attributes = strings.Join(flagNames(objectAttributes(p.Attributes, p.Type).Flags), ", ")
	if item.Attributes == "" {
		item.Attributes = "None"
	}
	item.AuthPolicy = formatHex(p.AuthPolicy)
	item.AuthPolicyEmpty = len(p.AuthPolicy) == 0
}

func buildSessions(snap inspect.Snapshot, page inspect.Page, state, selectedRaw string) *sessionsView {
	v := &sessionsView{
		TraceState:   state,
		TraceExpired: page.Expired,
		TraceMissed:  page.Missed,
		TraceOldest:  page.OldestCursor,
		TraceLatest:  page.LatestCursor,
	}
	for _, slot := range snap.Startup.SavedSessions {
		v.Saved = append(v.Saved, fmt.Sprintf("%s · sequence %d · previous lifetime %d", formatHandle(slot.Handle), slot.Sequence, slot.Lifetime))
	}
	sessions := append([]inspect.Session(nil), snap.Startup.Sessions...)
	sort.SliceStable(sessions, func(i, j int) bool {
		if sessions[i].Handle != sessions[j].Handle {
			return sessions[i].Handle < sessions[j].Handle
		}
		return sessions[i].Lifetime < sessions[j].Lifetime
	})
	for _, s := range sessions {
		item := sessionItem{
			Lifetime:     formatLifetime(s.Lifetime),
			Handle:       formatHandle(s.Handle),
			Type:         sessionTypeLabel(s.Type),
			Hash:         algLabel(s.Hash),
			Digest:       formatHex(s.PolicyDigest),
			DigestEmpty:  len(s.PolicyDigest) == 0,
			CommandsLink: commandsSessionLink(s.Handle, s.Lifetime, true),
		}
		if s.CommandCode != 0 {
			item.Constraints = append(item.Constraints, recordOperation(inspect.Record{Command: s.CommandCode}))
		}
		if s.PCRCounter != 0 {
			item.Constraints = append(item.Constraints, fmt.Sprintf("PCR generation %d", s.PCRCounter))
		}
		if s.HasDeadline {
			item.Constraints = append(item.Constraints, "Time limited")
		}
		if s.HasCPHash {
			item.Constraints = append(item.Constraints, "Command parameters fixed")
		}
		if s.SymmetricBits != 0 {
			item.Constraints = append(item.Constraints, fmt.Sprintf("AES-%d CFB", s.SymmetricBits))
		}
		if s.Bound {
			item.Constraints = append(item.Constraints, "Bound HMAC")
		}
		item.Constraints = append(item.Constraints, policyRestrictions(s)...)
		v.Sessions = append(v.Sessions, item)
	}
	v.SessionEmpty = len(v.Sessions) == 0

	// Policy targets include manufactured EKs, loaded objects and NV indices,
	// each named by a lifetime or persistent/private identity rather than a
	// bare handle.
	for _, ek := range snap.Persistent.EKs {
		item := policyTarget{
			ID:              ekTargetID(ek.Alg),
			Kind:            "Manufactured EK",
			Label:           ekAlgLabel(ek.Alg),
			Name:            formatHexOr(ek.Name, "—"),
			AuthPolicy:      formatHex(ek.Public.AuthPolicy),
			AuthPolicyEmpty: len(ek.Public.AuthPolicy) == 0,
		}
		item.Link = sessionsObjectLink(item.ID)
		v.Targets = append(v.Targets, item)
	}
	for _, o := range snap.Persistent.Objects {
		id := objectTargetID(o.Lifetime, o.Handle)
		item := policyTarget{
			ID:              id,
			Kind:            "Persistent object",
			Label:           fmt.Sprintf("Persistent object · %s · %s · %s", objectTypeLabel(o.Public.Type), formatHandle(o.Handle), formatLifetime(o.Lifetime)),
			Name:            formatHexOr(o.Name, "—"),
			AuthPolicy:      formatHex(o.Public.AuthPolicy),
			AuthPolicyEmpty: len(o.Public.AuthPolicy) == 0,
		}
		item.Link = sessionsObjectLink(item.ID)
		v.Targets = append(v.Targets, item)
	}
	for _, o := range snap.Startup.Objects {
		if o.SequenceAlg != 0 {
			continue
		}
		id := objectTargetID(o.Lifetime, o.Handle)
		item := policyTarget{
			ID:              id,
			Kind:            "Loaded object",
			Label:           fmt.Sprintf("Transient object · %s · lifetime %s · %s", objectTypeLabel(o.Public.Type), formatLifetime(o.Lifetime), formatHandle(o.Handle)),
			Name:            formatHexOr(o.Name, "—"),
			AuthPolicy:      formatHex(o.Public.AuthPolicy),
			AuthPolicyEmpty: len(o.Public.AuthPolicy) == 0,
		}
		item.Link = sessionsObjectLink(item.ID)
		v.Targets = append(v.Targets, item)
	}
	for _, n := range snap.Persistent.NV {
		id := nvTargetID(n.Index)
		item := policyTarget{
			ID:              id,
			Kind:            "NV index",
			Label:           nvIndexLabel(n),
			Name:            formatHexOr(n.Name, "—"),
			AuthPolicy:      formatHex(n.AuthPolicy),
			AuthPolicyEmpty: len(n.AuthPolicy) == 0,
		}
		item.Link = sessionsObjectLink(item.ID)
		v.Targets = append(v.Targets, item)
	}
	v.TargetEmpty = len(v.Targets) == 0

	if selectedRaw != "" {
		found := false
		for i := range v.Targets {
			if v.Targets[i].ID != selectedRaw {
				continue
			}
			found = true
			v.Targets[i].Selected = true
			compare := &policyCompare{Target: v.Targets[i]}
			for _, s := range sessions {
				digest := formatHex(s.PolicyDigest)
				equal := !compare.Target.AuthPolicyEmpty && compare.Target.AuthPolicy != "" && compare.Target.AuthPolicy == digest
				note := "Different"
				if equal {
					note = "Digest matches"
				}
				if compare.Target.AuthPolicyEmpty {
					note = "No required digest"
				}
				compare.Rows = append(compare.Rows, policyRow{
					Session:     fmt.Sprintf("Session lifetime %s · %s", formatLifetime(s.Lifetime), formatHandle(s.Handle)),
					Digest:      digest,
					DigestEmpty: len(s.PolicyDigest) == 0,
					Equal:       equal,
					Note:        note,
					Type:        sessionTypeLabel(s.Type),
					Hash:        algLabel(s.Hash),
				})
			}
			v.Selected = compare
			break
		}
		if !found {
			v.SelectionMissing = true
		}
	}

	if state == "ok" {
		for _, rec := range page.Records {
			op := recordOperation(rec)
			for _, e := range rec.Effects {
				include := false
				label := effectLabel(e.Kind)
				switch e.Kind {
				case inspect.EffectContextSaved, inspect.EffectContextRestored, inspect.EffectContextReleased:
					include = e.Handle>>24 == 0x02 || e.Handle>>24 == 0x03
				case inspect.EffectPolicyDigest, inspect.EffectContinued, inspect.EffectConsumed:
					include = true
				case inspect.EffectAllocated:
					if e.Handle>>24 == 0x02 || e.Handle>>24 == 0x03 {
						include = true
						label = "Session allocated"
					}
				case inspect.EffectFlushed:
					if e.Handle>>24 == 0x02 || e.Handle>>24 == 0x03 {
						include = true
						label = "Session flushed"
					}
				}
				if !include {
					continue
				}
				if len(v.Events) >= maxPreviewEvents {
					v.EventsLimited = true
					break
				}
				ev := makeEffectView(e)
				relabelEffect(&ev, label)
				v.Events = append(v.Events, traceEvent{
					Cursor:      rec.Cursor,
					CommandLink: fmt.Sprintf("/commands/%d", rec.Cursor),
					Operation:   op,
					Label:       ev.Label,
					Handle:      ev.Handle,
					Lifetime:    ev.Lifetime,
					Parent:      ev.Parent,
					Name:        ev.Name,
					Digest:      ev.Digest,
					Summary:     effectDetail(ev),
				})
			}
			if len(v.Events) >= maxPreviewEvents {
				break
			}
		}
	}
	return v
}

func buildRegisters(snap inspect.Snapshot) *registersView {
	lim := snap.Instance.Limits
	banks := make([]string, 0, len(lim.PCRBanks))
	for _, b := range lim.PCRBanks {
		banks = append(banks, algLabel(b))
	}
	bankText := "None"
	if len(banks) > 0 {
		bankText = strings.Join(banks, ", ")
	}
	v := &registersView{
		PCRUpdateCounter: snap.Startup.PCRUpdateCounter,
		PCRCount:         len(snap.Startup.PCRs),
		PCRLimit:         lim.PCRCount,
		PCRBankNames:     bankText,
		NVCount:          len(snap.Persistent.NV),
		NVIndexMax:       lim.NVIndexMax,
		NVBufferMax:      lim.NVBufferMax,
	}

	pcrByBank := map[uint16][]inspect.PCR{}
	for _, p := range snap.Startup.PCRs {
		pcrByBank[p.Bank] = append(pcrByBank[p.Bank], p)
	}
	bankIDs := make([]int, 0, len(pcrByBank))
	for b := range pcrByBank {
		bankIDs = append(bankIDs, int(b))
	}
	sort.Ints(bankIDs)
	for _, bi := range bankIDs {
		b := uint16(bi)
		rows := pcrByBank[b]
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Index < rows[j].Index })
		bv := pcrBankView{
			Bank: algLabel(b),
			Code: fmt.Sprintf("0x%04X", b),
		}
		for _, p := range rows {
			bv.Rows = append(bv.Rows, pcrRow{
				Index:  p.Index,
				Value:  formatHexOr(p.Value, "—"),
				Anchor: fmt.Sprintf("pcr-%04x-%d", p.Bank, p.Index),
			})
		}
		v.PCRBanks = append(v.PCRBanks, bv)
	}
	v.PCREmpty = len(v.PCRBanks) == 0

	nvs := append([]inspect.NV(nil), snap.Persistent.NV...)
	sort.SliceStable(nvs, func(i, j int) bool { return nvs[i].Index < nvs[j].Index })
	for _, n := range nvs {
		attrs := nvAttrNames(n.Attributes)
		if len(attrs) == 0 {
			attrs = []string{"None"}
		}
		item := nvItem{
			Index:           formatIndex(n.Index),
			IndexLabel:      nvIndexLabel(n),
			Size:            n.Size,
			Written:         n.Written,
			WrittenLabel:    yesNo(n.Written, "Written", "Not written"),
			Attributes:      strings.Join(attrs, ", "),
			NameAlg:         algLabel(n.NameAlg),
			Name:            formatHexOr(n.Name, "—"),
			AuthPolicy:      formatHex(n.AuthPolicy),
			AuthPolicyEmpty: len(n.AuthPolicy) == 0,
			Anchor:          fmt.Sprintf("nv-%08x", n.Index),
			PolicyLink:      sessionsObjectLink(nvTargetID(n.Index)),
		}
		v.NV = append(v.NV, item)
	}
	v.NVEmpty = len(v.NV) == 0
	return v
}
