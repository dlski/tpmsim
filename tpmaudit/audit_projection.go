package tpmaudit

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

// auditEvent is the public, secret-free projection of one traced record.
type auditEvent struct {
	QuoteSigner                                        string            `json:",omitempty"`
	Reference                                          *commandReference `json:",omitempty"`
	Cursor, Name, Code, Result, RC, Clock, Seq, Reason string
	Host, Failed, Truncated                            bool
	RequestLen, ResponseLen                            int
	StartNS, DurationNS                                *int64
	Handles, Sessions, Effects, Faults, Refs           []string
}

type auditItem struct {
	Attributes                                       *auditAttributes `json:",omitempty"`
	PCR                                              *auditPCR        `json:",omitempty"`
	ProvisionedEK                                    bool             `json:",omitempty"`
	ID, Group, Title, Address, Life, Status, Summary string
	Facts                                            [][2]string   `json:",omitempty"`
	DeviceGroups                                     []deviceGroup `json:",omitempty"`
}

type deviceGroup struct {
	Title string
	Facts [][2]string
}

// PCR identity is the hash bank and index. Labels are for display only.
type auditPCR struct {
	Bank      uint16
	Algorithm string
	Index     int
}

func projectEvent(r inspect.Record) auditEvent {
	host := r.Kind == inspect.RecordLifecycle
	ev := auditEvent{
		Cursor:      strconv.FormatUint(r.Cursor, 10),
		Name:        recordOperation(r),
		Clock:       strconv.FormatUint(r.ClockMS, 10),
		Seq:         strconv.FormatUint(r.Seq, 10),
		Host:        host,
		Truncated:   r.Truncated,
		RequestLen:  r.RequestLen,
		ResponseLen: r.ResponseLen,
	}
	if !host && r.Command != 0 {
		if ref, ok := commandReferences[ev.Name]; ok {
			ev.Reference = &ref
		}
		ev.Code = fmt.Sprintf("0x%08X", r.Command)
	}
	if !host {
		ev.RC = fmt.Sprintf("0x%08X", r.RC)
		if r.RC == 0 {
			ev.Result = "TPM_RC_SUCCESS"
			// Only the first handle signs a Quote. Never infer the signer from
			// another handle, a reused slot, or a flag in the current snapshot.
			if r.Command == 0x158 && len(r.Handles) > 0 && len(r.HandleLifetimes) > 0 {
				ev.QuoteSigner = projLifeID(r.HandleLifetimes[0])
			}
		} else {
			ev.Result = rcLabel(r.RC)
			ev.Failed = true
			ev.Reason = refusalReason(r.Command, r.RC, len(r.Effects) != 0)
		}
	}
	if r.HostTiming && r.HostStartNS >= 0 && r.HostDurationNS >= 0 {
		start, duration := r.HostStartNS, r.HostDurationNS
		ev.StartNS = &start
		ev.DurationNS = &duration
	}
	for i, h := range r.Handles {
		var life uint64
		if i < len(r.HandleLifetimes) {
			life = r.HandleLifetimes[i]
		}
		ev.Handles = append(ev.Handles, projHandleLabel(h, life))
	}
	for _, s := range r.Sessions {
		ev.Sessions = append(ev.Sessions, projHandleLabel(s.Handle, s.Lifetime))
	}
	for _, e := range r.Effects {
		ev.Effects = append(ev.Effects, projEffectText(e))
	}
	ev.Faults = append(ev.Faults, r.Faults...)
	ev.Refs = projRefs(r)
	return ev
}

// Sort PCRs explicitly so the viewer can accept interleaved or sparse banks.
func projectItems(s inspect.Snapshot) []auditItem {
	items := []auditItem{projDeviceItem(s)}
	for _, o := range s.Persistent.Objects {
		items = append(items, projObjectItem(o, true))
	}
	for _, o := range s.Startup.Objects {
		items = append(items, projObjectItem(o, false))
	}
	for _, sess := range s.Startup.Sessions {
		items = append(items, projSessionItem(sess, s.Startup.PCRUpdateCounter))
	}
	for _, slot := range s.Startup.SavedSessions {
		items = append(items, projSavedSessionItem(slot))
	}
	for _, nv := range s.Persistent.NV {
		items = append(items, projNVItem(nv))
	}
	pcrs := slices.Clone(s.Startup.PCRs)
	slices.SortFunc(pcrs, func(a, b inspect.PCR) int {
		if a.Bank != b.Bank {
			return cmp.Compare(a.Bank, b.Bank)
		}
		return cmp.Compare(a.Index, b.Index)
	})
	for _, pcr := range pcrs {
		items = append(items, projPCRItem(pcr))
	}
	return items
}

// Only an observed lifetime can identify an object or session. NV references
// follow addresses across definitions and PCRs require a recorded bank.
func projRefs(r inspect.Record) []string {
	refs := make([]string, 0, len(r.Handles)+len(r.Sessions)+len(r.Effects))
	seen := make(map[string]bool)
	add := func(id string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		refs = append(refs, id)
	}
	for i, h := range r.Handles {
		var life uint64
		if i < len(r.HandleLifetimes) {
			life = r.HandleLifetimes[i]
		}
		if life != 0 {
			add(projLifeID(life))
		}
		if projIsNVAddress(h) {
			add(projNVRef(h))
		}
	}
	for _, s := range r.Sessions {
		if s.Lifetime != 0 {
			add(projLifeID(s.Lifetime))
		}
	}
	for _, e := range r.Effects {
		if e.Lifetime != 0 {
			add(projLifeID(e.Lifetime))
		}
		if e.ParentLifetime != 0 {
			add(projLifeID(e.ParentLifetime))
		}
		if e.NVIndex != 0 && projIsNVAddress(e.NVIndex) {
			add(projNVRef(e.NVIndex))
		}
		if e.Handle != 0 && projIsNVAddress(e.Handle) {
			add(projNVRef(e.Handle))
		}
		if e.Kind == inspect.EffectPCR {
			add(projPCRRef(e.Bank, e.PCRIndex))
		}
	}
	return refs
}

func projHandleLabel(handle uint32, life uint64) string {
	label := formatHandle(handle)
	if life != 0 {
		label += " · " + projLifeID(life)
	}
	return label
}

func projEffectText(e inspect.Effect) string {
	label := effectLabel(e.Kind)
	var parts []string
	if e.Handle != 0 {
		parts = append(parts, formatHandle(e.Handle))
		if e.Lifetime != 0 {
			parts = append(parts, projLifeID(e.Lifetime))
		}
	} else if e.Lifetime != 0 {
		parts = append(parts, projLifeID(e.Lifetime))
	}
	if e.ParentLifetime != 0 {
		parts = append(parts, "parent "+projLifeID(e.ParentLifetime))
	}
	if e.Kind == inspect.EffectPCR || e.Bank != 0 || e.PCRIndex != 0 {
		parts = append(parts, fmt.Sprintf("%s bank %d · PCR %d", algLabel(e.Bank), e.Bank, e.PCRIndex))
	}
	if e.NVIndex != 0 || strings.HasPrefix(e.Kind, "nv_") {
		if e.NVIndex != 0 {
			parts = append(parts, "NV "+formatIndex(e.NVIndex))
		}
		switch e.Kind {
		case inspect.EffectNVDefined:
			parts = append(parts, fmt.Sprintf("size %d bytes", e.NVSize))
		case inspect.EffectNVWritten:
			parts = append(parts, fmt.Sprintf("offset %d · length %d", e.NVOffset, e.NVLength))
		}
	}
	if len(parts) == 0 {
		return label
	}
	return label + " · " + strings.Join(parts, " · ")
}

func projDeviceItem(s inspect.Snapshot) auditItem {
	status := "Open"
	if s.Instance.Closed {
		status = "Closed"
	}
	p := s.Instance.Profile
	lim := s.Instance.Limits
	vendor := s.Persistent.Vendor

	runtime := deviceGroup{Title: "Runtime", Facts: [][2]string{
		{"Started", yesNo(s.Startup.Started, "Yes", "No")},
		{"Shutdown", shutdownLabel(s.Persistent.Shutdown)},
		{"Resets", strconv.FormatUint(uint64(s.Persistent.ResetCount), 10)},
		{"Restarts", strconv.FormatUint(uint64(s.Persistent.RestartCount), 10)},
		{"Clock", formatClock(s.Persistent.ClockMS)},
		{"Clock safe", yesNo(s.Persistent.Safe, "Yes", "No")},
		{"PCR update counter", strconv.FormatUint(uint64(s.Startup.PCRUpdateCounter), 10)},
		{"Lockout", yesNo(s.Persistent.Lockout.InLockout, "In lockout", "Not locked out")},
	}}
	hierarchies := deviceGroup{Title: "Hierarchies", Facts: [][2]string{
		{"Owner", yesNo(s.Startup.OwnerEnabled, "On", "Off")},
		{"Endorsement", yesNo(s.Startup.EndorsementEnabled, "On", "Off")},
		{"Platform", yesNo(s.Startup.PlatformEnabled, "On", "Off")},
		{"Platform NV", yesNo(s.Startup.PlatformNVEnabled, "On", "Off")},
		{"Clear command", yesNo(s.Persistent.ClearDisabled, "Disabled", "Enabled")},
	}}
	profile := deviceGroup{Title: "Profile", Facts: [][2]string{
		{"NV buffer max", fmt.Sprintf("%d bytes", p.NVBufferMax)},
		{"Platform commands", yesNo(p.PlatformCommands, "On", "Off")},
		{"NV_Read offset past end", yesNo(p.NVReadOffsetRangeError, "TPM_RC_NV_RANGE", "TPM_RC_VALUE")},
	}}
	if p.PolicyExtensions {
		profile.Facts = append(profile.Facts, [2]string{"PolicyCapability and PolicyParameters", "On"})
	}
	if p.PCRAuthMask != 0 {
		var indices []string
		for i := range lim.PCRCount {
			if p.PCRAuthMask&(1<<i) != 0 {
				indices = append(indices, strconv.Itoa(i))
			}
		}
		profile.Facts = append(profile.Facts, [2]string{"PCR authorization group", strings.Join(indices, ", ")},
			[2]string{"PCR policy", yesNo(len(s.Persistent.PCRPolicy) > 0, "Required", "Unset")})
	}
	if p.DigestCommands {
		profile.Facts = append(profile.Facts, [2]string{"Digest commands", "On"})
	}
	if p.MLDSA {
		profile.Facts = append(profile.Facts, [2]string{"ML-DSA-65", "On"})
	}
	if p.MLKEM {
		profile.Facts = append(profile.Facts, [2]string{"ML-KEM-768", "On"})
	}
	limits := deviceGroup{Title: "Limits", Facts: [][2]string{
		{"Objects", strconv.Itoa(lim.MaxObjects)},
		{"Sessions", strconv.Itoa(lim.MaxSessions)},
		{"Command size", fmt.Sprintf("%d bytes", lim.MaxCommandSize)},
		{"PCRs per bank", strconv.Itoa(lim.PCRCount)},
	}}
	if lim.MaxResponseSize > 0 {
		limits.Facts = append(limits.Facts, [2]string{"Response size", fmt.Sprintf("%d bytes", lim.MaxResponseSize)})
	}
	if lim.MaxContextSize > 0 {
		limits.Facts = append(limits.Facts, [2]string{"Context size", fmt.Sprintf("%d bytes", lim.MaxContextSize)})
	}
	identity := deviceGroup{Title: "Identity"}
	if vendor.Manufacturer != "" {
		identity.Facts = append(identity.Facts, [2]string{"Manufacturer", vendor.Manufacturer})
	}
	if vendor.Model != "" {
		identity.Facts = append(identity.Facts, [2]string{"Model", vendor.Model})
	}
	identity.Facts = append(identity.Facts,
		[2]string{"Spec revision", formatRevision(vendor.SpecRevision)},
		[2]string{"Firmware", formatFirmware(vendor.FirmwareVersion)},
	)

	summary := strings.TrimSpace(vendor.Manufacturer + " " + vendor.Model)
	if summary == "" {
		summary = "TPM device"
	}
	summary += " · clock " + formatClock(s.Persistent.ClockMS)
	return auditItem{
		ID:           "device",
		Group:        "Device",
		Title:        "Device",
		Status:       status,
		Summary:      summary,
		DeviceGroups: []deviceGroup{runtime, hierarchies, profile, limits, identity},
	}
}

func projObjectItem(o inspect.Object, persistent bool) auditItem {
	life := projLifeID(o.Lifetime)
	id := life
	if id == "" {
		id = "object-h-" + formatHandle(o.Handle)
	}
	sequence := o.SequenceAlg != 0
	title := objectTypeLabel(o.Public.Type) + " object"
	status := "Loaded"
	if persistent {
		title = "Persistent " + objectTypeLabel(o.Public.Type)
		status = "Persistent"
	}
	if sequence {
		title = "Streaming sequence"
	}
	if !persistent && !sequence && o.External {
		title = "External public key"
		status = "External"
	}

	var summaryParts []string
	if sequence {
		if o.SequenceAlg == 0x0010 {
			summaryParts = append(summaryParts, "Event sequence across active PCR banks")
		} else {
			summaryParts = append(summaryParts, algLabel(o.SequenceAlg)+" hash sequence")
		}
	} else {
		summaryParts = append(summaryParts, objectTypeLabel(o.Public.Type)+" object")
		if scheme := schemeLabel(o.Public.Scheme, o.Public.SchemeHash); scheme != "" && scheme != "None" {
			summaryParts = append(summaryParts, scheme)
		}
		if o.External {
			summaryParts = append(summaryParts, "external public key")
		}
	}

	var attributes *auditAttributes
	facts := make([][2]string, 0, 12)
	add := func(label, value string) {
		facts = append(facts, [2]string{label, value})
	}
	if sequence {
		if o.SequenceAlg == 0x0010 {
			add("Sequence algorithm", "Event across active PCR banks")
		} else {
			add("Sequence algorithm", algLabel(o.SequenceAlg))
		}
	} else {
		add("Type", objectTypeLabel(o.Public.Type))
		if o.Public.PublicKeyBytes > 0 {
			add("Public key", fmt.Sprintf("%d bytes", o.Public.PublicKeyBytes))
		}
		add("Name algorithm", algLabel(o.Public.NameAlg))
		add("Scheme", schemeLabel(o.Public.Scheme, o.Public.SchemeHash))
		attributes = objectAttributes(o.Public.Attributes, o.Public.Type)
		if o.Public.Symmetric != 0 {
			add("Symmetric", algLabel(o.Public.Symmetric))
		}
	}
	add("Name", formatHexOr(o.Name, "—"))
	if len(o.QualifiedName) > 0 {
		add("Qualified name", formatHex(o.QualifiedName))
	}
	if !sequence {
		add("Auth policy", formatHexOr(o.Public.AuthPolicy, "None"))
	}
	add("Hierarchy", hierarchyLabel(o.Hierarchy))
	parent := formatHandleOr(o.Parent, "—")
	if o.ParentLifetime != 0 {
		if o.Parent == 0 {
			parent = projLifeID(o.ParentLifetime)
		} else {
			parent += " · " + projLifeID(o.ParentLifetime)
		}
	}
	add("Parent", parent)
	if o.External {
		add("External", "Yes")
	}

	return auditItem{
		ID:         id,
		Group:      "Keys & objects",
		Attributes: attributes,
		Title:      title,
		Address:    formatHandle(o.Handle),
		Life:       life,
		Status:     status,
		Summary:    strings.Join(summaryParts, " · "),
		Facts:      facts,
	}
}

func projSessionItem(s inspect.Session, generation uint32) auditItem {
	life := projLifeID(s.Lifetime)
	id := life
	if id == "" {
		id = "session-" + formatHandle(s.Handle)
	}
	facts := [][2]string{{"Type", sessionTypeLabel(s.Type)}, {"Hash", algLabel(s.Hash)}, {"Policy digest", formatHexOr(s.PolicyDigest, "None")}}
	if s.PCRCounter != 0 {
		facts = append(facts, [2]string{"Session PCR generation", fmt.Sprint(s.PCRCounter)}, [2]string{"Device PCR generation", fmt.Sprint(generation)})
	}
	return auditItem{ID: id, Group: "Sessions", Title: sessionTypeLabel(s.Type) + " session", Address: formatHandle(s.Handle), Life: life, Status: "Loaded", Summary: sessionSummary(s, generation), Facts: facts}
}

func projSavedSessionItem(slot inspect.SavedSession) auditItem {
	life := projLifeID(slot.Lifetime)
	id := life
	if id == "" {
		id = fmt.Sprintf("session-saved-h-%s-s%d", formatHandle(slot.Handle), slot.Sequence)
	}
	previous := "—"
	if life != "" {
		previous = life
	}
	facts := [][2]string{
		{"Handle", formatHandle(slot.Handle)},
		{"Sequence", strconv.FormatUint(slot.Sequence, 10)},
		{"Previous lifetime", previous},
		{"Slot", "Reserved"},
	}
	summary := fmt.Sprintf("Reserved context slot · sequence %d", slot.Sequence)
	if life != "" {
		summary += " · previous " + life
	}
	return auditItem{
		ID:      id,
		Group:   "Sessions",
		Title:   "Saved session",
		Address: formatHandle(slot.Handle),
		Life:    life,
		Status:  "Saved",
		Summary: summary,
		Facts:   facts,
	}
}

func projPCRItem(p inspect.PCR) auditItem {
	bankLabel := algLabel(p.Bank)
	facts := [][2]string{
		{"Bank", fmt.Sprintf("%s (0x%04X)", bankLabel, p.Bank)},
		{"Index", strconv.Itoa(p.Index)},
		{"Value", formatHexOr(p.Value, "—")},
		{"Length", fmt.Sprintf("%d bytes", len(p.Value))},
	}
	return auditItem{
		ID:      projPCRRef(p.Bank, p.Index),
		PCR:     &auditPCR{Bank: p.Bank, Algorithm: bankLabel, Index: p.Index},
		Group:   "PCRs",
		Title:   fmt.Sprintf("%s PCR %d", bankLabel, p.Index),
		Status:  "Present",
		Summary: fmt.Sprintf("%s · %d bytes", bankLabel, len(p.Value)),
		Facts:   facts,
	}
}

// Bits 4–7 of TPMA_NV form a single type, not four permissions.
func nvTypeName(kind uint8) string {
	switch kind {
	case 0:
		return "Ordinary data"
	case 1:
		return "Counter"
	case 2:
		return "Bit field"
	case 4:
		return "Extend"
	case 8:
		return "PIN fail"
	case 9:
		return "PIN pass"
	default:
		return "Unknown"
	}
}

func projNVItem(n inspect.NV) auditItem {
	label := nvIndexLabel(n)
	written := "Not written"
	if n.Written {
		written = "Written"
	}
	if n.WriteLocked {
		written = "Write locked"
	}
	if n.ReadLocked {
		written = "Read locked"
	}
	if n.ReadLocked && n.WriteLocked {
		written = "Locked"
	}
	facts := [][2]string{
		{"Index", formatIndex(n.Index)},
		{"Label", label},
		{"Size", fmt.Sprintf("%d bytes", n.Size)},
		{"NV type", fmt.Sprintf("%s (0x%02X)", nvTypeName(n.Kind), n.Kind)},
		{"Name algorithm", algLabel(n.NameAlg)},
		{"Name", formatHexOr(n.Name, "—")},
		{"Auth policy", formatHexOr(n.AuthPolicy, "None")},
		{"Written", yesNo(n.Written, "Yes", "No")},
		{"Read locked", yesNo(n.ReadLocked, "Yes", "No")},
		{"Write locked", yesNo(n.WriteLocked, "Yes", "No")},
	}
	return auditItem{
		ID:            projNVRef(n.Index),
		Group:         "NV indices",
		Attributes:    nvAttributes(n.Attributes),
		ProvisionedEK: n.ProvisionedEK,
		Title:         label,
		Address:       formatIndex(n.Index),
		Status:        written,
		Summary:       fmt.Sprintf("%s · %d bytes", nvTypeName(n.Kind), n.Size),
		Facts:         facts,
	}
}

func projLifeID(life uint64) string {
	if life == 0 {
		return ""
	}
	return fmt.Sprintf("L%d", life)
}

func projNVRef(index uint32) string {
	return "N" + formatIndex(index)
}

func projPCRRef(bank uint16, index int) string {
	return fmt.Sprintf("P%d-%d", bank, index)
}

func projIsNVAddress(v uint32) bool {
	return v>>24 == 0x01
}
