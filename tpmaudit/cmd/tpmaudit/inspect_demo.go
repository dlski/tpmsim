package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"example.org/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	platformPersistentHandle = tpm2.TPMHandle(0x81000001)
	platformCounterIndex     = tpm2.TPMHandle(0x01500001)
)

// platformDemo populates a fresh platform-profile device with persistent,
// policy, context-reservation and NV counter state for inspection.
func platformDemo(device *tpmsim.TPM) error {
	tr := device.Transport()

	if err := persistOwnerParent(tr); err != nil {
		return err
	}
	if err := preparePolicySessions(tr); err != nil {
		return err
	}
	return exerciseCounterLock(tr)
}

// Leave only the persistent installation after flushing its transient source.
func persistOwnerParent(tr transport.TPM) error {
	parent, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}).Execute(tr)
	if err != nil {
		return fmt.Errorf("create owner parent: %w", err)
	}
	if _, err := (tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name},
		PersistentHandle: platformPersistentHandle,
	}).Execute(tr); err != nil {
		return fmt.Errorf("persist owner parent: %w", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: parent.ObjectHandle}).Execute(tr); err != nil {
		return fmt.Errorf("flush owner parent: %w", err)
	}

	return nil
}

// One policy binds Unseal to PCR 7. A second session demonstrates a saved slot.
func preparePolicySessions(tr transport.TPM) error {
	policy, err := platformPolicySession(tr, 0x11)
	if err != nil {
		return fmt.Errorf("start policy session: %w", err)
	}
	pcrValue := sha256.Sum256([]byte("tpmaudit platform demo PCR7"))
	if _, err := (tpm2.PCRExtend{
		PCRHandle: tpm2.TPMHandle(7),
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{
			HashAlg: tpm2.TPMAlgSHA256,
			Digest:  pcrValue[:],
		}}},
	}).Execute(tr); err != nil {
		return fmt.Errorf("extend PCR7: %w", err)
	}
	selection := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
		Hash:      tpm2.TPMAlgSHA256,
		PCRSelect: []byte{0x80, 0x00, 0x00},
	}}}
	if _, err := (tpm2.PolicyPCR{
		PolicySession: policy.SessionHandle,
		Pcrs:          selection,
	}).Execute(tr); err != nil {
		return fmt.Errorf("PolicyPCR: %w", err)
	}
	if _, err := (tpm2.PolicyCommandCode{
		PolicySession: policy.SessionHandle,
		Code:          tpm2.TPMCCUnseal,
	}).Execute(tr); err != nil {
		return fmt.Errorf("PolicyCommandCode: %w", err)
	}

	second, err := platformPolicySession(tr, 0x22)
	if err != nil {
		return fmt.Errorf("start second session: %w", err)
	}
	if _, err := (tpm2.ContextSave{SaveHandle: second.SessionHandle}).Execute(tr); err != nil {
		return fmt.Errorf("save second session: %w", err)
	}

	return nil
}

// Refresh the NV Name when WRITTEN or WRITELOCKED changes. The final
// read checks that the refused increment left the counter at two.
func exerciseCounterLock(tr transport.TPM) error {
	counter := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(platformCounterIndex),
		NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{
			NT:          tpm2.TPMNTCounter,
			OwnerRead:   true,
			OwnerWrite:  true,
			NoDA:        true,
			WriteDefine: true,
		},
		DataSize: 8,
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(counter),
	}).Execute(tr); err != nil {
		return fmt.Errorf("define NV counter: %w", err)
	}
	npub, err := (tpm2.NVReadPublic{NVIndex: platformCounterIndex}).Execute(tr)
	if err != nil {
		return fmt.Errorf("read NV counter public: %w", err)
	}
	named := tpm2.NamedHandle{Handle: platformCounterIndex, Name: npub.NVName}
	for i := 0; i < 2; i++ {
		if _, err := (tpm2.NVIncrement{
			AuthHandle: tpm2.TPMRHOwner,
			NVIndex:    named,
		}).Execute(tr); err != nil {
			return fmt.Errorf("increment NV counter %d: %w", i+1, err)
		}
		npub, err = (tpm2.NVReadPublic{NVIndex: platformCounterIndex}).Execute(tr)
		if err != nil {
			return fmt.Errorf("refresh NV counter public: %w", err)
		}
		named = tpm2.NamedHandle{Handle: platformCounterIndex, Name: npub.NVName}
	}
	if _, err := (tpm2.NVWriteLock{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    named,
	}).Execute(tr); err != nil {
		return fmt.Errorf("write lock NV counter: %w", err)
	}
	npub, err = (tpm2.NVReadPublic{NVIndex: platformCounterIndex}).Execute(tr)
	if err != nil {
		return fmt.Errorf("read locked NV counter public: %w", err)
	}
	named = tpm2.NamedHandle{Handle: platformCounterIndex, Name: npub.NVName}
	if _, err := (tpm2.NVIncrement{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    named,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCNVLocked) {
		return fmt.Errorf("locked NV increment: got %v, want TPM_RC_NV_LOCKED", err)
	}
	read, err := (tpm2.NVRead{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    named,
		Size:       8,
	}).Execute(tr)
	if err != nil {
		return fmt.Errorf("read NV counter: %w", err)
	}
	if len(read.Data.Buffer) != 8 || binary.BigEndian.Uint64(read.Data.Buffer) != 2 {
		return errors.New("NV counter read did not return 2")
	}
	return nil
}

func platformPolicySession(tr transport.TPM, nonce byte) (*tpm2.StartAuthSessionResponse, error) {
	return (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{nonce}, 32)},
		SessionType: tpm2.TPMSEPolicy,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr)
}
