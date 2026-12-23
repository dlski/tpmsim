package tpmsim

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/gob"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// TPMS_CONTEXT has a standard outer shape. The opaque payload uses a
// simulator-local format. Bind every public header field as associated data
// and scope the key to one reset epoch. No context key enters a state image.
func (s *TPM) contextCipher(hierarchy tpm2.TPMHandle) (cipher.AEAD, error) {
	// Restart and resume keep the epoch. Clear rotates owner and endorsement proofs
	// while session contexts (NULL hierarchy) retain their reserved slots.
	var binding wire.Writer
	binding.Raw(s.startup.contexts.epoch[:])
	binding.U32(uint32(hierarchy))
	binding.Raw(s.hierarchyProof(hierarchy))
	key, err := hkdf.Key(sha256.New, s.startup.nullSeed, binding.Bytes(), "tpmsim/context/v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func contextHeader(ctx *tpm2.TPMSContext) []byte {
	var w wire.Writer
	w.U64(ctx.Sequence)
	w.U32(uint32(ctx.SavedHandle))
	w.U32(uint32(ctx.Hierarchy))
	return w.Bytes()
}

// Allow room for the command header on both save and reload.
const maxContextSize = maxCommandSize - 10

func (s *TPM) wrapContext(seq uint64, h, hierarchy tpm2.TPMHandle, payload any) ([]byte, error) {
	if seq == 0 {
		return nil, wire.Errorf(tpm2.TPMRCTooManyContexts, "tpmsim: context sequence exhausted")
	}
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(payload); err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: encoding context: %v", err)
	}
	aead, err := s.contextCipher(hierarchy)
	if err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: context cipher: %v", err)
	}
	ctx := tpm2.TPMSContext{Sequence: seq, SavedHandle: h, Hierarchy: hierarchy}
	ctx.ContextBlob.Buffer = aead.Seal(nil, nil, b.Bytes(), contextHeader(&ctx))
	result := tpm2.Marshal(ctx)
	if len(result) > maxContextSize {
		return nil, wire.Errorf(tpm2.TPMRCSize, "tpmsim: context too large to restore")
	}
	return result, nil
}

func (s *TPM) unwrapContext(ctx *tpm2.TPMSContext) ([]byte, error) {
	aead, err := s.contextCipher(ctx.Hierarchy)
	if err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: context cipher: %v", err)
	}
	plain, err := aead.Open(nil, nil, ctx.ContextBlob.Buffer, contextHeader(ctx))
	if err != nil {
		return nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
	}
	return plain, nil
}
