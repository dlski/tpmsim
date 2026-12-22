package tpmsim

import (
	"example.org/tpmsim/internal/wire"

	"io"

	tpmalg "example.org/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// cmdStartAuthSession implements TPM2_StartAuthSession (Part 3 §11.1).
// Decode once, resolve the salt and bind inputs, then allocate one slot.
// Only the handle and nonceTPM are returned to the caller.
func cmdStartAuthSession(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if !s.profile.platform && (c.handles[0] != tpm2.TPMRHNull || c.handles[1] != tpm2.TPMRHNull) {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	nonceCaller := append([]byte(nil), c.p.TPM2B()...)
	encryptedSalt := append([]byte(nil), c.p.TPM2B()...)
	sessType := tpm2.TPMSE(c.p.U8())
	symAlg, keyBits, symMode, err := wire.ParseSymDef(c.p)
	if err != nil {
		return nil, nil, err
	}
	authHash := tpm2.TPMAlgID(c.p.U16())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if c.p.Remaining() != 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCommandSize, "tpmsim: trailing StartAuthSession parameters")
	}

	// Enrollment accepts 16..32 bytes and returns a full
	// hash-width nonce. Platform sessions return the caller's nonce width.
	nonceSize := len(nonceCaller)
	if !s.profile.platform {
		if len(encryptedSalt) != 0 {
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 2)
		}
		if symAlg != tpm2.TPMAlgNull {
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 4)
		}
		if len(nonceCaller) < 16 || len(nonceCaller) > 32 {
			return nil, nil, wire.ParamError(tpm2.TPMRCNonce, 1)
		}
		if tpmalg.DigestSize(authHash) == 0 {
			return nil, nil, wire.ParamError(tpm2.TPMRCHash, 5)
		}
		switch sessType {
		case tpm2.TPMSEPolicy, tpm2.TPMSETrial:
		default:
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
		}
		nonceSize = tpmalg.DigestSize(authHash)
	} else {
		limit := tpmalg.DigestSize(authHash)
		if limit == 0 {
			return nil, nil, wire.ParamError(tpm2.TPMRCHash, 5)
		}
		if nonceSize < 16 || nonceSize > limit {
			return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
		}
		if sessType != tpm2.TPMSEHMAC && sessType != tpm2.TPMSEPolicy && sessType != tpm2.TPMSETrial {
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
		}
	}
	hash, _ := tpmalg.CryptoHash(authHash)
	aesBits, err := sessionCipherBits(symAlg, keyBits, symMode)
	if err != nil {
		return nil, nil, err
	}

	salt, err := s.sessionSalt(c.handles[0], encryptedSalt)
	if err != nil {
		return nil, nil, err
	}

	bound := c.handles[1] != tpm2.TPMRHNull
	var bindName, bindAuth []byte
	if bound {
		ent, ok := s.entity(c.handles[1])
		if !ok || ent == nil {
			return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 2)
		}
		bindName = append([]byte(nil), ent.name...)
		bindAuth = append([]byte(nil), ent.auth...)
	}

	nonceTPM := make([]byte, nonceSize)
	if _, err := io.ReadFull(s.cfg.rand, nonceTPM); err != nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: reading randomness: %v", err)
	}
	sess, err := s.addSession(sessType, authHash, nonceTPM)
	if err != nil {
		return nil, nil, err
	}
	if sessType == tpm2.TPMSEHMAC && bound {
		sess.BindName = bindName
		sess.BindAuth = bindAuth
	}
	if len(salt) != 0 || bound {
		sess.SessionKey = tpm2.KDFa(hash, concat(bindAuth, salt), "ATH", nonceTPM, nonceCaller, hash.Size()*8)
	}
	sess.AESBits = aesBits

	var w wire.Writer
	w.U32(uint32(sess.Handle))
	w.TPM2B(nonceTPM)
	return w.Bytes()[:4], w.Bytes()[4:], nil
}

// sessionCipherBits resolves TPMT_SYM_DEF for parameter protection.
func sessionCipherBits(symAlg tpm2.TPMAlgID, keyBits uint16, symMode tpm2.TPMAlgID) (uint16, error) {
	var aesBits uint16
	switch symAlg {
	case tpm2.TPMAlgNull:
	case tpm2.TPMAlgAES:
		switch keyBits {
		case 128, 192, 256:
			aesBits = keyBits
		default:
			return 0, wire.ParamError(tpm2.TPMRCKeySize, 4)
		}
		if symMode != tpm2.TPMAlgCFB {
			return 0, wire.ParamError(tpm2.TPMRCMode, 4)
		}
	default:
		return 0, wire.ParamError(tpm2.TPMRCSymmetric, 4)
	}

	return aesBits, nil
}

// sessionSalt recovers the SECRET-labeled value using the salt key's
// nameAlg. The session itself may use a different authorization hash.
func (s *TPM) sessionSalt(h tpm2.TPMHandle, encryptedSalt []byte) ([]byte, error) {
	if h == tpm2.TPMRHNull && len(encryptedSalt) == 0 {
		return nil, nil
	}
	if h == tpm2.TPMRHNull || len(encryptedSalt) == 0 {
		return nil, wire.ParamError(tpm2.TPMRCValue, 2)
	}
	key, err := s.objectAt(h, 1)
	if err != nil {
		return nil, err
	}
	if !key.Public.ObjectAttributes.Decrypt {
		return nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	saltHash, ok := tpmalg.CryptoHash(key.Public.NameAlg)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported salt key name algorithm")
	}
	return recoverSecret(key, saltHash, encryptedSalt, "SECRET")
}
