package tpmsim

import (
	"encoding/binary"
	"errors"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

// publicArea retains the selected union while generation fills unique.
// For ML-KEM and ML-DSA, header holds only the common fields. Use bytes for the full TPMT_PUBLIC.
type publicArea struct {
	header *tpm2.TPMTPublic

	kem *mlkem768.Public
	dsa *mldsa65.Public
}

func (s *TPM) readPublic(r *wire.Reader) (publicArea, error) {
	raw := r.TPM2B()
	if r.Err() != nil {
		return publicArea{}, r.Err()
	}
	if !s.profile.families.allowsPublic(raw) {
		return publicArea{}, wire.ParamError(tpm2.TPMRCValue, 2)
	}
	return decodePublic(raw)
}

func decodePublic(raw []byte) (publicArea, error) {
	switch publicType(raw) {
	case mldsa65.Algorithm:
		p, err := mldsa65.Parse(tpm2.BytesAs2B[tpm2.TPMTPublic](raw))
		if err != nil {
			return publicArea{}, publicParameterError(err)
		}
		return dsaPublicArea(&p), nil
	case mlkem768.Algorithm:
		p, err := parseKEM(raw)
		if err != nil {
			return publicArea{}, err
		}
		return kemPublicArea(p), nil
	}
	p, err := wire.DecodePublic(raw)
	if err != nil {
		return publicArea{}, err
	}
	return publicArea{header: p}, nil
}

func (a publicArea) bytes() []byte {
	if a.isDSA() {
		b := a.dsa.TPM2B()
		return b.Bytes()
	}
	if a.isKEM() {
		b := a.kem.TPM2B()
		return b.Bytes()
	}
	return tpm2.Marshal(*a.header)
}

func (a publicArea) external(hierarchy tpm2.TPMHandle) (*object, error) {
	if a.isDSA() {
		return externalDSA(a, hierarchy)
	}
	if a.isKEM() {
		return externalKEM(a.kem, hierarchy)
	}
	return externalObject(a.header, hierarchy)
}

func (a publicArea) isKEM() bool { return a.header.Type == mlkem768.Algorithm }

func (a publicArea) isDSA() bool { return a.header.Type == mldsa65.Algorithm }

func publicType(raw []byte) tpm2.TPMAlgID {
	if len(raw) < 2 {
		return 0
	}
	return tpm2.TPMAlgID(binary.BigEndian.Uint16(raw))
}

func (f keyFamilies) allowsPublic(raw []byte) bool {
	switch publicType(raw) {
	case mlkem768.Algorithm:
		return f.mlkem
	case mldsa65.Algorithm:
		return f.mldsa
	default:
		return true
	}
}

func dsaPublicArea(p *mldsa65.Public) publicArea {
	return publicArea{
		header: &tpm2.TPMTPublic{
			Type: mldsa65.Algorithm, NameAlg: p.NameAlg, ObjectAttributes: p.ObjectAttributes,
			AuthPolicy: tpm2.TPM2BDigest{Buffer: p.AuthPolicy},
		},
		dsa: p,
	}
}

func publicParameterError(err error) error {
	var rc tpm2.TPMRC
	if !errors.As(err, &rc) {
		rc = tpm2.TPMRCValue
	}
	return wire.ParamError(rc, 2)
}

func kemPublicArea(p *mlkem768.Public) publicArea {
	return publicArea{
		header: &tpm2.TPMTPublic{
			Type: mlkem768.Algorithm, NameAlg: p.NameAlg, ObjectAttributes: p.ObjectAttributes,
			AuthPolicy: tpm2.TPM2BDigest{Buffer: p.AuthPolicy},
		},
		kem: p,
	}
}
