package tpmsim

import (
	"encoding/gob"
	"errors"

	"github.com/google/go-tpm/tpm2"
)

// A public-only key has no private image. Keep that distinction inside
// the authenticated transient payload. Persistent images still require
// a complete private object.
type objectContext struct {
	Private    *objectImage
	PublicOnly []byte
}

func saveTransient(o *object) (tpm2.TPMIDHSaved, any, error) {
	if o.sequence != nil {
		img, err := saveSequence(o.sequence, o.Auth)
		return tpm2.TPMIDHSavedSequence, img, err
	}
	marker := tpm2.TPMIDHSavedTransient
	if o.clearOnStart {
		marker = tpm2.TPMIDHSavedTransientClear
	}
	if o.external {
		return marker, objectContext{PublicOnly: o.Area}, nil
	}
	img, err := encodeObject(o)
	return marker, objectContext{Private: &img}, err
}

// loadTransient receives only authenticated data. Build a detached object
// before assigning a new handle, lifetime or trace effect.
func loadTransient(ctx *tpm2.TPMSContext, dec *gob.Decoder) (*object, error) {
	if ctx.SavedHandle == tpm2.TPMIDHSavedSequence {
		return loadSequence(dec)
	}
	var saved objectContext
	if err := dec.Decode(&saved); err != nil {
		return nil, err
	}
	if saved.Private != nil {
		if len(saved.PublicOnly) != 0 || saved.Private.Hierarchy != ctx.Hierarchy {
			return nil, errors.New("tpmsim: inconsistent saved object")
		}
		return decodeObject(*saved.Private)
	}
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](saved.PublicOnly)
	if err != nil {
		return nil, err
	}
	return externalObject(pub, ctx.Hierarchy)
}
