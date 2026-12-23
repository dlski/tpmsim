package refsim

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"math/big"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// asymRawSend sends a command that go-tpm has no typed request for and returns
// its full TPM_RC and successful response body.
func asymRawSend(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, handles []tpm2.TPMHandle, params []byte) (tpm2.TPMRC, []byte) {
	t.Helper()
	rc, body := sendCommand(t, tr, cc, handles, nil, params)
	return tpm2.TPMRC(rc), body
}

func asymRSATemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
			UserWithAuth: true, NoDA: true, Decrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			KeyBits: 2048,
			Scheme:  tpm2.TPMTRSAScheme{Scheme: tpm2.TPMAlgNull},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: make([]byte, 256)}),
	}
}

func asymECCTemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
			UserWithAuth: true, NoDA: true, Decrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
			Scheme: tpm2.TPMTECCScheme{
				Scheme: tpm2.TPMAlgECDH,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDH, &tpm2.TPMSKeySchemeECDH{
					HashAlg: tpm2.TPMAlgSHA256,
				}),
			},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
			Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
		}),
	}
}

func asymOAEP(hashAlg tpm2.TPMAlgID) tpm2.TPMTRSADecrypt {
	return tpm2.TPMTRSADecrypt{
		Scheme:  tpm2.TPMAlgOAEP,
		Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgOAEP, &tpm2.TPMSEncSchemeOAEP{HashAlg: hashAlg}),
	}
}

func asymOAEPHash(t *testing.T, alg tpm2.TPMAlgID) hash.Hash {
	t.Helper()
	switch alg {
	case tpm2.TPMAlgSHA256:
		return sha256.New()
	case tpm2.TPMAlgSHA384:
		return sha512.New384()
	case tpm2.TPMAlgSHA512:
		return sha512.New()
	default:
		t.Fatalf("unsupported OAEP hash 0x%x", uint32(alg))
		return nil
	}
}

func asymPointFromECDH(t *testing.T, pub *ecdh.PublicKey) tpm2.TPMSECCPoint {
	t.Helper()
	raw := pub.Bytes()
	if len(raw) != 65 || raw[0] != 4 {
		t.Fatalf("unexpected P-256 public encoding %x", raw)
	}
	return tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), raw[1:33]...)},
		Y: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), raw[33:65]...)},
	}
}

func asymECDHPublic(t *testing.T, point tpm2.TPMSECCPoint) *ecdh.PublicKey {
	t.Helper()
	if len(point.X.Buffer) != 32 || len(point.Y.Buffer) != 32 {
		t.Fatalf("unexpected P-256 point sizes %d/%d", len(point.X.Buffer), len(point.Y.Buffer))
	}
	raw := make([]byte, 65)
	raw[0] = 4
	copy(raw[1:33], point.X.Buffer)
	copy(raw[33:65], point.Y.Buffer)
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		t.Fatalf("invalid P-256 point: %v", err)
	}
	return pub
}

func asymReadPoint(t *testing.T, b []byte) (tpm2.TPMSECCPoint, []byte) {
	t.Helper()
	if len(b) < 2 {
		t.Fatal("short TPM2B_ECC_POINT")
	}
	n := int(binary.BigEndian.Uint16(b[:2]))
	if n > len(b)-2 {
		t.Fatal("bad TPM2B_ECC_POINT size")
	}
	body, rest := b[2:2+n], b[2+n:]
	if len(body) < 2 {
		t.Fatal("short ECC point X")
	}
	xn := int(binary.BigEndian.Uint16(body[:2]))
	if xn > len(body)-2 {
		t.Fatal("bad ECC point X size")
	}
	x := append([]byte(nil), body[2:2+xn]...)
	body = body[2+xn:]
	if len(body) < 2 {
		t.Fatal("short ECC point Y")
	}
	yn := int(binary.BigEndian.Uint16(body[:2]))
	if yn != len(body)-2 {
		t.Fatal("bad ECC point Y size")
	}
	y := append([]byte(nil), body[2:]...)
	return tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: x},
		Y: tpm2.TPM2BECCParameter{Buffer: y},
	}, rest
}

func asymECDHKeyGen(t *testing.T, tr transport.TPM, handle tpm2.TPMHandle) (shared, ephemeral tpm2.TPMSECCPoint) {
	t.Helper()
	rc, body := asymRawSend(t, tr, tpm2.TPMCCECDHKeyGen, []tpm2.TPMHandle{handle}, nil)
	if rc != 0 {
		t.Fatalf("ECDH_KeyGen rc=0x%x", uint32(rc))
	}
	shared, body = asymReadPoint(t, body)
	ephemeral, body = asymReadPoint(t, body)
	if len(body) != 0 {
		t.Fatal("ECDH_KeyGen response has trailing bytes")
	}
	return shared, ephemeral
}

func TestAsymmetricRSAInterop(t *testing.T) {
	message := []byte("synthetic-rsa-interoperability-message")
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			primary, err := (tpm2.CreatePrimary{
				PrimaryHandle: tpm2.TPMRHOwner,
				InPublic:      tpm2.New2B(asymRSATemplate()),
			}).Execute(tr)
			if err != nil {
				t.Fatalf("CreatePrimary(RSA): %v", err)
			}
			outPub, err := primary.OutPublic.Contents()
			if err != nil {
				t.Fatalf("OutPublic: %v", err)
			}
			key, err := tpm2.Pub(*outPub)
			if err != nil {
				t.Fatalf("tpm2.Pub: %v", err)
			}
			pub, ok := key.(*rsa.PublicKey)
			if !ok {
				t.Fatalf("TPM public key is %T, want *rsa.PublicKey", key)
			}
			auth := tpm2.AuthHandle{Handle: primary.ObjectHandle, Name: primary.Name, Auth: tpm2.PasswordAuth(nil)}

			for _, tc := range []struct {
				name string
				hash tpm2.TPMAlgID
			}{
				{"oaep-sha256", tpm2.TPMAlgSHA256},
				{"oaep-sha384", tpm2.TPMAlgSHA384},
			} {
				t.Run(tc.name, func(t *testing.T) {
					scheme := asymOAEP(tc.hash)
					hostCipher, err := rsa.EncryptOAEP(asymOAEPHash(t, tc.hash), rand.Reader, pub, message, nil)
					if err != nil {
						t.Fatalf("rsa.EncryptOAEP: %v", err)
					}
					dec, err := (tpm2.RSADecrypt{
						KeyHandle:  auth,
						CipherText: tpm2.TPM2BPublicKeyRSA{Buffer: hostCipher},
						InScheme:   scheme,
					}).Execute(tr)
					if err != nil {
						t.Fatalf("TPM RSA_Decrypt(host ciphertext): %v", err)
					}
					if !bytes.Equal(dec.Message.Buffer, message) {
						t.Fatal("TPM RSA_Decrypt plaintext mismatch")
					}

					enc, err := (tpm2.RSAEncrypt{
						KeyHandle: primary.ObjectHandle,
						Message:   tpm2.TPM2BPublicKeyRSA{Buffer: message},
						InScheme:  scheme,
					}).Execute(tr)
					if err != nil {
						t.Fatalf("TPM RSA_Encrypt: %v", err)
					}
					roundTrip, err := (tpm2.RSADecrypt{
						KeyHandle:  auth,
						CipherText: tpm2.TPM2BPublicKeyRSA{Buffer: enc.OutData.Buffer},
						InScheme:   scheme,
					}).Execute(tr)
					if err != nil {
						t.Fatalf("TPM RSA_Decrypt(TPM ciphertext): %v", err)
					}
					if !bytes.Equal(roundTrip.Message.Buffer, message) {
						t.Fatal("RSA_Encrypt/RSA_Decrypt round-trip plaintext mismatch")
					}
				})
			}

			// RSA_Encrypt on a host public key must produce standard OAEP ciphertext.
			hostPriv, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatalf("rsa.GenerateKey: %v", err)
			}
			hostTemplate := asymRSATemplate()
			hostTemplate.ObjectAttributes = tpm2.TPMAObject{UserWithAuth: true, NoDA: true, Decrypt: true}
			hostTemplate.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{
				Buffer: hostPriv.PublicKey.N.Bytes(),
			})
			external, err := (tpm2.LoadExternal{
				Hierarchy: tpm2.TPMRHOwner,
				InPublic:  tpm2.New2B(hostTemplate),
			}).Execute(tr)
			if err != nil {
				t.Fatalf("LoadExternal(host RSA): %v", err)
			}
			defer func() {
				if _, err := (tpm2.FlushContext{FlushHandle: external.ObjectHandle}).Execute(tr); err != nil {
					t.Errorf("FlushContext(host RSA): %v", err)
				}
			}()
			enc, err := (tpm2.RSAEncrypt{
				KeyHandle: external.ObjectHandle,
				Message:   tpm2.TPM2BPublicKeyRSA{Buffer: message},
				InScheme:  asymOAEP(tpm2.TPMAlgSHA256),
			}).Execute(tr)
			if err != nil {
				t.Fatalf("TPM RSA_Encrypt(host key): %v", err)
			}
			hostPlain, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, hostPriv, enc.OutData.Buffer, nil)
			if err != nil {
				t.Fatalf("rsa.DecryptOAEP: %v", err)
			}
			if !bytes.Equal(hostPlain, message) {
				t.Fatal("host RSA_Decrypt plaintext mismatch")
			}

			// A zero ciphertext is the right size but not a valid OAEP block.
			bad := make([]byte, pub.Size())
			_, err = (tpm2.RSADecrypt{
				KeyHandle:  auth,
				CipherText: tpm2.TPM2BPublicKeyRSA{Buffer: bad},
				InScheme:   asymOAEP(tpm2.TPMAlgSHA256),
			}).Execute(tr)
			const wantBadCiphertext = uint32(tpm2.TPMRCValue)
			if got := protectedPolicyLockoutRC(err); got != wantBadCiphertext {
				t.Fatalf("RSA_Decrypt(zero ciphertext): rc=0x%03x, want 0x%03x (%v)", got, wantBadCiphertext, err)
			}
		})
	}
}

func TestAsymmetricECDHInterop(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			primary, err := (tpm2.CreatePrimary{
				PrimaryHandle: tpm2.TPMRHOwner,
				InPublic:      tpm2.New2B(asymECCTemplate()),
			}).Execute(tr)
			if err != nil {
				t.Fatalf("CreatePrimary(ECC): %v", err)
			}
			outPub, err := primary.OutPublic.Contents()
			if err != nil {
				t.Fatalf("OutPublic: %v", err)
			}
			parms, err := outPub.Parameters.ECCDetail()
			if err != nil {
				t.Fatalf("ECCDetail: %v", err)
			}
			tpmPoint, err := outPub.Unique.ECC()
			if err != nil {
				t.Fatalf("Unique.ECC: %v", err)
			}
			tpmPub, err := tpm2.ECDHPub(parms, tpmPoint)
			if err != nil {
				t.Fatalf("ECDHPub: %v", err)
			}
			auth := tpm2.AuthHandle{Handle: primary.ObjectHandle, Name: primary.Name, Auth: tpm2.PasswordAuth(nil)}

			// ECDH_ZGen must agree with host ECDH on a host ephemeral key.
			hostPriv, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("ecdh.GenerateKey: %v", err)
			}
			hostPoint := asymPointFromECDH(t, hostPriv.PublicKey())
			wantZ, err := hostPriv.ECDH(tpmPub)
			if err != nil {
				t.Fatalf("host ECDH: %v", err)
			}
			zrsp, err := (tpm2.ECDHZGen{KeyHandle: auth, InPoint: tpm2.New2B(hostPoint)}).Execute(tr)
			if err != nil {
				t.Fatalf("ECDH_ZGen(host ephemeral): %v", err)
			}
			outPoint, err := zrsp.OutPoint.Contents()
			if err != nil {
				t.Fatalf("OutPoint: %v", err)
			}
			if !bytes.Equal(outPoint.X.Buffer, wantZ) {
				t.Fatal("ECDH_ZGen shared secret mismatch with host ECDH")
			}
			asymECDHPublic(t, *outPoint)

			// ECDH_KeyGen on the TPM key must agree with ECDH_ZGen on its
			// ephemeral point.
			kgZ, ephemeral := asymECDHKeyGen(t, tr, primary.ObjectHandle)
			asymECDHPublic(t, kgZ)
			zrsp2, err := (tpm2.ECDHZGen{KeyHandle: auth, InPoint: tpm2.New2B(ephemeral)}).Execute(tr)
			if err != nil {
				t.Fatalf("ECDH_ZGen(TPM ephemeral): %v", err)
			}
			outPoint2, err := zrsp2.OutPoint.Contents()
			if err != nil {
				t.Fatalf("OutPoint: %v", err)
			}
			if !bytes.Equal(kgZ.X.Buffer, outPoint2.X.Buffer) || !bytes.Equal(kgZ.Y.Buffer, outPoint2.Y.Buffer) {
				t.Fatal("ECDH_KeyGen and ECDH_ZGen shared points differ")
			}

			// ECDH_KeyGen on a host public-only key must match host ECDH with
			// the returned ephemeral point.
			extPriv, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("ecdh.GenerateKey: %v", err)
			}
			extTemplate := asymECCTemplate()
			extTemplate.ObjectAttributes = tpm2.TPMAObject{UserWithAuth: true, NoDA: true, Decrypt: true}
			extPoint := asymPointFromECDH(t, extPriv.PublicKey())
			extTemplate.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &extPoint)
			external, err := (tpm2.LoadExternal{
				Hierarchy: tpm2.TPMRHOwner,
				InPublic:  tpm2.New2B(extTemplate),
			}).Execute(tr)
			if err != nil {
				t.Fatalf("LoadExternal(host ECC): %v", err)
			}
			defer func() {
				if _, err := (tpm2.FlushContext{FlushHandle: external.ObjectHandle}).Execute(tr); err != nil {
					t.Errorf("FlushContext(host ECC): %v", err)
				}
			}()
			extZ, extEphemeral := asymECDHKeyGen(t, tr, external.ObjectHandle)
			extEphemeralPub := asymECDHPublic(t, extEphemeral)
			wantExtZ, err := extPriv.ECDH(extEphemeralPub)
			if err != nil {
				t.Fatalf("host ECDH(ephemeral): %v", err)
			}
			if !bytes.Equal(extZ.X.Buffer, wantExtZ) {
				t.Fatal("ECDH_KeyGen shared secret mismatch with host ECDH")
			}
			asymECDHPublic(t, extZ)

			// The zero point is not on P-256.
			offCurve := tpm2.TPMSECCPoint{
				X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
				Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
			}
			_, err = (tpm2.ECDHZGen{KeyHandle: auth, InPoint: tpm2.New2B(offCurve)}).Execute(tr)
			const wantOffCurve = uint32(tpm2.TPMRCECCPoint) | 0x40 | (1 << 8)
			if got := protectedPolicyLockoutRC(err); got != wantOffCurve {
				t.Fatalf("ECDH_ZGen(off-curve): rc=0x%03x, want 0x%03x (%v)", got, wantOffCurve, err)
			}
		})
	}
}

type asymP256Parameters struct {
	curveID tpm2.TPMECCCurve
	keyBits uint16
	kdfAlg  tpm2.TPMAlgID
	kdfHash tpm2.TPMAlgID
	signAlg tpm2.TPMAlgID
	p, a, b []byte
	gx, gy  []byte
	n, h    []byte
}

func asymParseParameters(t *testing.T, body []byte) asymP256Parameters {
	t.Helper()
	off := 0
	u16 := func() uint16 {
		if len(body)-off < 2 {
			t.Fatal("truncated ECC_Parameters response")
		}
		v := binary.BigEndian.Uint16(body[off : off+2])
		off += 2
		return v
	}
	buf := func() []byte {
		n := int(u16())
		if n > len(body)-off {
			t.Fatal("truncated ECC_Parameters buffer")
		}
		v := append([]byte(nil), body[off:off+n]...)
		off += n
		return v
	}
	var out asymP256Parameters
	out.curveID = tpm2.TPMECCCurve(u16())
	out.keyBits = u16()
	out.kdfAlg = tpm2.TPMAlgID(u16())
	out.kdfHash = tpm2.TPMAlgID(u16())
	out.signAlg = tpm2.TPMAlgID(u16())
	out.p = buf()
	out.a = buf()
	out.b = buf()
	out.gx = buf()
	out.gy = buf()
	out.n = buf()
	out.h = buf()
	if off != len(body) {
		t.Fatalf("ECC_Parameters response has %d trailing bytes", len(body)-off)
	}
	return out
}

func asymBigEqual(t *testing.T, name string, got []byte, want *big.Int) {
	t.Helper()
	if new(big.Int).SetBytes(got).Cmp(want) != 0 {
		t.Fatalf("ECC_Parameters %s mismatch: got %x, want %x", name, got, want)
	}
}

func TestAsymmetricECCParameters(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			query := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMECCNistP256))
			rc, body := asymRawSend(t, tr, tpm2.TPMCCECCParameters, nil, query)
			if rc != 0 {
				t.Fatalf("ECC_Parameters(P256): rc=0x%x", uint32(rc))
			}
			got := asymParseParameters(t, body)
			if got.curveID != tpm2.TPMECCNistP256 || got.keyBits != 256 ||
				got.kdfAlg != tpm2.TPMAlgKDF1SP80056A ||
				got.kdfHash != tpm2.TPMAlgSHA256 || got.signAlg != tpm2.TPMAlgNull {
				t.Fatalf("ECC_Parameters(P256) header mismatch: %+v", got)
			}
			want := elliptic.P256().Params()
			wantA := new(big.Int).Sub(want.P, big.NewInt(3))
			asymBigEqual(t, "P", got.p, want.P)
			asymBigEqual(t, "A", got.a, wantA)
			asymBigEqual(t, "B", got.b, want.B)
			asymBigEqual(t, "Gx", got.gx, want.Gx)
			asymBigEqual(t, "Gy", got.gy, want.Gy)
			asymBigEqual(t, "N", got.n, want.N)
			asymBigEqual(t, "H", got.h, big.NewInt(1))

			p224 := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMECCNistP224))
			rc, body = asymRawSend(t, tr, tpm2.TPMCCECCParameters, nil, p224)
			if engine == "platform" {
				if rc != tpm2.TPMRCCurve|0x140 || len(body) != 0 {
					t.Fatalf("P-224: rc=%#x body=%x", rc, body)
				}
			} else if rc != 0 || len(body) < 4 || !bytes.Equal(body[:2], p224) || binary.BigEndian.Uint16(body[2:]) != 224 {
				t.Fatalf("P-224: rc=%#x, unexpected parameter header %x", rc, body)
			}

			// An unassigned curve identifier must be refused at parameter 1.
			unsupported := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMECCCurve(0xffff)))
			rc, body = asymRawSend(t, tr, tpm2.TPMCCECCParameters, nil, unsupported)
			wantRC := tpm2.TPMRC(uint32(tpm2.TPMRCCurve) | 0x40 | (1 << 8))
			if rc != wantRC || len(body) != 0 {
				t.Fatalf("ECC_Parameters(unassigned curve): rc=0x%03x body=%d, want rc=0x%03x with no body", uint32(rc), len(body), uint32(wantRC))
			}
		})
	}
}
