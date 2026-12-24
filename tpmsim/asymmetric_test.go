package tpmsim

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"

	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"math/big"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func asymOpen(t *testing.T) *TPM {
	t.Helper()
	s, err := NewBuilder().Profile(DefaultProfile().WithPlatformCommands()).
		With(WithSeed([]byte("asymmetric-command-tests"))).Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// asymRawCall sends a sessionless command and preserves the full response code
// and body.
func asymRawCall(t *testing.T, s *TPM, cc tpm2.TPMCC, handles []tpm2.TPMHandle, params []byte) (tpm2.TPMRC, []byte) {
	t.Helper()
	cmd := make([]byte, 10+4*len(handles)+len(params))
	binary.BigEndian.PutUint16(cmd[0:2], uint16(tpm2.TPMSTNoSessions))
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	binary.BigEndian.PutUint32(cmd[6:10], uint32(cc))
	off := 10
	for _, h := range handles {
		binary.BigEndian.PutUint32(cmd[off:off+4], uint32(h))
		off += 4
	}
	copy(cmd[off:], params)
	out, err := s.Transport().Send(cmd)
	if err != nil {
		t.Fatalf("Send(0x%x): %v", uint32(cc), err)
	}
	if len(out) < 10 || int(binary.BigEndian.Uint32(out[2:6])) != len(out) {
		t.Fatalf("malformed response for 0x%x", uint32(cc))
	}
	rc := tpm2.TPMRC(binary.BigEndian.Uint32(out[6:10]))
	if rc != 0 {
		return rc, nil
	}
	return 0, append([]byte(nil), out[10:]...)
}

func asymRSAPrimary(t *testing.T, s *TPM, scheme tpm2.TPMTRSAScheme) *tpm2.CreatePrimaryResponse {
	t.Helper()
	pub := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
			UserWithAuth: true, NoDA: true, Decrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			KeyBits: 2048,
			Scheme:  scheme,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: make([]byte, 256)}),
	}
	rsp, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(pub)}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("CreatePrimary(RSA): %v", err)
	}
	return rsp
}

func asymECCPrimary(t *testing.T, s *TPM) *tpm2.CreatePrimaryResponse {
	t.Helper()
	pub := tpm2.TPMTPublic{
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
	rsp, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(pub)}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("CreatePrimary(ECC): %v", err)
	}
	return rsp
}

func asymRSAParams(t *testing.T, rsp *tpm2.CreatePrimaryResponse) *rsa.PublicKey {
	t.Helper()
	outPub, err := rsp.OutPublic.Contents()
	if err != nil {
		t.Fatalf("OutPublic: %v", err)
	}
	k, err := tpm2.Pub(*outPub)
	if err != nil {
		t.Fatalf("tpm2.Pub: %v", err)
	}
	pub, ok := k.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("not an RSA public key")
	}
	return pub
}

func asymRSADecryptScheme(alg, hash tpm2.TPMAlgID) tpm2.TPMTRSADecrypt {
	if alg == tpm2.TPMAlgRSAES {
		return tpm2.TPMTRSADecrypt{
			Scheme:  alg,
			Details: tpm2.NewTPMUAsymScheme(alg, &tpm2.TPMSEncSchemeRSAES{}),
		}
	}
	return tpm2.TPMTRSADecrypt{
		Scheme:  alg,
		Details: tpm2.NewTPMUAsymScheme(alg, &tpm2.TPMSEncSchemeOAEP{HashAlg: hash}),
	}
}

func asymOAEPHash(alg tpm2.TPMAlgID) (hash.Hash, error) {
	switch alg {
	case tpm2.TPMAlgSHA256:
		return sha256.New(), nil
	case tpm2.TPMAlgSHA384:
		return sha512.New384(), nil
	case tpm2.TPMAlgSHA512:
		return sha512.New(), nil
	default:
		return nil, errors.New("unsupported test hash")
	}
}

func TestRSAEncryptDecryptTypedInterop(t *testing.T) {
	s := asymOpen(t)
	rsp := asymRSAPrimary(t, s, tpm2.TPMTRSAScheme{Scheme: tpm2.TPMAlgNull})
	pub := asymRSAParams(t, rsp)
	priv, ok := s.lookupObject(rsp.ObjectHandle).Priv.(*rsa.PrivateKey)
	if !ok || priv == nil {
		t.Fatal("TPM RSA object has no RSA private key")
	}
	auth := tpm2.AuthHandle{Handle: rsp.ObjectHandle, Name: rsp.Name, Auth: tpm2.PasswordAuth(nil)}
	message := []byte("rsa-interoperability-message")

	for _, tc := range []struct {
		name string
		alg  tpm2.TPMAlgID
		hash tpm2.TPMAlgID
	}{
		{"oaep-sha256", tpm2.TPMAlgOAEP, tpm2.TPMAlgSHA256},
		{"oaep-sha384", tpm2.TPMAlgOAEP, tpm2.TPMAlgSHA384},
	} {
		t.Run(tc.name, func(t *testing.T) {

			h, _ := asymOAEPHash(tc.hash)
			hostCipher, err := rsa.EncryptOAEP(h, crand.Reader, pub, message, nil)
			if err != nil {
				t.Fatalf("host encrypt: %v", err)
			}
			dec, err := (tpm2.RSADecrypt{
				KeyHandle:  auth,
				CipherText: tpm2.TPM2BPublicKeyRSA{Buffer: hostCipher},
				InScheme:   asymRSADecryptScheme(tc.alg, tc.hash),
			}).Execute(s.Transport())
			if err != nil {
				t.Fatalf("TPM RSA_Decrypt: %v", err)
			}
			if !bytes.Equal(dec.Message.Buffer, message) {
				t.Fatal("TPM decrypted plaintext mismatch")
			}

			enc, err := (tpm2.RSAEncrypt{
				KeyHandle: rsp.ObjectHandle,
				Message:   tpm2.TPM2BPublicKeyRSA{Buffer: message},
				InScheme:  asymRSADecryptScheme(tc.alg, tc.hash),
			}).Execute(s.Transport())
			if err != nil {
				t.Fatalf("TPM RSA_Encrypt: %v", err)
			}

			h, _ = asymOAEPHash(tc.hash)
			hostPlain, err := rsa.DecryptOAEP(h, crand.Reader, priv, enc.OutData.Buffer, nil)
			if err != nil {
				t.Fatalf("host decrypt: %v", err)
			}
			if !bytes.Equal(hostPlain, message) {
				t.Fatal("host decrypted plaintext mismatch")
			}
		})
	}

	// A malformed ciphertext must be refused after size checks.
	bad := make([]byte, pub.Size())
	if _, err := (tpm2.RSADecrypt{
		KeyHandle:  auth,
		CipherText: tpm2.TPM2BPublicKeyRSA{Buffer: bad},
		InScheme:   asymRSADecryptScheme(tpm2.TPMAlgOAEP, tpm2.TPMAlgSHA256),
	}).Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("bad ciphertext error = %v, want TPM_RC_VALUE", err)
	}
}

func TestAsymmetricPublicOnlyKeys(t *testing.T) {
	s := asymOpen(t)

	// RSA_Encrypt only needs the public area.
	hostPriv, err := rsa.GenerateKey(crand.Reader, 2048)
	if err != nil {
		t.Fatalf("host RSA key: %v", err)
	}
	rsaPub := &tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			UserWithAuth: true, NoDA: true, Decrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			KeyBits: 2048,
			Scheme:  tpm2.TPMTRSAScheme{Scheme: tpm2.TPMAlgNull},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: hostPriv.PublicKey.N.Bytes()}),
	}
	rsaObj := &object{Public: rsaPub, Area: tpm2.Marshal(*rsaPub)}
	if err := s.prepareObject(rsaObj, nil, 0, tpm2.TPMRHOwner); err != nil {
		t.Fatalf("add public-only RSA object: %v", err)
	}
	s.installTransient(rsaObj.Handle, rsaObj)
	message := []byte("public-only-rsa-message")
	enc, err := (tpm2.RSAEncrypt{
		KeyHandle: rsaObj.Handle,
		Message:   tpm2.TPM2BPublicKeyRSA{Buffer: message},
		InScheme:  asymRSADecryptScheme(tpm2.TPMAlgOAEP, tpm2.TPMAlgSHA256),
	}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("public-only RSA_Encrypt: %v", err)
	}
	plain, err := rsa.DecryptOAEP(sha256.New(), crand.Reader, hostPriv, enc.OutData.Buffer, nil)
	if err != nil || !bytes.Equal(plain, message) {
		t.Fatalf("host decrypt of public-only RSA_Encrypt failed: %v", err)
	}
	rsaAuth := tpm2.AuthHandle{Handle: rsaObj.Handle, Name: tpm2.TPM2BName{Buffer: rsaObj.Name}, Auth: tpm2.PasswordAuth(nil)}
	if _, err := (tpm2.RSADecrypt{
		KeyHandle:  rsaAuth,
		CipherText: tpm2.TPM2BPublicKeyRSA{Buffer: enc.OutData.Buffer},
		InScheme:   asymRSADecryptScheme(tpm2.TPMAlgOAEP, tpm2.TPMAlgSHA256),
	}).Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCKey) {
		t.Fatalf("public-only RSA_Decrypt error = %v, want TPM_RC_KEY", err)
	}

	// ECDH_KeyGen only needs the public point; ECDH_ZGen needs the private scalar.
	hostECDH, err := ecdh.P256().GenerateKey(crand.Reader)
	if err != nil {
		t.Fatalf("host ECDH key: %v", err)
	}
	rawPub := hostECDH.PublicKey().Bytes()
	eccPub := &tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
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
			X: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), rawPub[1:33]...)},
			Y: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), rawPub[33:65]...)},
		}),
	}
	eccObj := &object{Public: eccPub, Area: tpm2.Marshal(*eccPub)}
	if err := s.prepareObject(eccObj, nil, 0, tpm2.TPMRHOwner); err != nil {
		t.Fatalf("add public-only ECC object: %v", err)
	}
	s.installTransient(eccObj.Handle, eccObj)
	rc, body := asymRawCall(t, s, tpm2.TPMCCECDHKeyGen, []tpm2.TPMHandle{eccObj.Handle}, nil)
	if rc != 0 {
		t.Fatalf("public-only ECDH_KeyGen rc=0x%x", uint32(rc))
	}
	zX, zY, rest := asymReadECCPointTest(t, body)
	ephX, ephY, rest := asymReadECCPointTest(t, rest)
	if len(rest) != 0 {
		t.Fatal("ECDH_KeyGen response has trailing bytes")
	}
	if len(zX) != 32 || len(zY) != 32 || len(ephX) != 32 || len(ephY) != 32 {
		t.Fatal("ECDH_KeyGen returned unexpected coordinate sizes")
	}
	point := make([]byte, 65)
	point[0] = 4
	copy(point[1:33], ephX)
	copy(point[33:], ephY)
	ephPub, err := ecdh.P256().NewPublicKey(point)
	if err != nil {
		t.Fatalf("ECDH_KeyGen public point: %v", err)
	}
	hostZ, err := hostECDH.ECDH(ephPub)
	if err != nil {
		t.Fatalf("host ECDH: %v", err)
	}
	if !bytes.Equal(zX, hostZ) {
		t.Fatal("ECDH_KeyGen shared secret mismatch")
	}
	auth := tpm2.AuthHandle{Handle: eccObj.Handle, Name: tpm2.TPM2BName{Buffer: eccObj.Name}, Auth: tpm2.PasswordAuth(nil)}
	inPoint := tpm2.New2B(tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), rawPub[1:33]...)},
		Y: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), rawPub[33:65]...)},
	})
	if _, err := (tpm2.ECDHZGen{KeyHandle: auth, InPoint: inPoint}).Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCKey) {
		t.Fatalf("public-only ECDH_ZGen error = %v, want TPM_RC_KEY", err)
	}
}

func asymReadECCPointTest(t *testing.T, b []byte) (x, y, rest []byte) {
	t.Helper()
	if len(b) < 2 {
		t.Fatal("short TPM2B_ECC_POINT")
	}
	n := int(binary.BigEndian.Uint16(b[:2]))
	if n == 0 || n > len(b)-2 {
		t.Fatal("bad TPM2B_ECC_POINT size")
	}
	body := b[2 : 2+n]
	rest = b[2+n:]
	if len(body) < 2 {
		t.Fatal("short ECC point X")
	}
	xn := int(binary.BigEndian.Uint16(body[:2]))
	if xn > len(body)-2 {
		t.Fatal("bad ECC point X size")
	}
	x = append([]byte(nil), body[2:2+xn]...)
	body = body[2+xn:]
	if len(body) < 2 {
		t.Fatal("short ECC point Y")
	}
	yn := int(binary.BigEndian.Uint16(body[:2]))
	if yn != len(body)-2 {
		t.Fatal("bad ECC point Y size")
	}
	y = append([]byte(nil), body[2:]...)
	return x, y, rest
}

func TestECDHZGenTypedAndKeyGenInterop(t *testing.T) {
	s := asymOpen(t)
	rsp := asymECCPrimary(t, s)
	outPub, err := rsp.OutPublic.Contents()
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
	swPriv, err := ecdh.P256().GenerateKey(crand.Reader)
	if err != nil {
		t.Fatalf("host ECDH key: %v", err)
	}
	rawPub := swPriv.PublicKey().Bytes()
	swPoint := tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), rawPub[1:33]...)},
		Y: tpm2.TPM2BECCParameter{Buffer: append([]byte(nil), rawPub[33:65]...)},
	}
	wantZ, err := swPriv.ECDH(tpmPub)
	if err != nil {
		t.Fatalf("host ECDH: %v", err)
	}
	auth := tpm2.AuthHandle{Handle: rsp.ObjectHandle, Name: rsp.Name, Auth: tpm2.PasswordAuth(nil)}
	zrsp, err := (tpm2.ECDHZGen{KeyHandle: auth, InPoint: tpm2.New2B(swPoint)}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("ECDH_ZGen: %v", err)
	}
	outPoint, err := zrsp.OutPoint.Contents()
	if err != nil {
		t.Fatalf("OutPoint: %v", err)
	}
	if !bytes.Equal(outPoint.X.Buffer, wantZ) {
		t.Fatal("ECDH_ZGen shared secret mismatch")
	}
	if len(outPoint.Y.Buffer) != 32 {
		t.Fatal("ECDH_ZGen did not return the full shared point")
	}
	// The full returned point must be a valid P-256 point.
	sharedRaw := make([]byte, 65)
	sharedRaw[0] = 4
	copy(sharedRaw[1:33], outPoint.X.Buffer)
	copy(sharedRaw[33:], outPoint.Y.Buffer)
	if _, err := ecdh.P256().NewPublicKey(sharedRaw); err != nil {
		t.Fatalf("ECDH_ZGen returned an invalid point: %v", err)
	}

	// ECDH_KeyGen on the TPM key must agree with ECDH_ZGen on its ephemeral point.
	rc, body := asymRawCall(t, s, tpm2.TPMCCECDHKeyGen, []tpm2.TPMHandle{rsp.ObjectHandle}, nil)
	if rc != 0 {
		t.Fatalf("ECDH_KeyGen rc=0x%x", uint32(rc))
	}
	kgZx, kgZy, rest := asymReadECCPointTest(t, body)
	ephX, ephY, rest := asymReadECCPointTest(t, rest)
	if len(rest) != 0 {
		t.Fatal("ECDH_KeyGen response has trailing bytes")
	}
	ephemeralPoint := tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: ephX},
		Y: tpm2.TPM2BECCParameter{Buffer: ephY},
	}
	zrsp2, err := (tpm2.ECDHZGen{KeyHandle: auth, InPoint: tpm2.New2B(ephemeralPoint)}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("ECDH_ZGen(ephemeral): %v", err)
	}
	outPoint2, err := zrsp2.OutPoint.Contents()
	if err != nil {
		t.Fatalf("OutPoint: %v", err)
	}
	if !bytes.Equal(kgZx, outPoint2.X.Buffer) || !bytes.Equal(kgZy, outPoint2.Y.Buffer) {
		t.Fatal("ECDH_KeyGen and ECDH_ZGen shared points differ")
	}
}

func TestAsymmetricRefusals(t *testing.T) {
	s := asymOpen(t)
	rsaRsp := asymRSAPrimary(t, s, tpm2.TPMTRSAScheme{Scheme: tpm2.TPMAlgNull})
	eccRsp := asymECCPrimary(t, s)
	rsaAuth := tpm2.AuthHandle{Handle: rsaRsp.ObjectHandle, Name: rsaRsp.Name, Auth: tpm2.PasswordAuth(nil)}
	eccAuth := tpm2.AuthHandle{Handle: eccRsp.ObjectHandle, Name: eccRsp.Name, Auth: tpm2.PasswordAuth(nil)}
	oaep := asymRSADecryptScheme(tpm2.TPMAlgOAEP, tpm2.TPMAlgSHA256)

	if _, err := (tpm2.RSAEncrypt{
		KeyHandle: eccRsp.ObjectHandle,
		Message:   tpm2.TPM2BPublicKeyRSA{Buffer: []byte("x")},
		InScheme:  oaep,
	}).Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCKey) {
		t.Fatalf("RSA_Encrypt on ECC key error = %v, want TPM_RC_KEY", err)
	}
	if _, err := (tpm2.RSAEncrypt{
		KeyHandle: rsaRsp.ObjectHandle,
		Message:   tpm2.TPM2BPublicKeyRSA{Buffer: []byte("x")},
		InScheme: tpm2.TPMTRSADecrypt{
			Scheme: tpm2.TPMAlgRSASSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSigSchemeRSASSA{
				HashAlg: tpm2.TPMAlgSHA256,
			}),
		},
	}).Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCScheme) {
		t.Fatalf("RSA_Encrypt signing scheme error = %v, want TPM_RC_SCHEME", err)
	}

	// A restricted decryption key is not a general RSA decrypt key.
	restricted := &tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
			UserWithAuth: true, NoDA: true, Restricted: true, Decrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			Symmetric: tpm2.TPMTSymDefObject{
				Algorithm: tpm2.TPMAlgAES,
				KeyBits:   tpm2.NewTPMUSymKeyBits(tpm2.TPMAlgAES, tpm2.TPMKeyBits(128)),
				Mode:      tpm2.NewTPMUSymMode(tpm2.TPMAlgAES, tpm2.TPMAlgCFB),
			},
			KeyBits: 2048,
			Scheme:  tpm2.TPMTRSAScheme{Scheme: tpm2.TPMAlgNull},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: make([]byte, 256)}),
	}
	rrsp, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(*restricted)}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("CreatePrimary(restricted RSA): %v", err)
	}
	rrAuth := tpm2.AuthHandle{Handle: rrsp.ObjectHandle, Name: rrsp.Name, Auth: tpm2.PasswordAuth(nil)}
	if _, err := (tpm2.RSADecrypt{
		KeyHandle:  rrAuth,
		CipherText: tpm2.TPM2BPublicKeyRSA{Buffer: make([]byte, 256)},
		InScheme:   oaep,
	}).Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCAttributes) {
		t.Fatalf("RSA_Decrypt restricted key error = %v, want TPM_RC_ATTRIBUTES", err)
	}

	if _, err := (tpm2.ECDHZGen{
		KeyHandle: rsaAuth,
		InPoint:   tpm2.New2B(tpm2.TPMSECCPoint{}),
	}).Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCKey) {
		t.Fatalf("ECDH_ZGen on RSA key error = %v, want TPM_RC_KEY", err)
	}
	offCurve := tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
		Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
	}
	if _, err := (tpm2.ECDHZGen{
		KeyHandle: eccAuth,
		InPoint:   tpm2.New2B(offCurve),
	}).Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCECCPoint) {
		t.Fatalf("ECDH_ZGen off-curve error = %v, want TPM_RC_ECC_POINT", err)
	}
}

func TestECCParametersRawMatchesCurves(t *testing.T) {
	s := asymOpen(t)
	for _, tc := range []struct {
		id      tpm2.TPMECCCurve
		bits    int
		curve   elliptic.Curve
		kdfHash tpm2.TPMAlgID
	}{
		{tpm2.TPMECCNistP256, 256, elliptic.P256(), tpm2.TPMAlgSHA256},
		{tpm2.TPMECCNistP384, 384, elliptic.P384(), tpm2.TPMAlgSHA384},
		{tpm2.TPMECCNistP521, 521, elliptic.P521(), tpm2.TPMAlgSHA512},
	} {
		t.Run(tc.curve.Params().Name, func(t *testing.T) {
			params := make([]byte, 2)
			binary.BigEndian.PutUint16(params, uint16(tc.id))
			rc, body := asymRawCall(t, s, tpm2.TPMCCECCParameters, nil, params)
			if rc != 0 {
				t.Fatalf("ECC_Parameters rc=0x%x", uint32(rc))
			}
			r := wire.NewReader(body)
			gotID := tpm2.TPMECCCurve(r.U16())
			gotBits := int(r.U16())
			kdfAlg := tpm2.TPMAlgID(r.U16())
			kdfHash := tpm2.TPMAlgID(r.U16())
			signAlg := tpm2.TPMAlgID(r.U16())
			readParam := func() []byte {
				n := int(r.U16())
				return append([]byte(nil), r.Take(n)...)
			}
			p := readParam()
			a := readParam()
			b := readParam()
			gx := readParam()
			gy := readParam()
			n := readParam()
			h := readParam()
			if r.Err() != nil || r.Remaining() != 0 {
				t.Fatal("ECC_Parameters response is truncated or has trailing bytes")
			}
			want := tc.curve.Params()
			if gotID != tc.id || gotBits != tc.bits || kdfAlg != tpm2.TPMAlgKDF1SP80056A ||
				kdfHash != tc.kdfHash || signAlg != tpm2.TPMAlgNull {
				t.Fatal("ECC_Parameters header mismatch")
			}
			wantA := new(big.Int).Sub(want.P, big.NewInt(3))
			bigEqual := func(got []byte, want *big.Int) bool {
				return new(big.Int).SetBytes(got).Cmp(want) == 0
			}
			if !bigEqual(p, want.P) || !bigEqual(a, wantA) ||
				!bigEqual(b, want.B) || !bigEqual(gx, want.Gx) ||
				!bigEqual(gy, want.Gy) || !bigEqual(n, want.N) ||
				!bigEqual(h, big.NewInt(1)) {
				t.Fatal("ECC_Parameters curve values mismatch")
			}
		})
	}
	// Unsupported curves are refused against parameter 1.
	params := make([]byte, 2)
	binary.BigEndian.PutUint16(params, uint16(tpm2.TPMECCNistP224))
	rc, body := asymRawCall(t, s, tpm2.TPMCCECCParameters, nil, params)
	if rc != rcOf(wire.ParamError(tpm2.TPMRCCurve, 1)) || len(body) != 0 {
		t.Fatalf("unsupported curve rc=0x%x body=%d bytes", uint32(rc), len(body))
	}
	// Trailing parameters are rejected.
	rc, _ = asymRawCall(t, s, tpm2.TPMCCECCParameters, nil, append(params, 0))
	if rc == 0 {
		t.Fatal("ECC_Parameters accepted trailing bytes")
	}
}
