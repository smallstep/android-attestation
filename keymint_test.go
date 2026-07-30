package attestation

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"reflect"
	"testing"
)

func intPtr(v int) *int              { return &v }
func int64Ptr(v int64) *int64        { return &v }
func algoPtr(v Algorithm) *Algorithm { return &v }
func ecCurvePtr(v EcCurve) *EcCurve  { return &v }

func TestAttestationVersion_String(t *testing.T) {
	tests := []struct {
		version AttestationVersion
		want    string
	}{
		{KAKeymasterVersion2, "Keymaster version 2.0"},
		{KAKeymasterVersion3, "Keymaster version 3.0"},
		{KAKeymasterVersion4, "Keymaster version 4.0"},
		{KAKeymasterVersion41, "Keymaster version 4.1"},
		{KAKeyMintVersion1, "KeyMint version 1.0"},
		{KAKeyMintVersion2, "KeyMint version 2.0"},
		{KAKeyMintVersion3, "KeyMint version 3.0"},
		{KAKeyMintVersion4, "KeyMint version 4.0"},
		{KAKeyMintVersion5, "KeyMint version 5.0"},
		{AttestationVersion(999), "unknown attestation version (999)"},
	}
	for _, tt := range tests {
		if got := tt.version.String(); got != tt.want {
			t.Errorf("AttestationVersion(%d).String() = %q, want %q", uint(tt.version), got, tt.want)
		}
	}
}

func TestKeymasterVersion_String(t *testing.T) {
	tests := []struct {
		version KeymasterVersion
		want    string
	}{
		{KeymasterVersion0, "Keymaster version 0"},
		{KeymasterVersion4, "Keymaster version 4"},
		{KeymasterVersion41, "Keymaster version 4.1"},
		{KeyMintVersion1, "KeyMint version 1.0"},
		{KeyMintVersion3, "KeyMint version 3.0"},
		{KeyMintVersion4, "KeyMint version 4.0"},
		{KeyMintVersion5, "KeyMint version 5.0"},
		{KeymasterVersion(999), "unknown keymaster version (999)"},
	}
	for _, tt := range tests {
		if got := tt.version.String(); got != tt.want {
			t.Errorf("KeymasterVersion(%d).String() = %q, want %q", uint(tt.version), got, tt.want)
		}
	}
}

// TestKeyMintRoundTrip verifies that a KeyDescription carrying the fields
// introduced with KeyMint 4.0 and 5.0 survives a Create -> Parse round trip.
func TestKeyMintRoundTrip(t *testing.T) {
	template := &KeyDescription{
		AttestationVersion:       KAKeyMintVersion5,
		AttestationSecurityLevel: StrongBox,
		KeymasterVersion:         KeyMintVersion5,
		KeymasterSecurityLevel:   StrongBox,
		AttestationChallenge:     []byte("challenge"),
		UniqueId:                 []byte("unique"),
		TeeEnforced: AuthorizationList{
			Purpose:                 []KeyPurpose{PurposeSign, PurposeVerify},
			Algorithm:               algoPtr(AlgoEC),
			KeySize:                 intPtr(256),
			BlockMode:               []BlockMode{BlockModeECB, BlockModeGCM},
			Digest:                  []Digest{DigestSHA_2_256},
			MgfDigest:               []Digest{DigestSHA_2_256, DigestSHA_2_512},
			Padding:                 []PaddingMode{PaddingRSA_PSS},
			EcCurve:                 ecCurvePtr(CurveP256),
			MlDsaVariant:            intPtr(65),
			RsaPublicExponent:       int64Ptr(65537),
			RollbackResistance:      true,
			EarlyBootOnly:           true,
			UsageCountLimit:         intPtr(1),
			NoAuthRequired:          true,
			DeviceUniqueAttestation: true,
			OsVersion:               intPtr(160000),
			OsPatchLevel:            intPtr(202601),
			VendorPatchLevel:        intPtr(20260105),
			BootPatchLevel:          intPtr(20260105),
			AttestationIdSecondImei: []byte("356938035643810"),
			ModuleHash:              []byte{0xde, 0xad, 0xbe, 0xef},
			RootOfTrust: &RootOfTrust{
				VerifiedBootKey:   []byte("bootkey"),
				DeviceLocked:      true,
				VerifiedBootState: Verified,
				VerifiedBootHash:  []byte("boothash"),
			},
		},
	}

	der, err := CreateKeyDescription(template)
	if err != nil {
		t.Fatalf("CreateKeyDescription() error = %v", err)
	}

	got, err := ParseExtension(der)
	if err != nil {
		t.Fatalf("ParseExtension() error = %v", err)
	}

	if got.AttestationVersion != KAKeyMintVersion5 {
		t.Errorf("AttestationVersion = %d, want %d", got.AttestationVersion, KAKeyMintVersion5)
	}
	if got.KeymasterVersion != KeyMintVersion5 {
		t.Errorf("KeymasterVersion = %d, want %d", got.KeymasterVersion, KeyMintVersion5)
	}

	te := got.TeeEnforced
	want := template.TeeEnforced

	if !reflect.DeepEqual(te.BlockMode, want.BlockMode) {
		t.Errorf("BlockMode = %v, want %v", te.BlockMode, want.BlockMode)
	}
	if !reflect.DeepEqual(te.MgfDigest, want.MgfDigest) {
		t.Errorf("MgfDigest = %v, want %v", te.MgfDigest, want.MgfDigest)
	}
	if te.MlDsaVariant == nil || *te.MlDsaVariant != 65 {
		t.Errorf("MlDsaVariant = %v, want 65", te.MlDsaVariant)
	}
	if !te.EarlyBootOnly {
		t.Error("EarlyBootOnly = false, want true")
	}
	if te.UsageCountLimit == nil || *te.UsageCountLimit != 1 {
		t.Errorf("UsageCountLimit = %v, want 1", te.UsageCountLimit)
	}
	if !te.DeviceUniqueAttestation {
		t.Error("DeviceUniqueAttestation = false, want true")
	}
	if !bytes.Equal(te.AttestationIdSecondImei, want.AttestationIdSecondImei) {
		t.Errorf("AttestationIdSecondImei = %q, want %q", te.AttestationIdSecondImei, want.AttestationIdSecondImei)
	}
	if !bytes.Equal(te.ModuleHash, want.ModuleHash) {
		t.Errorf("ModuleHash = %x, want %x", te.ModuleHash, want.ModuleHash)
	}

	// Sanity check that pre-existing fields still round trip alongside the new ones.
	if !te.RollbackResistance || !te.NoAuthRequired {
		t.Error("expected RollbackResistance and NoAuthRequired to be true")
	}
	if te.RootOfTrust == nil || !te.RootOfTrust.DeviceLocked {
		t.Error("expected RootOfTrust with DeviceLocked = true")
	}
	if !bytes.Equal(te.RootOfTrust.VerifiedBootHash, want.RootOfTrust.VerifiedBootHash) {
		t.Errorf("VerifiedBootHash = %q, want %q", te.RootOfTrust.VerifiedBootHash, want.RootOfTrust.VerifiedBootHash)
	}
}

// TestKeyMintCreateOptionalOmitted verifies that optional KeyMint fields left
// unset are omitted from the encoding and parse back to their zero values.
func TestKeyMintCreateOptionalOmitted(t *testing.T) {
	template := &KeyDescription{
		AttestationVersion: KAKeyMintVersion4,
		KeymasterVersion:   KeyMintVersion4,
	}

	der, err := CreateKeyDescription(template)
	if err != nil {
		t.Fatalf("CreateKeyDescription() error = %v", err)
	}

	got, err := ParseExtension(der)
	if err != nil {
		t.Fatalf("ParseExtension() error = %v", err)
	}

	te := got.TeeEnforced
	if te.MlDsaVariant != nil {
		t.Errorf("MlDsaVariant = %v, want nil", te.MlDsaVariant)
	}
	if te.UsageCountLimit != nil {
		t.Errorf("UsageCountLimit = %v, want nil", te.UsageCountLimit)
	}
	if te.EarlyBootOnly {
		t.Error("EarlyBootOnly = true, want false")
	}
	if te.DeviceUniqueAttestation {
		t.Error("DeviceUniqueAttestation = true, want false")
	}
	if len(te.BlockMode) != 0 {
		t.Errorf("BlockMode = %v, want empty", te.BlockMode)
	}
	if len(te.MgfDigest) != 0 {
		t.Errorf("MgfDigest = %v, want empty", te.MgfDigest)
	}
	if te.AttestationIdSecondImei != nil {
		t.Errorf("AttestationIdSecondImei = %q, want nil", te.AttestationIdSecondImei)
	}
	if te.ModuleHash != nil {
		t.Errorf("ModuleHash = %x, want nil", te.ModuleHash)
	}
}

func Test_GetKeyExtension(t *testing.T) {
	ext := pkix.Extension{Id: OIDKeyAttestationExtension, Value: []byte{0x01}}
	crt := &x509.Certificate{Extensions: []pkix.Extension{ext}}

	got := GetKeyExtension(crt)
	if got == nil {
		t.Fatal("GetKeyExtension() = nil, want extension")
	}
	if !reflect.DeepEqual(*got, ext) {
		t.Fatalf("GetKeyExtension() = %+v, want %+v", *got, ext)
	}

	missing := &x509.Certificate{Extensions: []pkix.Extension{{Id: []int{1, 2, 3}}}}
	if got := GetKeyExtension(missing); got != nil {
		t.Fatalf("GetKeyExtension() = %+v, want nil", got)
	}
}
