// Copyright 2025 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package signer

import "testing"

func TestSigningConfig_IsUnset(t *testing.T) {
	tests := []struct {
		name string
		sc   SigningConfig
		want bool
	}{
		{
			name: "empty config",
			sc:   SigningConfig{},
			want: true,
		},
		{
			name: "scheme set",
			sc:   SigningConfig{SigningSchemeOrKeyPath: MemoryScheme},
			want: false,
		},
		{
			name: "file password set",
			sc:   SigningConfig{FileSignerPassword: "secret"},
			want: false,
		},
		{
			name: "tink KEK URI set",
			sc:   SigningConfig{TinkKEKURI: "gcp-kms://key"},
			want: false,
		},
		{
			name: "tink keyset path set",
			sc:   SigningConfig{TinkKeysetPath: "/tmp/keyset.json"},
			want: false,
		},
		{
			name: "gcpkms retries set",
			sc:   SigningConfig{GCPKMSRetries: 3},
			want: false,
		},
		{
			name: "gcpkms timeout set",
			sc:   SigningConfig{GCPKMSTimeout: 5},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.sc.IsUnset(); got != tc.want {
				t.Fatalf("IsUnset() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSigningConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		sc      SigningConfig
		wantErr bool
	}{
		{
			name:    "empty config",
			sc:      SigningConfig{},
			wantErr: true,
		},
		{
			name:    "partial config without scheme",
			sc:      SigningConfig{GCPKMSRetries: 3},
			wantErr: true,
		},
		{
			name:    "tink without KEK or keyset",
			sc:      SigningConfig{SigningSchemeOrKeyPath: TinkScheme},
			wantErr: true,
		},
		{
			name:    "tink without keyset path",
			sc:      SigningConfig{SigningSchemeOrKeyPath: TinkScheme, TinkKEKURI: "gcp-kms://key"},
			wantErr: true,
		},
		{
			name:    "tink without KEK URI",
			sc:      SigningConfig{SigningSchemeOrKeyPath: TinkScheme, TinkKeysetPath: "/tmp/keyset.json"},
			wantErr: true,
		},
		{
			name: "valid tink config",
			sc: SigningConfig{
				SigningSchemeOrKeyPath: TinkScheme,
				TinkKEKURI:             "gcp-kms://key",
				TinkKeysetPath:         "/tmp/keyset.json",
			},
			wantErr: false,
		},
		{
			name:    "valid memory config",
			sc:      SigningConfig{SigningSchemeOrKeyPath: MemoryScheme},
			wantErr: false,
		},
		{
			name:    "valid gcpkms config",
			sc:      SigningConfig{SigningSchemeOrKeyPath: "gcpkms://projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"},
			wantErr: false,
		},
		{
			name:    "valid file config",
			sc:      SigningConfig{SigningSchemeOrKeyPath: "/path/to/key.pem"},
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.sc.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestSigningConfig_InheritGCPKMSDefaults(t *testing.T) {
	defaults := SigningConfig{
		GCPKMSRetries: 3,
		GCPKMSTimeout: 5,
	}

	tests := []struct {
		name string
		sc   SigningConfig
		want SigningConfig
	}{
		{
			name: "gcpkms inherits both defaults when unset",
			sc:   SigningConfig{SigningSchemeOrKeyPath: "gcpkms://projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"},
			want: SigningConfig{
				SigningSchemeOrKeyPath: "gcpkms://projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
				GCPKMSRetries:          3,
				GCPKMSTimeout:          5,
			},
		},
		{
			name: "gcpkms preserves explicit overrides",
			sc: SigningConfig{
				SigningSchemeOrKeyPath: "gcpkms://projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
				GCPKMSRetries:          1,
				GCPKMSTimeout:          10,
			},
			want: SigningConfig{
				SigningSchemeOrKeyPath: "gcpkms://projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
				GCPKMSRetries:          1,
				GCPKMSTimeout:          10,
			},
		},
		{
			name: "gcpkms inherits only unset field",
			sc: SigningConfig{
				SigningSchemeOrKeyPath: "gcpkms://projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
				GCPKMSRetries:          2,
			},
			want: SigningConfig{
				SigningSchemeOrKeyPath: "gcpkms://projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
				GCPKMSRetries:          2,
				GCPKMSTimeout:          5,
			},
		},
		{
			name: "non-gcpkms scheme does not inherit defaults",
			sc:   SigningConfig{SigningSchemeOrKeyPath: "awskms:///arn:aws:kms:us-east-1:123:key/abc"},
			want: SigningConfig{SigningSchemeOrKeyPath: "awskms:///arn:aws:kms:us-east-1:123:key/abc"},
		},
		{
			name: "memory scheme does not inherit defaults",
			sc:   SigningConfig{SigningSchemeOrKeyPath: MemoryScheme},
			want: SigningConfig{SigningSchemeOrKeyPath: MemoryScheme},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.sc.InheritGCPKMSDefaults(defaults); got != tc.want {
				t.Fatalf("InheritGCPKMSDefaults() = %+v, want %+v", got, tc.want)
			}
		})
	}
}
