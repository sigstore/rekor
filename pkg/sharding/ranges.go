//
// Copyright 2021 The Sigstore Authors.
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

package sharding

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/google/trillian/types"
	"github.com/sigstore/rekor/pkg/log"
	"github.com/sigstore/rekor/pkg/signer"
	"github.com/sigstore/rekor/pkg/trillianclient"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/options"
	"sigs.k8s.io/yaml"
)

// Active and inactive shards
type LogRanges struct {
	// inactive shards are listed from oldest to newest
	inactive Ranges
	active   LogRange
}

type Ranges []LogRange

// LogRange represents a log or tree shard
type LogRange struct {
	TreeID        int64                      `json:"treeID" yaml:"treeID"`
	TreeLength    int64                      `json:"treeLength" yaml:"treeLength"`       // unused for active tree
	SigningConfig signer.SigningConfig       `json:"signingConfig" yaml:"signingConfig"` // if unset, assume same as active tree
	GRPCConfig    *trillianclient.GRPCConfig `json:"grpcEndpoint" yaml:"grpcEndpoint"`   // if unset, assume same as active tree
	Signer        signature.Signer           `json:"-" yaml:"-"`
	PemPubKey     string                     `json:"-" yaml:"-"` // PEM-encoded PKIX public key
	LogID         string                     `json:"-" yaml:"-"` // Hex-encoded SHA256 digest of PKIX-encoded public key
}

type initializedSigner struct {
	signer    signature.Signer
	pemPubKey string
	logID     string
}

func (l LogRange) String() string {
	return fmt.Sprintf("{ TreeID: %v, TreeLength: %v, SigningScheme: %v, PemPubKey: %v, LogID: %v }", l.TreeID, l.TreeLength, l.SigningConfig.SigningSchemeOrKeyPath, l.PemPubKey, l.LogID)
}

// NewLogRanges initializes the active and any inactive log shards from a config file.
func NewLogRanges(ctx context.Context, inactiveShardsPath string, activeTreeID int64, signingConfig signer.SigningConfig) (*LogRanges, error) {
	if activeTreeID <= 0 {
		return nil, errors.New("positive, non-zero active tree ID required; please set the active tree ID via the `--trillian_log_server.tlog_id` flag")
	}

	var ranges Ranges
	if inactiveShardsPath != "" {
		// Load and validate inactive shard configurations before initializing any signers.
		var err error
		ranges, err = logRangesFromPath(inactiveShardsPath)
		if err != nil {
			return nil, fmt.Errorf("log ranges from path: %w", err)
		}

		seenTreeIDs := map[int64]struct{}{
			activeTreeID: {},
		}
		for _, r := range ranges {
			if r.TreeID <= 0 {
				return nil, fmt.Errorf("inactive shard tree ID must be positive, got %d", r.TreeID)
			}
			if r.TreeID == activeTreeID {
				return nil, fmt.Errorf("inactive shard tree ID %d duplicates active tree ID", r.TreeID)
			}
			if _, exists := seenTreeIDs[r.TreeID]; exists {
				return nil, fmt.Errorf("duplicate inactive shard tree ID %d", r.TreeID)
			}
			seenTreeIDs[r.TreeID] = struct{}{}
			if !r.SigningConfig.IsUnset() {
				if err := r.SigningConfig.Validate(); err != nil {
					return nil, fmt.Errorf("invalid signing config for tree id %d: %w", r.TreeID, err)
				}
			}
		}
	}

	// Initialize active shard
	activeLog, err := initializeRange(ctx, LogRange{TreeID: activeTreeID, SigningConfig: signingConfig})
	if err != nil {
		return nil, fmt.Errorf("creating range for active tree %d: %w", activeTreeID, err)
	}

	if inactiveShardsPath == "" {
		log.Logger.Info("No config file specified, no inactive shards")
		return &LogRanges{active: activeLog}, nil
	}

	signerCache := make(map[signer.SigningConfig]initializedSigner)
	if activeLog.SigningConfig.SigningSchemeOrKeyPath != signer.MemoryScheme {
		signerCache[signerCacheKey(activeLog.SigningConfig)] = initializedSigner{
			signer:    activeLog.Signer,
			pemPubKey: activeLog.PemPubKey,
			logID:     activeLog.LogID,
		}
	}

	for i, r := range ranges {
		// If no signing config is provided, reuse the active tree signer directly.
		if r.SigningConfig.IsUnset() {
			r.SigningConfig = activeLog.SigningConfig
			r.Signer = activeLog.Signer
			r.PemPubKey = activeLog.PemPubKey
			r.LogID = activeLog.LogID
			ranges[i] = r
			continue
		}

		r.SigningConfig = r.SigningConfig.InheritGCPKMSDefaults(signingConfig)

		if r.SigningConfig.SigningSchemeOrKeyPath != signer.MemoryScheme {
			if cached, ok := signerCache[signerCacheKey(r.SigningConfig)]; ok {
				r.Signer = cached.signer
				r.PemPubKey = cached.pemPubKey
				r.LogID = cached.logID
				ranges[i] = r
				continue
			}
		}

		initialized, err := initializeRange(ctx, r)
		if err != nil {
			return nil, fmt.Errorf("updating range for tree id %d: %w", r.TreeID, err)
		}
		if initialized.SigningConfig.SigningSchemeOrKeyPath != signer.MemoryScheme {
			signerCache[signerCacheKey(initialized.SigningConfig)] = initializedSigner{
				signer:    initialized.Signer,
				pemPubKey: initialized.PemPubKey,
				logID:     initialized.LogID,
			}
		}
		ranges[i] = initialized
	}

	return &LogRanges{
		inactive: ranges,
		active:   activeLog,
	}, nil
}

// signerCacheKey normalizes a SigningConfig to only the fields that affect
// signer construction for its scheme, so unrelated global CLI flags do not
// prevent reusing an identical signer across shards.
func signerCacheKey(sc signer.SigningConfig) signer.SigningConfig {
	switch {
	case sc.IsGCPKMS():
		return signer.SigningConfig{
			SigningSchemeOrKeyPath: sc.SigningSchemeOrKeyPath,
			GCPKMSRetries:          sc.GCPKMSRetries,
			GCPKMSTimeout:          sc.GCPKMSTimeout,
		}
	case sc.SigningSchemeOrKeyPath == signer.TinkScheme:
		return signer.SigningConfig{
			SigningSchemeOrKeyPath: sc.SigningSchemeOrKeyPath,
			TinkKEKURI:             sc.TinkKEKURI,
			TinkKeysetPath:         sc.TinkKeysetPath,
		}
	case sc.IsKMS():
		return signer.SigningConfig{
			SigningSchemeOrKeyPath: sc.SigningSchemeOrKeyPath,
		}
	default:
		return signer.SigningConfig{
			SigningSchemeOrKeyPath: sc.SigningSchemeOrKeyPath,
			FileSignerPassword:     sc.FileSignerPassword,
		}
	}
}

// CompleteInitialization populates the tree length for all inactive shards.
func (l *LogRanges) CompleteInitialization(ctx context.Context, tcm *trillianclient.ClientManager) (map[int64]types.LogRootV1, error) {
	sthMap := make(map[int64]types.LogRootV1)
	for i, r := range l.inactive {
		logClient, err := tcm.GetClient(r.TreeID)
		if err != nil {
			return nil, fmt.Errorf("getting log client for tree %d: %w", r.TreeID, err)
		}
		resp := logClient.GetLatest(ctx)
		if resp.Err != nil {
			return nil, fmt.Errorf("getting signed log root for tree %d: %w", r.TreeID, resp.Err)
		}
		var root types.LogRootV1
		if err := root.UnmarshalBinary(resp.GetLatestResult.SignedLogRoot.LogRoot); err != nil {
			return nil, err
		}
		l.inactive[i].TreeLength = int64(root.TreeSize) //nolint:gosec
		sthMap[r.TreeID] = root
	}
	return sthMap, nil
}

// logRangesFromPath unmarshals a shard config
func logRangesFromPath(path string) (Ranges, error) {
	var ranges Ranges
	contents, err := os.ReadFile(path)
	if err != nil {
		return Ranges{}, err
	}
	if string(contents) == "" {
		log.Logger.Info("Sharding config file contents empty, skipping init of logRange map")
		return Ranges{}, nil
	}
	if err := yaml.Unmarshal(contents, &ranges); err != nil {
		// Try to use JSON
		if jerr := json.Unmarshal(contents, &ranges); jerr == nil {
			return ranges, nil
		}
		return Ranges{}, err
	}
	return ranges, nil
}

// initializeRange fills in any missing information about the range that can be derived without a client.
func initializeRange(ctx context.Context, r LogRange) (LogRange, error) {
	if r.SigningConfig.IsUnset() {
		return LogRange{}, fmt.Errorf("signing config not set, unable to initialize shard signer")
	}
	if err := r.SigningConfig.Validate(); err != nil {
		return LogRange{}, fmt.Errorf("invalid signing config: %w", err)
	}

	// Initialize shard signer
	s, err := signer.New(ctx, r.SigningConfig.SigningSchemeOrKeyPath, r.SigningConfig.FileSignerPassword,
		r.SigningConfig.TinkKEKURI, r.SigningConfig.TinkKeysetPath, r.SigningConfig.GCPKMSRetries, r.SigningConfig.GCPKMSTimeout)
	if err != nil {
		return LogRange{}, err
	}
	r.Signer = s

	// Initialize public key
	pubKey, err := s.PublicKey(options.WithContext(ctx))
	if err != nil {
		return LogRange{}, err
	}
	pemPubKey, err := cryptoutils.MarshalPublicKeyToPEM(pubKey)
	if err != nil {
		return LogRange{}, err
	}
	r.PemPubKey = string(pemPubKey)

	// Initialize log ID from public key
	b, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return LogRange{}, err
	}
	pubkeyHashBytes := sha256.Sum256(b)
	r.LogID = hex.EncodeToString(pubkeyHashBytes[:])

	return r, nil
}

func (l *LogRanges) ResolveVirtualIndex(index int) (int64, int64) {
	indexLeft := index
	for _, l := range l.inactive {
		if indexLeft < int(l.TreeLength) {
			return l.TreeID, int64(indexLeft)
		}
		indexLeft -= int(l.TreeLength)
	}

	// If index not found in inactive trees, return the active tree
	return l.active.TreeID, int64(indexLeft)
}

func (l *LogRanges) NoInactive() bool {
	return len(l.inactive) == 0
}

// AllShards returns all shards, starting with the active shard and then the inactive shards
func (l *LogRanges) AllShards() []int64 {
	shards := []int64{l.GetActive().TreeID}
	for _, in := range l.GetInactive() {
		shards = append(shards, in.TreeID)
	}
	return shards
}

// TotalInactiveLength returns the total length across all inactive shards;
// we don't know the length of the active shard.
func (l *LogRanges) TotalInactiveLength() int64 {
	var total int64
	for _, r := range l.inactive {
		total += r.TreeLength
	}
	return total
}

// GetLogRangeByTreeID returns the active or inactive
// shard with the given tree ID
func (l *LogRanges) GetLogRangeByTreeID(treeID int64) (LogRange, error) {
	if l.active.TreeID == treeID {
		return l.active, nil
	}
	for _, i := range l.inactive {
		if i.TreeID == treeID {
			return i, nil
		}
	}
	return LogRange{}, fmt.Errorf("no log range found for tree ID %d", treeID)
}

// GetInactive returns all inactive shards
func (l *LogRanges) GetInactive() []LogRange {
	return l.inactive
}

// GetActive returns the cative shard
func (l *LogRanges) GetActive() LogRange {
	return l.active
}

func (l *LogRanges) String() string {
	ranges := []string{}
	for _, r := range l.inactive {
		ranges = append(ranges, fmt.Sprintf("%d=%d", r.TreeID, r.TreeLength))
	}
	ranges = append(ranges, fmt.Sprintf("active=%d", l.active.TreeID))
	return strings.Join(ranges, ",")
}

// PublicKey returns the associated public key for the given Tree ID
// and returns the active public key by default
func (l *LogRanges) PublicKey(treeID string) (string, error) {
	// if no tree ID is specified, assume the active tree
	if treeID == "" {
		return l.active.PemPubKey, nil
	}
	tid, err := strconv.ParseInt(treeID, 10, 64)
	if err != nil {
		return "", err
	}

	if tid == l.GetActive().TreeID {
		return l.active.PemPubKey, nil
	}

	for _, i := range l.inactive {
		if i.TreeID == tid {
			return i.PemPubKey, nil
		}
	}
	return "", fmt.Errorf("%d is not a valid tree ID and doesn't have an associated public key", tid)
}
