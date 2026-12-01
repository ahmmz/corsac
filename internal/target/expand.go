package target

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const DefaultMaxEnumeratedHosts = 1_000_000

var (
	ErrLimitExceeded = errors.New("target expansion limit exceeded")
	hostRangePattern = regexp.MustCompile(`\[(\d+)-(\d+)\]`)
	ipv4RangePattern = regexp.MustCompile(`^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d+)-(\d+)$`)
)

// WalkEndpoints streams targets in port-major order without retaining every
// expanded host in memory.
func WalkEndpoints(
	ctx context.Context,
	include, exclude []string,
	ports []int,
	scopeID string,
	maxHosts int,
	yield func(Endpoint) error,
) (int, error) {
	if ctx == nil {
		return 0, errors.New("target expansion context is nil")
	}
	if yield == nil {
		return 0, errors.New("target yield function is nil")
	}
	if len(ports) == 0 {
		return 0, errors.New("at least one target port is required")
	}

	scopeID = NormalizeScopeID(scopeID)
	uniquePorts := make([]int, 0, len(ports))
	seenPorts := make(map[int]struct{}, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return 0, fmt.Errorf("target port must be between 1 and 65535: %d", port)
		}
		if _, duplicate := seenPorts[port]; duplicate {
			continue
		}
		seenPorts[port] = struct{}{}
		uniquePorts = append(uniquePorts, port)
	}

	emitted := 0
	for _, port := range uniquePorts {
		_, err := WalkHosts(ctx, include, exclude, maxHosts, func(address string) error {
			endpoint, err := New(address, port, scopeID)
			if err != nil {
				return err
			}
			if err := yield(endpoint); err != nil {
				return err
			}
			emitted++
			return nil
		})
		if err != nil {
			return emitted, err
		}
	}
	return emitted, nil
}

func walkCIDRs(ctx context.Context, netblocks []string, max int, yield func(string) error) error {
	if max <= 0 {
		return fmt.Errorf("maximum target count must be positive: %d", max)
	}

	count := 0
	for _, netblock := range netblocks {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !strings.ContainsRune(netblock, '/') {
			count++
			if count > max {
				return fmt.Errorf("%w: maximum is %d", ErrLimitExceeded, max)
			}
			if err := yield(canonicalHost(netblock)); err != nil {
				return err
			}
			continue
		}

		prefix, err := netip.ParsePrefix(netblock)
		if err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", netblock, err)
		}
		prefix = prefix.Masked()
		remaining := max - count
		if prefixCardinalityExceeds(prefix, remaining) {
			return fmt.Errorf("%w while expanding %q: range exceeds remaining maximum of %d", ErrLimitExceeded, netblock, remaining)
		}
		for address := prefix.Addr(); prefix.Contains(address); address = address.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			count++
			if count > max {
				return fmt.Errorf("%w while expanding %q: maximum is %d", ErrLimitExceeded, netblock, max)
			}
			if err := yield(address.String()); err != nil {
				return err
			}
		}
	}
	return nil
}

// prefixCardinalityExceeds compares a CIDR's exact size without enumerating it.
// It uses the configured integer ceiling as a saturation point, so even an
// IPv6 /0 can be rejected in constant time without large integer allocation.
func prefixCardinalityExceeds(prefix netip.Prefix, maximum int) bool {
	if maximum <= 0 {
		return true
	}
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	if hostBits >= strconv.IntSize-1 {
		return true
	}
	return 1<<hostBits > maximum
}

func walkHostPattern(pattern string, yield func(string) error) error {
	if match := ipv4RangePattern.FindStringSubmatch(pattern); match != nil {
		prefix := match[1]
		start, err := strconv.Atoi(match[2])
		if err != nil {
			return fmt.Errorf("invalid IP range start: %s", match[2])
		}
		end, err := strconv.Atoi(match[3])
		if err != nil {
			return fmt.Errorf("invalid IP range end: %s", match[3])
		}
		if start > end {
			return fmt.Errorf("invalid IP range: start (%d) > end (%d)", start, end)
		}
		if start > 255 || end > 255 {
			return fmt.Errorf("invalid IP range: octets must be 0-255")
		}

		for i := start; i <= end; i++ {
			host := fmt.Sprintf("%s%d", prefix, i)
			if _, err := netip.ParseAddr(host); err != nil {
				return fmt.Errorf("invalid IPv4 range %q: %w", pattern, err)
			}
			if err := yield(host); err != nil {
				return err
			}
		}
		return nil
	}

	match := hostRangePattern.FindStringSubmatch(pattern)
	if match == nil {
		return yield(pattern)
	}

	start, err := strconv.Atoi(match[1])
	if err != nil {
		return fmt.Errorf("invalid range start: %s", match[1])
	}
	end, err := strconv.Atoi(match[2])
	if err != nil {
		return fmt.Errorf("invalid range end: %s", match[2])
	}
	if start > end {
		return fmt.Errorf("invalid range: start (%d) > end (%d)", start, end)
	}

	padWidth := len(match[1])
	location := hostRangePattern.FindStringIndex(pattern)
	for i := start; i <= end; i++ {
		var number string
		if padWidth > 1 && match[1][0] == '0' {
			number = fmt.Sprintf("%0*d", padWidth, i)
		} else {
			number = strconv.Itoa(i)
		}
		expanded := pattern[:location[0]] + number + pattern[location[1]:]
		if err := walkHostPattern(expanded, yield); err != nil {
			return err
		}
	}
	return nil
}

// hostPatternCardinalityExceeds computes the number of syntactic range
// expansions with saturation at maximum. CIDR sizes are handled separately by
// prefixCardinalityExceeds after each pattern expansion.
func hostPatternCardinalityExceeds(pattern string, maximum int) (bool, error) {
	if maximum <= 0 {
		return true, nil
	}
	if match := ipv4RangePattern.FindStringSubmatch(pattern); match != nil {
		start, err := strconv.Atoi(match[2])
		if err != nil {
			return false, fmt.Errorf("invalid IP range start: %s", match[2])
		}
		end, err := strconv.Atoi(match[3])
		if err != nil {
			return false, fmt.Errorf("invalid IP range end: %s", match[3])
		}
		if start > end {
			return false, fmt.Errorf("invalid IP range: start (%d) > end (%d)", start, end)
		}
		if start > 255 || end > 255 {
			return false, errors.New("invalid IP range: octets must be 0-255")
		}
		return end-start+1 > maximum, nil
	}

	count := 1
	for _, match := range hostRangePattern.FindAllStringSubmatch(pattern, -1) {
		start, err := strconv.Atoi(match[1])
		if err != nil {
			return false, fmt.Errorf("invalid range start: %s", match[1])
		}
		end, err := strconv.Atoi(match[2])
		if err != nil {
			return false, fmt.Errorf("invalid range end: %s", match[2])
		}
		if start > end {
			return false, fmt.Errorf("invalid range: start (%d) > end (%d)", start, end)
		}
		allowedRangeSize := maximum / count
		if end-start >= allowedRangeSize {
			return true, nil
		}
		rangeSize := end - start + 1
		count *= rangeSize
	}
	return count > maximum, nil
}

// SelectKnownHosts streams the requested expansion and retains only addresses
// already present in knownHosts. Memory use is therefore bounded by the
// database-backed candidate set rather than by the size of the input ranges.
func SelectKnownHosts(ctx context.Context, include, exclude []string, max int, knownHosts []string) (map[string]bool, error) {
	known := make(map[string]struct{}, len(knownHosts))
	for _, host := range knownHosts {
		known[AddressLookupKey(host)] = struct{}{}
	}
	selected := make(map[string]bool, len(known))
	_, err := WalkHosts(ctx, include, exclude, max, func(host string) error {
		key := AddressLookupKey(host)
		if _, exists := known[key]; exists {
			selected[key] = true
		}
		return nil
	})
	return selected, err
}

// WalkHosts expands target patterns incrementally, deduplicates them, applies
// exact and CIDR exclusions, and stops before more than max unique targets can
// be emitted.
func WalkHosts(ctx context.Context, include, exclude []string, max int, yield func(string) error) (int, error) {
	if ctx == nil {
		return 0, errors.New("target expansion context is nil")
	}
	if max <= 0 {
		return 0, fmt.Errorf("maximum target count must be positive: %d", max)
	}
	if yield == nil {
		return 0, errors.New("target yield function is nil")
	}

	exactExclusions := make(map[string]struct{})
	prefixExclusions := make([]netip.Prefix, 0)
	exclusionCandidates := 0
	for _, pattern := range exclude {
		if exceeds, err := hostPatternCardinalityExceeds(pattern, max-exclusionCandidates); err != nil {
			return 0, err
		} else if exceeds {
			return 0, fmt.Errorf("%w while expanding exclusions: maximum is %d", ErrLimitExceeded, max)
		}
		err := walkHostPattern(pattern, func(candidate string) error {
			exclusionCandidates++
			if exclusionCandidates > max {
				return fmt.Errorf("%w while expanding exclusions: maximum is %d", ErrLimitExceeded, max)
			}
			if strings.ContainsRune(candidate, '/') {
				prefix, err := netip.ParsePrefix(candidate)
				if err != nil {
					return fmt.Errorf("invalid exclusion CIDR %q: %w", candidate, err)
				}
				prefixExclusions = append(prefixExclusions, prefix.Masked())
				return nil
			}
			if err := validateTargetAddress(canonicalHost(candidate)); err != nil {
				return err
			}
			exactExclusions[AddressLookupKey(candidate)] = struct{}{}
			return nil
		})
		if err != nil {
			return 0, err
		}
	}

	seen := make(map[string]struct{})
	emitted := 0
	candidates := 0
	candidateLimit := max
	if max <= int(^uint(0)>>1)/16 {
		candidateLimit = max * 16
	}
	for _, pattern := range include {
		remainingCandidates := candidateLimit - candidates
		if exceeds, err := hostPatternCardinalityExceeds(pattern, remainingCandidates); err != nil {
			return emitted, err
		} else if exceeds {
			return emitted, fmt.Errorf("%w: expansion work exceeded the %d-candidate safety bound", ErrLimitExceeded, candidateLimit)
		}
		err := walkHostPattern(pattern, func(expanded string) error {
			remaining := candidateLimit - candidates
			if remaining <= 0 {
				return fmt.Errorf("%w: expansion work exceeded the %d-candidate safety bound", ErrLimitExceeded, candidateLimit)
			}
			return walkCIDRs(ctx, []string{expanded}, remaining, func(host string) error {
				candidates++
				if err := validateTargetAddress(host); err != nil {
					return err
				}
				key := AddressLookupKey(host)
				if _, duplicate := seen[key]; duplicate {
					return nil
				}
				seen[key] = struct{}{}
				if hostExcluded(host, key, exactExclusions, prefixExclusions) {
					return nil
				}
				if emitted >= max {
					return fmt.Errorf("%w: maximum is %d", ErrLimitExceeded, max)
				}
				if err := yield(host); err != nil {
					return err
				}
				emitted++
				return nil
			})
		})
		if err != nil {
			return emitted, err
		}
	}
	return emitted, nil
}

func hostExcluded(host, key string, exact map[string]struct{}, prefixes []netip.Prefix) bool {
	if _, found := exact[key]; found {
		return true
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
