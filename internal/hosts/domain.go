package hosts

// lookupDomain checks the exact domain, then its suffixes from right to left.
func lookupDomain[T any](items map[string]T, host string) (T, bool) {
	if item, ok := items[host]; ok {
		return item, true
	}

	for i := len(host) - 1; i > 0; i-- {
		if host[i] == '.' {
			if item, ok := items[host[i+1:]]; ok {
				return item, true
			}
		}
	}

	var zero T
	return zero, false
}
