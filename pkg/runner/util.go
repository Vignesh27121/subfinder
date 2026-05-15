package runner

import (
	"bufio"
	"os"
	"strings"

	stringsutil "github.com/projectdiscovery/utils/strings"
)

func loadFromFile(file string) ([]string, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	items := make([]string, 0, 64)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		item := preprocessDomain(scanner.Text())
		if item == "" {
			continue
		}
		items = append(items, item)
	}
	return items, scanner.Err()
}

func preprocessDomain(s string) string {
	s = stringsutil.NormalizeWithOptions(s, stringsutil.NormalizeOptions{
		StripComments: true,
		TrimCutset:    "\n\t\"'` ",
		Lowercase:     true,
	})
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexAny(s, "/?#"); idx != -1 {
		s = s[:idx]
	}
	return s
}
